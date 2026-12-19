"""Local web UI for BugScope AI. Stdlib only — no extra dependencies.

Run:  python -m bugscope web            -> http://localhost:8500
Enter a target, confirm it is in scope, scan with live progress,
see ranked results and the full report in the page.
"""
import asyncio
import html as html_mod
import json
import os
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .http_policy import DEFAULT_RATE, RequestPolicy
from .recon.crawler import Crawler
from .recon.extractor import Extractor
from .recon.js_parser import JSParser
from .scoring.heuristic import HeuristicScorer

HISTORY_DIR = Path(os.environ.get(
    "BUGSCOPE_HISTORY", Path.home() / ".bugscope" / "scans"))
JOBS = {}
ALLOWED_RATES = (0.5, 1.0, 2.0, 5.0, 10.0)
LOCK = threading.Lock()


def _result_dict(r):
    return {"url": r.url, "method": r.endpoint.method,
            "source": r.endpoint.source, "params": r.endpoint.params,
            "requires_auth": r.endpoint.requires_auth,
            "content_type": r.endpoint.content_type,
            "js_context": (r.endpoint.js_context or "")[:500],
            "top_vuln": r.top_vuln,
            "top_probability": round(r.top_probability, 3),
            "scores": {k: round(v, 3) for k, v in r.scores.items()}}


def _summary(eps):
    hi = sum(1 for e in eps if e["top_probability"] >= 0.6)
    med = sum(1 for e in eps if 0.35 <= e["top_probability"] < 0.6)
    return {"total": len(eps), "high": hi, "medium": med,
            "low": len(eps) - hi - med}


class Job:
    def __init__(self, target, scorer, max_pages, subdomains, policy=None):
        self.id = uuid.uuid4().hex[:12]
        self.target, self.scorer = target, scorer
        self.max_pages, self.subdomains = max_pages, subdomains
        self.policy = policy or RequestPolicy()
        self.status = "running"      # running/done/error/cancelled
        self.stage, self.percent = "Starting", 2
        self.log, self.start = [], time.time()
        self.report, self.error = None, None
        self.cancelled = False
        self._task = None
        self._loop = None

    def say(self, msg, stage=None, percent=None):
        self.log.append(f"[{time.time()-self.start:5.1f}s] {msg}")
        if stage:
            self.stage = stage
        if percent is not None:
            self.percent = percent

    def public(self):
        return {"id": self.id, "target": self.target, "status": self.status,
                "stage": self.stage, "percent": self.percent,
                "log": self.log[-80:], "elapsed": round(time.time()-self.start, 1),
                "error": self.error, "report": self.report}

    def check(self):
        if self.cancelled:
            raise asyncio.CancelledError()

    async def _pipeline(self):
        t = self.target
        if self.subdomains:
            self.say(f"Full-scope ({self.policy.describe()}): subdomains "
                     "dhundh raha hu (time lagega)…",
                     "Subdomains + recon", 10)
            from .cli import run_full_scope
            results, secrets = await run_full_scope(t, self.scorer, self.max_pages,
                                                    self.policy)
            self.say(f"Full scope done: {len(results)} endpoints", "Scoring", 90)
            return results, "full-scope (" + self.scorer + ")", secrets
        self.say(f"Recon shuru: {t} ({self.policy.describe()})", "Crawling pages", 8)
        crawled = await Crawler(t, max_pages=self.max_pages, policy=self.policy).crawl()
        self.check()
        self.say(f"Crawled {len(crawled)} pages/forms", "robots.txt / sitemap", 38)
        extra = await Extractor(t, policy=self.policy).extract()
        self.check()
        self.say(f"robots/sitemap: {len(extra)} endpoints", "JS files parsing", 52)
        js_eps = await JSParser(t, policy=self.policy).extract([e.url for e in crawled])
        self.check()
        self.say(f"JS files: {len(js_eps)} API endpoints", "Dedupe", 64)
        seen, unique = set(), []
        for ep in crawled + extra + js_eps:
            if (ep.url, ep.method) not in seen:
                seen.add((ep.url, ep.method)); unique.append(ep)
        self.say(f"Total unique endpoints: {len(unique)}", "Scoring", 70)
        if not unique:
            raise RuntimeError("Koi endpoint nahi mila — target reachable hai? "
                               "URL check karo (https:// ke saath).")
        if self.scorer == "laya":
            from .scoring.laya import LayaScorer
            scorer = LayaScorer(verbose=False)
            self.say("Laya model load ho raha hai (pehli baar download hoga)…",
                     "Laya scoring", 73)
            # score in chunks so progress is visible
            results = []
            for i in range(0, len(unique), 10):
                self.check()
                results += await scorer.score(unique[i:i+10])
                done = min(i+10, len(unique))
                self.say(f"Scored {done}/{len(unique)} endpoints",
                         "Laya scoring", 73 + int(24*done/len(unique)))
            results.sort(key=lambda r: r.top_probability, reverse=True)
            engine = scorer.status()
            self.say(f"Scorer: {engine}")
        else:
            results = await HeuristicScorer().score(unique)
            engine = "heuristic (rules only)"
            self.say(f"Scored {len(unique)} endpoints", "Scoring", 97)
        return results, engine, []

    def run(self):
        async def main():
            self._task = asyncio.current_task()
            return await self._pipeline()
        try:
            self._loop = asyncio.new_event_loop()
            results, engine, secrets = self._loop.run_until_complete(main())
            eps = [_result_dict(r) for r in results]
            self.report = {
                "id": self.id, "target": self.target,
                "date": time.strftime("%Y-%m-%d %H:%M:%S"),
                "scorer": self.scorer, "engine": engine,
                "subdomains": self.subdomains, "max_pages": self.max_pages,
                "rate_rps": self.policy.rate,
                # Names only: a header value may be sensitive.
                "request_headers": self.policy.header_names,
                "duration_s": round(time.time()-self.start, 1),
                "summary": _summary(eps), "endpoints": eps,
                "secrets": secrets, "log": self.log,
                "note": "Scores are ranking candidates, not proof. "
                        "Confirm top ones manually, in-scope targets only."}
            HISTORY_DIR.mkdir(parents=True, exist_ok=True)
            (HISTORY_DIR / f"{self.id}.json").write_text(
                json.dumps(self.report, indent=2))
            self.status, self.percent, self.stage = "done", 100, "Done"
            self.say("Scan complete ✓")
        except asyncio.CancelledError:
            self.status, self.stage = "cancelled", "Cancelled"
            self.say("Scan cancel kar diya")
        except Exception as e:
            self.status, self.error = "error", f"{type(e).__name__}: {e}"
            self.say(f"Error: {self.error}")


def report_html(rep):
    rows = "".join(
        f"<tr><td>{e['top_probability']:.0%}</td><td>{html_mod.escape(e['top_vuln'])}</td>"
        f"<td>{e['method']}</td><td>{html_mod.escape(e['url'])}</td>"
        f"<td>{html_mod.escape(e.get('source',''))}</td>"
        f"<td>{' '.join(f'{k}:{v:.0%}' for k,v in e['scores'].items())}</td></tr>"
        for e in rep["endpoints"])
    s = rep["summary"]
    return (f"<!doctype html><meta charset=utf-8><title>BugScope report</title>"
            f"<body style='font-family:system-ui;background:#0b1020;color:#e6e9f5;padding:24px'>"
            f"<h1>🎯 BugScope AI Report</h1><p><b>Target:</b> {html_mod.escape(rep['target'])}<br>"
            f"<b>Date:</b> {rep['date']} · <b>Engine:</b> {html_mod.escape(str(rep['engine']))}<br>"
            f"<b>Endpoints:</b> {s['total']} (high {s['high']}, medium {s['medium']}, low {s['low']})</p>"
            f"<p>{html_mod.escape(rep['note'])}</p><table border=1 cellspacing=0 cellpadding=6>"
            f"<tr><th>Score</th><th>Top vuln</th><th>Method</th><th>URL</th><th>Source</th><th>All scores</th></tr>"
            f"{rows}</table></body>")


def _history():
    if not HISTORY_DIR.exists():
        return []
    out = []
    for f in sorted(HISTORY_DIR.glob("*.json"), key=lambda p: -p.stat().st_mtime):
        try:
            r = json.loads(f.read_text())
            out.append({"id": r["id"], "target": r["target"], "date": r["date"],
                        "summary": r["summary"], "scorer": r.get("scorer")})
        except Exception:
            pass
    return out[:50]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj))

    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            return self._send(200, (Path(__file__).parent / "web.html")
                              .read_text(encoding="utf-8"), "text/html")
        if p == "/api/history":
            return self._json(_history())
        parts = p.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
            j = JOBS.get(parts[2])
            return self._json(j.public()) if j else self._json({"error": "no job"}, 404)
        if len(parts) >= 3 and parts[:2] == ["api", "report"]:
            rid = parts[2].replace("/", "")
            f = HISTORY_DIR / f"{rid}.json"
            rep = (JOBS[rid].report if rid in JOBS and JOBS[rid].report
                   else json.loads(f.read_text()) if f.exists() else None)
            if not rep:
                return self._json({"error": "report not found"}, 404)
            if len(parts) == 4 and parts[3] == "html":
                return self._send(200, report_html(rep), "text/html")
            return self._json(rep)
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            data = {}
        if p == "/api/scan":
            target = (data.get("target") or "").strip()
            if not data.get("authorized"):
                return self._json({"error": "Pehle scope confirmation tick karo — "
                                    "sirf in-scope / apne target scan karo."}, 400)
            if not target:
                return self._json({"error": "Target URL daalo"}, 400)
            if not target.startswith(("http://", "https://")):
                target = "https://" + target
            try:
                rate = float(data.get("rate") or DEFAULT_RATE)
            except (TypeError, ValueError):
                rate = -1
            if rate not in ALLOWED_RATES:
                return self._json({"error": "Rate inme se chuno: "
                                    + ", ".join(f"{r:g}" for r in ALLOWED_RATES)
                                    + " req/sec"}, 400)
            name = (data.get("header_name") or "").strip()
            value = (data.get("header_value") or "").strip()
            if bool(name) != bool(value):
                return self._json({"error": "Custom header ka naam aur value "
                                    "dono daalo, ya dono khaali chhodo."}, 400)
            try:
                policy = RequestPolicy.build(
                    rate=rate, custom_headers={name: value} if name else {},
                    h1_username=data.get("h1_username"))
            except ValueError as e:
                return self._json({"error": str(e)}, 400)
            job = Job(target, "laya" if data.get("scorer") == "laya" else "heuristic",
                      max(5, min(500, int(data.get("max_pages") or 50))),
                      bool(data.get("subdomains")), policy)
            with LOCK:
                JOBS[job.id] = job
            threading.Thread(target=job.run, daemon=True).start()
            return self._json({"id": job.id})
        parts = p.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "cancel":
            j = JOBS.get(parts[2])
            if j:
                j.cancelled = True
                if j._loop and j._task:
                    j._loop.call_soon_threadsafe(j._task.cancel)
                return self._json({"ok": True})
            return self._json({"error": "no job"}, 404)
        self._json({"error": "not found"}, 404)


def serve(port=8500, open_browser=True):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"🎯 BugScope AI page: http://localhost:{port}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, webbrowser.open, [f"http://localhost:{port}"]).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nBand kar diya.")
