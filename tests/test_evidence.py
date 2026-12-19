"""Regression tests for the audit fixes (docs/AUDIT.md).

The original failure: 33 endpoints, all "high risk", 29 with identical
9984-byte bodies. These tests pin the behaviour that prevents it.
"""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from bugscope.assessment import annotate, assess, build, counters
from bugscope.fingerprint import CatchAllBaseline, body_hash, probe_catch_all
from bugscope.http_policy import RequestPolicy
from bugscope.models import Endpoint, ScoredEndpoint
from bugscope.recon.files import FileScanner, verify_content
from bugscope.scope import ScopeConfig
from bugscope.scoring.base import VULN_CLASSES
from bugscope.scoring.heuristic import HeuristicScorer
from bugscope.scoring.laya import LayaScorer

HS = HeuristicScorer()
SHELL = b"<!doctype html><html><body><div id=app></div>" + b"x" * 9900 + b"</body></html>"


def finding(ep):
    ep.scope_status = ep.scope_status if ep.scope_status != "unknown" else "first_party"
    return assess(HS._score_one(ep))


def test_catch_all_shell_is_never_a_finding():
    base = CatchAllBaseline("a.example.com", {f"200:{body_hash(SHELL)}"},
                            [200], [len(SHELL)], probed=True)
    eps = [Endpoint(url=f"https://a.example.com{p}", source="sensitive_file",
                    status_code=200, response_length=len(SHELL),
                    body_hash=body_hash(SHELL))
           for p in ("/.env", "/.git/HEAD", "/backup.zip", "/admin", "/debug")]
    annotate(eps, scope=ScopeConfig.parse("", "https://a.example.com"), baselines=base)
    fs = [assess(HS._score_one(e)) for e in eps]
    assert all(f["category"] == "duplicate" for f in fs)
    assert counters(fs)["predicted"] == 0 and counters(fs)["duplicate"] == 5
    assert all(f["severity"] == "unknown" and f["confidence"] is None for f in fs)


def test_duplicate_bodies_count_once():
    eps = [Endpoint(url=f"https://a.example.com/p{i}", status_code=200,
                    response_length=500, body_hash="abc") for i in range(4)]
    annotate(eps, scope=ScopeConfig.parse("", "https://a.example.com"))
    assert sum(bool(e.duplicate_of) for e in eps) == 3


def test_auth_unknown_is_not_false():
    ep = Endpoint(url="https://a.example.com/api/things", method="POST", source="js")
    assert ep.requires_auth is None
    f = finding(ep)
    assert f["requires_auth"] == "unknown"
    # ...and unknown auth no longer manufactures an auth-bypass signal
    assert not [s for s in HS._score_one(ep).signals["auth_bypass"] if s["weight"] > 0]


def test_severity_never_from_score():
    ep = Endpoint(url="https://a.example.com/api/users/123", params=["id"], source="js")
    r = HS._score_one(ep)
    r.top_probability, r.scores["idor"] = 0.99, 0.99     # absurd model score
    f = assess(r)
    assert f["category"] == "potential_issue" and f["severity"] == "unknown"
    assert f["confidence"] is None and f["verification_status"] == "unverified"


def test_signal_free_endpoint_abstains_even_if_model_loves_it():
    ep = Endpoint(url="https://a.example.com/api/products", source="js",
                  scope_status="first_party")
    r = ScoredEndpoint(endpoint=ep, scores={c: 0.9 for c in VULN_CLASSES},
                       top_vuln="idor", top_probability=0.9,
                       signals=HS._score_one(ep).signals)
    assert assess(r)["category"] == "insufficient_evidence"


def test_verified_env_is_strong_and_severe_unverified_is_not():
    ok = Endpoint(url="https://a.example.com/.env", source="sensitive_file",
                  status_code=200, content_verified=True,
                  verified_detail=".env style KEY=value lines")
    f = finding(ok)
    assert (f["category"], f["evidence_quality"], f["severity"]) == \
        ("potential_issue", "strong", "high")
    assert verify_content("/.env", SHELL)[0] is False
    assert verify_content("/.env", b"DB_HOST=x\nAPI_KEY=y\n")[0] is True
    assert verify_content("/.git/HEAD", b"ref: refs/heads/main")[0] is True
    assert verify_content("/backup.zip", SHELL)[0] is False


def test_flat_laya_output_ignored():
    class Flat:
        def predict(self, state, questions, max_len=None):
            return {"answers": {q: {"noul": 0.87} for q in questions}}
    s = LayaScorer(agent=Flat(), verbose=False)
    ep = Endpoint(url="https://a.example.com/blog/post", source="crawl")
    r = asyncio.run(s.score([ep]))[0]
    assert r.model_flat and s.flat_count == 1
    assert r.top_probability < 0.25          # heuristic, not 0.6*0.87+...
    assert assess(r)["category"] == "insufficient_evidence"


def test_classes_no_longer_move_together():
    r = HS._score_one(Endpoint(url="https://a.example.com/api/users/123",
                               params=["id"], source="js"))
    assert r.scores["idor"] - r.scores["ssrf"] > 0.4
    r2 = HS._score_one(Endpoint(url="https://a.example.com/api/products", source="js"))
    assert max(r2.scores.values()) <= 0.05   # /api/ + JS alone means nothing


def test_scope_and_third_party():
    sc = ScopeConfig.parse("example.com, *.example.com", "https://example.com")
    assert sc.classify("https://api.example.com/x") == "first_party"
    assert sc.classify("https://fonts.googleapis.com/css") == "third_party"
    assert sc.classify("https://example.com.evil.io/x") == "third_party"
    ep = Endpoint(url="https://cdn.other.io/api/users/1", scope_status="third_party")
    assert assess(HS._score_one(ep))["category"] == "third_party_reference"


def test_finding_schema_keys():
    f = finding(Endpoint(url="https://a.example.com/search?q=x", source="crawl"))
    for k in ("category", "confidence", "severity", "evidence_quality",
              "verification_status", "requires_auth", "scope_status",
              "explanation", "limitations"):
        assert k in f
    assert f["limitations"]


class SPA(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        body = SHELL if self.path != "/.env.real" else b"DB_HOST=x\nAPI_KEY=y\nSECRET=z\n" * 4
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)


def test_live_local_spa_scan_produces_zero_false_files():
    """End to end on a local SPA: every sensitive path returns the shell."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), SPA)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{srv.server_port}"
    policy = RequestPolicy(rate=50)

    async def go():
        baseline = await probe_catch_all(base_url, policy)
        assert baseline.is_catch_all_host
        return await FileScanner(base_url, policy=policy).check_sensitive_files(baseline)
    files = asyncio.run(go())
    assert files and all(f.catch_all for f in files)
    assert not any(f.content_verified for f in files)
    srv.shutdown()


def test_benchmark_dataset_shape_and_no_leakage():
    from pathlib import Path
    rows = [json.loads(l) for l in
            (Path(__file__).parent.parent / "datasets/endpoints.jsonl")
            .read_text().splitlines() if l.strip()]
    dev = {r["url"] for r in rows if r["split"] == "dev"}
    held = {r["url"] for r in rows if r["split"] == "heldout"}
    assert dev and held and not (dev & held)
    assert any(r["labels"] for r in rows) and any(not r["labels"] for r in rows)


def test_manual_verify_is_only_path_to_confirmed(tmp_path, monkeypatch):
    import urllib.request
    import bugscope.web as web
    monkeypatch.setattr(web, "HISTORY_DIR", tmp_path)
    ep = Endpoint(url="https://a.example.com/api/users/1", params=["id"],
                  source="js", scope_status="first_party")
    from bugscope.pipeline import report_parts
    eps, summary = report_parts([HS._score_one(ep)], [])
    rep = {"id": "r1", "target": "https://a.example.com", "date": "x",
           "engine": "h", "summary": summary, "endpoints": eps,
           "third_party_references": [], "note": "n"}
    (tmp_path / "r1.json").write_text(json.dumps(rep))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    req = urllib.request.Request(
        f"http://127.0.0.1:{srv.server_port}/api/report/r1/verify",
        data=json.dumps({"finding_id": eps[0]["id"], "status": "rejected"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    out = json.loads(urllib.request.urlopen(req, timeout=5).read())
    srv.shutdown()
    assert out["summary"]["rejected"] == 1 and out["summary"]["confirmed"] == 0
    assert json.loads((tmp_path / "r1.json").read_text())["endpoints"][0][
        "verification_status"] == "rejected"      # persisted
