"""One recon -> annotate -> score pipeline for the CLI and the web page."""
from .assessment import annotate, build, counters
from .fingerprint import probe_catch_all
from .recon.crawler import Crawler
from .recon.extractor import Extractor
from .recon.files import FileScanner
from .recon.js_parser import JSParser
from .scope import ScopeConfig
from .scoring.heuristic import HeuristicScorer


def _dedupe_urls(eps):
    seen, out = set(), []
    for ep in eps:
        key = (ep.url, ep.method)
        if key in seen:
            # Keep the copy that actually has response evidence.
            prev = next(e for e in out if (e.url, e.method) == key)
            if prev.status_code is None and ep.status_code is not None:
                out[out.index(prev)] = ep
            continue
        seen.add(key)
        out.append(ep)
    return out


async def recon(target, policy, scope=None, max_pages=50, say=None,
                include_files=False):
    """Returns (endpoints, references, baseline). Annotated, unscored."""
    say = say or (lambda *a, **k: None)
    scope = scope or ScopeConfig.parse("", target)
    baseline = await probe_catch_all(target, policy)
    say(f"Catch-all probe: {baseline.describe()}", "Catch-all probe", 6)
    crawler = Crawler(target, max_pages=max_pages, policy=policy, scope=scope)
    crawled = await crawler.crawl()
    say(f"Crawled {len(crawled)} pages/forms", "robots.txt / sitemap", 36)
    extra = await Extractor(target, policy=policy).extract()
    say(f"robots/sitemap: {len(extra)} endpoints", "JS files parsing", 50)
    js = JSParser(target, policy=policy, scope=scope)
    js_eps = await js.extract([e.url for e in crawled if e.status_code == 200])
    say(f"JS files: {len(js_eps)} API endpoints", "Dedupe", 62)
    eps = crawled + extra + js_eps
    if include_files:
        files = await FileScanner(target, policy=policy).check_sensitive_files(baseline)
        say(f"Sensitive files: {sum(1 for f in files if f.content_verified)} verified, "
            f"{sum(1 for f in files if f.catch_all)} catch-all shell", "Dedupe", 68)
        eps += files
    eps = _dedupe_urls(eps)
    annotate(eps, scope=scope, baselines=baseline)
    refs, seen = [], set()
    for r in crawler.references + js.references:
        if r["url"] not in seen:
            seen.add(r["url"])
            refs.append(r)
    return eps, refs, baseline


async def score_endpoints(scorer, endpoints, say=None, chunk=10):
    """Model time only where it can mean something.

    Catch-all shells, duplicate bodies and third-party references are
    never sent to Laya -- scoring 29 copies of one SPA page was the
    original bug, and on a 4 GB GPU it is wasted minutes too.
    """
    say = say or (lambda *a, **k: None)
    eligible = [e for e in endpoints
                if not e.catch_all and not e.duplicate_of
                and e.scope_status != "third_party"]
    rest = [e for e in endpoints if e not in eligible]
    results = []
    for i in range(0, len(eligible), chunk):
        results += await scorer.score(eligible[i:i + chunk])
        done = min(i + chunk, len(eligible))
        say(f"Scored {done}/{len(eligible)} endpoints "
            f"({len(rest)} duplicate/catch-all/third-party skip hue)",
            "Scoring", 73 + int(24 * done / max(1, len(eligible))))
    results += await HeuristicScorer().score(rest)
    return results


def endpoint_dict(r, finding):
    ep = r.endpoint
    return {"url": r.url, "method": ep.method, "source": ep.source,
            "params": ep.params, "content_type": ep.content_type,
            "js_context": (ep.js_context or "")[:500],
            # Old keys kept for the dashboard/history; they are ranking
            # signals, and `finding` is the honest record.
            "top_vuln": r.top_vuln, "top_probability": round(r.top_probability, 3),
            "scores": {k: round(v, 3) for k, v in r.scores.items()},
            "requires_auth": finding["requires_auth"],
            "finding": finding, **{k: finding[k] for k in
            ("id", "category", "confidence", "severity", "evidence_quality",
             "verification_status", "scope_status", "explanation", "limitations")}}


def report_parts(scored, references=None):
    items = build(scored)
    eps = [endpoint_dict(r, f) for r, f in items]
    return eps, counters([f for _, f in items], references)
