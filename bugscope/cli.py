"""CLI for BugScope AI."""
import argparse
import asyncio
import json
import os
import sys
import time

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

from .models import ScoredEndpoint
from .recon.crawler import Crawler
from .recon.extractor import Extractor
from .recon.js_parser import JSParser
from .recon.subdomains import SubdomainEnumerator
from .recon.files import FileScanner
from .http_policy import DEFAULT_RATE, RequestPolicy
from .scoring.heuristic import HeuristicScorer
from .pipeline import recon, report_parts, score_endpoints
from .scope import ScopeConfig


async def run_scan(target: str, scorer_name: str, max_pages: int,
                   policy: RequestPolicy = None, scope=None,
                   include_files: bool = False):
    policy = policy or RequestPolicy()
    scope = scope or ScopeConfig.parse("", target)
    print(f"[+] Recon on {target} ({policy.describe()}; scope: {scope.describe()}) ...",
          file=sys.stderr)
    eps, refs, baseline = await recon(
        target, policy, scope=scope, max_pages=max_pages,
        say=lambda m, *a: print(f"    {m}", file=sys.stderr),
        include_files=include_files)
    print(f"[+] {len(eps)} endpoints, {len(refs)} third-party references "
          f"(inventory, findings nahi)", file=sys.stderr)
    scorer = _make_scorer(scorer_name)
    results = await score_endpoints(scorer, eps)
    engine = scorer.status() if hasattr(scorer, "status") else "heuristic (rules only)"
    return results, refs, engine, baseline.describe()


def _make_scorer(scorer_name):
    if scorer_name == "laya":
        from .scoring.laya import LayaScorer
        print("[+] Scoring with local Laya (first run downloads the model once) ...",
              file=sys.stderr)
        return LayaScorer()
    print("[+] Scoring with heuristic engine ...", file=sys.stderr)
    return HeuristicScorer()

async def run_full_scope(
    target: str, scorer_name: str, max_pages: int, policy: RequestPolicy = None,
    scope=None
) -> tuple[list, list, list]:
    # One policy for every subdomain: the rate limit stays global even
    # though subdomains are scanned in parallel.
    policy = policy or RequestPolicy()
    """Full scope scan: all subdomains, routes, files, code."""
    from urllib.parse import urlparse
    domain = urlparse(target).netloc.replace("www.", "")
    scope = scope or ScopeConfig.parse("", target, subdomains=True)
    print(f"[+] Enumerating subdomains for {domain} ({policy.describe()}) ...",
          file=sys.stderr)
    enumerator = SubdomainEnumerator(domain, policy=policy)
    subdomains = await enumerator.enumerate()
    print(f"[+] Found {len(subdomains)} subdomains", file=sys.stderr)
    for sd in subdomains[:20]:
        print(f"    - {sd}", file=sys.stderr)

    # DNS pre-filter: only scan subdomains that actually resolve (kills dead ones fast)
    print(f"[+] DNS filtering {len(subdomains)} subdomains ...", file=sys.stderr)
    import socket
    async def _resolves(host: str) -> bool:
        try:
            await asyncio.get_event_loop().run_in_executor(
                None, socket.gethostbyname, host
            )
            return True
        except Exception:
            return False
    resolved = []
    # Check in batches to avoid overwhelming DNS
    for i in range(0, len(subdomains), 50):
        batch = subdomains[i:i+50]
        results = await asyncio.gather(*[_resolves(sd) for sd in batch])
        resolved.extend([sd for sd, ok in zip(batch, results) if ok])
        if HAS_TQDM:
            print(f"    [{i+len(batch)}/{len(subdomains)}] {len(resolved)} alive",
                  file=sys.stderr, end="\r")
    # Cap at 50 to keep scan time reasonable
    live = resolved[:50]
    print(f"\n[+] {len(live)} live subdomains (from {len(subdomains)} total)",
          file=sys.stderr)

    scorer = _make_scorer(scorer_name)

    all_results = []
    all_secrets = []
    start = time.time()

    async def _scan_one(sd: str, sem: asyncio.Semaphore):
        async with sem:
            sd_url = f"https://{sd}"
            try:
                eps, refs, _ = await recon(sd_url, policy, scope=scope,
                                           max_pages=max(5, max_pages // 3),
                                           include_files=True)
                scored = await score_endpoints(scorer, eps)
                return scored, len(eps), None, refs
            except Exception as e:
                return [], 0, str(e), []

    # Parallel: 8 subdomains at once
    sem = asyncio.Semaphore(8)
    pbar = tqdm(total=len(live), desc="Scanning", unit="domain") if HAS_TQDM else None
    async def _wrapped(sd):
        r = await _scan_one(sd, sem)
        if pbar:
            elapsed = time.time() - start
            pbar.set_postfix_str(f"{len(all_results)} eps, {elapsed:.0f}s")
            pbar.update(1)
        else:
            print(f"    [{sd}] {r[1]} endpoints", file=sys.stderr)
        return r
    scan_results = await asyncio.gather(*[_wrapped(sd) for sd in live])
    if pbar:
        pbar.close()
    all_refs = []
    for scored, _, _, refs in scan_results:
        all_results.extend(scored)
        all_refs.extend(refs)

    # Global dedupe and sort
    seen, unique = set(), []
    for r in sorted(all_results, key=lambda x: x.top_probability, reverse=True):
        key = (r.url, r.endpoint.method)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique, all_secrets, all_refs


def _policy_from(args) -> RequestPolicy:
    try:
        return RequestPolicy.build(rate=args.rate, custom_headers=args.header,
                                   h1_username=args.h1_username)
    except ValueError as e:
        raise SystemExit(f"[!] {e}")


def _emit(report, output, title):
    if output:
        with open(output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Report saved to {output}", file=sys.stderr)
    else:
        print(json.dumps(report, indent=2))
    c = report["summary"]
    print(f"\n=== {title} ===", file=sys.stderr)
    print(f"  endpoints {c['total']} · candidates {c['predicted']} · "
          f"confirmed {c['confirmed']} · abstained {c['abstained']} · "
          f"duplicate/catch-all {c['duplicate']} · "
          f"third-party refs {c['third_party_references']}", file=sys.stderr)
    for e in [x for x in report["endpoints"] if x["category"] == "potential_issue"][:15]:
        print(f"  [{e['evidence_quality']}] {e['top_vuln']:15s} {e['method']} {e['url']}"
              f"\n      {e['explanation'][:140]}", file=sys.stderr)
    print("  Note: candidates hain, confirmed bugs nahi. Haath se verify karo.",
          file=sys.stderr)


def _report(target, results, refs, engine="", extra=None):
    eps, summary = report_parts(results, refs)
    return {"target": target, "engine": engine, "summary": summary,
            "endpoints": eps, "third_party_references": refs,
            "note": "Ranking candidates with evidence, not confirmed bugs. "
                    "Confidence is null until calibration is measured; "
                    "severity comes from evidence, never from a score.",
            **(extra or {})}


def cmd_full_scope(args):
    scope = ScopeConfig.parse(args.scope, args.target, subdomains=True)
    results, secrets, refs = asyncio.run(run_full_scope(
        args.target, args.scorer, args.max_pages, _policy_from(args), scope))
    _emit(_report(args.target, results, refs, args.scorer, {"secrets": secrets}),
          args.output, "CANDIDATES (ALL SCOPES)")


def cmd_scan(args):
    scope = ScopeConfig.parse(args.scope, args.target)
    results, refs, engine, baseline = asyncio.run(run_scan(
        args.target, args.scorer, args.max_pages, _policy_from(args), scope,
        include_files=args.check_files))
    _emit(_report(args.target, results, refs, engine, {"catch_all": baseline}),
          args.output, "CANDIDATES")


def _add_http_flags(parser):
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help="Max requests/second, global across the scan "
                             "(default 2; e.g. Files.com 2, Visa 1)")
    parser.add_argument("--header", action="append", default=[],
                        metavar="'Name: value'",
                        help="Custom header on every target request (repeatable)")
    parser.add_argument("--h1-username",
                        help="HackerOne username -> sends X-HackerOne header")
    parser.add_argument("--scope", default="",
                        help="Owned scope, comma separated: 'example.com,*.example.com' "
                             "(default: target host; full-scope: *.domain). "
                             "External references are inventory, never findings")


def build_parser():
    p = argparse.ArgumentParser(prog="bugscope")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a target")
    s.add_argument("target", help="Target URL (must be in scope / authorized)")
    s.add_argument("--scorer", choices=["laya", "heuristic", "hev"], default="laya",
                   help="laya=local Laya model (default, heuristic fallback), heuristic/hev=rules only")
    s.add_argument("--max-pages", type=int, default=50)
    s.add_argument("--output", "-o", help="Save JSON report")
    s.add_argument("--check-files", action="store_true",
                   help="Also check sensitive files (catch-all + body verified)")
    _add_http_flags(s)
    f = sub.add_parser("full-scope", help="Scan all subdomains, routes, files")
    f.add_argument("target", help="Target domain (must be in scope / authorized)")
    f.add_argument("--scorer", choices=["laya", "heuristic", "hev"], default="laya")
    f.add_argument("--max-pages", type=int, default=30)
    f.add_argument("--output", "-o", help="Save JSON report")
    _add_http_flags(f)
    w = sub.add_parser("web", help="Local web page (scan + results + full report)")
    w.add_argument("--port", type=int, default=8500)
    w.add_argument("--no-browser", action="store_true")
    return p


def main():
    args = build_parser().parse_args()
    if args.cmd == "web":
        from .web import serve
        serve(port=args.port, open_browser=not args.no_browser)
        return
    # Normalize scorer name
    args.scorer = "laya" if args.scorer == "laya" else "heuristic"
    if args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "full-scope":
        cmd_full_scope(args)


if __name__ == "__main__":
    main()
