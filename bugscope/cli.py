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


async def run_scan(target: str, scorer_name: str, max_pages: int,
                   policy: RequestPolicy = None) -> list[ScoredEndpoint]:
    policy = policy or RequestPolicy()
    start = time.time()
    print(f"[+] Recon on {target} ({policy.describe()}) ...", file=sys.stderr)
    crawler = Crawler(target, max_pages=max_pages, policy=policy)
    crawled = await crawler.crawl()
    print(f"    [{time.time()-start:.0f}s] Crawled {len(crawled)} pages", file=sys.stderr)
    print(f"[+] Crawled {len(crawled)} pages/forms", file=sys.stderr)

    extractor = Extractor(target, policy=policy)
    extra = await extractor.extract()
    print(f"[+] robots.txt/sitemap: {len(extra)} endpoints", file=sys.stderr)

    js_parser = JSParser(target, policy=policy)
    js_eps = await js_parser.extract([e.url for e in crawled])
    print(f"[+] JS files: {len(js_eps)} API endpoints", file=sys.stderr)

    all_eps = crawled + extra + js_eps
    # Dedupe
    seen, unique = set(), []
    for ep in all_eps:
        key = (ep.url, ep.method)
        if key not in seen:
            seen.add(key)
            unique.append(ep)
    print(f"[+] Total unique endpoints: {len(unique)}", file=sys.stderr)

    # Score
    if scorer_name == "laya":
        from .scoring.laya import LayaScorer
        scorer = LayaScorer()
        print("[+] Scoring with local Laya (first run downloads the model once) ...",
              file=sys.stderr)
    else:
        scorer = HeuristicScorer()
        print("[+] Scoring with heuristic engine ...", file=sys.stderr)
    return await scorer.score(unique)



async def run_full_scope(
    target: str, scorer_name: str, max_pages: int, policy: RequestPolicy = None
) -> tuple[list, list]:
    # One policy for every subdomain: the rate limit stays global even
    # though subdomains are scanned in parallel.
    policy = policy or RequestPolicy()
    """Full scope scan: all subdomains, routes, files, code."""
    from urllib.parse import urlparse
    domain = urlparse(target).netloc.replace("www.", "")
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

    # Pick scorer once
    if scorer_name == "laya":
        from .scoring.laya import LayaScorer
        scorer = LayaScorer()  # model loaded once, reused for every subdomain
    else:
        scorer = HeuristicScorer()

    all_results = []
    all_secrets = []
    start = time.time()

    async def _scan_one(sd: str, sem: asyncio.Semaphore):
        async with sem:
            sd_url = f"https://{sd}"
            try:
                crawler = Crawler(sd_url, max_pages=max_pages // 3, policy=policy)
                crawled = await crawler.crawl()
                extractor = Extractor(sd_url, policy=policy)
                extra = await extractor.extract()
                js_parser = JSParser(sd_url, policy=policy)
                js_eps = await js_parser.extract([e.url for e in crawled])
                fs = FileScanner(sd_url, policy=policy)
                sensitive = await fs.check_sensitive_files()
                sub_eps = crawled + extra + js_eps + sensitive
                scored = await scorer.score(sub_eps)
                return scored, len(sub_eps), None
            except Exception as e:
                return [], 0, str(e)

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
    for scored, _, _ in scan_results:
        all_results.extend(scored)

    # Global dedupe and sort
    seen, unique = set(), []
    for r in sorted(all_results, key=lambda x: x.top_probability, reverse=True):
        key = (r.url, r.endpoint.method)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return unique, all_secrets


def _policy_from(args) -> RequestPolicy:
    try:
        return RequestPolicy.build(rate=args.rate, custom_headers=args.header,
                                   h1_username=args.h1_username)
    except ValueError as e:
        raise SystemExit(f"[!] {e}")


def cmd_full_scope(args):
    results, secrets = asyncio.run(
        run_full_scope(args.target, args.scorer, args.max_pages, _policy_from(args))
    )
    output = [
        {
            "url": r.url,
            "method": r.endpoint.method,
            "source": r.endpoint.source,
            "top_vuln": r.top_vuln,
            "top_probability": round(r.top_probability, 3),
            "scores": {k: round(v, 3) for k, v in r.scores.items()},
        }
        for r in results
    ]
    if args.output:
        with open(args.output, "w") as f:
            json.dump({"endpoints": output, "secrets": secrets}, f, indent=2)
        print(f"\n[+] Report saved to {args.output}", file=sys.stderr)
    else:
        print(json.dumps({"endpoints": output, "secrets": secrets}, indent=2))
    print("\n=== TOP 20 BUG TARGETS (ALL SCOPES) ===", file=sys.stderr)
    for r in results[:20]:
        print(
            f"  {r.top_probability:.0%} {r.top_vuln:15s} {r.endpoint.method} {r.url}",
            file=sys.stderr,
        )

def cmd_scan(args):
    results = asyncio.run(run_scan(args.target, args.scorer, args.max_pages,
                                   _policy_from(args)))
    output = [
        {
            "url": r.url,
            "method": r.endpoint.method,
            "source": r.endpoint.source,
            "top_vuln": r.top_vuln,
            "top_probability": round(r.top_probability, 3),
            "scores": {k: round(v, 3) for k, v in r.scores.items()},
        }
        for r in results
    ]
    if args.output:
        with open(args.output, "w") as f:
            json.dump(output, f, indent=2)
        print(f"[+] Report saved to {args.output}", file=sys.stderr)
    else:
        print(json.dumps(output, indent=2))
    # Top 10 summary
    print("\n=== TOP 10 BUG TARGETS ===", file=sys.stderr)
    for r in results[:10]:
        print(
            f"  {r.top_probability:.0%} {r.top_vuln:15s} {r.endpoint.method} {r.url}",
            file=sys.stderr,
        )


def _add_http_flags(parser):
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help="Max requests/second, global across the scan "
                             "(default 2; e.g. Files.com 2, Visa 1)")
    parser.add_argument("--header", action="append", default=[],
                        metavar="'Name: value'",
                        help="Custom header on every target request (repeatable)")
    parser.add_argument("--h1-username",
                        help="HackerOne username -> sends X-HackerOne header")


def build_parser():
    p = argparse.ArgumentParser(prog="bugscope")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a target")
    s.add_argument("target", help="Target URL (must be in scope / authorized)")
    s.add_argument("--scorer", choices=["laya", "heuristic", "hev"], default="laya",
                   help="laya=local Laya model (default, heuristic fallback), heuristic/hev=rules only")
    s.add_argument("--max-pages", type=int, default=50)
    s.add_argument("--output", "-o", help="Save JSON report")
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
