"""Offline benchmark: what are BugScope's scores actually worth?

    python scripts/benchmark.py                # heuristic + baselines
    python scripts/benchmark.py --with-laya    # + real local Laya (your PC)

Data: datasets/endpoints.jsonl -- synthetic, hand-labelled endpoint
PATTERNS (would a human test this for class X?), split dev/held-out by
site and vocabulary. No network, no targets, no training on test data:
the logistic-regression baseline is fitted on dev only.

Honest limits, printed with the results too: synthetic patterns written
by the same project are a regression test, NOT real-world accuracy.
Real accuracy needs labelled outcomes from real manual testing, which
nobody has yet. Laya numbers exist only if you run --with-laya.
"""
import argparse, asyncio, json, math, re, sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from bugscope.assessment import annotate, assess          # noqa: E402
from bugscope.fingerprint import CatchAllBaseline, body_hash  # noqa: E402
from bugscope.models import Endpoint                       # noqa: E402
from bugscope.scoring.base import VULN_CLASSES              # noqa: E402
from bugscope.scoring.heuristic import HeuristicScorer     # noqa: E402

DATA = Path(__file__).resolve().parent.parent / "datasets" / "endpoints.jsonl"


def load():
    rows = [json.loads(l) for l in DATA.read_text().splitlines() if l.strip()]
    for r in rows:
        r["ep"] = Endpoint(url=r["url"], method=r["method"], params=r["params"],
                           source=r["source"], scope_status="first_party")
    return rows


# ---------- the old scorer, verbatim logic, for before/after ----------
def legacy_scores(ep):
    url = ep.url.lower()
    s = {"idor": .1, "xss": .1, "sqli": .1, "auth_bypass": .1,
         "ssrf": .05, "info_disclosure": .1}
    if re.search(r"/\d+(/|$)", url) or "id" in ep.params: s["idor"] += .4
    if any(p in ep.params for p in ["user_id", "account_id", "order_id"]): s["idor"] += .2
    if any(k in url for k in ["search", "query", "q=", "keyword"]): s["xss"] += .35
    if ep.method == "GET" and ep.params: s["xss"] += .15
    if any(k in url for k in ["filter", "sort", "order", "where"]): s["sqli"] += .3
    if "id" in ep.params: s["sqli"] += .15
    if "admin" in url: s["auth_bypass"] += .4
    if ep.method in ("POST", "PUT", "DELETE"): s["auth_bypass"] += .25  # auth defaulted False
    if any(k in ep.params for k in ["url", "redirect", "callback", "webhook"]): s["ssrf"] += .5
    if re.search(r"[./_-](debug|config|\.git|backup|test)([./_-]|$)", url): s["info_disclosure"] += .5
    if ep.source == "robots": s["info_disclosure"] += .2
    if ep.source == "js" and "/api/" in url:
        for k in s: s[k] += .1
    if re.search(r"/(blog|news|clp|press|about|contact|careers|docs|help|faq)(/|$)", url):
        for k in s: s[k] *= .3
    if "/api/" in url:
        for k in s: s[k] = min(s[k] * 1.3, .95)
    return {k: min(v, .95) for k, v in s.items()}


KEYWORDS = ("admin", "id", "search", "url", "debug", "config", "api", "user",
            "order", "token", "redirect", "filter", "sort", "internal")
def keyword_score(ep):
    u = ep.url.lower()
    return min(1.0, sum(k in u for k in KEYWORDS) / 3)


# ---------- pure-python logistic regression baseline (dev only) ----------
def features(ep, vocab=None):
    p = urlparse(ep.url.lower())
    toks = set(re.split(r"[^a-z]+", p.path)) - {""}
    toks |= {f"param:{k}" for k, _ in parse_qsl(p.query)}
    toks |= {f"param:{x.lower()}" for x in ep.params}
    toks.add(f"method:{ep.method}")
    if re.search(r"/\d+(/|$)", p.path): toks.add("numeric_id")
    return toks if vocab is None else [1.0 if t in toks else 0.0 for t in vocab]

def train_lr(rows, epochs=400, lr=0.3, l2=0.02):
    vocab = sorted(set().union(*(features(r["ep"]) for r in rows)))
    X = [features(r["ep"], vocab) for r in rows]
    y = [1.0 if r["labels"] else 0.0 for r in rows]
    w, b = [0.0] * len(vocab), 0.0
    for _ in range(epochs):
        gw, gb = [0.0] * len(vocab), 0.0
        for x, t in zip(X, y):
            z = b + sum(wi * xi for wi, xi in zip(w, x) if xi)
            p = 1 / (1 + math.exp(-max(-30, min(30, z))))
            gb += p - t
            for i, xi in enumerate(x):
                if xi: gw[i] += p - t
        b -= lr * gb / len(X)
        w = [wi - lr * (g / len(X) + l2 * wi) for wi, g in zip(w, gw)]
    return lambda ep: 1 / (1 + math.exp(-max(-30, min(30,
        b + sum(wi * xi for wi, xi in zip(w, features(ep, vocab)) if xi)))))


# ---------- metrics ----------
def metrics(y, pred):
    tp = sum(1 for a, b in zip(y, pred) if a and b)
    fp = sum(1 for a, b in zip(y, pred) if not a and b)
    fn = sum(1 for a, b in zip(y, pred) if a and not b)
    tn = sum(1 for a, b in zip(y, pred) if not a and not b)
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(P, 3),
            "recall": round(R, 3), "f1": round(2 * P * R / (P + R), 3) if P + R else 0.0,
            "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else 0.0,
            "false_negative_rate": round(fn / (fn + tp), 3) if fn + tp else 0.0,
            "confusion_matrix": [[tn, fp], [fn, tp]]}

def pr_curve(y, scores):
    pts = []
    for t in [i / 20 for i in range(21)]:
        m = metrics(y, [s >= t for s in scores])
        pts.append({"threshold": t, "precision": m["precision"], "recall": m["recall"]})
    return pts

def calibration(y, scores):
    bins = []
    for lo in [i / 5 for i in range(5)]:
        idx = [i for i, s in enumerate(scores) if lo <= s < lo + .2 or (lo == .8 and s == 1)]
        bins.append({"bin": f"{lo:.1f}-{lo+.2:.1f}", "n": len(idx),
                     "mean_score": round(sum(scores[i] for i in idx) / len(idx), 3) if idx else None,
                     "positive_rate": round(sum(y[i] for i in idx) / len(idx), 3) if idx else None})
    return {"brier": round(sum((s - t) ** 2 for s, t in zip(scores, y)) / len(y), 4),
            "bins": bins}

def evaluate(rows, score_fn, threshold, per_class=True):
    y = [1 if r["labels"] else 0 for r in rows]
    all_scores = [score_fn(r) for r in rows]          # dict or float
    top = [max(s.values()) if isinstance(s, dict) else s for s in all_scores]
    out = {"threshold": threshold, **metrics(y, [s >= threshold for s in top]),
           "pr_curve": pr_curve(y, top), "calibration": calibration(y, top)}
    if per_class and isinstance(all_scores[0], dict):
        out["per_class"] = {c: metrics([1 if c in r["labels"] else 0 for r in rows],
                                       [s[c] >= threshold for s in all_scores])
                            for c in VULN_CLASSES}
    return out


def catch_all_scenario():
    """The observed failure shape: 29 sensitive paths, one SPA shell."""
    from bugscope.recon.files import SENSITIVE_FILES
    shell = b"<!doctype html><html><body><div id=app></div>" + b"x" * 9930 + b"</body></html>"
    base = CatchAllBaseline("spa.example.com", fingerprints={f"200:{body_hash(shell)}"},
                            statuses=[200], lengths=[len(shell)], probed=True)
    eps = []
    for p in SENSITIVE_FILES[:29] if len(SENSITIVE_FILES) >= 29 else SENSITIVE_FILES:
        e = Endpoint(url=f"https://spa.example.com{p}", source="sensitive_file",
                     status_code=200, response_length=len(shell),
                     body_hash=body_hash(shell), scope_status="first_party")
        eps.append(e)
    legacy_high = sum(1 for e in eps if max(legacy_scores(e).values()) >= .6)
    annotate(eps, baselines=base)
    hs = HeuristicScorer()
    findings = [assess(hs._score_one(e)) for e in eps]
    return {"paths": len(eps), "identical_bytes": len(shell),
            "legacy_heuristic_high_risk": legacy_high,
            "legacy_reported_as_exposed_files": len(eps),
            "new_candidates": sum(f["category"] == "potential_issue" for f in findings),
            "new_duplicates": sum(f["category"] == "duplicate" for f in findings),
            "note": "User ke asli scan me Laya blend ke saath 33/33 high the; "
                    "Laya VM par nahi hai, isliye legacy column sirf heuristic hai."}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-laya", action="store_true",
                    help="real local Laya bhi chalao (model download/GPU chahiye)")
    ap.add_argument("--output", default="docs/benchmark-results.json")
    a = ap.parse_args()
    rows = load()
    dev = [r for r in rows if r["split"] == "dev"]
    held = [r for r in rows if r["split"] == "heldout"]
    hs = HeuristicScorer()
    lr = train_lr(dev)
    systems = {
        "legacy_heuristic@0.60(old high)": evaluate(held, lambda r: legacy_scores(r["ep"]), .60),
        "legacy_heuristic@0.35(old medium)": evaluate(held, lambda r: legacy_scores(r["ep"]), .35),
        "keyword_baseline@0.34": evaluate(held, lambda r: keyword_score(r["ep"]), .34, False),
        "logistic_regression(dev-trained)@0.50": evaluate(held, lambda r: lr(r["ep"]), .50, False),
        "new_heuristic_raw@0.25": evaluate(held, lambda r: hs._score_one(r["ep"]).scores, .25),
    }
    # New pipeline: evidence gate + abstention (abstain = not predicted)
    y = [1 if r["labels"] else 0 for r in held]
    finds = [assess(hs._score_one(r["ep"])) for r in held]
    pred = [f["category"] == "potential_issue" for f in finds]
    systems["new_pipeline_evidence_gated"] = {
        **metrics(y, pred),
        "coverage_candidates": sum(pred), "abstained": sum(f["category"] == "insufficient_evidence" for f in finds),
        "per_class": {c: metrics([1 if c in r["labels"] else 0 for r in held],
                                 [f["vuln_class"] == c for f in finds]) for c in VULN_CLASSES}}
    if a.with_laya:
        from bugscope.scoring.laya import LayaScorer
        sc = LayaScorer(verbose=True)
        scored = asyncio.run(sc.score([r["ep"] for r in held]))
        by_url = {s.url: s for s in scored}
        if sc.engine != "laya":
            systems["laya"] = {"error": f"Laya load nahi hua: {sc.error}"}
        else:
            systems["laya_blend_raw@0.25"] = evaluate(held, lambda r: by_url[r["url"]].scores, .25)
            systems["laya_raw_model_only@0.50"] = evaluate(
                held, lambda r: (by_url[r["url"]].model_scores or {c: 0 for c in VULN_CLASSES}), .50)
            lf = [assess(by_url[r["url"]]) for r in held]
            systems["laya_pipeline_evidence_gated"] = {
                **metrics(y, [f["category"] == "potential_issue" for f in lf]),
                "flat_outputs": sc.flat_count, "fallbacks": sc.fallback_count}
    result = {"dataset": {"total": len(rows), "dev": len(dev), "heldout": len(held),
                          "heldout_positive": sum(y), "heldout_negative": len(y) - sum(y),
                          "kind": "synthetic labelled endpoint patterns, NOT confirmed bugs"},
              "heldout_systems": systems, "catch_all_scenario": catch_all_scenario(),
              "unknown": ["Real-world accuracy (labelled manual outcomes nahi hain)",
                          "Laya accuracy" + ("" if a.with_laya else " — --with-laya chalao apne PC par"),
                          "Calibrated confidence (isliye reports me confidence=null)"]}
    Path(a.output).write_text(json.dumps(result, indent=2))
    print(f"Held-out: {len(held)} endpoints ({sum(y)} pattern-positive, {len(y)-sum(y)} benign)\n")
    print(f"{'system':42s} {'P':>6} {'R':>6} {'F1':>6} {'FPR':>6} {'FNR':>6}  TP/FP/FN/TN")
    for name, m in systems.items():
        if "precision" in m:
            print(f"{name:42s} {m['precision']:6} {m['recall']:6} {m['f1']:6} "
                  f"{m['false_positive_rate']:6} {m['false_negative_rate']:6}  "
                  f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}")
        else:
            print(name, m)
    print("\nCatch-all scenario:", json.dumps(result["catch_all_scenario"], indent=2))
    print("\nPer-class (new pipeline):")
    for c, m in systems["new_pipeline_evidence_gated"]["per_class"].items():
        print(f"  {c:16s} P={m['precision']} R={m['recall']} F1={m['f1']} TP/FP/FN={m['tp']}/{m['fp']}/{m['fn']}")
    print(f"\nFull JSON (PR curves, Brier, calibration, confusion): {a.output}")
    print("⚠️ Synthetic patterns hain — ye regression benchmark hai, real-world accuracy NAHI.")


if __name__ == "__main__":
    main()
