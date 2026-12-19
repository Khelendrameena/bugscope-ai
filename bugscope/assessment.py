"""Turn ranked endpoints into honest findings.

Five separate concepts, never collapsed into one number:

    prediction score   uncalibrated ranking signal (model + heuristics)
    confidence         null until calibration is measured on real data
    severity           only from concrete evidence, never probability
    evidence_quality   strong | moderate | weak | insufficient
    verification       unverified until a human confirms/rejects
    scope_status       first_party | third_party | unknown

Abstention is a first-class outcome: catch-all shells, duplicate
responses, flat model output and signal-free endpoints are reported as
insufficient evidence instead of being dressed up as high risk. That
single change is what stops "33 endpoints, all high risk".
"""
import hashlib

from .scoring.heuristic import positive_signals

# A candidate needs real class-specific evidence, not just a score.
MIN_SIGNAL_WEIGHT = 0.20
MIN_RANKING_SCORE = 0.25

_SEVERE_FILES = (".env", ".git/", "wp-config", "backup", ".svn/", "docker-compose")


def finding_id(ep) -> str:
    return hashlib.sha256(f"{ep.method} {ep.url}".encode()).hexdigest()[:12]


def annotate(endpoints, scope=None, baselines=None):
    """Scope, catch-all and duplicate annotation, in place.

    baselines: host -> CatchAllBaseline (or a single baseline).
    Duplicate groups are per response fingerprint: different URLs that
    returned byte-identical normalised bodies are one piece of evidence,
    not N findings.
    """
    from urllib.parse import urlparse
    if baselines is not None and not isinstance(baselines, dict):
        baselines = {baselines.host: baselines}
    baselines = baselines or {}
    groups = {}
    for ep in endpoints:
        if scope is not None:
            ep.scope_status = scope.classify(ep.url)
        base = baselines.get(urlparse(ep.url).netloc)
        if base is not None and base.matches(ep):
            ep.catch_all = True
            # The shell being public says nothing about the real endpoint.
            if ep.requires_auth is False:
                ep.requires_auth = None
        if ep.fingerprint:
            groups.setdefault(ep.fingerprint, []).append(ep)
    for fp, eps in groups.items():
        if len(eps) < 2:
            continue
        # Representative: the shortest URL, so / usually wins over shells.
        eps_sorted = sorted(eps, key=lambda e: (len(e.url), e.url))
        for ep in eps_sorted:
            ep.duplicate_group = fp
        for ep in eps_sorted[1:]:
            ep.duplicate_of = eps_sorted[0].url
    return endpoints


def _evidence_quality(r, cls):
    ep = r.endpoint
    if ep.content_verified:
        return "strong"
    pos = positive_signals(r.signals, cls)
    weight = sum(s["weight"] for s in pos)
    if len(pos) >= 2 and weight >= 0.35:
        return "moderate"
    if pos and weight >= MIN_SIGNAL_WEIGHT:
        return "weak"
    return "insufficient"


def _severity(r, category):
    """Concrete evidence only. A ranking score never sets severity."""
    ep = r.endpoint
    if category != "potential_issue":
        return "unknown"
    if ep.content_verified:
        return "high" if any(s in ep.url.lower() for s in _SEVERE_FILES) else "medium"
    if ep.source == "source_map" and ep.status_code == 200:
        return "low"
    return "unknown"      # untested candidate: impact is genuinely unknown


def assess(r) -> dict:
    """The finding record for one ScoredEndpoint (spec schema + extras)."""
    ep = r.endpoint
    cls = r.top_vuln
    pos = positive_signals(r.signals, cls)
    limitations = [
        "Endpoint test nahi kiya gaya — koi payload nahi bheja, sirf recon + ranking hai.",
        "Score uncalibrated ranking signal hai, bug hone ki probability nahi.",
    ]
    if ep.status_code is None:
        limitations.append("Ye URL kabhi request hi nahi hua (JS/robots/sitemap se mila) — "
                           "exist karta hai ya nahi, ye bhi confirm nahi.")
    if r.model_flat:
        limitations.append("Laya ne saari classes ko lagbhag ek hi score diya (flat output) — "
                           "model score ignore karke sirf evidence signals use hue.")
    if ep.requires_auth is None:
        limitations.append("Authentication status unknown hai.")

    if ep.scope_status == "third_party":
        category, quality = "third_party_reference", "insufficient"
        explanation = "External reference (inventory) — bug nahi, scope ke bahar hai."
    elif ep.catch_all:
        category, quality = "duplicate", "insufficient"
        explanation = (f"Catch-all shell: random non-existent path wala hi response "
                       f"({ep.status_code}, {ep.response_length} bytes). "
                       "Ye path exist karne ka koi saboot nahi hai.")
    elif ep.duplicate_of:
        category, quality = "duplicate", "insufficient"
        explanation = (f"Duplicate response: {ep.duplicate_of} jaisa hi body "
                       f"({ep.status_code}, {ep.response_length} bytes) — alag finding nahi.")
    else:
        quality = _evidence_quality(r, cls)
        if quality == "insufficient" or r.top_probability < MIN_RANKING_SCORE:
            category = "insufficient_evidence"
            explanation = ("Abstain: is endpoint ke liye class-specific evidence "
                           "kaafi nahi hai, isliye koi prediction nahi ki gayi."
                           if quality == "insufficient" else
                           "Abstain: ranking score candidate bar se neeche hai.")
        else:
            category = "potential_issue"
            explanation = "; ".join(s["detail"] for s in pos) or ep.verified_detail

    return {
        "id": finding_id(ep),
        "category": category,
        "vuln_class": cls if category == "potential_issue" else None,
        "confidence": None,   # unmeasured calibration -> never fabricate a %
        "confidence_label": "unmeasured",
        "severity": _severity(r, category),
        "evidence_quality": quality,
        "verification_status": "unverified",
        "requires_auth": ("unknown" if ep.requires_auth is None else ep.requires_auth),
        "scope_status": ep.scope_status,
        "explanation": explanation,
        "limitations": limitations,
        "signals": pos,
        "ranking_score": round(r.top_probability, 3),
        "model_scores": {k: round(v, 3) for k, v in (r.model_scores or {}).items()},
        "model_flat": bool(r.model_flat),
        "observed": {"status_code": ep.status_code,
                     "response_length": ep.response_length,
                     "body_hash": ep.body_hash or None,
                     "final_url": ep.final_url or None,
                     "content_verified": ep.content_verified,
                     "catch_all": ep.catch_all,
                     "duplicate_of": ep.duplicate_of or None},
    }


def rank_key(item):
    """Evidence first, score second. Duplicates and abstentions sink."""
    r, f = item
    order = {"potential_issue": 0, "insufficient_evidence": 1,
              "duplicate": 2, "third_party_reference": 3}
    qual = {"strong": 0, "moderate": 1, "weak": 2, "insufficient": 3}
    return (order.get(f["category"], 4), qual.get(f["evidence_quality"], 4),
            -r.top_probability)


def build(scored):
    """[(ScoredEndpoint, finding)] sorted evidence-first."""
    items = [(r, assess(r)) for r in scored]
    return sorted(items, key=rank_key)


def counters(findings, references=None) -> dict:
    c = {"total": len(findings), "predicted": 0, "confirmed": 0,
         "unverified": 0, "duplicate": 0, "rejected": 0,
         "abstained": 0, "third_party_references": len(references or [])}
    for f in findings:
        if f["category"] == "potential_issue":
            c["predicted"] += 1
        elif f["category"] == "duplicate":
            c["duplicate"] += 1
        elif f["category"] == "insufficient_evidence":
            c["abstained"] += 1
        elif f["category"] == "third_party_reference":
            c["third_party_references"] += 1
        v = f.get("verification_status")
        if v == "confirmed":
            c["confirmed"] += 1
        elif v == "rejected":
            c["rejected"] += 1
        elif f["category"] == "potential_issue":
            c["unverified"] += 1
    return c
