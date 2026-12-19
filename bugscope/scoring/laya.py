"""Local Laya scorer — open-source replacement for the old Jev API scorer.

Laya (convaiinnovations/laya-multilingual) is a 322M-param mmBERT encoder
with a decision head. It is NOT a generative LLM: it takes a text state plus
TYPED QUESTIONS and returns typed answers in one forward pass
(choice / score / noul). This scorer uses exactly that real API:

    agent = laya.load(model_id)                 # or Router(default="multilingual")
    result = agent.predict({"body": text}, QUESTIONS)
    # noul answer -> {"noul": p_true}

One ``noul`` question per vulnerability class asks how likely the endpoint
described in ``body`` is to have that class of bug.

Calibration honesty: the multilingual checkpoint is uncalibrated and can be
over-confident, so scores are CANDIDATE rankings, not proof of a bug.
Following our production rule elsewhere, final score =
0.6 * Laya + 0.4 * heuristic when Laya is live, and 1.0 * heuristic
(clearly reported) when Laya is not installed or fails to load/predict.
Every candidate still needs manual confirmation, on in-scope targets only.

No API key, no cloud call: the model runs locally (CPU or CUDA, auto).
First run downloads the weights once (~1.3 GB) into the Hugging Face cache.
"""
from __future__ import annotations

import asyncio
import inspect
import os
import sys

os.environ.setdefault("USE_TF", "0")  # model-card gotcha: TF probe can deadlock load

from ..models import Endpoint, ScoredEndpoint
from .base import VULN_CLASSES, BaseScorer
from .heuristic import HeuristicScorer

DEFAULT_MODEL_ID = "convaiinnovations/laya-multilingual"

# If every class lands inside this band the model has not distinguished
# anything (the "nearly identical scores" scan). Flat output is recorded
# and ignored rather than blended into six fake-looking numbers.
FLAT_SPREAD = 0.08

QUESTIONS: dict = {
    "idor": {"type": "noul", "instructions":
        "The endpoint in `body` is likely to have an IDOR / broken "
        "object-level authorization bug (a user can access another user's "
        "object by changing an id)."},
    "xss": {"type": "noul", "instructions":
        "The endpoint in `body` is likely to have a cross-site scripting "
        "(XSS) bug (user input is reflected or stored and rendered as HTML)."},
    "sqli": {"type": "noul", "instructions":
        "The endpoint in `body` is likely to have a SQL injection bug "
        "(user input reaches a database query, filter or sort)."},
    "auth_bypass": {"type": "noul", "instructions":
        "The endpoint in `body` is likely to have an authentication or "
        "authorization problem (missing auth check, admin or state-changing "
        "action reachable without proper login)."},
    "ssrf": {"type": "noul", "instructions":
        "The endpoint in `body` is likely to have a server-side request "
        "forgery (SSRF) bug (the server fetches a user-supplied URL, "
        "callback, webhook or redirect)."},
    "info_disclosure": {"type": "noul", "instructions":
        "The endpoint in `body` is likely to leak sensitive information "
        "(debug, config, backup, internal or version-control data)."},
}


def _noul_prob(ans) -> float | None:
    if isinstance(ans, (int, float)):
        return float(ans)
    if not isinstance(ans, dict):
        return None
    for k in ("noul", "probability", "p_true", "value"):
        v = ans.get(k)
        if isinstance(v, (int, float)):
            return float(v)
    return None


def _detect_device() -> str:
    try:
        import torch  # type: ignore
        return "cuda" if torch.cuda.is_available() else "cpu"
    except Exception:
        return "cpu"


def _default_loader(model_id: str, device: str):
    import laya  # type: ignore
    try:
        # Only pass device= if this version of laya.load actually accepts it;
        # never invent API kwargs.
        if "device" in inspect.signature(laya.load).parameters:
            return laya.load(model_id, device=device)
        return laya.load(model_id)
    except Exception:
        from laya import Router  # documented alternative entry point
        return Router(default="multilingual")


def endpoint_text(ep: Endpoint) -> str:
    s = ep.to_state()
    lines = [
        f"URL: {s['url']}",
        f"HTTP method: {s['method']}",
        f"Parameters: {', '.join(s['params']) if s['params'] else 'none'}",
        "Requires authentication: " + ("unknown" if s['requires_auth'] is None
                                       else "yes" if s['requires_auth'] else "no (observed)"),
        f"Discovered via: {s['source'] or 'unknown'}",
    ]
    if ep.content_type:
        lines.append(f"Content type: {ep.content_type}")
    if s["js_context"]:
        lines.append(f"JavaScript context: {s['js_context']}")
    return "\n".join(lines)


class LayaScorer(BaseScorer):
    """Laya (local) blended with heuristics; heuristic-only fallback."""

    def __init__(self, model_id: str | None = None, laya_weight: float = 0.6,
                 agent=None, loader=None, verbose: bool = True):
        self.model_id = model_id or os.environ.get("LAYA_MODEL_ID", DEFAULT_MODEL_ID)
        self.laya_weight = max(0.0, min(1.0, laya_weight))
        self._agent = agent            # injected in tests
        self._loader = loader or _default_loader
        self._load_attempted = agent is not None
        self._heuristic = HeuristicScorer()
        self.verbose = verbose
        self.device = "injected" if agent is not None else None
        self.error: str | None = None
        self.engine = "laya" if agent is not None else "not-loaded"
        self.fallback_count = 0
        self.flat_count = 0

    def load(self) -> bool:
        """Load the model once. Returns False (heuristic fallback) on any failure."""
        if self._agent is not None:
            return True
        if self._load_attempted:
            return False
        self._load_attempted = True
        if os.environ.get("BUGSCOPE_LAYA", "1") in ("0", "false", "False"):
            self.error = "BUGSCOPE_LAYA=0"
            self.engine = "heuristic-fallback"
            return False
        self.device = _detect_device()
        try:
            self._agent = self._loader(self.model_id, self.device)
        except Exception as e:  # not installed / download / OOM — never crash a scan
            self._agent = None
            self.error = f"{type(e).__name__}: {str(e)[:300]}"
            self.engine = "heuristic-fallback"
            return False
        self.engine = "laya"
        return True

    def status(self) -> str:
        if self.engine == "laya":
            extra = "".join([
                f", {self.fallback_count} endpoints fell back" if self.fallback_count else "",
                f", {self.flat_count} flat model outputs ignored" if self.flat_count else ""])
            return (f"Laya local ({self.model_id}, device={self.device}) "
                    f"blended {self.laya_weight:.0%}/{1-self.laya_weight:.0%} "
                    f"with heuristics{extra}")
        return f"heuristic only — Laya unavailable ({self.error or 'not loaded'})"

    def _predict(self, ep: Endpoint) -> dict | None:
        text = endpoint_text(ep)
        try:
            try:
                result = self._agent.predict({"body": text}, QUESTIONS, max_len=512)
            except TypeError:
                result = self._agent.predict({"body": text}, QUESTIONS)
        except Exception as e:
            self.error = f"predict failed: {type(e).__name__}: {str(e)[:200]}"
            return None
        if isinstance(result, dict):
            answers = result.get("answers", result)
            return answers if isinstance(answers, dict) else None
        return None

    def _score_one_sync(self, ep: Endpoint) -> ScoredEndpoint:
        heur = self._heuristic._score_one(ep)
        answers = self._predict(ep) if self._agent is not None else None
        if not answers:
            self.fallback_count += 1
            return heur
        raw = {}
        for v in VULN_CLASSES:
            p = _noul_prob(answers.get(v))
            if p is not None:
                raw[v] = max(0.0, min(1.0, p))
        if not raw:
            self.fallback_count += 1
            return heur
        if len(raw) >= 3 and (max(raw.values()) - min(raw.values())) < FLAT_SPREAD:
            # Uninformative, not "everything is equally likely": abstain
            # from the model for this endpoint and say so in the report.
            self.flat_count += 1
            heur.model_scores, heur.model_flat = raw, True
            return heur
        scores = {}
        for v in VULN_CLASSES:
            scores[v] = (round(self.laya_weight * raw[v]
                               + (1 - self.laya_weight) * heur.scores[v], 4)
                         if v in raw else heur.scores[v])
        top = max(scores.items(), key=lambda x: x[1])
        return ScoredEndpoint(endpoint=ep, scores=scores,
                              top_vuln=top[0], top_probability=top[1],
                              signals=heur.signals, model_scores=raw)

    async def score(self, endpoints: list[Endpoint]) -> list[ScoredEndpoint]:
        if not endpoints:
            return []
        live = await asyncio.to_thread(self.load)
        if self.verbose:
            print(f"[+] Scorer: {self.status()}", file=sys.stderr)
        if not live:
            return await self._heuristic.score(endpoints)
        results = []
        for i, ep in enumerate(endpoints, 1):
            # One predict at a time: a single small model on one device.
            results.append(await asyncio.to_thread(self._score_one_sync, ep))
            if self.verbose and (i % 25 == 0 or i == len(endpoints)):
                print(f"    Laya scored {i}/{len(endpoints)} endpoints",
                      file=sys.stderr)
        return sorted(results, key=lambda r: r.top_probability, reverse=True)
