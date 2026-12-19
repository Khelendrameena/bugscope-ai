"""Core data models for BugScope AI."""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Endpoint:
    """A discovered API/web endpoint.

    Observation honesty (see docs/AUDIT.md): a field we never observed
    stays unknown (``None`` / ``"unknown"``) instead of defaulting to a
    negative. In particular ``requires_auth`` is ``None`` until a real
    response says otherwise (401/403/login redirect -> True; an
    unauthenticated request that was actually served -> False).
    """
    url: str
    method: str = "GET"
    params: list = field(default_factory=list)
    source: str = ""  # where it was found: "crawl", "js", "form", "robots", "sitemap"
    requires_auth: Optional[bool] = None   # None = unknown, never assumed
    content_type: str = ""
    js_context: str = ""  # surrounding code snippet if found in JS
    # --- observed response evidence (None/"" = never requested) ---
    status_code: Optional[int] = None
    response_length: Optional[int] = None
    body_hash: str = ""          # sha256 of the normalised body
    final_url: str = ""          # after redirects, if different
    content_verified: bool = False  # body actually looks like the claimed file
    verified_detail: str = ""    # e.g. ".git/HEAD body starts with 'ref:'"
    # --- annotation set by bugscope.assessment, not by recon ---
    catch_all: bool = False      # response == random-path baseline (SPA/WAF shell)
    duplicate_group: str = ""    # fingerprint shared with other endpoints
    duplicate_of: str = ""       # representative URL, "" if representative/unique
    scope_status: str = "unknown"  # first_party | third_party | unknown

    @property
    def fingerprint(self) -> str:
        """Response identity; "" when we never saw a response."""
        if self.status_code is None or not self.body_hash:
            return ""
        return f"{self.status_code}:{self.body_hash}"

    def to_state(self) -> dict:
        """Convert to a scorer 'state' dict."""
        return {
            "url": self.url,
            "method": self.method,
            "params": self.params,
            "requires_auth": self.requires_auth,
            "source": self.source,
            "js_context": self.js_context[:500],
        }


@dataclass
class ScoredEndpoint:
    """An endpoint with vulnerability-candidate scores.

    ``scores`` are uncalibrated ranking signals, not probabilities of a
    real bug and never a severity. ``top_probability`` keeps its old name
    for report/dashboard compatibility; read it as "top ranking score".
    """
    endpoint: Endpoint
    scores: dict = field(default_factory=dict)  # vuln_class -> ranking score
    top_vuln: str = ""
    top_probability: float = 0.0
    signals: dict = field(default_factory=dict)     # class -> [evidence dicts]
    model_scores: dict = field(default_factory=dict)  # raw Laya, if it ran
    model_flat: bool = False  # Laya gave ~the same score to every class

    @property
    def url(self) -> str:
        return self.endpoint.url
