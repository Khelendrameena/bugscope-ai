"""Response fingerprinting + catch-all (soft-404) detection.

Root cause of the "29 findings, all 9984 bytes" scan (docs/AUDIT.md):
single-page apps and many WAFs answer *every* path -- /.env,
/.git/HEAD, /definitely-not-real -- with the same 200 shell page.
A status code alone is therefore not evidence that a file exists.

Fix: fingerprint every observed response (status + hash of the
normalised body) and, once per host, probe two random non-existent
paths through the same rate limiter. Anything whose fingerprint
matches that baseline is the catch-all shell, not a finding.
"""
import hashlib
import re
import uuid
from urllib.parse import urljoin, urlparse

# Things that differ between two copies of the same shell page:
# the reflected path, CSRF/nonce tokens, timestamps, build ids.
_VOLATILE = [
    re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
               rb"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),          # UUIDs
    re.compile(rb"\b[0-9a-fA-F]{24,}\b"),                    # long hex tokens
    re.compile(rb"\b\d{10,13}\b"),                           # epoch timestamps
    re.compile(rb"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"),  # ISO timestamps
    re.compile(rb"(?i)(href|src|action)=\"[^\"]*\""),  # links differ per shell copy
    re.compile(rb"(?i)(href|src|action)='[^']*'"),
    re.compile(rb"\s+"),
]


def normalise_body(body: bytes, url: str = "") -> bytes:
    """Strip per-request noise so two shell pages hash identically."""
    if not body:
        return b""
    out = body[:512_000]  # enough to identify a page; bounds memory
    if url:
        for part in {url, urlparse(url).path}:
            if part and len(part) > 1:
                out = out.replace(part.encode(), b"")
    for pat in _VOLATILE:
        out = pat.sub(b" ", out)
    return out.strip().lower()


def body_hash(body: bytes, url: str = "") -> str:
    return hashlib.sha256(normalise_body(body, url)).hexdigest()[:16]


def fingerprint(status, body: bytes, url: str = "") -> str:
    return f"{status}:{body_hash(body, url)}"


def observe(ep, resp, requested_url: str = ""):
    """Copy real response evidence onto an Endpoint. Returns the endpoint."""
    ep.status_code = resp.status_code
    ep.response_length = len(resp.content or b"")
    ep.body_hash = body_hash(resp.content or b"", requested_url or ep.url)
    ep.content_type = ep.content_type or resp.headers.get("content-type", "")
    final = str(getattr(resp, "url", "") or "")
    if final and final.rstrip("/") != (requested_url or ep.url).rstrip("/"):
        ep.final_url = final
    return ep


def auth_from_response(status, requested_url: str, final_url: str = "",
                       body_start: str = ""):
    """requires_auth from an actual unauthenticated response, else None.

    401/403 or a bounce to a login page -> True. A 200 we were really
    served without credentials -> False ("no auth challenge observed"
    -- for an SPA shell that only proves the shell is public, which is
    why catch-all responses are downgraded again in assessment).
    Anything else stays unknown.
    """
    if status in (401, 403):
        return True
    if final_url and re.search(r"/(login|signin|sign-in|auth)(/|$|\?)",
                               urlparse(final_url).path + "?", re.I) \
            and not re.search(r"login|signin", requested_url, re.I):
        return True
    if status == 200:
        return False
    return None


class CatchAllBaseline:
    """What this host returns for paths that certainly do not exist."""

    def __init__(self, host: str, fingerprints=None, statuses=None,
                 lengths=None, probed: bool = False):
        self.host = host
        self.fingerprints = set(fingerprints or [])
        self.statuses = list(statuses or [])
        self.lengths = list(lengths or [])
        self.probed = probed

    @property
    def is_catch_all_host(self) -> bool:
        """Random paths answered 200 -> status alone proves nothing here."""
        return any(s == 200 for s in self.statuses)

    def matches(self, ep) -> bool:
        fp = ep.fingerprint
        if fp and fp in self.fingerprints:
            return True
        # Near-duplicate: same status and a body length within 2% of the
        # shell (e.g. the shell echoes a short path we did not strip).
        if ep.status_code == 200 and ep.response_length:
            for s, n in zip(self.statuses, self.lengths):
                if s == 200 and n and abs(ep.response_length - n) <= max(16, n * 0.02) \
                        and ep.body_hash in {f.split(":", 1)[1] for f in self.fingerprints}:
                    return True
        return False

    def describe(self) -> str:
        if not self.probed:
            return "catch-all probe nahi hua"
        if self.is_catch_all_host:
            n = self.lengths[0] if self.lengths else "?"
            return (f"catch-all host: random path par bhi 200 ({n} bytes) — "
                    "wahi page dene wale paths finding nahi maane jayenge")
        return f"catch-all nahi: random path par {self.statuses}"


async def probe_catch_all(base_url: str, policy, probes: int = 2) -> CatchAllBaseline:
    """Two random-path requests, through the scan's global rate limiter."""
    host = urlparse(base_url).netloc
    base = CatchAllBaseline(host, probed=True)
    try:
        async with policy.client(timeout=10, follow_redirects=True) as client:
            for _ in range(probes):
                path = f"/bugscope-nonexistent-{uuid.uuid4().hex[:16]}"
                url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                try:
                    resp = await client.get(url)
                except Exception:
                    continue
                base.fingerprints.add(fingerprint(resp.status_code, resp.content, url))
                base.statuses.append(resp.status_code)
                base.lengths.append(len(resp.content or b""))
    except Exception:
        pass
    if not base.statuses:
        base.probed = False
    return base
