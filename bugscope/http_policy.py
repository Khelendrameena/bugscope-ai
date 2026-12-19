"""Shared HTTP politeness policy: global rate limit + identifying headers.

One RequestPolicy is created per scan and handed to every recon component
(crawler, robots/sitemap, JS parser, file scanner, subdomain lookup), so
the limit is global across the whole scan -- parallel subdomains share the
same limiter and cannot multiply the request rate between them.

The limiter is a strict token bucket of capacity 1 (no bursts): requests
are spaced at least 1/rate seconds apart, including redirects, because it
hooks httpx's per-request event rather than each call site.
"""
import asyncio
import re
import time
from dataclasses import dataclass, field

import httpx

DEFAULT_RATE = 2.0  # requests/second; e.g. Files.com allows 2, Visa 1
USER_AGENT = "BugScopeAI/1.0 (authorized bug bounty research)"
_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _check_header(name: str, value: str) -> tuple[str, str]:
    name, value = (name or "").strip(), (value or "").strip()
    if not _HEADER_NAME.match(name):
        raise ValueError(f"Invalid header name: {name!r}")
    if not value or any(c in value for c in "\r\n"):
        raise ValueError(f"Invalid value for header {name}")
    return name, value


def parse_header_line(line: str) -> tuple[str, str]:
    """'X-HackerOne: myname' -> ('X-HackerOne', 'myname')."""
    if ":" not in (line or ""):
        raise ValueError(f"Header must look like 'Name: value', got {line!r}")
    name, value = line.split(":", 1)
    return _check_header(name, value)


class RateLimiter:
    """Capacity-1 token bucket: no bursts, even under concurrency."""

    def __init__(self, rate: float):
        if not rate or rate <= 0:
            raise ValueError("Rate must be > 0 requests/second")
        self.rate = float(rate)
        self.interval = 1.0 / self.rate
        self._next = 0.0
        self._lock = asyncio.Lock()
        self.requests = 0

    async def acquire(self):
        async with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self.interval
            self.requests += 1
            delay = start - now
        if delay > 0:
            await asyncio.sleep(delay)


@dataclass
class RequestPolicy:
    rate: float = DEFAULT_RATE
    headers: dict = field(default_factory=dict)  # custom, e.g. X-HackerOne

    def __post_init__(self):
        clean = {}
        for name, value in (self.headers or {}).items():
            name, value = _check_header(name, value)
            # Last spelling of a name wins (headers are case-insensitive).
            clean = {k: v for k, v in clean.items() if k.lower() != name.lower()}
            clean[name] = value
        self.headers = clean
        self.limiter = RateLimiter(self.rate)
        self.rate = self.limiter.rate

    @classmethod
    def build(cls, rate=DEFAULT_RATE, custom_headers=None, h1_username=None):
        """custom_headers: dict, or list of 'Name: value' strings.

        h1_username is the shortcut for the X-HackerOne header that several
        programs (e.g. FanDuel) require on all testing traffic.
        """
        headers = {}
        if isinstance(custom_headers, dict):
            headers.update(custom_headers)
        else:
            for line in custom_headers or []:
                if line:
                    name, value = parse_header_line(line)
                    headers[name] = value
        username = (h1_username or "").strip()
        if username:
            if any(c.isspace() for c in username):
                raise ValueError("HackerOne username me spaces nahi hote")
            headers["X-HackerOne"] = username
        return cls(rate=float(rate or DEFAULT_RATE), headers=headers)

    @property
    def header_names(self) -> list:
        """Names only -- values may be sensitive, so reports never store them."""
        return sorted(self.headers)

    def describe(self) -> str:
        extra = f", headers: {', '.join(self.header_names)}" if self.headers else ""
        return f"max {self.rate:g} req/sec{extra}"

    def client(self, include_custom: bool = True, **kwargs) -> httpx.AsyncClient:
        """httpx client that rate-limits and identifies every request.

        include_custom=False is for third parties that are not the target
        (crt.sh): still rate-limited and identified, but the researcher's
        program headers are not leaked to them.
        """
        headers = {"User-Agent": USER_AGENT}
        if include_custom:
            headers.update(self.headers)
        kwargs.setdefault("trust_env", False)
        kwargs["headers"] = {**headers, **kwargs.get("headers", {})}

        async def _throttle(request):
            await self.limiter.acquire()

        hooks = dict(kwargs.get("event_hooks") or {})
        hooks["request"] = [_throttle, *hooks.get("request", [])]
        kwargs["event_hooks"] = hooks
        return httpx.AsyncClient(**kwargs)
