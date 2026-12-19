"""Configurable scope: first-party assets vs third-party references.

Discovering a reference to fonts.googleapis.com or an analytics script
is inventory, not a bug, and the model is not penalised for it. Only
first-party endpoints can become findings; third-party and unknown
ownership are reported in their own sections.

Scope spec examples (CLI --scope / web field), comma separated:
    example.com                 exact host only
    *.example.com               example.com and every subdomain
    example.com, api.other.io   two owned hosts
Default when nothing is configured: the target host exactly
(full-scope scans default to *.domain, because enumerating
subdomains is the point of that mode -- still only run it where
subdomains are in scope).
"""
from urllib.parse import urlparse


def _host(value: str) -> str:
    v = (value or "").strip().lower()
    if "://" in v:
        v = urlparse(v).netloc
    return v.split("/")[0].split("@")[-1]


class ScopeConfig:
    def __init__(self, patterns=None):
        self.patterns = []
        for p in patterns or []:
            p = (p or "").strip().lower()
            if p:
                self.patterns.append(p if p.startswith("*.") else _host(p))

    @classmethod
    def parse(cls, spec: str, target: str = "", subdomains: bool = False):
        if spec and str(spec).strip():
            return cls([s for s in str(spec).replace(";", ",").split(",")])
        host = _host(target)
        if not host:
            return cls([])
        if subdomains:
            root = host[4:] if host.startswith("www.") else host
            return cls([f"*.{root}"])
        return cls([host])

    def matches(self, url: str) -> bool:
        host = _host(url)
        if not host:
            return False
        for p in self.patterns:
            if p.startswith("*."):
                root = p[2:]
                if host == root or host.endswith("." + root):
                    return True
            elif host == p:
                return True
        return False

    def classify(self, url: str) -> str:
        """first_party | third_party | unknown (no host / no scope set)."""
        if not _host(url) or not self.patterns:
            return "unknown"
        return "first_party" if self.matches(url) else "third_party"

    def describe(self) -> str:
        return ", ".join(self.patterns) or "(scope set nahi)"
