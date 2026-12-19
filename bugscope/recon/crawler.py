"""Site crawler - discovers pages and links, and records what it saw.

Every crawled endpoint carries its observed status/length/body hash and
an authentication status derived from that response (never assumed).
External links and scripts go to ``references`` -- inventory, not
endpoints, and never findings.
"""
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ..fingerprint import auth_from_response, observe
from ..http_policy import RequestPolicy
from ..models import Endpoint
from ..scope import ScopeConfig


class Crawler:
    def __init__(self, base_url: str, max_pages: int = 50, max_depth: int = 3,
                 policy: RequestPolicy = None, scope: ScopeConfig = None):
        self.base_url = base_url.rstrip("/")
        self.domain = urlparse(base_url).netloc
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.visited = set()
        self.endpoints: list[Endpoint] = []
        self.references: list[dict] = []
        self._ref_seen = set()
        self.policy = policy or RequestPolicy()
        self.scope = scope or ScopeConfig.parse("", base_url)

    def _is_in_scope(self, url: str) -> bool:
        return self.scope.matches(url)

    def _reference(self, url: str, kind: str, found_on: str):
        if urlparse(url).scheme not in ("http", "https") or url in self._ref_seen:
            return
        self._ref_seen.add(url)
        self.references.append({"url": url, "kind": kind, "found_on": found_on,
                                "scope_status": self.scope.classify(url)})

    async def crawl(self) -> list[Endpoint]:
        async with self.policy.client(timeout=15, follow_redirects=True) as client:
            queue = [(self.base_url, 0)]
            while queue and len(self.visited) < self.max_pages:
                url, depth = queue.pop(0)
                if url in self.visited or depth > self.max_depth:
                    continue
                self.visited.add(url)
                try:
                    resp = await client.get(url)
                except Exception:
                    continue
                ct = resp.headers.get("content-type", "")
                # 401/403 is evidence too (the old crawler threw it away,
                # which is part of why auth always read "false").
                if resp.status_code not in (200, 401, 403):
                    continue
                ep = Endpoint(url=url, method="GET", source="crawl", content_type=ct)
                observe(ep, resp, url)
                ep.requires_auth = auth_from_response(
                    resp.status_code, url, ep.final_url)
                self.endpoints.append(ep)
                if resp.status_code != 200 or "text/html" not in ct:
                    continue
                soup = BeautifulSoup(resp.text, "html.parser")
                for tag, attr, kind in (("a", "href", "link"), ("script", "src", "script"),
                                        ("link", "href", "asset"), ("img", "src", "image")):
                    for el in soup.find_all(tag, **{attr: True}):
                        full = urljoin(url, el[attr])
                        if not self._is_in_scope(full):
                            self._reference(full, kind, url)
                        elif kind == "link" and full not in self.visited:
                            queue.append((full, depth + 1))
                for form in soup.find_all("form"):
                    action = urljoin(url, form.get("action", url))
                    method = (form.get("method") or "GET").upper()
                    params = [i.get("name") for i in form.find_all("input") if i.get("name")]
                    if self._is_in_scope(action):
                        # Never submitted -> status and auth stay unknown.
                        self.endpoints.append(Endpoint(
                            url=action, method=method, params=params, source="form"))
                    else:
                        self._reference(action, "form_action", url)
        return self.endpoints
