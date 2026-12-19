"""Heuristic scorer - class-specific evidence signals, not global boosts.

Audit fix (docs/AUDIT.md): the old scorer added +0.1 to *every* class
for JS API endpoints and multiplied *every* class by 1.3 for /api/,
on top of 0.10 priors. That is why classes moved together and looked
identical. Now every point of score comes from a named, class-specific
signal that is stored with the result, so a report can show *why* an
endpoint was ranked -- and an endpoint with no signals gets no score
worth speaking of, whatever the model says.

Scores are ranking signals with hand-set weights. They are NOT
calibrated probabilities; scripts/benchmark.py measures what they are
actually worth on labelled fixtures.
"""
import re
from urllib.parse import parse_qsl, urlparse

from ..models import Endpoint, ScoredEndpoint
from .base import VULN_CLASSES, BaseScorer

# Low, unequal priors: most endpoints have no bug of a given class.
PRIORS = {"idor": 0.04, "xss": 0.04, "sqli": 0.03,
          "auth_bypass": 0.03, "ssrf": 0.02, "info_disclosure": 0.03}

_ID_PARAMS = {"id", "user_id", "userid", "account_id", "order_id", "customer_id",
              "profile_id", "doc_id", "document_id", "file_id", "invoice_id",
              "ticket_id", "uid", "owner_id", "member_id"}
_REFLECTED = {"q", "query", "search", "keyword", "term", "name", "message",
              "comment", "title", "text", "input", "value", "error", "msg",
              "return", "next", "lang", "page_title"}
_QUERYISH = {"filter", "sort", "order", "order_by", "orderby", "where",
             "category", "cat", "type", "column", "field", "group_by",
             "limit", "offset", "criteria"}
_URL_PARAMS = {"url", "redirect", "redirect_url", "callback", "webhook",
               "target", "dest", "destination", "feed", "image_url",
               "avatar_url", "import_url", "proxy", "host", "domain",
               "return_url", "continue", "u"}
_COLLECTIONS = ("users", "user", "accounts", "orders", "invoices", "documents",
                "files", "profiles", "customers", "tickets", "payments",
                "wallets", "records", "patients", "students", "bookings")
_STATIC = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|ttf|map|"
                     r"webp|avif|mp4|pdf|txt|xml)$", re.I)
_CONTENT = re.compile(r"/(blog|news|press|about|contact|careers|docs|help|"
                      r"faq|privacy|terms|legal|pricing|features|landing)(/|$)")
_UUID = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(/|$)")


def param_names(ep: Endpoint) -> list:
    """Declared params PLUS the query string (the crawler never parsed it)."""
    names = [str(p).lower() for p in (ep.params or []) if p]
    try:
        names += [k.lower() for k, _ in parse_qsl(urlparse(ep.url).query)]
    except Exception:
        pass
    return sorted(set(names))


def extract_signals(ep: Endpoint) -> dict:
    """class -> [{name, weight, detail}]. Only things actually observed."""
    url = ep.url.lower()
    path = urlparse(url).path
    params = set(param_names(ep))
    sig = {v: [] for v in VULN_CLASSES}

    def add(cls, name, weight, detail):
        sig[cls].append({"name": name, "weight": weight, "detail": detail})

    numeric = re.search(r"/\d+(/|$)", path)
    uuid = _UUID.search(path)
    collection = next((c for c in _COLLECTIONS
                       if re.search(rf"/{c}(/|$)", path)), None)
    self_scoped = bool(re.search(r"/(me|self|current|my)(/|$)", path))

    # ---- IDOR: an object reference somebody could swap ----
    if numeric and not self_scoped:
        add("idor", "numeric_id_in_path", 0.32, f"path me numeric id ({path})")
    if uuid and not self_scoped:
        add("idor", "uuid_in_path", 0.18, "path me object UUID (guess mushkil, leak ho to IDOR)")
    if params & _ID_PARAMS:
        add("idor", "id_param", 0.24, f"id params: {sorted(params & _ID_PARAMS)}")
    if collection and (numeric or uuid or params & _ID_PARAMS):
        add("idor", "owned_collection", 0.12, f"'{collection}' kisi user ka object lagta hai")
    if ep.method in ("PUT", "PATCH", "DELETE") and (numeric or params & _ID_PARAMS):
        add("idor", "write_on_object", 0.10, f"{ep.method} ek specific object par")

    # ---- XSS: input likely to come back in a page ----
    if re.search(r"/(search|find|lookup|results)(/|$)", path):
        add("xss", "search_path", 0.22, "search/results path")
    if params & _REFLECTED:
        add("xss", "reflected_param", 0.24, f"reflect hone wale params: {sorted(params & _REFLECTED)}")
    if re.search(r"/(comment|review|feedback|profile|bio|post|message)", path) \
            and ep.method in ("POST", "PUT", "PATCH"):
        add("xss", "stored_text_write", 0.18, "user text store hota hai (stored XSS surface)")
    if "text/html" in (ep.content_type or "") and params & _REFLECTED:
        add("xss", "html_response", 0.06, "HTML response observed")

    # ---- SQLi: input that smells like a query builder ----
    if params & _QUERYISH:
        add("sqli", "query_params", 0.26, f"filter/sort type params: {sorted(params & _QUERYISH)}")
    if re.search(r"/(report|export|search|filter|list|query)", path) and params:
        add("sqli", "data_query_path", 0.10, "data query/report path with params")
    if "id" in params and not collection:
        add("sqli", "bare_id_param", 0.08, "bare ?id= param")

    # ---- Auth: privileged surface, or a write we reached logged-out ----
    if re.search(r"/(admin|internal|manage|management|backoffice|superuser)(/|$)", path) \
            and not re.search(r"(login|signin)", path):
        add("auth_bypass", "privileged_path", 0.28, "admin/internal path")
    if params & {"role", "is_admin", "admin", "permission", "privilege", "user_type"}:
        add("auth_bypass", "role_param", 0.22, "role/permission param (mass assignment surface)")
    if re.search(r"/(reset|forgot|otp|verify|invite|impersonate|switch-user)", path):
        add("auth_bypass", "account_recovery", 0.16, "account recovery / verification flow")
    if ep.requires_auth is False and ep.method in ("POST", "PUT", "PATCH", "DELETE"):
        # Only when observed. Unknown auth is NOT "no auth" (old bug).
        add("auth_bypass", "unauthenticated_write_observed", 0.26,
            "bina login state-changing request serve hui (observed)")
    if ep.requires_auth is False and re.search(r"/(admin|internal)(/|$)", path):
        add("auth_bypass", "privileged_reachable_logged_out", 0.20,
            "admin/internal bina login 200 (observed)")

    # ---- SSRF: the server may fetch what we give it ----
    if params & _URL_PARAMS:
        add("ssrf", "url_param", 0.42, f"URL-ish params: {sorted(params & _URL_PARAMS)}")
    if re.search(r"/(fetch|proxy|import|webhook|callback|preview|unfurl|"
                 r"download|remote|load-url|check-url)", path):
        add("ssrf", "fetch_path", 0.18, "server-side fetch type path")

    # ---- Info disclosure ----
    if ep.content_verified:
        add("info_disclosure", "content_verified", 0.55,
            ep.verified_detail or "response body asli file jaisi hai")
    elif re.search(r"(\.git/|\.env|\.svn/|\.hg/|phpinfo|server-status|"
                   r"backup|docker-compose|wp-config)", path):
        add("info_disclosure", "sensitive_path_unverified", 0.14,
            "sensitive path, lekin body verify nahi hui")
    if re.search(r"[./_-](debug|actuator|metrics|trace|swagger|openapi|"
                 r"graphiql|console)([./_-]|$)", path):
        add("info_disclosure", "debug_or_docs_path", 0.26, "debug/actuator/API-docs path")
    if ep.source == "source_map":
        add("info_disclosure", "source_map", 0.30, "source map exposed (body check hua tha)")
    if ep.source == "robots" and re.search(r"(admin|private|internal|backup|staging)", path):
        add("info_disclosure", "robots_hidden_path", 0.08, "robots.txt me chhupaya gaya path")

    # ---- Suppressors: evidence AGAINST, recorded as such ----
    if _STATIC.search(path) and not ep.content_verified:
        for v in VULN_CLASSES:
            add(v, "static_asset", -0.30, "static file extension")
    if _CONTENT.search(path):
        for v in VULN_CLASSES:
            add(v, "public_content", -0.18, "public content/marketing path")
    if re.search(r"/(health|healthz|ping|status|version|favicon)(/|$)", path):
        for v in VULN_CLASSES:
            add(v, "health_endpoint", -0.20, "health/status endpoint")
    if self_scoped:
        add("idor", "self_scoped", -0.25, "/me type self-scoped path")
    if ep.status_code in (404, 410):
        for v in VULN_CLASSES:
            add(v, "not_found_observed", -0.40, f"observed {ep.status_code}")
    return sig


def positive_signals(signals: dict, cls: str) -> list:
    return [s for s in (signals or {}).get(cls, []) if s["weight"] > 0]


class HeuristicScorer(BaseScorer):
    async def score(self, endpoints: list[Endpoint]) -> list[ScoredEndpoint]:
        results = [self._score_one(ep) for ep in endpoints]
        return sorted(results, key=lambda r: r.top_probability, reverse=True)

    def _score_one(self, ep: Endpoint) -> ScoredEndpoint:
        signals = extract_signals(ep)
        scores = {}
        for v in VULN_CLASSES:
            total = PRIORS[v] + sum(s["weight"] for s in signals[v])
            scores[v] = round(max(0.0, min(0.92, total)), 4)
        top = max(scores.items(), key=lambda x: x[1])
        return ScoredEndpoint(endpoint=ep, scores=scores, top_vuln=top[0],
                              top_probability=top[1], signals=signals)
