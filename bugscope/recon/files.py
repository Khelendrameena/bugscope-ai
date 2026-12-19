"""File/code scanner - sensitive files, secrets in JS, source maps."""
import json
import re
from urllib.parse import urljoin

from ..fingerprint import observe, probe_catch_all
from ..http_policy import RequestPolicy
from ..models import Endpoint

# Sensitive files to check
SENSITIVE_FILES = [
    "/.git/HEAD", "/.env", "/.env.backup", "/backup.zip", "/backup.tar.gz",
    "/wp-config.php.bak", "/config.php.bak", "/.DS_Store", "/server-status",
    # security.txt / crossdomain.xml / clientaccesspolicy.xml are public
    # BY DESIGN -- listing them as exposed files was a false-positive source.
    "/phpinfo.php", "/info.php", "/.svn/entries", "/.hg/requires",
    "/package.json", "/composer.json", "/Gemfile", "/requirements.txt",
    "/Dockerfile", "/docker-compose.yml", "/.dockerignore",
    "/swagger.json", "/swagger.yaml", "/openapi.json", "/api-docs",
    "/graphql", "/graphiql", "/playground", "/console",
]

# Secret patterns in JS/code
SECRET_PATTERNS = [
    (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS Access Key"),
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'), "GitHub Token"),
    (re.compile(r'xox[baprs]-[a-zA-Z0-9-]+'), "Slack Token"),
    (re.compile(r'sk_live_[a-zA-Z0-9]+'), "Stripe Live Key"),
    (re.compile(r'AIza[0-9A-Za-z_-]{35}'), "Google API Key"),
    (re.compile(r'(?i)api[_-]?key["\']?\s*[:=]\s*["\']([a-zA-Z0-9_-]{20,})["\']'), "API Key"),
    (re.compile(r'(?i)secret["\']?\s*[:=]\s*["\']([a-zA-Z0-9_-]{16,})["\']'), "Secret"),
]


def verify_content(path: str, body: bytes, content_type: str = ""):
    """Does the body actually look like the file we asked for?

    Returns (verified, detail). A 200 HTML shell is never a .env.
    Unknown types stay unverified rather than being claimed.
    """
    text = (body or b"")[:20000].decode("utf-8", "replace")
    low, p = text.lower(), path.lower()
    if "<!doctype html" in low[:400] or "<html" in low[:400]:
        if not any(k in p for k in ("phpinfo", "info.php", "server-status",
                                    "graphiql", "playground", "console", "api-docs")):
            return False, "HTML page hai, maangi gayi file nahi"
    if p.endswith(".git/head"):
        return (text.strip().startswith("ref:"), ".git/HEAD body 'ref:' se shuru")
    if ".env" in p:
        ok = len(re.findall(r"(?m)^[A-Z][A-Z0-9_]{2,}=", text)) >= 2
        return ok, ".env style KEY=value lines"
    if p.endswith(("swagger.json", "openapi.json", "package.json", "composer.json")):
        try:
            d = json.loads(text)
            return isinstance(d, dict) and bool(d), "valid JSON object"
        except Exception:
            return False, "JSON nahi hai"
    if "phpinfo" in p or p.endswith("info.php"):
        return "phpinfo()" in low or "php version" in low, "phpinfo output"
    if p.endswith(("backup.zip",)):
        return body[:2] == b"PK", "ZIP magic bytes"
    if p.endswith("backup.tar.gz"):
        return body[:2] == b"\x1f\x8b", "gzip magic bytes"
    if p.endswith(".ds_store"):
        return b"Bud1" in body[:64], "DS_Store magic"
    if "docker-compose" in p:
        return bool(re.search(r"(?m)^(services|version):", text)), "compose YAML"
    if p.endswith("dockerfile"):
        return bool(re.search(r"(?mi)^from\s+\S+", text)), "Dockerfile FROM line"
    if p.endswith(("requirements.txt", "gemfile")):
        return bool(re.search(r"(?m)^[A-Za-z0-9_.-]+(==|>=|~=|\s+')", text)), "dependency list"
    if "server-status" in p:
        return "apache" in low or "server uptime" in low, "server status page"
    if "wp-config" in p or "config.php" in p:
        return "<?php" in low or "db_" in low, "PHP config"
    if ".svn/" in p or ".hg/" in p:
        return bool(text.strip()) and "<html" not in low, "VCS metadata"
    if p.endswith(("swagger.yaml",)):
        return "openapi:" in low or "swagger:" in low, "OpenAPI YAML"
    return False, "body type verify nahi ho paya"


class FileScanner:
    def __init__(self, base_url: str, policy: RequestPolicy = None):
        self.base_url = base_url.rstrip("/")
        self.policy = policy or RequestPolicy()

    async def check_sensitive_files(self, baseline=None) -> list[Endpoint]:
        """Exposed sensitive files, with catch-all and content checks.

        Old behaviour: 200 + >50 bytes = "exposed". On an SPA that made
        29 of 31 paths "findings" with the identical shell body. Now a
        response matching the random-path baseline is returned flagged
        catch_all (counted as a duplicate, never a finding), and a
        distinct 200 is only *verified* if the body looks like the file.
        """
        if baseline is None:
            baseline = await probe_catch_all(self.base_url, self.policy)
        self.baseline = baseline
        found = []
        async with self.policy.client(timeout=10, follow_redirects=True) as client:
            for path in SENSITIVE_FILES:
                url = urljoin(self.base_url, path)
                try:
                    resp = await client.get(url)
                except Exception:
                    continue
                if resp.status_code != 200 or len(resp.content) <= 50:
                    continue
                ep = Endpoint(url=url, method="GET", source="sensitive_file")
                observe(ep, resp, url)
                if baseline.matches(ep):
                    ep.catch_all = True
                    ep.js_context = ("Catch-all shell, file nahi "
                                     f"({len(resp.content)} bytes, random path jaisa hi)")
                else:
                    ok, detail = verify_content(path, resp.content,
                                                resp.headers.get("content-type", ""))
                    ep.content_verified = bool(ok)
                    ep.verified_detail = detail if ok else ""
                    ep.requires_auth = False    # served to us logged-out
                    ep.js_context = (
                        f"Verified exposed file: {detail} ({len(resp.content)} bytes)"
                        if ok else
                        f"200 mila lekin body verify nahi hui: {detail} "
                        f"({len(resp.content)} bytes) — haath se dekho")
                found.append(ep)
        return found

    def extract_secrets(self, js_text: str, js_url: str) -> list[dict]:
        """Find hardcoded secrets in JS code."""
        secrets = []
        for pattern, name in SECRET_PATTERNS:
            for m in pattern.finditer(js_text):
                # Redact the actual secret, keep prefix
                val = m.group(0)
                redacted = val[:8] + "***REDACTED***"
                secrets.append({
                    "type": name, "file": js_url,
                    "preview": redacted,
                })
        return secrets

    async def check_source_maps(self, js_urls: list[str]) -> list[Endpoint]:
        """Check for exposed .js.map source maps (leak original source)."""
        found = []
        async with self.policy.client(timeout=10) as client:
            for js_url in js_urls[:20]:
                map_url = js_url + ".map"
                try:
                    resp = await client.get(map_url)
                    if resp.status_code == 200 and "sources" in resp.text[:500]:
                        ep = Endpoint(
                            url=map_url, method="GET", source="source_map",
                            js_context="Exposed source map - original source code visible")
                        observe(ep, resp, map_url)
                        ep.requires_auth = False
                        found.append(ep)
                except Exception:
                    pass
        return found
