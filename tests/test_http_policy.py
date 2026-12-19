import asyncio, json, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import bugscope.web as web
from bugscope.cli import build_parser
from bugscope.http_policy import RateLimiter, RequestPolicy, parse_header_line
from bugscope.recon.crawler import Crawler
from bugscope.recon.extractor import Extractor
from bugscope.recon.files import FileScanner
from bugscope.recon.js_parser import JSParser

SEEN = []


class Target(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        SEEN.append((time.monotonic(), self.path, {k.lower(): v for k, v in self.headers.items()}))
        path = self.path.split("?")[0]
        if path == "/redir":
            self.send_response(302); self.send_header("Location", "/")
            self.end_headers(); return
        pages = {"/": '<a href="/api/users/123">u</a><script src="/app.js"></script>',
                 "/app.js": 'fetch("/api/orders/9")',
                 "/robots.txt": "User-agent: *\nDisallow: /private\n"}
        body = pages.get(path, "<h1>hi</h1>").encode()
        ctype = "application/javascript" if path.endswith(".js") else "text/html"
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def target():
    t = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=t.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{t.server_port}"


def test_limiter_no_bursts_under_concurrency():
    async def run():
        lim = RateLimiter(20)  # 50ms apart
        t0 = time.monotonic()
        await asyncio.gather(*[lim.acquire() for _ in range(6)])
        return time.monotonic() - t0, lim.requests
    elapsed, n = asyncio.run(run())
    assert n == 6
    assert elapsed >= 0.24  # 5 gaps x 50ms, no burst slipped through
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_header_parsing_and_h1_shortcut():
    assert parse_header_line("X-HackerOne:  myname ") == ("X-HackerOne", "myname")
    p = RequestPolicy.build(rate=1, custom_headers=["X-Test: abc"],
                            h1_username="khelendra1010")
    assert p.rate == 1 and p.headers == {"X-Test": "abc",
                                          "X-HackerOne": "khelendra1010"}
    assert p.header_names == ["X-HackerOne", "X-Test"]  # names only, no values
    for bad in ["no colon", "Bad Name: x", "X-A: a\r\nInjected: 1", "X-A: "]:
        with pytest.raises(ValueError):
            parse_header_line(bad)
    with pytest.raises(ValueError):
        RequestPolicy.build(h1_username="two words")


def test_headers_on_every_recon_request(target):
    SEEN.clear()
    policy = RequestPolicy.build(rate=200, custom_headers={"X-Test": "abc"},
                                 h1_username="khelendra1010")

    async def run():
        crawled = await Crawler(target, max_pages=10, policy=policy).crawl()
        await Extractor(target, policy=policy).extract()
        await JSParser(target, policy=policy).extract([e.url for e in crawled])
        fs = FileScanner(target, policy=policy)
        await fs.check_sensitive_files()
        await fs.check_source_maps([target + "/app.js"])
    asyncio.run(run())
    assert len(SEEN) > 35  # crawl + robots/sitemaps + JS + sensitive files + map
    for _, path, h in SEEN:
        assert h.get("x-hackerone") == "khelendra1010", path
        assert h.get("x-test") == "abc", path
        assert "BugScopeAI" in h.get("user-agent", ""), path
    assert policy.limiter.requests == len(SEEN)


def test_rate_limit_global_across_clients_and_redirects(target):
    SEEN.clear()
    policy = RequestPolicy.build(rate=20, h1_username="khelendra1010")

    async def run():
        # Two separate clients, concurrent -- like parallel subdomains.
        async with policy.client(timeout=5, follow_redirects=True) as a, \
                   policy.client(timeout=5, follow_redirects=True) as b:
            t0 = time.monotonic()
            await asyncio.gather(a.get(target + "/redir"), b.get(target + "/"),
                                 a.get(target + "/"), b.get(target + "/"))
            return time.monotonic() - t0
    elapsed = asyncio.run(run())
    assert len(SEEN) == 5  # the redirect is a request too, and it is throttled
    assert elapsed >= 0.19  # 4 gaps x 50ms shared across both clients


def test_third_party_gets_no_program_headers(target):
    SEEN.clear()
    policy = RequestPolicy.build(rate=200, h1_username="khelendra1010")

    async def run():
        async with policy.client(timeout=5, include_custom=False) as c:
            await c.get(target + "/")
    asyncio.run(run())
    assert "x-hackerone" not in SEEN[0][2]
    assert "BugScopeAI" in SEEN[0][2]["user-agent"]


def test_cli_flags():
    p = build_parser()
    a = p.parse_args(["scan", "https://x.example", "--rate", "1",
                      "--header", "X-A: 1", "--header", "X-B: 2",
                      "--h1-username", "khelendra1010"])
    assert (a.rate, a.header, a.h1_username) == \
        (1.0, ["X-A: 1", "X-B: 2"], "khelendra1010")
    b = p.parse_args(["full-scope", "https://x.example"])
    assert b.rate == 2.0 and b.header == [] and b.h1_username is None


def test_web_fields_validation_and_report(target, tmp_path, monkeypatch):
    monkeypatch.setattr(web, "HISTORY_DIR", tmp_path)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"

    def post(data):
        r = urllib.request.Request(base + "/api/scan",
                                   data=json.dumps(data).encode(),
                                   headers={"Content-Type": "application/json"},
                                   method="POST")
        with urllib.request.urlopen(r, timeout=10) as x:
            return json.loads(x.read())

    page = urllib.request.urlopen(base + "/", timeout=10).read().decode()
    for field in ['id="rate"', 'id="h1"', 'id="hname"', 'id="hvalue"',
                  'value="0.5"', 'value="2" selected', 'value="10"']:
        assert field in page, field
    ok = {"target": target, "authorized": True, "scorer": "heuristic"}
    for bad in [{**ok, "rate": 100}, {**ok, "header_name": "X-A"},
                {**ok, "h1_username": "two words"}]:
        with pytest.raises(urllib.error.HTTPError) as e:
            post(bad)
        assert e.value.code == 400

    SEEN.clear()
    jid = post({**ok, "rate": 10, "max_pages": 10, "h1_username": "khelendra1010",
                "header_name": "X-Test", "header_value": "s3cr3t-value"})["id"]
    for _ in range(150):
        d = json.loads(urllib.request.urlopen(f"{base}/api/jobs/{jid}").read())
        if d["status"] != "running":
            break
        time.sleep(.2)
    assert d["status"] == "done", d
    assert d["report"]["rate_rps"] == 10
    assert d["report"]["request_headers"] == ["X-HackerOne", "X-Test"]
    assert "s3cr3t-value" not in json.dumps(d["report"])  # value never stored
    assert SEEN and all(h.get("x-hackerone") == "khelendra1010"
                        and h.get("x-test") == "s3cr3t-value"
                        for _, _, h in SEEN)
