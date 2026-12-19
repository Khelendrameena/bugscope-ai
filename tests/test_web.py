import json, threading, time, urllib.request, urllib.error
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import pytest
import bugscope.web as web

class Target(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        pages={"/":'<a href="/api/users/123">u</a><a href="/search?q=x">s</a><a href="/admin">a</a>',
               "/robots.txt":"User-agent: *\nDisallow: /private/data\n"}
        body=pages.get(self.path.split("?")[0], "<h1>hi</h1>").encode()
        self.send_response(200); self.send_header("Content-Type","text/html")
        self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)

@pytest.fixture(scope="module")
def servers(tmp_path_factory):
    web.HISTORY_DIR = tmp_path_factory.mktemp("scans")
    t=ThreadingHTTPServer(("127.0.0.1",0),Target); threading.Thread(target=t.serve_forever,daemon=True).start()
    s=ThreadingHTTPServer(("127.0.0.1",0),web.Handler); threading.Thread(target=s.serve_forever,daemon=True).start()
    return f"http://127.0.0.1:{s.server_port}", f"http://127.0.0.1:{t.server_port}"

def req(url, data=None):
    r=urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type":"application/json"}, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(r, timeout=10) as x: return x.status, x.read().decode()

def test_page_and_scope_gate(servers):
    base,_=servers
    code,html=req(base+"/"); assert code==200 and "BugScope AI" in html and "Scan shuru karo" in html
    with pytest.raises(urllib.error.HTTPError) as e:
        req(base+"/api/scan", {"target":"http://x","authorized":False})
    assert e.value.code==400

def test_end_to_end_local_scan(servers):
    base,target=servers
    _,b=req(base+"/api/scan", {"target":target,"scorer":"heuristic","max_pages":20,"authorized":True})
    jid=json.loads(b)["id"]
    for _ in range(100):
        d=json.loads(req(f"{base}/api/jobs/{jid}")[1])
        if d["status"]!="running": break
        time.sleep(.2)
    assert d["status"]=="done", d
    assert d["percent"]==100 and d["log"] and d["report"]["summary"]["total"]>=3
    assert any("users/123" in e["url"] for e in d["report"]["endpoints"])
    # history + report + html download
    assert json.loads(req(base+"/api/history")[1])
    assert json.loads(req(f"{base}/api/report/{jid}")[1])["target"]==target
    assert "BugScope AI Report" in req(f"{base}/api/report/{jid}/html")[1]

def test_program_presets_in_page(servers):
    base,_=servers
    _,html=req(base+"/")
    assert "Program preset" in html
    for label in ["Juice Shop","Shutterfly VDP","Files.com","GitHub","FanDuel","Visa"]:
        assert label in html
    for header in ["X-BugBounty","X-HackerOne","X-Hackerone"]:
        assert header in html
    assert "preset permission nahi hai" in html
    # Preset sirf rate + header naam set karta hai: PRESETS block me koi URL
    # ya field-access nahi, aur target kabhi auto-fill nahi hota.
    block=html.split("const PRESETS=")[1].split("};")[0]
    assert "http" not in block and "$(" not in block
    assert "$('target').value=" not in html
    assert "juice:{rate:5" in block and "visa:{rate:1" in block
    assert block.count("rate:2")==4  # Shutterfly, Files.com, GitHub, FanDuel
    # Scope checkbox gate waise hi mandatory hai.
    assert 'id="auth"' in html

def test_cancel_unknown(servers):
    base,_=servers
    with pytest.raises(urllib.error.HTTPError):
        req(base+"/api/jobs/nope/cancel", {})
