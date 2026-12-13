import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("DB_PATH", os.path.join(tempfile.mkdtemp(), "test.db"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app as panel  # noqa: E402


def _fake_dns(monkeypatch, mapping):
    panel._proxy_dns_cache.clear()
    def getaddrinfo(host, port, *a, **kw):
        return [(2, 1, 6, "", (mapping[host], 0))]
    monkeypatch.setattr(panel.socket, "getaddrinfo", getaddrinfo)


class FakeResp:
    def __init__(self, status=200, headers=None, body=b"<html><body>ok</body></html>"):
        self.status_code = status
        self.headers = headers or {"Content-Type": "text/html; charset=utf-8"}
        self._body = body
        self.encoding = "utf-8"

    def iter_content(self, n):
        yield self._body

    def close(self):
        pass


def _login(client):
    with client.session_transaction() as s:
        s["user_id"] = 1


def test_private_and_metadata_targets_rejected(monkeypatch):
    _fake_dns(monkeypatch, {"evil.example": "169.254.169.254",
                           "lan.example": "192.168.1.1",
                           "cgnat.example": "100.64.1.1"})
    assert panel._proxy_target_ok("http://evil.example/") is False
    assert panel._proxy_target_ok("http://lan.example/") is False
    assert panel._proxy_target_ok("http://cgnat.example/") is False
    assert panel._proxy_target_ok("http://localhost/") is False
    assert panel._proxy_target_ok("file:///etc/passwd") is False


def test_redirect_to_internal_blocked(monkeypatch):
    _fake_dns(monkeypatch, {"good.example": "93.184.216.34",
                           "evil.example": "127.0.0.1"})
    monkeypatch.setattr(panel._proxy_session, "request",
                        lambda *a, **kw: FakeResp(302, {"Location": "http://evil.example/admin"}))
    client = panel.app.test_client()
    _login(client)
    r = client.get("/p/https/good.example/")
    assert r.status_code == 400


def test_proxied_page_is_sandboxed(monkeypatch):
    _fake_dns(monkeypatch, {"good.example": "93.184.216.34"})
    monkeypatch.setattr(panel._proxy_session, "request", lambda *a, **kw: FakeResp())
    client = panel.app.test_client()
    _login(client)
    r = client.get("/p/https/good.example/")
    assert r.status_code == 200
    csp = r.headers.get("Content-Security-Policy", "")
    assert "sandbox" in csp and "allow-same-origin" not in csp


def test_oversized_body_aborted(monkeypatch):
    _fake_dns(monkeypatch, {"good.example": "93.184.216.34"})
    big = FakeResp(body=b"x" * (panel._PROXY_MAX_BYTES + 1))
    monkeypatch.setattr(panel._proxy_session, "request", lambda *a, **kw: big)
    client = panel.app.test_client()
    _login(client)
    r = client.get("/p/https/good.example/big")
    assert r.status_code == 400


def test_rewrite_srcset_poster_and_base():
    html = ('<base href="https://cdn.example/"><img src="/a.jpg" '
            'srcset="/a.jpg 1x, /a@2x.jpg 2x" data-src="/lazy.jpg">'
            '<video poster="/cover.jpg"></video>'
            '<style>@import "/theme.css";</style>')
    out = panel._proxy_rewrite(html, "https://good.example/page/")
    assert "<base" not in out
    assert 'srcset="/p/https/good.example/a.jpg 1x, /p/https/good.example/a@2x.jpg 2x"' in out
    assert 'data-src="/p/https/good.example/lazy.jpg"' in out
    assert 'poster="/p/https/good.example/cover.jpg"' in out
    assert '@import "/p/https/good.example/theme.css"' in out
