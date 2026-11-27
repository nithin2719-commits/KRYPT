"""Tests for Web Detection & Fingerprinting solver and web triage integration."""
from __future__ import annotations

import base64
import json
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ctfsolver.solvers import registry, web_fingerprint


def _make_flask_cookie(payload: dict, compress: bool = True) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if compress:
        data = zlib.compress(raw)
        b64 = base64.urlsafe_b64encode(data).decode().rstrip("=")
        return f".{b64}.ZmFrZXRz.ZmFrZXNpZw"
    b64 = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return f"{b64}.ZmFrZXRz.ZmFrZXNpZw"


def test_decode_flask_session_compressed_and_plain():
    c1 = _make_flask_cookie({"user": "admin", "secret": "flag{flask_cookie_decoded}"}, compress=True)
    d1 = web_fingerprint.decode_flask_session(c1)
    assert d1 is not None
    assert d1["compressed"] is True
    assert d1["payload"]["secret"] == "flag{flask_cookie_decoded}"

    c2 = _make_flask_cookie({"role": "guest"}, compress=False)
    d2 = web_fingerprint.decode_flask_session(c2)
    assert d2 is not None
    assert d2["compressed"] is False
    assert d2["payload"]["role"] == "guest"

    assert web_fingerprint.decode_flask_session("not_a_cookie") is None


def test_fingerprint_response_detects_stack_waf_cookies_and_flags():
    cookie = _make_flask_cookie({"flag": "flag{cookie_leak_42}"})
    headers = (
        "HTTP/1.1 200 OK\r\n"
        "Server: Werkzeug/3.0.1 Python/3.11\r\n"
        "CF-Ray: 8abc1234-MAA\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        f"Set-Cookie: session={cookie}; Path=/\r\n"
    )
    body = """
    <html>
      <!-- dev note: flag{html_comment_win} -->
      <body>
        <script id="__NEXT_DATA__" type="application/json">{"props":{"token":"flag{next_data_leak}"}}</script>
        <script src="/static/app.js"></script>
        <script>fetch("/api/v1/users"); //# sourceMappingURL=app.js.map</script>
      </body>
    </html>
    """
    res = web_fingerprint.fingerprint_response("http://127.0.0.1:9999/", headers, body)
    assert res["step"] == "web-fingerprint"
    tech = res["tech"]
    assert any("Werkzeug" in s for s in tech["servers"])
    assert any("Flask" in f for f in tech["frameworks"])
    assert "Cloudflare" in tech["waf_cdn"]
    assert "Next.js" in tech["frontend"]
    assert "/api/v1/users" in tech["api_paths"]
    assert "/static/app.js" in tech["scripts"]
    assert "app.js.map" in tech["sourcemaps"]
    found = {f["flag"] for f in res["flags"]}
    assert "flag{cookie_leak_42}" in found
    assert "flag{html_comment_win}" in found
    assert "flag{next_data_leak}" in found


def test_web_fingerprint_registered_in_plugin_registry():
    registry.clear_registry()
    ctx = registry.SolverContext(target="http://example.org:8080/login", category="auto")
    matched = [s.name for s in registry.get_matching_solvers(ctx)]
    assert "web_fingerprint" in matched


def test_web_fingerprint_solve_against_local_http_server():
    cookie = _make_flask_cookie({"note": "flag{live_http_cookie}"})

    class _MockHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /secret\n# flag{robots_secret}\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"<html><!-- hint --><body>Hello Express</body></html>"
            self.send_response(200)
            self.send_header("Server", "nginx/1.24")
            self.send_header("X-Powered-By", "Express")
            self.send_header("Set-Cookie", f"session={cookie}; HttpOnly")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        res = web_fingerprint.solve(f"http://127.0.0.1:{port}/")
        found = {f["flag"] for f in res.get("flags", [])}
        assert "flag{live_http_cookie}" in found
        assert "flag{robots_secret}" in found
        assert "Node.js / Express" in res["tech"]["frameworks"]
    finally:
        srv.shutdown()
        srv.server_close()
