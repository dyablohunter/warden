"""The pinned HTTP client: the API key must only ever reach the configured provider host."""
import http.server
import os
import threading
import unittest

from warden import net
from warden.llm.base import LLMError, post_json


class CheckUrlTests(unittest.TestCase):
    def test_pinned_host(self):
        scheme, host, port, path = net.check_url("https://api.deepseek.com/v1/chat", {"api.deepseek.com"})
        self.assertEqual((scheme, host, port, path), ("https", "api.deepseek.com", 443, "/v1/chat"))
        with self.assertRaises(ValueError):
            net.check_url("https://evil.example/v1", {"api.deepseek.com"})

    def test_https_required_except_on_loopback(self):
        for url in ("http://127.0.0.1:11434/v1", "http://localhost:8000/v1", "http://[::1]:8000/v1"):
            net.check_url(url)  # must not raise
        with self.assertRaises(ValueError):
            net.check_url("http://api.deepseek.com/v1")

    def test_rejects_credentials_fragments_and_other_schemes(self):
        for bad in ("https://user:pw@api.deepseek.com", "https://api.deepseek.com#frag",
                    "file:///etc/warden/warden.env", "ftp://host/x", "data:text/plain,x",
                    "https:// api.deepseek.com", "https://", "https://api.deepseek.com:notaport"):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                net.check_url(bad)

    def test_is_loopback(self):
        for yes in ("localhost", "127.0.0.1", "127.1.2.3", "::1", "[::1]"):
            self.assertTrue(net.is_loopback(yes), yes)
        for no in ("example.com", "10.0.0.1", "", "0.0.0.0"):
            self.assertFalse(net.is_loopback(no), no)


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_a):
        pass

    def _reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append((self.path, dict(self.headers)))
        if self.path == "/redirect":
            self._reply(302, b"", [("Location", "https://evil.example/steal")])
        elif self.path == "/other-port":
            self._reply(302, b"", [("Location", "http://127.0.0.1:1/x")])
        elif self.path == "/same":
            self._reply(302, b"", [("Location", "/v1")])
        elif self.path == "/big":
            self._reply(200, b"x" * 5000)
        elif self.path == "/notjson":
            self._reply(200, b"<html>not json</html>")
        elif self.path == "/boom":
            self._reply(500, b'{"error":"server"}')
        else:
            self._reply(200, b'{"ok":true}')

    do_GET = do_POST


class LiveServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        except OSError as exc:  # pragma: no cover - sandbox without loopback sockets
            raise unittest.SkipTest(f"cannot bind a loopback socket: {exc}")
        cls.srv.seen = []
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        cls.hosts = {"127.0.0.1"}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.srv.seen.clear()

    def test_ok(self):
        r = net.request("POST", self.base + "/v1", allowed_hosts=self.hosts, body=b"{}", timeout=5)
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json(), {"ok": True})

    def test_redirect_is_not_followed_and_the_key_is_not_resent(self):
        with self.assertRaises(LLMError) as cm:
            post_json(self.base + "/redirect", {"Authorization": "Bearer secret"}, {}, 5, self.hosts, retries=0)
        self.assertIn("redirect", str(cm.exception))
        self.assertNotIn("secret", str(cm.exception))
        self.assertEqual([p for p, _ in self.srv.seen], ["/redirect"])  # exactly one request made

    def test_foreign_host_is_refused_before_any_request(self):
        with self.assertRaises(LLMError):
            post_json("https://evil.example/v1", {}, {}, 5, self.hosts, retries=3)
        self.assertEqual(self.srv.seen, [])

    def test_oversized_response(self):
        with self.assertRaises(net.NetError):
            net.request("POST", self.base + "/big", allowed_hosts=self.hosts, body=b"{}", timeout=5, max_bytes=100)

    def test_post_json_reports_a_server_error(self):
        with self.assertRaises(LLMError) as cm:
            post_json(self.base + "/boom", {}, {}, 5, self.hosts, retries=0)
        self.assertIn("500", str(cm.exception))

    def test_post_json_rejects_a_non_json_body(self):
        with self.assertRaises(LLMError):
            post_json(self.base + "/notjson", {}, {}, 5, self.hosts, retries=0)

    def test_same_host_redirect_is_followed_only_when_asked(self):
        r = net.request("GET", self.base + "/redirect", allowed_hosts=self.hosts, timeout=5)
        self.assertEqual(r.status, 302)  # default: reported, not followed
        # even when hops are allowed, the target must still pass the pin
        with self.assertRaises(net.NetError):
            net.request("GET", self.base + "/redirect", allowed_hosts=self.hosts, timeout=5, follow_same_host=2)

    def test_same_host_redirect_keeps_scheme_and_port(self):
        r = net.request("GET", self.base + "/same", allowed_hosts=self.hosts, timeout=5, follow_same_host=2)
        self.assertEqual(r.status, 200)
        with self.assertRaises(net.NetError) as cm:
            net.request("GET", self.base + "/other-port", allowed_hosts=self.hosts, timeout=5, follow_same_host=2)
        self.assertIn("refused redirect", str(cm.exception))

    def test_plain_http_requires_a_name_that_really_is_loopback(self):
        """`localhost` is only a name: if /etc/hosts sends it elsewhere, plain http is refused."""
        real = net.socket.getaddrinfo
        net.socket.getaddrinfo = lambda host, port, *a, **k: [(2, 1, 6, "", ("203.0.113.9", port))]
        try:
            with self.assertRaises(net.NetError) as cm:
                net.request("POST", "http://localhost:11434/v1", allowed_hosts={"localhost"}, body=b"{}", timeout=5)
            self.assertIn("loopback", str(cm.exception))
        finally:
            net.socket.getaddrinfo = real

    def test_bad_header_names_are_refused(self):
        for name in ("X-Bad\r\nInjected", "X Bad", "X:Bad"):
            with self.subTest(name=name), self.assertRaises(net.NetError):
                net.request("POST", self.base + "/v1", allowed_hosts=self.hosts, headers={name: "v"}, body=b"{}", timeout=5)

    def test_proxy_environment_is_ignored(self):
        """urllib would route through HTTP(S)_PROXY — and hand the API key to it. We must not."""
        old = {k: os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy")}
        for k in old:
            os.environ[k] = "http://127.0.0.1:9"  # a port nothing listens on
        try:
            r = net.request("POST", self.base + "/v1", allowed_hosts=self.hosts, body=b"{}", timeout=5)
            self.assertEqual(r.status, 200)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_header_injection_is_refused(self):
        with self.assertRaises(net.NetError):
            net.request("POST", self.base + "/v1", allowed_hosts=self.hosts,
                        headers={"X-Bad": "a\r\nX-Injected: 1"}, body=b"{}", timeout=5)


if __name__ == "__main__":
    unittest.main()
