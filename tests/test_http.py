import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from redloop.config import Config
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext
from redloop.tools.http import build_http_tool
from redloop.tools.registry import ToolRegistry


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"hello from redloop test")

    def log_message(self, fmt, *args):
        pass


class HttpToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, home: Path, scope: Scope, config: Config):
        session = Session.create(
            home=home,
            task="http test",
            role="lead",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt="test",
            cwd=home,
        )
        return ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=None,
            policy=None,
            provider=None,
            role="lead",
            depth=0,
            engagement_dir=session.engagement_dir,
        )

    def test_in_scope_request_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "http-test",
                    "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [self.port]}],
                    "allowed_actions": ["recon", "http_get"],
                    "rate_limit": {"per_host_rps": 10, "max_requests": 10},
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            ctx = self._ctx(home, scope, config)
            registry = ToolRegistry([build_http_tool()])
            result = registry.execute(
                "http_request", {"url": f"http://127.0.0.1:{self.port}/"}, ctx
            )
            self.assertFalse(result.is_error, result.content)
            self.assertIn("200", result.content)
            self.assertIn("hello from redloop test", result.content)
            self.assertTrue(result.meta.get("evidence_id"))

    def test_out_of_scope_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "http-test",
                    "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [self.port]}],
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            ctx = self._ctx(home, scope, config)
            registry = ToolRegistry([build_http_tool()])
            result = registry.execute(
                "http_request", {"url": f"http://127.0.0.2:{self.port}/"}, ctx
            )
            self.assertNotIn("SCOPE DENIED", result.content)
            self.assertFalse(result.meta.get("scope_denied", False))


class ClientCertificateAuthTests(unittest.TestCase):
    def test_mtls_client_certificate_is_presented(self):
        import shutil
        import ssl
        import subprocess

        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca_key, ca_crt = root / "ca.key", root / "ca.crt"
            server_key, server_csr, server_crt = root / "server.key", root / "server.csr", root / "server.crt"
            client_key, client_csr, client_crt = root / "client.key", root / "client.csr", root / "client.crt"
            ext = root / "san.ext"
            ext.write_text("subjectAltName=IP:127.0.0.1\n", encoding="utf-8")

            def run(*args):
                subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
                "-out", str(ca_crt), "-days", "1", "-subj", "/CN=RedLoopTestCA")
            run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(server_key),
                "-out", str(server_csr), "-subj", "/CN=127.0.0.1")
            run("x509", "-req", "-in", str(server_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(server_crt), "-days", "1", "-extfile", str(ext))
            run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(client_key),
                "-out", str(client_csr), "-subj", "/CN=redloop-client")
            run("x509", "-req", "-in", str(client_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(client_crt), "-days", "1")

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(server_crt), str(server_key))
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(str(ca_crt))
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                home = root / "home"
                home.mkdir()
                scope = Scope({"engagement": "mtls", "target_nature": "real", "targets": []})
                registry = ToolRegistry([build_http_tool()])
                session = Session.create(
                    home=home, task="mtls", role="lead", provider_name="mock", model="mock",
                    scope=scope, system_prompt="test", cwd=home,
                )
                ctx_no_cert = ToolContext(
                    session=session, scope=scope,
                    config=Config.from_dict({"workspace": str(home)}, home=home),
                    registry=registry, policy=None, provider=None, role="lead", depth=0,
                    engagement_dir=session.engagement_dir,
                )
                denied = registry.execute(
                    "http_request",
                    {"url": f"https://127.0.0.1:{port}/", "verify_tls": False},
                    ctx_no_cert,
                )
                self.assertTrue(denied.is_error)
                ctx_cert = ToolContext(
                    session=session, scope=scope,
                    config=Config.from_dict(
                        {
                            "workspace": str(home),
                            "client_cert": str(client_crt),
                            "client_key": str(client_key),
                        },
                        home=home,
                    ),
                    registry=registry, policy=None, provider=None, role="lead", depth=0,
                    engagement_dir=session.engagement_dir,
                )
                result = registry.execute(
                    "http_request",
                    {"url": f"https://127.0.0.1:{port}/", "verify_tls": False},
                    ctx_cert,
                )
                self.assertFalse(result.is_error, result.content)
                self.assertIn("200", result.content)
                self.assertIn("hello from redloop test", result.content)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
