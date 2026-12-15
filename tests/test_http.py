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


if __name__ == "__main__":
    unittest.main()
