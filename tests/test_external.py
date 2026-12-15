import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from redloop.config import Config
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext
from redloop.tools.external import BUILTIN_SUBDOMAINS, _wordlist, build_external_tools
from redloop.tools.http import build_http_tool
from redloop.tools.protocol import build_protocol_tools
from redloop.tools.registry import ToolRegistry
from redloop.world.graph import GraphStore


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            body = b'<html><a href="/a">a</a><script src="/js/app.js"></script></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/a":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"a")
        elif path == "/js/app.js":
            body = b'fetch("/api/v1/users?role=admin"); const g="/graphql"; const h="https://example.com/x";'
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/v1/users":
            body = b'{"users": []}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/openapi.json":
            body = b'{"openapi": "3.0.0"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/admin":
            role = self.headers.get("X-Role", "user")
            if role == "admin":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"admin")
            else:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"denied")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass


class ExternalToolTests(unittest.TestCase):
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

    def context(self, home: Path):
        scope = Scope(
            {
                "engagement": "external-test",
                "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [self.port]}],
                "allowed_actions": ["recon", "http_get"],
                "rate_limit": {"per_host_rps": 50, "max_requests": 200},
            }
        )
        config = Config.from_dict(
            {
                "workspace": str(home),
                "identities": {
                    "admin": {"headers": {"X-Role": "admin"}},
                    "user": {"headers": {"X-Role": "user"}},
                    "support": {"headers": {"X-Role": "support"}},
                },
            },
            home=home,
        )
        session = Session.create(
            home=home,
            task="external test",
            role="recon",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt="test",
            cwd=home,
        )
        graph = GraphStore(session.engagement_dir / "graph.db")
        registry = ToolRegistry([build_http_tool(), *build_external_tools()])
        ctx = ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=registry,
            policy=None,
            provider=None,
            role="recon",
            depth=0,
            engagement_dir=session.engagement_dir,
            graph=graph,
        )
        return ctx, registry

    def test_subdomain_enum_respects_scope_include_subdomains(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "no-sub",
                    "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": False}],
                    "allowed_actions": ["recon"],
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            session = Session.create(
                home=home,
                task="no subdomains",
                role="recon",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            registry = ToolRegistry(build_external_tools())
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=config,
                registry=registry,
                policy=None,
                provider=None,
                role="recon",
                depth=0,
                engagement_dir=session.engagement_dir,
                graph=None,
            )
            from unittest.mock import patch

            with patch("redloop.tools.external._crtsh", return_value=set()), patch(
                "redloop.tools.external.socket.getaddrinfo", side_effect=OSError()
            ):
                result = registry.execute(
                    "subdomain_enum",
                    {"domain": "example.com", "use_ct": True, "wordlist": "common"},
                    ctx,
                )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["subdomains_allowed"])
            self.assertEqual(payload["hosts"], ["example.com"])
            self.assertNotIn("note", payload)

    def test_passive_dns_skips_ct_when_subdomains_disallowed(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "no-sub-dns",
                    "targets": [{"kind": "domain", "value": "example.com", "include_subdomains": False}],
                    "allowed_actions": ["recon"],
                }
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            session = Session.create(
                home=home,
                task="no ct",
                role="recon",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            registry = ToolRegistry(build_protocol_tools())
            ctx = ToolContext(
                session=session,
                scope=scope,
                config=config,
                registry=registry,
                policy=None,
                provider=None,
                role="recon",
                depth=0,
                engagement_dir=session.engagement_dir,
                graph=None,
            )
            addr = [(2, 1, 6, "", ("93.184.216.34", 0))]
            with patch("redloop.tools.protocol.socket.getaddrinfo", return_value=addr), patch(
                "redloop.tools.external._crtsh", return_value={"sub.example.com"}
            ):
                result = registry.execute(
                    "passive_dns",
                    {"domain": "example.com", "use_ct": True, "resolve_public": False},
                    ctx,
                )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["subdomains_allowed"])
            self.assertFalse(payload["ct_skipped"])
            self.assertIn("93.184.216.34", payload["addresses"])

    def test_wordlist_aliases_and_missing_files(self):
        self.assertEqual(_wordlist("common"), BUILTIN_SUBDOMAINS)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "words.txt"
            path.write_text("# comment\nwww\napi\n\n", encoding="utf-8")
            self.assertEqual(_wordlist(path), ["www", "api"])
        with self.assertRaises(FileNotFoundError):
            _wordlist("no-such-wordlist.txt")

    def test_crawl(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "crawl",
                {"url": f"http://127.0.0.1:{self.port}/", "max_pages": 10, "max_depth": 2},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            urls = {page["url"] for page in payload["pages"]}
            self.assertIn(f"http://127.0.0.1:{self.port}/a", urls)
            self.assertIn(f"http://127.0.0.1:{self.port}/js/app.js", urls)

    def test_js_analyze(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "js_analyze",
                {"url": f"http://127.0.0.1:{self.port}/js/app.js"},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(any("/api/v1/users" in u for u in payload["in_scope"]))
            self.assertIn("role", payload["parameters"])

    def test_api_discover(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "api_discover",
                {"base_url": f"http://127.0.0.1:{self.port}/", "max_requests": 10},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(any(r["url"].endswith("/openapi.json") for r in payload["results"]))

    def test_auth_compare(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "auth_compare",
                {
                    "url": f"http://127.0.0.1:{self.port}/admin",
                    "identity_a": "admin",
                    "identity_b": "user",
                },
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["status_diff"])
            self.assertEqual(payload["status_a"], 200)
            self.assertEqual(payload["status_b"], 403)

    def test_auth_matrix_all_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "auth_matrix",
                {"url": f"http://127.0.0.1:{self.port}/admin"},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(len(payload["pairs"]), 3)
            self.assertGreaterEqual(payload["diff_count"], 2)


if __name__ == "__main__":
    unittest.main()
