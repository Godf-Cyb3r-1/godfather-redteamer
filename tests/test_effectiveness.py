import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from redloop.config import Config
from redloop.cookies import CookieJar
from redloop.coverage.feedback import record_tool_result
from redloop.findings import FindingStore, record_objective_finding
from redloop.coverage.obligations import generate_obligations
from redloop.policy import AutoApprover, Policy
from redloop.reason.signals import SignalStore, observe_tool
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.active import build_active_tools
from redloop.tools.base import ToolContext
from redloop.tools.external import build_external_tools
from redloop.tools.http import build_http_tool
from redloop.tools.misc import build_misc_tools
from redloop.tools.sandbox import build_sandbox_tools
from redloop.tools.registry import ToolRegistry
from redloop.world import schema
from redloop.world.graph import GraphStore


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/admin":
            ok = "sid=alice" in self.headers.get("Cookie", "")
            self._send(200 if ok else 401, b"admin" if ok else b"denied")
            return
        if path.startswith("/orders/"):
            order_id = path.rsplit("/", 1)[-1]
            if order_id == "42":
                self._send(200, b"order 42 FLAG{effectiveness_test}")
            else:
                self._send(404, b"not found")
            return
        if path == "/static/app.css":
            self._send(200, b"body{}", {"Content-Type": "text/css"})
            return
        self._send(200, b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path.split("?", 1)[0] == "/login":
            fields = parse_qs(body)
            if (fields.get("username") or [""])[0] == "alice" and (fields.get("password") or [""])[0] == "alice":
                self._send(302, b"", {"Set-Cookie": "sid=alice; Path=/", "Location": "/admin"})
            else:
                self._send(401, b"bad login")
            return
        self._send(404, b"no")

    def log_message(self, fmt, *args):
        pass


class EffectivenessTests(unittest.TestCase):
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

    def context(self, home: Path, *, redteam=True, identities=None, graph=None):
        scope = Scope(
            {
                "engagement": "effectiveness",
                "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [self.port]}],
                "allowed_actions": ["recon", "http_get", "exploit"],
                "rate_limit": {"per_host_rps": 100, "max_requests": 1000},
            }
        )
        config = Config.from_dict(
            {
                "workspace": str(home),
                "allow_active": True,
                "redteam": redteam,
                "identities": identities or {},
            },
            home=home,
        )
        session = Session.create(
            home=home,
            task="effectiveness",
            role="exploit",
            provider_name="mock",
            model="mock",
            scope=scope,
            system_prompt="test",
            cwd=home,
        )
        registry = ToolRegistry(
            [
                build_http_tool(),
                *build_external_tools(),
                *build_active_tools(),
                *build_misc_tools(),
                *build_sandbox_tools(),
            ]
        )
        ctx = ToolContext(
            session=session,
            scope=scope,
            config=config,
            registry=registry,
            policy=Policy(config, scope, AutoApprover(True)),
            provider=None,
            role="exploit",
            depth=0,
            engagement_dir=session.engagement_dir,
            cookies=CookieJar(),
            graph=graph,
        )
        return ctx, registry

    def base(self, path=""):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_identity_login_session_in_auth_compare(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(
                Path(tmp),
                identities={
                    "alice": {
                        "login": {
                            "url": self.base("/login"),
                            "method": "POST",
                            "form": True,
                            "body": {"username": "alice", "password": "alice"},
                        }
                    },
                    "bob": {"headers": {"X-Role": "user"}},
                },
            )
            result = registry.execute(
                "auth_compare",
                {"url": self.base("/admin"), "identity_a": "alice", "identity_b": "bob"},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["status_a"], 200)
            self.assertEqual(payload["status_b"], 401)
            self.assertTrue(payload["status_diff"])

    def test_http_form_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "http_request",
                {
                    "url": self.base("/login"),
                    "method": "POST",
                    "body": {"username": "alice", "password": "alice"},
                    "body_format": "form",
                },
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["status"], 302)
            self.assertEqual(ctx.cookies.get("127.0.0.1", "sid"), "alice")

    def test_id_enumerate_finds_objective(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "id_enumerate",
                {"url": self.base("/orders/{id}"), "ids": "40-44", "max_ids": 10},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["hits"])
            self.assertEqual(payload["hits"][0]["id"], "42")
            self.assertIn("FLAG{effectiveness_test}", payload["hits"][0]["hits"])

    def test_llm_id_enumeration_updates_coverage(self):
        from redloop.coverage.obligations import ObligationStore
        from redloop.tools.base import ToolResult

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            coverage = ObligationStore(home)
            obligation, _ = coverage.upsert(
                "endpoint:GET:127.0.0.1:/orders/42",
                "authz.object",
                {"host": "127.0.0.1", "path": "/orders/42", "method": "GET"},
                5,
            )
            result = ToolResult(
                json.dumps(
                    {
                        "differential": True,
                        "hits": [{"id": "42"}],
                        "evidence_id": "ev_test",
                    }
                )
            )
            record_tool_result(
                coverage,
                None,
                "id_enumerate",
                {"url": self.base("/orders/{id}")},
                result,
            )
            self.assertEqual(coverage.get(obligation["id"])["status"], "inconclusive")

    def test_id_enumerate_reports_truncation(self):
        from redloop.tools.base import ToolResult

        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute(
                "id_enumerate",
                {"url": self.base("/orders/{id}"), "ids": "1-500", "max_ids": 10},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["truncated"])
            self.assertEqual(payload["requested"], 500)
            self.assertEqual(payload["selected"], 10)

    def test_static_assets_do_not_generate_authz_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            for path, method in (("/static/app.css", "GET"), ("/orders", "GET")):
                graph.upsert_node(
                    f"endpoint:{method}:127.0.0.1:{path}",
                    schema.ENDPOINT,
                    f"{method} {path}",
                    props={"host": "127.0.0.1", "port": self.port, "method": method, "path": path},
                )
            obligations = generate_obligations(graph, Config.from_dict({}, home=Path(tmp)))
            static_props = {
                item["property"]
                for item in obligations
                if "/static/app.css" in str(item["subject"])
            }
            order_props = {
                item["property"]
                for item in obligations
                if str(item["subject"]).endswith(":/orders")
            }
            self.assertNotIn("authz.object", static_props)
            self.assertNotIn("tenant.isolation", static_props)
            self.assertIn("authz.object", order_props)

    def test_objective_marker_auto_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingStore(Path(tmp))
            finding = record_objective_finding(
                store,
                "id_enumerate",
                {"url": self.base("/orders/{id}")},
                json.dumps({"hits": [{"id": "42", "hits": ["FLAG{effectiveness_test}"]}]}),
                "ev_test",
            )
            self.assertIsNotNone(finding)
            self.assertEqual(finding["status"], "confirmed")
            self.assertIn("ev_test", finding["evidence_ids"])
            self.assertEqual(len(store.list()), 1)

    def test_objective_candidate_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SignalStore(Path(tmp))
            observe_tool(
                store,
                "http_request",
                {"url": "https://app.example.com/order/42"},
                json.dumps({"body_preview": "order 42 FLAG{effectiveness_test}"}),
                False,
                "ev_test",
            )
            self.assertIn("objective_candidate", store.stats()["by_kind"])

    def test_id_enumerate_planner_fallback_without_identities(self):
        from redloop.plan.capabilities import build_action

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            graph.upsert_node(
                "endpoint:GET:127.0.0.1:/orders/1/receipt",
                schema.ENDPOINT,
                "GET /orders/1/receipt",
                props={
                    "host": "127.0.0.1",
                    "port": self.port,
                    "method": "GET",
                    "path": "/orders/1/receipt",
                    "url": self.base("/orders/1/receipt"),
                },
            )
            config = Config.from_dict({"workspace": tmp}, home=home)
            obligations = generate_obligations(graph, config)
            obligation = next(item for item in obligations if item["property"] == "authz.object")
            obligation["id"] = "obl_test"
            action = build_action(obligation, graph, config)
            self.assertIsNotNone(action)
            self.assertEqual(action.tool, "id_enumerate")
            self.assertIn("{id}", action.args["url"])

    def test_instabox_unconfigured_is_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute("instabox_shell", {"command": "id"}, ctx)
            self.assertTrue(result.is_error)
            self.assertIn("not configured", result.content.lower())

    def test_closure_gate_requires_finding_or_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp), redteam=True)
            evidence_dir = ctx.engagement_dir / "evidence"
            evidence_dir.mkdir(parents=True, exist_ok=True)
            (evidence_dir / "ev_test.json").write_text("{}", encoding="utf-8")
            denied = registry.execute("finish", {"summary": "done"}, ctx)
            self.assertTrue(denied.is_error)
            self.assertIn("Closure gate", denied.content)
            forced = registry.execute(
                "finish",
                {"summary": "done", "force": True, "reason": "no finding justified"},
                ctx,
            )
            self.assertFalse(forced.is_error)
            self.assertTrue(forced.meta.get("forced"))

    def test_prompt_with_braced_tool_examples(self):
        from redloop.prompts import build_system_prompt

        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope({"engagement": "prompt", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            config = Config.from_dict({}, home=Path(tmp))
            prompt = build_system_prompt("exploit", scope, config, ["http_request", "id_enumerate"])
            self.assertIn("TOOL ROUTING", prompt)
            self.assertIn("id_enumerate", prompt)

    def test_shell_target_network_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope({"engagement": "shell", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            config = Config.from_dict({"shell_mode": "allow"}, home=Path(tmp))
            policy = Policy(config, scope, AutoApprover(True))
            from redloop.tools.shell import build_shell_tool

            shell_spec = build_shell_tool()
            denied = policy.evaluate(shell_spec, {"command": "curl https://app.example.com/"})
            self.assertEqual(denied.effect, "deny")
            allowed_config = Config.from_dict(
                {"shell_mode": "allow", "allow_shell_network": True},
                home=Path(tmp),
            )
            allowed = Policy(allowed_config, scope, AutoApprover(True)).evaluate(
                shell_spec, {"command": "curl https://app.example.com/"}
            )
            self.assertEqual(allowed.effect, "allow")


if __name__ == "__main__":
    unittest.main()
