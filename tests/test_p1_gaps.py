import json
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from redloop.config import Config
from redloop.cookies import CookieJar
from redloop.coverage.obligations import generate_obligations
from redloop.findings import FindingStore, build_finding_tools
from redloop.intake.openapi import ingest_openapi
from redloop.integrations.knowledge import KnowledgeIngestor
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.plan.capabilities import PlannedAction
from redloop.plan.controller import AutonomousController
from redloop.plan.voi import AttemptLedger
from redloop.policy import AutoApprover, Policy
from redloop.reason.fsm import infer_fsm, plan_out_of_order
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext, ToolResult
from redloop.tools.http import build_http_tool
from redloop.tools.misc import build_misc_tools
from redloop.tools.protocol import build_protocol_tools
from redloop.tools.reasoning import build_chain_tools
from redloop.tools.registry import ToolRegistry
from redloop.tools.state import build_state_tools
from redloop.world import schema
from redloop.world.graph import GraphStore

SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://app.example.com"}],
    "paths": {
        "/orders": {"post": {"operationId": "createOrder"}},
        "/orders/{id}/approve": {"post": {"operationId": "approveOrder"}},
        "/login": {"post": {"operationId": "login"}},
        "/mfa/verify": {"post": {"operationId": "verify"}},
        "/oauth/authorize": {"get": {"operationId": "authorize"}},
        "/saml/acs": {"post": {"operationId": "acs"}},
        "/static/app.js": {"get": {"operationId": "appJs"}},
    },
}


class Handler(BaseHTTPRequestHandler):
    fixation = False

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/form":
            self._send(200, b'<form><input name="csrf_token" value="tok123"></form>')
            return
        if path == "/me":
            cookie = self.headers.get("Cookie", "")
            if Handler.fixation:
                ok = "sid=" in cookie
            else:
                ok = "sid=newsession" in cookie
            self._send(200 if ok else 401, b"me")
            return
        if path == "/login":
            self._send(200, b"login", {"Set-Cookie": "sid=pre; Path=/"})
            return
        if path == "/authorize":
            query = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            target = (query.get("redirect_uri") or [""])[0]
            self._send(302, b"", {"Location": "https://evil.example/cb" if "evil.example" in target else "/login"})
            return
        if path == "/saml/metadata":
            port = self.server.server_address[1]
            self._send(
                200,
                f'<EntityDescriptor><AssertionConsumerService Location="http://127.0.0.1:{port}/saml/acs"/></EntityDescriptor>'.encode(),
                {"Content-Type": "application/xml"},
            )
            return
        if path == "/app.js.map":
            body = json.dumps(
                {
                    "sources": ["src/api.js"],
                    "sourcesContent": ["fetch('/api/v1/users'); const key='AKIA1234567890ABCDEF';"],
                }
            ).encode()
            self._send(200, body, {"Content-Type": "application/json"})
            return
        if path == "/bucket":
            self._send(200, b"<ListBucketResult><Contents><Key>x</Key></Contents></ListBucketResult>")
            return
        self._send(200, b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        path = self.path.split("?", 1)[0]
        if path == "/submit":
            self._send(200 if "csrf_token=tok123" in body else 403, b"ok")
            return
        if path == "/login":
            if Handler.fixation:
                self._send(302, b"", {"Location": "/me"})
            else:
                self._send(302, b"", {"Set-Cookie": "sid=newsession; Path=/", "Location": "/me"})
            return
        if path == "/mfa":
            data = json.loads(body or "{}")
            self._send(200 if data.get("code") == "000000" else 401, b"ok")
            return
        if path == "/saml/acs":
            self._send(302, b"", {"Location": "/home"})
            return
        if path.startswith("/orders"):
            self._send(200, b"ok")
            return
        self._send(404, b"no")

    def log_message(self, fmt, *args):
        pass


class GapTestCase(unittest.TestCase):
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

    def context(self, home: Path, *, redteam: bool = True, identities: dict | None = None, graph=None, allow_active: bool = True):
        scope = Scope(
            {
                "engagement": "gaps",
                "targets": [
                    {"kind": "ip", "value": "127.0.0.1", "ports": [self.port]},
                    {"kind": "domain", "value": "localhost"},
                ],
                "allowed_actions": ["recon", "http_get", "exploit"],
                "allow_private_networks": True,
                "rate_limit": {"per_host_rps": 100, "max_requests": 1000},
            }
        )
        config = Config.from_dict(
            {
                "workspace": str(home),
                "allow_active": allow_active,
                "redteam": redteam,
                "identities": identities or {},
            },
            home=home,
        )
        session = Session.create(
            home=home,
            task="gaps",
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
                *build_misc_tools(),
                *build_finding_tools(FindingStore(session.engagement_dir)),
                *build_state_tools(),
                *build_protocol_tools(),
                *build_chain_tools(),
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
        return ctx, registry, scope

    def base_url(self, path: str = "") -> str:
        return f"http://127.0.0.1:{self.port}{path}"


class FSMTests(GapTestCase):
    def test_infer_and_reverse_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            scope = Scope({"engagement": "fsm", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            ingest_openapi(graph, scope, SPEC)
            fsm = infer_fsm(graph)
            self.assertIn("Order", fsm["objects"])
            self.assertIn("approve", fsm["objects"]["Order"]["states"])
            sequence = plan_out_of_order(fsm, "Order", limit=4)
            self.assertEqual(sequence[0]["action"], "approve")
            self.assertTrue(fsm["objects"]["Order"]["out_of_order"])

    def test_fsm_probe_marks_out_of_order_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            scope = Scope(
                {
                    "engagement": "fsm-probe",
                    "targets": [{"kind": "ip", "value": "127.0.0.1", "ports": [self.port]}],
                    "allowed_actions": ["recon", "http_get", "exploit"],
                    "rate_limit": {"per_host_rps": 100, "max_requests": 1000},
                }
            )
            ingest_openapi(graph, scope, SPEC, base_url=self.base_url())
            ctx, registry, _ = self.context(home, graph=graph)
            result = registry.execute(
                "fsm_probe",
                {"url": self.base_url("/orders"), "object_name": "Order", "limit": 3},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["differential"])
            self.assertTrue(payload["out_of_order_accepted"])
            self.assertTrue(payload["evidence_ids"] if "evidence_ids" in payload else payload["out_of_order_results"][0]["evidence_id"])


class AuthFlowTests(GapTestCase):
    def test_csrf_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry, _ = self.context(Path(tmp))
            result = registry.execute(
                "csrf_probe",
                {"url": self.base_url("/form"), "submit_url": self.base_url("/submit")},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["token_found"])
            self.assertTrue(payload["csrf_likely_enforced"])

    def test_session_fixation_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            Handler.fixation = False
            ctx, registry, _ = self.context(
                Path(tmp),
                identities={"alice": {"login": {"url": self.base_url("/login"), "method": "POST", "body": {}}}},
            )
            result = registry.execute(
                "session_fixation_probe",
                {"url": self.base_url("/me"), "identity": "alice", "check_url": self.base_url("/me")},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["cookie_name"], "sid")
            self.assertFalse(payload["fixation_suspected"])
            Handler.fixation = False

    def test_session_fixation_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            Handler.fixation = True
            ctx, registry, _ = self.context(
                Path(tmp),
                identities={"alice": {"login": {"url": self.base_url("/login"), "method": "POST", "body": {}}}},
            )
            result = registry.execute(
                "session_fixation_probe",
                {"url": self.base_url("/me"), "identity": "alice", "check_url": self.base_url("/me")},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["fixation_suspected"])
            Handler.fixation = False

    def test_write_auth_probe_requires_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry, _ = self.context(Path(tmp), allow_active=False)
            result = registry.execute("mfa_probe", {"url": self.base_url("/mfa")}, ctx)
            self.assertTrue(result.is_error)
            self.assertIn("active", result.content.lower())

    def test_oauth_redirect_and_mfa_and_sso(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry, _ = self.context(Path(tmp))
            oauth = registry.execute(
                "oauth_redirect_probe", {"url": self.base_url("/authorize")}, ctx
            )
            self.assertFalse(oauth.is_error, oauth.content)
            self.assertTrue(json.loads(oauth.content)["redirect_acceptance"])
            mfa = registry.execute(
                "mfa_probe",
                {"url": self.base_url("/mfa"), "valid_code": "000000"},
                ctx,
            )
            self.assertFalse(mfa.is_error, mfa.content)
            mfa_payload = json.loads(mfa.content)
            self.assertTrue(mfa_payload["weak_codes_accepted"])
            self.assertTrue(mfa_payload["replay"]["replay_accepted"])
            sso = registry.execute(
                "sso_probe",
                {"url": self.base_url("/saml/metadata"), "metadata_url": self.base_url("/saml/metadata")},
                ctx,
            )
            self.assertFalse(sso.is_error, sso.content)
            payload = json.loads(sso.content)
            self.assertEqual(payload["acs_url"], self.base_url("/saml/acs"))
            self.assertTrue(payload["unsigned_accepted"])


class ChainTests(GapTestCase):
    def _graph(self, home: Path, graph: GraphStore) -> None:
        for fid, title in [
            ("f1", "Debug information disclosure"),
            ("f2", "Cross-tenant invoice object ID"),
            ("f3", "Customer data exposure"),
        ]:
            node = f"finding:{fid}"
            graph.upsert_node(
                node,
                schema.FINDING,
                title,
                props={
                    "severity": "high",
                    "status": "confirmed",
                    "confidence": "high",
                    "target": self.base_url("/" + fid),
                },
            )
            graph.upsert_node(f"evidence:ev_{fid}", schema.EVIDENCE, f"ev_{fid}")
            graph.upsert_edge(node, f"evidence:ev_{fid}", schema.SUPPORTED_BY)

    def test_execute_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            self._graph(home, graph)
            ctx, registry, _ = self.context(home, graph=graph)
            result = registry.execute("chain_execute", {"chain_index": 0, "max_steps": 4}, ctx)
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["validated"])
            self.assertTrue(payload["evidence_ids"])
            self.assertEqual(payload["stopped"], "complete")

    def test_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            self._graph(home, graph)
            ctx, registry, _ = self.context(home, graph=graph)
            result = registry.execute("chain_execute", {"chain_index": 0, "dry_run": True}, ctx)
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertFalse(payload["validated"])
            self.assertEqual(payload["evidence_ids"], [])


class KnowledgeTests(unittest.TestCase):
    class Manager:
        def __init__(self):
            self.calls = 0

        def call(self, server, tool, arguments):
            self.calls += 1
            return {"content": [{"type": "text", "text": "evidence about " + arguments["question"]}]}

    def test_ingest_deduplicates_and_budgets(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            config = Config.from_dict(
                {
                    "allow_mcp": True,
                    "mcp_servers": {"graphicle": {"command": "x"}},
                    "mcp_allowed": {"graphicle": ["recall_project"]},
                },
                home=home,
            )
            manager = self.Manager()
            ingestor = KnowledgeIngestor(manager, config, max_calls=2)
            first = ingestor.ingest(graph, "How does object authorization work?", "sess1")
            self.assertTrue(first)
            self.assertIsNone(ingestor.ingest(graph, "How does object authorization work?", "sess1"))
            self.assertTrue(ingestor.ingest(graph, "What does the invoice endpoint expose?", "sess1"))
            self.assertIsNone(ingestor.ingest(graph, "A third question about the target", "sess1"))
            self.assertEqual(manager.calls, 2)
            self.assertEqual(len(graph.list_nodes(schema.KNOWLEDGE)), 2)
            self.assertEqual(len(graph.list_edges(edge_type=schema.INFORMS)), 2)


class ProtocolTests(GapTestCase):
    def test_source_map_and_bucket(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry, _ = self.context(Path(tmp))
            source = registry.execute("js_sourcemap", {"url": self.base_url("/app.js")}, ctx)
            self.assertFalse(source.is_error, source.content)
            payload = json.loads(source.content)
            self.assertTrue(payload["is_source_map"])
            self.assertIn("/api/v1/users", payload["paths"])
            self.assertTrue(payload["secrets"])
            bucket = registry.execute(
                "cloud_bucket_probe",
                {"bucket": "bucket", "base_url": self.base_url()},
                ctx,
            )
            self.assertFalse(bucket.is_error, bucket.content)
            self.assertTrue(json.loads(bucket.content)["public_listing"])

    def test_apk_and_passive_dns_and_http2(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            apk = home / "app.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr(
                    "AndroidManifest.xml",
                    'package="com.example.app" android.permission.INTERNET'.encode("utf-16-le"),
                )
                archive.writestr(
                    "classes.dex",
                    'https://api.example.com/v1 fetch("/api/v1/users") AKIA1234567890ABCDEF'.encode(),
                )
                archive.writestr("lib/arm64-v8a/libapp.so", "x")
            ctx, registry, _ = self.context(home)
            apk_result = registry.execute("apk_analyze", {"path": str(apk)}, ctx)
            self.assertFalse(apk_result.is_error, apk_result.content)
            apk_payload = json.loads(apk_result.content)
            self.assertEqual(apk_payload["package"], "com.example.app")
            self.assertIn("/api/v1/users", apk_payload["paths"])
            self.assertTrue(apk_payload["secrets"])
            dns = registry.execute(
                "passive_dns",
                {"domain": "localhost", "use_ct": False, "resolve_public": False},
                ctx,
            )
            self.assertFalse(dns.is_error, dns.content)
            self.assertIn("127.0.0.1", json.loads(dns.content)["addresses"])
            h2 = registry.execute("http2_probe", {"url": self.base_url("/")}, ctx)
            self.assertFalse(h2.is_error, h2.content)
            self.assertFalse(json.loads(h2.content)["h2"])


class LoopKnowledgeTests(GapTestCase):
    class FakeKnowledge:
        def __init__(self):
            self.questions = []

        def ingest(self, graph, question, session_id, source="auto"):
            self.questions.append((question, source))
            return {"node": "knowledge:test"}

    def test_loop_ingests_task_and_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            ctx, registry, _ = self.context(home, graph=graph)
            fake = self.FakeKnowledge()
            provider = MockProvider(
                [
                    {
                        "content": "recording",
                        "tool_calls": [
                            {
                                "name": "record_finding",
                                "arguments": {
                                    "title": "Object authorization gap",
                                    "severity": "medium",
                                    "target": self.base_url("/f1"),
                                    "description": "demo",
                                },
                            }
                        ],
                    },
                    {"content": "done", "tool_calls": [{"name": "finish", "arguments": {"summary": "ok"}}]},
                ]
            )
            loop = AgentLoop(
                session=ctx.session,
                provider=provider,
                registry=registry,
                scope=ctx.scope,
                config=ctx.config,
                role="exploit",
                policy=ctx.policy,
                system_prompt="test",
                graph=graph,
                knowledge=fake,
            )
            self.assertEqual(loop.run("find authorization gaps", max_turns=4), "ok")
            sources = [source for _, source in fake.questions]
            self.assertIn("task", sources)
            self.assertTrue(any(source.startswith("finding:") for source in sources))


class RoleAndCoverageTests(unittest.TestCase):
    def test_roles_expose_new_tools(self):
        from redloop.roles import ROLE_TOOL_SETS

        # Recon is mapping-only. It must not be able to run test/exploit probes.
        recon_tools = ROLE_TOOL_SETS["recon"]
        for name in (
            "js_sourcemap",
            "apk_analyze",
            "passive_dns",
            "subdomain_enum",
            "crawl",
            "js_analyze",
            "browser_open",
            "browser_action",
            "proxy_control",
            "tls_info",
            "http2_probe",
            "cloud_bucket_probe",
        ):
            self.assertIn(name, recon_tools, f"recon missing {name}")
        for name in ("fsm_probe", "csrf_probe", "chain_execute", "id_enumerate", "auth_matrix", "input_probe"):
            self.assertNotIn(name, recon_tools, f"recon must not expose test tool {name}")

        for role in ("analyst", "exploit", "validator"):
            tools = ROLE_TOOL_SETS[role]
            for name in ("fsm_probe", "csrf_probe", "chain_execute", "js_sourcemap", "apk_analyze", "passive_dns"):
                self.assertIn(name, tools, f"{role} missing {name}")

    def test_service_and_host_obligations(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            graph.upsert_node("host:app.example.com", schema.HOST, "app.example.com")
            graph.upsert_node(
                "service:app.example.com:443",
                schema.SERVICE,
                "app.example.com:443/tcp",
                props={"host": "app.example.com", "port": 443},
            )
            graph.upsert_node("host:cdn.example.com", schema.HOST, "cdn.example.com")
            config = Config.from_dict({"workspace": tmp}, home=home)
            obligations = generate_obligations(graph, config)
            props = {item["property"] for item in obligations}
            self.assertIn("transport.http2", props)
            self.assertIn("recon.passive_dns", props)
            self.assertIn("cloud.bucket", props)


class ControllerRecordingTests(unittest.TestCase):
    def test_new_probe_results_update_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            from redloop.coverage.obligations import ObligationStore

            coverage = ObligationStore(home)
            config = Config.from_dict({"workspace": tmp}, home=home)
            ledger = AttemptLedger(home)
            controller = AutonomousController(graph, coverage, config, ledger)
            cases = [
                ("fsm_probe", "state.transition", {"differential": True}),
                ("csrf_probe", "auth.csrf", {"candidate": True}),
                ("session_fixation_probe", "auth.session", {"fixation_suspected": True}),
                ("oauth_redirect_probe", "oauth.redirect", {"redirect_acceptance": True}),
                ("mfa_probe", "auth.mfa", {"weak_codes_accepted": [{"code": "000000"}]}),
                ("sso_probe", "auth.sso", {"unsigned_accepted": True}),
                ("cloud_bucket_probe", "cloud.bucket", {"public_listing": [{"url": "x"}]}),
            ]
            for tool, prop, payload in cases:
                obligation, _ = coverage.upsert("endpoint:test", prop, {"case": tool}, 5)
                action = PlannedAction(
                    capability=prop,
                    tool=tool,
                    args={},
                    obligation_ids=[obligation["id"]],
                    property=prop,
                    subject="endpoint:test",
                    rationale="test",
                    cost=1,
                    risk=0,
                    host="test",
                )
                controller.record(action, ToolResult(json.dumps(payload)))
                self.assertEqual(coverage.get(obligation["id"])["status"], "inconclusive", tool)


class PlannerCapabilityTests(unittest.TestCase):
    def test_new_capabilities(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            scope = Scope({"engagement": "cap", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            ingest_openapi(graph, scope, SPEC)
            config = Config.from_dict(
                {
                    "allow_active": True,
                    "redteam": True,
                    "identities": {"alice": {"login": {"url": "https://app.example.com/login", "method": "POST"}}},
                },
                home=home,
            )
            obligations = generate_obligations(graph, config)
            by_property = {}
            for index, obligation in enumerate(obligations):
                obligation["id"] = f"o{index}"
                by_property.setdefault(obligation["property"], obligation)
            from redloop.plan.capabilities import build_action

            graph.upsert_node("host:app.example.com", schema.HOST, "app.example.com")
            graph.upsert_node(
                "service:app.example.com:443",
                schema.SERVICE,
                "app.example.com:443/tcp",
                props={"host": "app.example.com", "port": 443},
            )
            graph.upsert_node("host:cdn.example.com", schema.HOST, "cdn.example.com")
            obligations = generate_obligations(graph, config)
            by_property = {}
            for index, obligation in enumerate(obligations):
                obligation["id"] = f"o{index}"
                by_property.setdefault(obligation["property"], obligation)
            from redloop.plan.capabilities import build_action

            expectations = {
                "state.transition": "fsm_probe",
                "auth.csrf": "csrf_probe",
                "auth.session": "session_fixation_probe",
                "auth.mfa": "mfa_probe",
                "oauth.redirect": "oauth_redirect_probe",
                "auth.sso": "sso_probe",
                "recon.sourcemap": "js_sourcemap",
                "transport.http2": "http2_probe",
                "cloud.bucket": "cloud_bucket_probe",
                "recon.passive_dns": "passive_dns",
            }
            for prop, tool in expectations.items():
                self.assertIn(prop, by_property)
                action = build_action(by_property[prop], graph, config)
                self.assertIsNotNone(action, prop)
                self.assertEqual(action.tool, tool)


if __name__ == "__main__":
    unittest.main()
