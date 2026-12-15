import json
import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.coverage.obligations import generate_obligations
from redloop.findings import FindingStore, build_finding_tools
from redloop.intake.openapi import ingest_openapi
from redloop.integrations.knowledge import KnowledgeIngestor
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.plan.capabilities import PlannedAction, build_action
from redloop.plan.controller import AutonomousController
from redloop.plan.voi import AttemptLedger
from redloop.policy import AutoApprover, Policy
from redloop.reason.fsm import infer_fsm, plan_out_of_order
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.misc import build_misc_tools
from redloop.tools.reasoning import build_chain_tools
from redloop.tools.registry import ToolRegistry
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


class GapTestCase(unittest.TestCase):
    def context(self, home: Path, *, redteam: bool = True, identities: dict | None = None, graph=None, allow_active: bool = True):
        scope = Scope(
            {
                "engagement": "gaps",
                "targets": [{"kind": "domain", "value": "app.example.com"}],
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
                *build_misc_tools(),
                *build_finding_tools(FindingStore(session.engagement_dir)),
                *build_chain_tools(),
                ToolSpec(
                    "probe",
                    "test probe",
                    {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "status": {"type": "integer"},
                        },
                    },
                    lambda ctx, args: ToolResult(
                        json.dumps(
                            {
                                "status": int(args.get("status") or 200),
                                "url": str(args.get("url") or ""),
                                "evidence_id": "ev_probe",
                            }
                        )
                    ),
                    action="local",
                ),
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
            graph=graph,
        )
        return ctx, registry, scope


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
                    "target": f"https://app.example.com/{fid}",
                },
            )
            graph.upsert_node(f"evidence:ev_{fid}", schema.EVIDENCE, f"ev_{fid}")
            graph.upsert_edge(node, f"evidence:ev_{fid}", schema.SUPPORTED_BY)

    def test_execute_chain_with_explicit_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            self._graph(home, graph)
            ctx, registry, _ = self.context(home, graph=graph)
            actions = [
                {"tool": "probe", "args": {"url": "https://app.example.com/", "status": 200}}
                for _ in range(4)
            ]
            result = registry.execute(
                "chain_execute",
                {"chain_index": 0, "max_steps": 4, "step_actions": actions},
                ctx,
            )
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertTrue(payload["validated"])
            self.assertTrue(payload["evidence_ids"])
            self.assertEqual(payload["stopped"], "complete")

    def test_chain_without_explicit_actions_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            self._graph(home, graph)
            ctx, registry, _ = self.context(home, graph=graph)
            result = registry.execute("chain_execute", {"chain_index": 0, "max_steps": 4}, ctx)
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertFalse(payload["validated"])
            self.assertTrue(payload["steps"])
            self.assertTrue(all(step["status"] == "skipped" for step in payload["steps"]))

    def test_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            self._graph(home, graph)
            ctx, registry, _ = self.context(home, graph=graph)
            actions = [{"tool": "probe", "args": {"url": "https://app.example.com/", "status": 200}}]
            result = registry.execute(
                "chain_execute",
                {"chain_index": 0, "dry_run": True, "step_actions": actions},
                ctx,
            )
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
                                    "target": "https://app.example.com/f1",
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
    def test_roles_expose_only_harness_mcp_and_sandbox_tools(self):
        from redloop.roles import ROLE_TOOL_SETS

        removed = (
            "http_request", "proxy_control", "browser_open", "browser_action",
            "scope_status", "session_info", "list_tools",
            "host_triage", "dns_lookup", "port_check", "tls_info",
            "subdomain_enum", "passive_dns", "crawl", "js_analyze",
            "js_sourcemap", "openapi_ingest", "graphql_introspect",
            "websocket_probe", "http2_probe", "cloud_bucket_probe",
            "apk_analyze",
            "auth_compare", "auth_matrix", "input_probe", "ssti_probe",
            "orm_probe", "mass_assignment_probe", "id_enumerate",
            "state_probe", "ssrf_probe", "xxe_probe", "upload_probe",
            "deserialization_probe", "csrf_probe", "session_fixation_probe",
            "oauth_redirect_probe", "mfa_probe", "sso_probe",
            "fsm_infer", "fsm_probe", "tool_status", "tool_plan",
            "tool_ensure", "tools_recommend", "tools_check", "skills_plan",
            "knowledge_recall", "knowledge_chain", "knowledge_neighbors",
        )
        for role, tools in ROLE_TOOL_SETS.items():
            if tools is None:
                continue
            for name in removed:
                self.assertNotIn(name, tools, f"{role} still exposes removed tool {name}")
        for role in ("recon", "analyst", "exploit", "validator"):
            tools = ROLE_TOOL_SETS[role]
            for name in (
                "mcp_list_tools",
                "mcp_call",
                "sandbox_backends",
                "sandboxed_shell",
                "shell",
                "capture_evidence",
                "record_finding",
                "skill",
            ):
                self.assertIn(name, tools, f"{role} missing {name}")
        self.assertIn("write_report", ROLE_TOOL_SETS["reporter"])
        self.assertIsNone(ROLE_TOOL_SETS["lead"])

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
    def test_result_recording_updates_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = GraphStore(home / "graph.db")
            from redloop.coverage.obligations import ObligationStore

            coverage = ObligationStore(home)
            config = Config.from_dict({"workspace": tmp}, home=home)
            ledger = AttemptLedger(home)
            controller = AutonomousController(graph, coverage, config, ledger)
            obligation, _ = coverage.upsert("endpoint:test", "data.exposure", {"case": "mcp"}, 5)
            action = PlannedAction(
                capability="data.exposure",
                tool="mcp_call",
                args={"server": "mitmproxy", "tool": "mitm_studio"},
                obligation_ids=[obligation["id"]],
                property="data.exposure",
                subject="endpoint:test",
                rationale="test",
                cost=1,
                risk=0,
                host="test",
            )
            controller.record(action, ToolResult(json.dumps({"hits": [{"url": "x"}]})))
            self.assertEqual(coverage.get(obligation["id"])["status"], "inconclusive")


class PlannerCapabilityTests(unittest.TestCase):
    def test_no_builtin_probe_capabilities(self):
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
            graph.upsert_node("host:app.example.com", schema.HOST, "app.example.com")
            graph.upsert_node(
                "service:app.example.com:443",
                schema.SERVICE,
                "app.example.com:443/tcp",
                props={"host": "app.example.com", "port": 443},
            )
            graph.upsert_node("host:cdn.example.com", schema.HOST, "cdn.example.com")
            obligations = generate_obligations(graph, config)
            self.assertTrue(obligations)
            for obligation in obligations:
                self.assertIsNone(build_action(obligation, graph, config), obligation.get("property"))


if __name__ == "__main__":
    unittest.main()
