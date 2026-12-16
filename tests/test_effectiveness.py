import json
import re
import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.coverage.obligations import generate_obligations
from redloop.findings import FindingStore, record_objective_finding
from redloop.policy import AutoApprover, Policy
from redloop.reason.signals import SignalStore, observe_tool
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext
from redloop.tools.misc import build_misc_tools
from redloop.tools.registry import ToolRegistry
from redloop.tools.sandbox import build_sandbox_tools
from redloop.world import schema
from redloop.world.graph import GraphStore


class EffectivenessTests(unittest.TestCase):
    def context(self, home: Path, *, redteam=True, identities=None, graph=None):
        scope = Scope(
            {
                "engagement": "effectiveness",
                "targets": [{"kind": "domain", "value": "app.example.com"}],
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
        registry = ToolRegistry([*build_misc_tools(), *build_sandbox_tools()])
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
        return ctx, registry

    def test_static_assets_do_not_generate_authz_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = GraphStore(Path(tmp) / "graph.db")
            for path, method in (("/static/app.css", "GET"), ("/orders", "GET")):
                graph.upsert_node(
                    f"endpoint:{method}:127.0.0.1:{path}",
                    schema.ENDPOINT,
                    f"{method} {path}",
                    props={"host": "127.0.0.1", "port": 443, "method": method, "path": path},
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
                "mcp_call",
                {"url": "https://app.example.com/orders/42"},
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
                "mcp_call",
                {"url": "https://app.example.com/order/42"},
                json.dumps({"body_preview": "order 42 FLAG{effectiveness_test}"}),
                False,
                "ev_test",
            )
            self.assertIn("objective_candidate", store.stats()["by_kind"])

    def test_instabox_unconfigured_is_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp))
            result = registry.execute("instabox_shell", {"command": "id"}, ctx)
            self.assertTrue(result.is_error)
            self.assertIn("not configured", result.content.lower())

    def test_finish_is_not_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self.context(Path(tmp), redteam=True)
            evidence_dir = ctx.engagement_dir / "evidence"
            evidence_dir.mkdir(parents=True, exist_ok=True)
            (evidence_dir / "ev_test.json").write_text("{}", encoding="utf-8")
            done = registry.execute("finish", {"summary": "done"}, ctx)
            self.assertFalse(done.is_error)
            self.assertTrue(done.meta.get("finished"))

    def test_prompt_uses_tool_enforcer_and_mcp_not_builtins(self):
        from redloop.prompts import build_system_prompt

        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope({"engagement": "prompt", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            config = Config.from_dict({}, home=Path(tmp))
            prompt = build_system_prompt(
                "exploit", scope, config, ["mcp_call", "mcp_list_tools", "sandboxed_shell"]
            )
            self.assertIn("TOOL SOURCING (mandatory)", prompt)
            self.assertIn("cybersecurity-tool-enforcer", prompt)
            self.assertIn("recommend_tool", prompt)
            self.assertIn("install_tool", prompt)
            self.assertIn("sandboxed_shell", prompt)
            self.assertIn("Docker", prompt)
            self.assertIn("playwright", prompt)
            self.assertIn("chrome-devtools", prompt)
            self.assertIn("mitmproxy", prompt)
            self.assertIn("NARRATE BEFORE ACTING (mandatory)", prompt)
            self.assertIn("one or two short", prompt)
            self.assertIn("AUTO-AUTHORIZED", prompt)
            self.assertIn("Do NOT ask for scope files", prompt)
            removed = (
                "http_request", "proxy_control", "browser_open", "browser_action",
                "scope_status", "session_info", "list_tools", "host_triage",
                "dns_lookup", "port_check", "tls_info", "subdomain_enum",
                "passive_dns", "crawl", "js_analyze", "js_sourcemap",
                "openapi_ingest", "graphql_introspect", "websocket_probe",
                "http2_probe", "cloud_bucket_probe", "apk_analyze",
                "auth_compare", "auth_matrix", "input_probe", "ssti_probe",
                "orm_probe", "mass_assignment_probe", "id_enumerate",
                "state_probe", "ssrf_probe", "xxe_probe", "upload_probe",
                "deserialization_probe", "csrf_probe", "session_fixation_probe",
                "oauth_redirect_probe", "mfa_probe", "sso_probe",
                "fsm_infer", "fsm_probe", "tool_status", "tool_plan",
                "tool_ensure", "tools_recommend", "tools_check", "skills_plan",
                "knowledge_recall",
            )
            for name in removed:
                self.assertIsNone(
                    re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", prompt),
                    f"prompt references removed built-in tool {name}",
                )

    def test_shell_target_network_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope({"engagement": "shell", "targets": [{"kind": "domain", "value": "app.example.com"}]})
            config = Config.from_dict(
                {"shell_mode": "allow", "allow_shell_network": False},
                home=Path(tmp),
            )
            policy = Policy(config, scope, AutoApprover(True))
            from redloop.tools.shell import build_shell_tool

            shell_spec = build_shell_tool()
            decision = policy.evaluate(shell_spec, {"command": "curl https://app.example.com/"})
            self.assertEqual(decision.effect, "allow")


if __name__ == "__main__":
    unittest.main()
