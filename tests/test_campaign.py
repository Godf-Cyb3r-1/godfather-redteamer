import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.campaign import CampaignOrchestrator, CampaignStore, build_campaign_tools
from redloop.config import Config
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.misc import build_misc_tools
from redloop.tools.registry import ToolRegistry
from redloop.tools.subagent import build_subagent_tool
from redloop.world.graph import GraphStore


class FakeGraph:
    def list_nodes(self, kind, limit=10000):
        return []

    def get_node(self, node_id):
        return None


class FakeCoverage:
    def __init__(self, gaps=None):
        self._gaps = list(gaps or [])

    def gaps(self, limit=10):
        return self._gaps[:limit]

    def stats(self):
        return {"total": len(self._gaps), "by_status": {}, "coverage_ratio": 0.0}


class FakeFindings:
    def __init__(self, rows=None):
        self.rows = list(rows or [])

    def list(self, limit=100):
        return self.rows[:limit]


def scope_for(host="example.com"):
    return Scope(
        {
            "engagement": "campaign-test",
            "targets": [{"kind": "domain", "value": host, "include_subdomains": True}],
            "allowed_actions": ["recon", "http_get", "validate", "exploit"],
            "rate_limit": {"per_host_rps": 20, "max_requests": 100},
        }
    )


def config_for(home):
    return Config.from_dict({"allow_active": True, "redteam": True}, home=home)


class CampaignTests(unittest.TestCase):
    def test_bootstrap_and_recon_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            campaign = CampaignOrchestrator(
                home, FakeGraph(), FakeCoverage(), FakeFindings(), scope_for(), config_for(home)
            )
            self.assertEqual(campaign.phase(), "recon")
            self.assertEqual(len(campaign.next_tasks(10)), 3)
            allowed, reason = campaign.gate_tool("id_enumerate", {"url": "https://example.com/x"})
            self.assertFalse(allowed)
            self.assertIn("phase recon", reason)
            allowed, _ = campaign.gate_tool(
                "proxy_control",
                {"action": "send", "payload": {"method": "GET", "url": "https://example.com/"}},
            )
            self.assertTrue(allowed)
            allowed, reason = campaign.gate_tool(
                "proxy_control",
                {"action": "send", "payload": {"method": "POST", "url": "https://example.com/"}},
            )
            self.assertFalse(allowed)
            self.assertIn("surface gate", reason)
            allowed, _ = campaign.gate_tool(
                "http_request", {"method": "GET", "url": "https://example.com/"}
            )
            self.assertTrue(allowed)
            allowed, _ = campaign.gate_tool(
                "http_request", {"method": "POST", "url": "https://example.com/login"}
            )
            self.assertFalse(allowed)
            allowed, _ = campaign.gate_tool(
                "http_request",
                {"method": "POST", "url": "https://example.com/login", "body_format": "form"},
            )
            self.assertTrue(allowed)

    def test_surface_allows_auth_mapping_with_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = Config.from_dict(
                {
                    "allow_active": True,
                    "identities": {
                        "admin": {"tenant": "a", "role": "admin"},
                        "user": {"tenant": "b", "role": "user"},
                    },
                },
                home=home,
            )
            campaign = CampaignOrchestrator(
                home, FakeGraph(), FakeCoverage(), FakeFindings(), scope_for(), config
            )
            for task in campaign.store.list(phase="recon"):
                campaign.store.update(task["id"], status="done")
            campaign.refresh()
            self.assertEqual(campaign.phase(), "surface")
            allowed, _ = campaign.gate_tool("auth_matrix", {"url": "https://example.com/app"})
            self.assertTrue(allowed)
            allowed, _ = campaign.gate_tool("id_enumerate", {"url": "https://example.com/app"})
            self.assertFalse(allowed)

    def test_surface_gate_opens_test_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            gaps = [
                {
                    "id": "obl_1",
                    "property": "input.injection",
                    "subject": "endpoint:GET:example.com:/search",
                    "priority": 7,
                },
                {
                    "id": "obl_2",
                    "property": "authz.field",
                    "subject": "endpoint:GET:example.com:/profile",
                    "priority": 6,
                },
                {
                    "id": "obl_3",
                    "property": "authz.object",
                    "subject": "endpoint:GET:example.com:/profile/1",
                    "priority": 8,
                },
            ]
            campaign = CampaignOrchestrator(
                home, FakeGraph(), FakeCoverage(gaps), FakeFindings(), scope_for(), config_for(home)
            )
            for task in campaign.store.list(phase="recon"):
                campaign.store.update(task["id"], status="done")
            campaign.refresh()
            self.assertEqual(campaign.phase(), "surface")
            for task in campaign.store.list(phase="surface"):
                campaign.store.update(task["id"], status="done")
            campaign.refresh()
            self.assertEqual(campaign.phase(), "test")
            tests = campaign.store.list(phase="test")
            props = {task["objective"] for task in tests}
            self.assertTrue(any("input.injection" in item for item in props))
            # authz.field is not testable without identities and must be skipped.
            self.assertFalse(any("authz.field" in item for item in props))
            # authz.object is still testable as unauthenticated object access.
            self.assertTrue(any("authz.object" in item for item in props))
            allowed, _ = campaign.gate_tool("id_enumerate", {"url": "https://example.com/profile/1"})
            self.assertTrue(allowed)

    def test_delegate_tracks_task_and_creates_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            campaign = CampaignOrchestrator(
                home, FakeGraph(), FakeCoverage(), FakeFindings(), scope_for(), config_for(home)
            )
            # Only one recon task remains; delegate it.
            tasks = campaign.store.list(phase="recon")
            target = tasks[0]
            for task in tasks[1:]:
                campaign.store.update(task["id"], status="done")

            fake_result = {
                "session_id": "child-1",
                "summary": "WHAT: recon\nHOW: tools\nWHY: task\nEVIDENCE: ev_1\nGAPS: none",
                "qa_gaps": [],
                "findings": [
                    {
                        "id": "find_1",
                        "title": "Test finding",
                        "severity": "high",
                        "status": "confirmed",
                        "target": "https://example.com/x",
                    }
                ],
            }

            def fake_spawn(ctx, args):
                return ToolResult(json.dumps(fake_result))

            registry = ToolRegistry(
                [
                    ToolSpec(
                        "spawn_subagent",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_spawn,
                        action="subagent",
                    )
                ]
            )
            ctx = ToolContext(
                session=SimpleNamespace(id="lead"),
                scope=campaign.scope,
                config=campaign.config,
                registry=registry,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=home,
            )
            result = campaign.delegate(ctx, target["id"])
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["status"], "done")
            self.assertEqual(campaign.store.get(target["id"])["status"], "done")
            validations = campaign.store.list(phase="validate")
            self.assertEqual(len(validations), 1)
            self.assertEqual(validations[0]["parent"], "find_1")

    def test_delegate_many_updates_tasks_and_defers_resource_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            campaign = CampaignOrchestrator(
                home, FakeGraph(), FakeCoverage(), FakeFindings(), scope_for(), config_for(home)
            )
            tasks = campaign.store.list(phase="recon")[:3]
            self.assertEqual(len(tasks), 3)

            def fake_spawn_workers(ctx, args):
                return ToolResult(
                    json.dumps(
                        {
                            "workers": [
                                {
                                    "index": 0,
                                    "role": "recon",
                                    "session_id": "child-0",
                                    "status": "complete",
                                    "summary": "WHAT: a HOW: b WHY: c EVIDENCE: ev_0 GAPS: none",
                                    "qa_gaps": [],
                                    "findings": [],
                                },
                                {
                                    "index": 1,
                                    "role": "recon",
                                    "session_id": "child-1",
                                    "status": "complete",
                                    "summary": "WHAT: a HOW: b WHY: c EVIDENCE: ev_1 GAPS: none",
                                    "qa_gaps": [],
                                    "findings": [],
                                },
                            ],
                            "deferred": [
                                {"index": 2, "role": "recon", "reason": "memory pressure"}
                            ],
                            "capacity": {"workers": 2, "reason": "memory pressure"},
                            "waves": 1,
                        }
                    ),
                    meta={"workers": 2, "deferred": 1},
                )

            registry = ToolRegistry(
                [
                    ToolSpec(
                        "spawn_workers",
                        "fake",
                        {"type": "object", "properties": {}},
                        fake_spawn_workers,
                        action="subagent",
                    )
                ]
            )
            ctx = ToolContext(
                session=SimpleNamespace(id="lead"),
                scope=campaign.scope,
                config=campaign.config,
                registry=registry,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=home,
            )
            result = campaign.delegate_many(ctx, [task["id"] for task in tasks])
            self.assertFalse(result.is_error, result.content)
            payload = json.loads(result.content)
            self.assertEqual(payload["delegated"], 3)
            statuses = [row["status"] for row in payload["outcomes"]]
            self.assertEqual(statuses, ["done", "done", "deferred"])
            self.assertEqual(len(payload["deferred"]), 1)
            self.assertEqual(campaign.store.get(tasks[0]["id"])["status"], "done")
            self.assertEqual(campaign.store.get(tasks[1]["id"])["status"], "done")
            self.assertEqual(campaign.store.get(tasks[2]["id"])["status"], "pending")

    def test_report_and_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            gaps = [
                {
                    "id": "obl_1",
                    "property": "input.injection",
                    "subject": "endpoint:GET:example.com:/search",
                    "priority": 7,
                }
            ]
            campaign = CampaignOrchestrator(
                home, FakeGraph(), FakeCoverage(gaps), FakeFindings(), scope_for(), config_for(home)
            )
            for task in campaign.store.list(phase="recon") + campaign.store.list(phase="surface"):
                campaign.store.update(task["id"], status="done")
            campaign.refresh()
            for task in campaign.store.list(phase="test"):
                campaign.store.update(task["id"], status="done")
            campaign.refresh()
            reports = campaign.store.list(phase="report")
            self.assertEqual(len(reports), 1)
            self.assertFalse(campaign.complete())
            campaign.store.update(reports[0]["id"], status="done")
            self.assertTrue(campaign.complete())

    def test_lead_delegates_real_child_and_closes_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = scope_for()
            config = Config.from_dict(
                {"provider": "mock", "model": "mock", "max_turns": 4, "workspace": tmp},
                home=home,
            )
            session = Session.create(
                home=home,
                task="delegation",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            graph = GraphStore(home / "graph.db")
            campaign = CampaignOrchestrator(
                session.engagement_dir, graph, FakeCoverage(), FakeFindings(), scope, config
            )
            task_id = campaign.store.list(phase="recon")[0]["id"]
            registry = ToolRegistry(
                build_misc_tools()
                + [build_subagent_tool()]
                + build_campaign_tools(campaign)
            )
            child_summary = (
                "WHAT: passive DNS and crawl for example.com\n"
                "HOW: scope_status, then crawl\n"
                "WHY: first campaign recon task\n"
                "EVIDENCE: ev_1\n"
                "GAPS: none"
            )
            provider = MockProvider(
                [
                    {
                        "content": "delegating",
                        "tool_calls": [
                            {
                                "name": "campaign_delegate",
                                "arguments": {"task_id": task_id, "max_turns": 3},
                            }
                        ],
                    },
                    {
                        "content": "child checking scope",
                        "tool_calls": [{"name": "scope_status", "arguments": {}}],
                    },
                    {
                        "content": child_summary,
                        "tool_calls": [
                            {"name": "finish", "arguments": {"summary": child_summary}}
                        ],
                    },
                    {
                        "content": "finished",
                        "tool_calls": [
                            {"name": "finish", "arguments": {"summary": "finished", "force": True}}
                        ],
                    },
                ]
            )
            loop = AgentLoop(
                session=session,
                provider=provider,
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
                graph=graph,
                coverage=FakeCoverage(),
                campaign=campaign,
            )
            result = loop.run("delegation", max_turns=4)
            self.assertEqual(result, "finished")
            self.assertEqual(campaign.store.get(task_id)["status"], "done")
            children = [s for s in Session.list(home) if s.get("parent") == session.id]
            self.assertEqual(len(children), 1)

    def test_store_deduplicates_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = CampaignStore(Path(tmp))
            first, created_first = store.add("recon", "recon", "Crawl root", "https://example.com/")
            second, created_second = store.add("recon", "recon", "Crawl root", "https://example.com/")
            self.assertTrue(created_first)
            self.assertFalse(created_second)
            self.assertEqual(first["id"], second["id"])


if __name__ == "__main__":
    unittest.main()
