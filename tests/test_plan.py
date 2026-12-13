import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.config import Config
from redloop.coverage.obligations import ObligationStore
from redloop.plan.capabilities import build_action
from redloop.plan.controller import AutonomousController
from redloop.plan.planner import Planner
from redloop.plan.voi import AttemptLedger, rank
from redloop.exec.scheduler import HealthMonitor, Scheduler
from redloop.tools.base import ToolContext, ToolResult, ToolSpec
from redloop.tools.registry import ToolRegistry
from redloop.world import schema
from redloop.world.graph import GraphStore


def make_config(home: Path) -> Config:
    return Config.from_dict(
        {
            "workspace": str(home),
            "identities": {
                "admin": {"headers": {"X-Role": "admin"}, "tenant": "tenant_a", "role": "admin"},
                "billing": {"headers": {"X-Role": "billing"}, "tenant": "tenant_b", "role": "billing"},
                "support": {"headers": {"X-Role": "support"}, "tenant": "tenant_c", "role": "support"},
                "user": {"headers": {"X-Role": "user"}, "tenant": "tenant_b", "role": "user"},
            },
        },
        home=home,
    )


def make_graph(path: Path) -> GraphStore:
    graph = GraphStore(path)
    graph.upsert_node(
        "endpoint:GET:example.com:/admin",
        schema.ENDPOINT,
        "GET /admin",
        props={"host": "example.com", "port": 443, "method": "GET", "path": "/admin", "url": "https://example.com/admin"},
    )
    return graph


def obligation(prop="authz.object", oid="o1"):
    return {
        "id": oid,
        "property": prop,
        "subject": "endpoint:GET:example.com:/admin",
        "context": {"principal": "admin", "peer": "user", "tenant": "tenant_a", "peer_tenant": "tenant_b"},
        "priority": 9,
        "status": "open",
    }


class PlannerTests(unittest.TestCase):
    def test_capability_auth_compare(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = make_config(home)
            action = build_action(obligation(), graph, config)
            self.assertIsNotNone(action)
            self.assertEqual(action.tool, "auth_compare")
            self.assertEqual(action.args["identity_a"], "admin")
            self.assertEqual(action.args["identity_b"], "user")

    def test_merge_same_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = make_config(home)
            plan = Planner().plan([obligation("authz.object", "o1"), obligation("authz.field", "o2")], graph, config, None)
            self.assertEqual(len(plan.actions), 1)
            self.assertEqual(len(plan.actions[0].obligation_ids), 2)

    def test_consolidate_three_role_pairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = make_config(home)
            obligations = []
            for idx, (left, right) in enumerate([("admin", "billing"), ("admin", "support"), ("billing", "support")]):
                obligations.append(
                    {
                        "id": f"o{idx}",
                        "property": "authz.object",
                        "subject": "endpoint:GET:example.com:/admin",
                        "context": {"principal": left, "peer": right},
                        "priority": 9,
                        "status": "open",
                    }
                )
            plan = Planner().plan(obligations, graph, config, None)
            self.assertEqual(len(plan.actions), 1)
            self.assertEqual(plan.actions[0].tool, "auth_matrix")
            self.assertEqual(len(plan.actions[0].obligation_ids), 3)

    def test_rank_prefers_cross_tenant(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = make_config(home)
            items = rank(
                [
                    {**obligation("http.method", "a"), "priority": 3},
                    {**obligation("tenant.isolation", "b"), "priority": 9},
                ],
                graph,
                config,
                None,
            )
            self.assertEqual(items[0]["obligation"]["id"], "b")

    def test_controller_records_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = make_config(home)
            coverage = ObligationStore(home)
            item, _ = coverage.upsert(
                "endpoint:GET:example.com:/admin",
                "authz.object",
                {"principal": "admin", "peer": "user", "tenant": "tenant_a", "peer_tenant": "tenant_b"},
                9,
            )
            action = build_action(item, graph, config)
            ledger = AttemptLedger(home)
            controller = AutonomousController(graph, coverage, config, ledger)
            result = ToolResult(json.dumps({"status_diff": True, "status_a": 200, "status_b": 403}))
            controller.record(action, result)
            self.assertEqual(coverage.get(item["id"])["status"], "inconclusive")
            self.assertEqual(ledger.stats()["total"], 1)


class SchedulerTests(unittest.TestCase):
    def test_parallel_success_and_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            registry = ToolRegistry(
                [ToolSpec("dummy", "dummy", {"type": "object", "properties": {}}, lambda ctx, args: ToolResult("ok"), action="local")]
            )
            ctx = ToolContext(
                session=SimpleNamespace(id="s", engagement_dir=home, artifact=lambda *a, **k: home / "a.txt"),
                scope=None,
                config=config,
                registry=registry,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=home,
            )
            monitor = HealthMonitor(failure_threshold=2)
            scheduler = Scheduler(monitor, max_workers=4)
            actions = [SimpleNamespace(tool="dummy", args={}, host="example.com") for _ in range(3)]
            results = scheduler.run(actions, ctx)
            self.assertEqual(len(results), 3)
            self.assertTrue(all(not item["result"].is_error for item in results))
            self.assertEqual(monitor.stats()["example.com"]["successes"], 3)

    def test_circuit_breaker(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = make_config(home)
            def fail(ctx, args):
                raise RuntimeError("boom")
            registry = ToolRegistry([ToolSpec("dummy", "dummy", {"type": "object", "properties": {}}, fail, action="local")])
            ctx = ToolContext(
                session=SimpleNamespace(id="s", engagement_dir=home, artifact=lambda *a, **k: home / "a.txt"),
                scope=None,
                config=config,
                registry=registry,
                policy=None,
                provider=None,
                role="lead",
                depth=0,
                engagement_dir=home,
            )
            monitor = HealthMonitor(failure_threshold=2)
            scheduler = Scheduler(monitor)
            action = SimpleNamespace(tool="dummy", args={}, host="example.com")
            scheduler.run([action], ctx)
            scheduler.run([action], ctx)
            skipped = scheduler.run([action], ctx)
            self.assertIn("circuit open", skipped[0]["result"].content)


if __name__ == "__main__":
    unittest.main()
