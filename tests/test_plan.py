import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from redloop.config import Config
from redloop.coverage.obligations import ObligationStore
from redloop.plan.capabilities import PlannedAction, build_action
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
                "data.exposure",
                {"case": "mcp"},
                5,
            )
            self.assertIsNone(build_action(item, graph, config))
            action = PlannedAction(
                capability="data.exposure",
                tool="mcp_call",
                args={"server": "mitmproxy", "tool": "mitm_studio"},
                obligation_ids=[item["id"]],
                property="data.exposure",
                subject=item["subject"],
                rationale="test",
                cost=1.0,
                risk=0.0,
                host="example.com",
            )
            ledger = AttemptLedger(home)
            controller = AutonomousController(graph, coverage, config, ledger)
            result = ToolResult(json.dumps({"hits": [{"url": "x"}]}))
            controller.record(action, result)
            self.assertEqual(coverage.get(item["id"])["status"], "inconclusive")
            self.assertEqual(ledger.stats()["total"], 1)

    def test_planner_defers_when_no_builtin_capabilities(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            graph = make_graph(home / "graph.db")
            config = make_config(home)
            plan = Planner().plan([obligation()], graph, config, None)
            self.assertEqual(plan.actions, [])
            self.assertEqual(len(plan.deferred), 1)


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
