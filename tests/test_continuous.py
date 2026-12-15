import tempfile
import unittest
from pathlib import Path

from redloop.config import Config
from redloop.coverage.obligations import ObligationStore
from redloop.exec.continuous import ContinuousRunner
from redloop.scope import Scope
from redloop.world.graph import GraphStore


class FakeSession:
    def __init__(self):
        self.events = []

    def append(self, event_type, data):
        self.events.append((event_type, data))
        return {"type": event_type, "data": data}


class FakeLoop:
    def __init__(self, on_run=None):
        self.calls = []
        self.session = FakeSession()
        self.on_run = on_run

    def run(self, task, max_turns=None):
        self.calls.append({"task": task, "max_turns": max_turns})
        if self.on_run:
            self.on_run()
        return "ok"


class ContinuousRunnerTests(unittest.TestCase):
    def setup(self, home: Path, expires: str | None = None):
        target = {"engagement": "continuous", "targets": [{"kind": "domain", "value": "app.example.com"}]}
        if expires:
            target["expires"] = expires
        scope = Scope(target)
        config = Config.from_dict({"workspace": str(home), "continuous_sleep_seconds": 0}, home=home)
        graph = GraphStore(home / "graph.db")
        coverage = ObligationStore(home)
        return config, scope, graph, coverage

    def test_stops_immediately_when_coverage_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            obligation, _ = coverage.upsert("endpoint:test", "authz.object", {}, 5)
            coverage.update(obligation["id"], status="covered")
            loop = FakeLoop()
            runner = ContinuousRunner(loop, coverage, graph, scope, config, sleep_seconds=0)
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "coverage_complete")
            self.assertEqual(loop.calls, [])

    def test_one_cycle_closes_the_frontier(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            obligation, _ = coverage.upsert("endpoint:test", "authz.object", {}, 5)
            loop = FakeLoop(on_run=lambda: coverage.update(obligation["id"], status="covered"))
            runner = ContinuousRunner(loop, coverage, graph, scope, config, sleep_seconds=0)
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "coverage_complete")
            self.assertEqual(len(loop.calls), 1)
            self.assertEqual(report.cycles[0].gaps_before, 1)
            self.assertEqual(report.cycles[0].gaps_after, 0)
            self.assertIn("continuous/cycle", [event[0] for event in loop.session.events])

    def test_no_obligations_stops_after_discovery_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            loop = FakeLoop()
            runner = ContinuousRunner(loop, coverage, graph, scope, config, sleep_seconds=0)
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "no_obligations")
            self.assertEqual(len(loop.calls), 1)

    def test_no_progress_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            coverage.upsert("endpoint:test", "authz.object", {}, 5)
            loop = FakeLoop()
            runner = ContinuousRunner(
                loop,
                coverage,
                graph,
                scope,
                config,
                no_progress_limit=2,
                sleep_seconds=0,
            )
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "no_progress")
            self.assertEqual(len(loop.calls), 2)

    def test_blocked_only_stops_without_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            obligation, _ = coverage.upsert("endpoint:test", "authz.object", {}, 5)
            coverage.update(obligation["id"], status="blocked")
            loop = FakeLoop()
            runner = ContinuousRunner(loop, coverage, graph, scope, config, sleep_seconds=0)
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "blocked_remaining")
            self.assertEqual(loop.calls, [])

    def test_scope_expiry_does_not_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home, expires="2000-01-01T00:00:00Z")
            coverage.upsert("endpoint:test", "authz.object", {}, 5)
            loop = FakeLoop()
            runner = ContinuousRunner(loop, coverage, graph, scope, config, sleep_seconds=0)
            report = runner.run("hunt")
            self.assertNotEqual(report.stop_reason, "scope_expired")
            self.assertGreaterEqual(len(loop.calls), 1)

    def test_provider_error_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            coverage.upsert("endpoint:test", "authz.object", {}, 5)
            loop = FakeLoop()
            loop.run = lambda task, max_turns=None: "Provider error: boom"
            runner = ContinuousRunner(loop, coverage, graph, scope, config, sleep_seconds=0)
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "provider_error")
            self.assertEqual(len(report.cycles), 1)

    def test_max_cycles_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            coverage.upsert("endpoint:test", "authz.object", {}, 5)
            loop = FakeLoop()
            runner = ContinuousRunner(
                loop,
                coverage,
                graph,
                scope,
                config,
                max_cycles=2,
                no_progress_limit=10,
                sleep_seconds=0,
            )
            report = runner.run("hunt")
            self.assertEqual(report.stop_reason, "max_cycles")
            self.assertEqual(len(report.cycles), 2)

    def test_report_is_trimmed(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config, scope, graph, coverage = self.setup(home)
            coverage.upsert("endpoint:test", "authz.object", {}, 5)
            loop = FakeLoop()
            runner = ContinuousRunner(
                loop,
                coverage,
                graph,
                scope,
                config,
                no_progress_limit=1,
                sleep_seconds=0,
            )
            report = runner.run("hunt")
            payload = report.as_dict()
            self.assertNotIn("gap_items", payload["final"])
            self.assertIn("top_gaps", payload["final"])


if __name__ == "__main__":
    unittest.main()
