import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from redloop.config import Config
from redloop.exec.resources import SystemHealth, SystemSnapshot
from redloop.exec.scheduler import HealthMonitor, Scheduler
from redloop.tools.base import ToolResult, ToolSpec
from redloop.tools.registry import ToolRegistry


def healthy_snapshot(cpu_count=8):
    return SystemSnapshot(
        at=0.0,
        cpu_count=cpu_count,
        load1=0.1,
        load_per_cpu=0.1 / cpu_count,
        memory_total_mb=8192.0,
        memory_available_mb=4096.0,
        memory_used_pct=50.0,
        disk_free_mb=10_000.0,
        threads=5,
    )


def action(tool="sleepy", host="example.com", **args):
    return SimpleNamespace(tool=tool, args=args, host=host, capability="test", subject=host, rationale="test")


class FakeSession:
    def __init__(self):
        self.events = []

    def append(self, event_type, data):
        self.events.append((event_type, data))


class SchedulerTests(unittest.TestCase):
    def context(self):
        self.active = 0
        self.max_active = 0
        self.lock = threading.Lock()
        self.calls = []

        def sleepy(ctx, args):
            with self.lock:
                self.active += 1
                self.max_active = max(self.max_active, self.active)
                self.calls.append(args.get("delay", 0))
            time.sleep(float(args.get("delay", 0.03)))
            with self.lock:
                self.active -= 1
            return ToolResult("ok")

        registry = ToolRegistry(
            [ToolSpec("sleepy", "test", {"type": "object", "properties": {}}, sleepy, action="local")]
        )
        session = FakeSession()
        return SimpleNamespace(
            registry=registry,
            policy=None,
            session=session,
            config=Config.from_dict({}),
            system_health=None,
        )

    def test_dynamic_concurrency_uses_health_capacity(self):
        health = SystemHealth(hard_limit=8)
        with patch.object(health, "snapshot", return_value=healthy_snapshot()):
            scheduler = Scheduler(HealthMonitor(), max_workers=3, system_health=health)
            ctx = self.context()
            results = scheduler.run(
                [action(host=f"h{i}.example.com", delay=0.05) for i in range(5)], ctx
            )
        self.assertEqual(len(results), 5)
        self.assertTrue(all(not item["result"].is_error for item in results))
        self.assertEqual(self.max_active, 3)
        self.assertGreaterEqual(scheduler.last_capacity["workers"], 1)
        self.assertTrue(any(event[0] == "system/health" for event in ctx.session.events))

    def test_resource_pressure_defers_actions_without_running_them(self):
        health = SystemHealth(hard_limit=1)
        with patch.object(health, "snapshot", return_value=healthy_snapshot()):
            # Occupy the only slot to force zero additional capacity.
            health.reserve(1)
            try:
                scheduler = Scheduler(HealthMonitor(), max_workers=1, system_health=health)
                ctx = self.context()
                results = scheduler.run([action(delay=0.01) for _ in range(3)], ctx)
            finally:
                health.release(1)
        self.assertEqual(len(results), 3)
        self.assertTrue(all(item["result"].is_error for item in results))
        self.assertTrue(all(item["result"].meta.get("resource_deferred") for item in results))
        self.assertEqual(self.calls, [])
        self.assertTrue(any(event[0] == "system/health" for event in ctx.session.events))


if __name__ == "__main__":
    unittest.main()
