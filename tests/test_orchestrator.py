import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import tempfile
from pathlib import Path

from redloop.plan.capabilities import PlannedAction
from redloop.exec.resources import SystemHealth, SystemSnapshot, WorkerCapacity
from redloop.config import Config
from redloop.llm import MockProvider
from redloop.loop import AgentLoop
from redloop.orchestrator import MasterPlan, MasterPlanner
from redloop.policy import AutoApprover, Policy
from redloop.scope import Scope
from redloop.session import Session
from redloop.tools.base import ToolSpec
from redloop.tools.misc import build_misc_tools
from redloop.tools.orchestration import build_orchestration_tools
from redloop.tools.registry import ToolRegistry
from redloop.tools.subagent import _run_in_waves
from redloop.workflow import WorkflowState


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


class FakeSession:
    def __init__(self):
        self.events = []

    def append(self, event_type, data):
        self.events.append((event_type, data))


class FakeCampaign:
    def __init__(self, tasks=None, phase="recon", gate_open=True, complete=False):
        self.tasks = tasks or []
        self.phase = phase
        self.gate_open = gate_open
        self.is_complete = complete

    def status(self):
        return {
            "phase": self.phase,
            "gate": {"open": self.gate_open, "reason": "test gate"},
            "next": self.tasks,
        }

    def complete(self):
        return self.is_complete

    def next_tasks(self, limit=5):
        return self.tasks[:limit] if self.gate_open else []


class FakeController:
    def __init__(self, batch=None, deferred=None):
        self.batch = batch or []
        self.deferred = deferred or []

    def next_batch(self, limit=None):
        if limit is not None:
            return self.batch[:limit], self.deferred
        return self.batch, self.deferred

    def record(self, action, result):
        return None

    def summary(self):
        return "fake controller summary"


class FakeCoverage:
    def __init__(self, ratio=0.0, total=10):
        self.ratio = ratio
        self.total = total

    def stats(self):
        return {"total": self.total, "coverage_ratio": self.ratio}


def config(**overrides):
    raw = dict(
        parallel_workers=3,
        max_parallel_workers=8,
        planner_batch=4,
        min_free_memory_mb=256,
        min_free_disk_mb=200,
    )
    raw.update(overrides)
    return SimpleNamespace(**raw)


def health():
    item = SystemHealth(hard_limit=8)
    patcher = patch.object(item, "snapshot", return_value=healthy_snapshot())
    patcher.start()
    return item, patcher


def task(index):
    return {
        "id": f"camp_{index}",
        "phase": "recon",
        "role": "recon",
        "objective": f"objective {index}",
        "target": "example.com",
        "priority": 9,
        "acceptance": "evidence",
    }


class MasterPlannerTests(unittest.TestCase):
    def test_delegate_decision_is_capped_by_worker_capacity(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        campaign = FakeCampaign(tasks=[task(i) for i in range(5)])
        master = MasterPlanner(campaign=campaign, controller=FakeController(), health=item, config=config())
        plan = master.plan()
        self.assertEqual(plan.decision, "delegate")
        self.assertEqual(len(plan.delegations), 3)
        self.assertEqual(plan.capacity["workers"], 3)
        actions = plan.actions_for_execution()
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0].tool, "campaign_delegate")
        self.assertEqual(actions[0].args["task_ids"], ["camp_0", "camp_1", "camp_2"])

    def test_complete_campaign_finishes(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        campaign = FakeCampaign(complete=True)
        master = MasterPlanner(campaign=campaign, health=item, config=config())
        self.assertEqual(master.plan().decision, "finish")

    def test_closed_gate_requests_planning(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        campaign = FakeCampaign(tasks=[task(0)], gate_open=False)
        master = MasterPlanner(campaign=campaign, health=item, config=config())
        self.assertEqual(master.plan().decision, "plan")

    def test_saturated_capacity_requests_wait(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        item.reserve(3)
        campaign = FakeCampaign(tasks=[task(0), task(1)])
        master = MasterPlanner(campaign=campaign, health=item, config=config())
        plan = master.plan(active_workers=3)
        self.assertEqual(plan.decision, "wait")
        self.assertIn("saturated", plan.rationale.lower())

    def test_execute_decision_when_no_campaign_tasks(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        action = SimpleNamespace(capability="http.read", tool="http_request", args={}, host="example.com", subject="x", rationale="r")
        controller = FakeController(batch=[action])
        master = MasterPlanner(campaign=None, controller=controller, health=item, config=config())
        plan = master.plan()
        self.assertEqual(plan.decision, "execute")
        self.assertEqual(plan.actions, [action])

    def test_no_actions_plans_or_finishes_on_coverage(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        controller = FakeController(batch=[], deferred=[{"reason": "needs judgment"}])
        planner = MasterPlanner(
            campaign=None, controller=controller, health=item, config=config(), coverage=FakeCoverage(0.5)
        )
        self.assertEqual(planner.plan().decision, "plan")
        planner.coverage = FakeCoverage(1.0)
        self.assertEqual(planner.plan().decision, "finish")

    def test_master_tools_record_plan_and_report_health(self):
        item, patcher = health()
        self.addCleanup(patcher.stop)
        campaign = FakeCampaign(tasks=[task(0)])
        master = MasterPlanner(campaign=campaign, health=item, config=config())

        class FakeManager:
            def stats(self):
                return {"running": 1, "sessions": 2, "servers": {"playwright-headless": {"running": True}}}

        specs = {spec.name: spec for spec in build_orchestration_tools(master, manager=FakeManager(), monitor=None)}
        session = FakeSession()
        ctx = SimpleNamespace(session=session)
        health_result = specs["health_check"].handler(ctx, {})
        self.assertFalse(health_result.is_error)
        self.assertIn('"capacity"', health_result.content)
        self.assertIn("playwright-headless", health_result.content)
        plan_result = specs["master_plan"].handler(ctx, {})
        self.assertFalse(plan_result.is_error)
        self.assertIn('"decision": "delegate"', plan_result.content)
        self.assertTrue(any(event[0] == "master/plan" for event in session.events))


class MasterLoopTests(unittest.TestCase):
    def test_planner_loop_executes_master_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            scope = Scope(
                {
                    "engagement": "master-loop",
                    "targets": [{"kind": "domain", "value": "example.com"}],
                    "allowed_actions": ["recon"],
                }
            )
            session = Session.create(
                home=home,
                task="master loop",
                role="lead",
                provider_name="mock",
                model="mock",
                scope=scope,
                system_prompt="test",
                cwd=home,
            )
            calls = []

            def probe(ctx, args):
                calls.append(args)
                return ToolResult("probed")

            registry = ToolRegistry(
                build_misc_tools()
                + [ToolSpec("probe", "test", {"type": "object", "properties": {}}, probe, action="local")]
            )
            action = PlannedAction(
                capability="http.read",
                tool="probe",
                args={"target": "x"},
                obligation_ids=[],
                property="http.method",
                subject="example.com",
                rationale="test",
                cost=1.0,
                risk=0.0,
                host="example.com",
            )

            class FakeMaster:
                def __init__(self):
                    self.plans = [
                        MasterPlan(
                            decision="execute",
                            rationale="test execute",
                            capacity={"workers": 2},
                            actions=[action],
                        ),
                        MasterPlan(
                            decision="finish",
                            rationale="test finish",
                            capacity={"workers": 2},
                        ),
                    ]

                def plan(self, limit=None):
                    return self.plans.pop(0)

                def record(self, session, plan):
                    session.append("master/plan", {"decision": plan.decision})

            config = Config.from_dict(
                {"workspace": tmp, "autonomy": "planner", "planner_auto_finish": True},
                home=home,
            )
            loop = AgentLoop(
                session=session,
                provider=MockProvider([]),
                registry=registry,
                scope=scope,
                config=config,
                role="lead",
                policy=Policy(config, scope, AutoApprover(True)),
                system_prompt="test",
                controller=FakeController(),
                master=FakeMaster(),
                workflow=WorkflowState(skills_reviewed=True, plan_recorded=True, steps=["test"]),
            )
            result = loop.run("master loop", max_turns=4)
            self.assertEqual(len(calls), 1)
            self.assertIn("fake controller summary", result or "")
            decisions = [
                event["data"]["decision"]
                for event in session.events()
                if event["type"] == "master/plan"
            ]
            self.assertEqual(decisions, ["execute", "finish"])


class FakeWaveHealth:
    def __init__(self, grants):
        self.grants = list(grants)
        self.active = 0
        self.lock = threading.Lock()

    def reserve(self, requested):
        with self.lock:
            wanted = self.grants.pop(0) if self.grants else requested
            grant = max(0, min(int(wanted), int(requested)))
            self.active += grant
            cap = WorkerCapacity(
                requested=requested,
                hard_limit=8,
                workers=grant,
                additional=grant,
                active=self.active - grant,
                status="healthy" if grant else "saturated",
                reason="fake health",
                metrics={},
            )
            return cap, grant

    def release(self, count=1):
        with self.lock:
            self.active = max(0, self.active - count)


class WaveTests(unittest.TestCase):
    def test_waves_resize_and_defer_when_capacity_drops_to_zero(self):
        fake = FakeWaveHealth([2, 1, 0])
        results, deferred, history, waves = _run_in_waves(
            [1, 2, 3, 4, 5],
            lambda item: {"item": item, "role": "recon"},
            health=fake,
            requested=3,
        )
        self.assertEqual(sorted(row["item"] for row in results), [1, 2, 3])
        self.assertEqual(deferred, [4, 5])
        self.assertEqual(waves, 2)
        self.assertEqual(len(history), 3)
        self.assertEqual(fake.active, 0)


if __name__ == "__main__":
    unittest.main()
