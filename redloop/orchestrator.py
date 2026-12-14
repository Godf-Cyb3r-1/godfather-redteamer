"""Master orchestration: decide execute / delegate / plan / wait / finish.

The master planner sits above the campaign and coverage controller. It reads
the current phase and gates, asks the resource monitor how many workers are
safe, and returns one concrete next move rather than a checklist. Delegation
plans are capped by live worker capacity; direct action plans are capped the
same way and executed through the health-aware scheduler.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .exec.resources import SystemHealth
from .plan.capabilities import PlannedAction


@dataclass
class MasterPlan:
    decision: str  # execute | delegate | plan | wait | finish
    rationale: str
    capacity: dict[str, Any]
    phase: str = ""
    gate: dict[str, Any] = field(default_factory=dict)
    delegations: list[dict[str, Any]] = field(default_factory=list)
    actions: list[PlannedAction] = field(default_factory=list)
    deferred: list[dict[str, Any]] = field(default_factory=list)

    def actions_for_execution(self) -> list[PlannedAction]:
        if self.decision != "delegate" or not self.delegations:
            return self.actions
        task_ids = [str(task.get("id")) for task in self.delegations if task.get("id")]
        phases = sorted({str(task.get("phase") or "") for task in self.delegations})
        return [
            PlannedAction(
                capability="campaign.delegate",
                tool="campaign_delegate",
                args={"task_ids": task_ids, "max_turns": 16},
                obligation_ids=[],
                property="campaign.delegate",
                subject=", ".join(phases),
                rationale="delegate " + ", ".join(task_ids) + " as resource-aware parallel workers",
                cost=2.0,
                risk=0.1,
                host="",
                metadata={"campaign_tasks": task_ids, "voi": 10.0},
            )
        ]

    def as_dict(self, action_limit: int = 16) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "rationale": self.rationale,
            "phase": self.phase,
            "gate": self.gate,
            "capacity": self.capacity,
            "delegations": [
                {
                    "task_id": task.get("id"),
                    "phase": task.get("phase"),
                    "role": task.get("role"),
                    "objective": task.get("objective"),
                    "target": task.get("target"),
                    "priority": task.get("priority"),
                    "acceptance": task.get("acceptance"),
                }
                for task in self.delegations
            ],
            "actions": [
                {
                    "capability": action.capability,
                    "tool": action.tool,
                    "args": action.args,
                    "subject": action.subject,
                    "rationale": action.rationale,
                    "host": action.host,
                }
                for action in self.actions[:action_limit]
            ],
            "deferred": self.deferred[:8],
        }


class MasterPlanner:
    def __init__(
        self,
        campaign: Any = None,
        controller: Any = None,
        health: SystemHealth | None = None,
        config: Any = None,
        coverage: Any = None,
    ):
        self.campaign = campaign
        self.controller = controller
        self.config = config
        self.coverage = coverage
        requested = int(getattr(config, "parallel_workers", 3) or 3)
        hard = int(getattr(config, "max_parallel_workers", max(8, requested)) or 8)
        self.health = health or SystemHealth(
            min_free_memory_mb=int(getattr(config, "min_free_memory_mb", 256) or 256),
            min_free_disk_mb=int(getattr(config, "min_free_disk_mb", 200) or 200),
            hard_limit=hard,
        )

    def plan(self, limit: int | None = None, active_workers: int = 0) -> MasterPlan:
        requested = int(getattr(self.config, "parallel_workers", 3) or 3)
        capacity = self.health.capacity(requested=requested, active=active_workers)
        cap = capacity.as_dict()
        workers = max(1, capacity.workers)

        if capacity.additional <= 0 and active_workers > 0:
            return MasterPlan(
                decision="wait",
                rationale=(
                    f"resource capacity is saturated ({capacity.reason}); "
                    f"{active_workers} worker(s) still active"
                ),
                capacity=cap,
            )

        phase = ""
        gate: dict[str, Any] = {}
        if self.campaign is not None:
            status = self.campaign.status()
            phase = str(status.get("phase") or "")
            gate = dict(status.get("gate") or {})
            if self.campaign.complete() or phase == "done":
                return MasterPlan(
                    decision="finish",
                    rationale="all campaign phases and report tasks are closed",
                    capacity=cap,
                    phase=phase,
                    gate=gate,
                )
            if gate and not gate.get("open", True):
                return MasterPlan(
                    decision="plan",
                    rationale=(
                        f"phase {phase} gate is closed: {gate.get('reason') or 'prior phase incomplete'}; "
                        "re-plan or close the blocking work first"
                    ),
                    capacity=cap,
                    phase=phase,
                    gate=gate,
                )
            limit_tasks = max(1, workers)
            tasks = self.campaign.next_tasks(limit=limit_tasks)
            if tasks:
                return MasterPlan(
                    decision="delegate",
                    rationale=(
                        f"phase {phase} is open; delegate {len(tasks)} task(s) "
                        f"with {capacity.workers} healthy worker slot(s)"
                    ),
                    capacity=cap,
                    phase=phase,
                    gate=gate,
                    delegations=tasks,
                )

        if self.controller is not None:
            batch_limit = max(1, min(int(limit or getattr(self.config, "planner_batch", 4)), workers))
            batch, deferred = self.controller.next_batch(limit=batch_limit)
            if batch:
                return MasterPlan(
                    decision="execute",
                    rationale=(
                        f"no open campaign task needs delegation; execute {len(batch)} "
                        f"highest-VOI action(s) with {capacity.workers} healthy worker slot(s)"
                    ),
                    capacity=cap,
                    phase=phase,
                    gate=gate,
                    actions=batch,
                    deferred=deferred,
                )
            stats = self.coverage.stats() if self.coverage is not None else {}
            total = int(stats.get("total") or 0)
            ratio = float(stats.get("coverage_ratio") or 0.0)
            if total and ratio >= 1.0:
                return MasterPlan(
                    decision="finish",
                    rationale=f"coverage closed ({ratio:.1%}) and no executable actions remain",
                    capacity=cap,
                    phase=phase,
                    gate=gate,
                )
            return MasterPlan(
                decision="plan",
                rationale=(
                    "no executable campaign or coverage action remains; "
                    "the next step needs planning, new evidence, or a blocker decision"
                ),
                capacity=cap,
                phase=phase,
                gate=gate,
                deferred=deferred,
            )

        return MasterPlan(
            decision="plan",
            rationale="no campaign or coverage controller is configured; plan the next step",
            capacity=cap,
        )

    def record(self, session: Any, plan: MasterPlan) -> dict[str, Any]:
        payload = plan.as_dict()
        if session is not None and hasattr(session, "append"):
            try:
                session.append("master/plan", payload)
            except Exception:  # noqa: BLE001 - observability must not break execution
                pass
        return payload
