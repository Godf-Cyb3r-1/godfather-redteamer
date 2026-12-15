"""Autonomous controller: choose, batch, execute, and mark coverage."""

from __future__ import annotations

import json
from typing import Any

from .capabilities import PlannedAction
from .planner import Planner, Plan
from .voi import AttemptLedger


class AutonomousController:
    def __init__(self, graph: Any, coverage: Any, config: Any, ledger: AttemptLedger, signals: Any = None):
        self.graph = graph
        self.coverage = coverage
        self.config = config
        self.ledger = ledger
        self.signals = signals
        self.planner = Planner()
        self.last_plan = Plan()

    def next_batch(self, limit: int | None = None) -> tuple[list[PlannedAction], list[dict[str, Any]]]:
        gaps = self.coverage.gaps(limit=100) if self.coverage is not None else []
        plan = self.planner.plan(gaps, self.graph, self.config, self.ledger, limit=100, signals=self.signals)
        self.last_plan = plan
        max_batch = max(1, int(limit or getattr(self.config, "planner_batch", 4)))
        chosen: list[PlannedAction] = []
        per_host: dict[str, int] = {}
        for action in plan.actions:
            if any(self.ledger.recent(oid, action.tool) > 0 for oid in action.obligation_ids):
                continue
            if per_host.get(action.host, 0) >= 2:
                continue
            chosen.append(action)
            per_host[action.host] = per_host.get(action.host, 0) + 1
            if len(chosen) >= max_batch:
                break
        return chosen, plan.deferred

    def record(self, action: PlannedAction, result: Any) -> None:
        content = str(getattr(result, "content", "") or "")
        is_error = bool(getattr(result, "is_error", False))
        evidence = []
        meta = getattr(result, "meta", {}) or {}
        evidence_id = meta.get("evidence_id") or getattr(result, "evidence_id", None)
        if evidence_id:
            evidence.append(str(evidence_id))

        status = "inconclusive"
        note = f"{action.tool}: {action.rationale}"
        if is_error:
            status = "blocked" if ("DENIED" in content or "SCOPE" in content) else "inconclusive"
            note += f" | error: {content[:300]}"
        else:
            try:
                payload = json.loads(content)
            except (json.JSONDecodeError, TypeError):
                payload = {}
            suspicious = bool(
                isinstance(payload, dict)
                and (
                    payload.get("differential")
                    or payload.get("hits")
                    or payload.get("status_diff")
                    or payload.get("public_listing")
                    or (isinstance(payload.get("status"), int) and payload["status"] >= 500)
                )
            )
            status = "inconclusive" if suspicious else "covered"
            note += " | signal observed; validate before reporting" if suspicious else " | no signal observed"

        for obligation_id in action.obligation_ids:
            self.coverage.update(obligation_id, status=status, evidence=evidence, note=note)
        self.ledger.record(action.obligation_ids, action.tool, action.args, status, note)

    def summary(self) -> str:
        stats = self.coverage.stats() if self.coverage is not None else {}
        open_count = stats.get("by_status", {}).get("open", 0) + stats.get("by_status", {}).get("inconclusive", 0)
        return (
            f"planner: {len(self.last_plan.actions)} executable, "
            f"{len(self.last_plan.deferred)} deferred, {open_count} open obligations, "
            f"coverage {stats.get('coverage_ratio', 0):.1%}"
        )
