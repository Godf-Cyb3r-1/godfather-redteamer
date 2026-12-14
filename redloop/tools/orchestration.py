"""Master-orchestrator and system-health tools."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def build_orchestration_tools(master: Any, manager: Any = None, monitor: Any = None) -> list[ToolSpec]:
    health = master.health
    config = master.config

    def health_check(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        requested = int(args.get("requested_workers") or getattr(config, "parallel_workers", 3) or 3)
        active = health.active()
        capacity = health.capacity(requested=requested, active=active)
        payload: dict[str, Any] = {
            "system": health.snapshot().as_dict(),
            "active_workers": active,
            "capacity": capacity.as_dict(),
            "limits": {
                "requested_workers": requested,
                "max_parallel_workers": int(getattr(config, "max_parallel_workers", 8) or 8),
                "min_free_memory_mb": health.min_free_memory_mb,
                "min_free_disk_mb": health.min_free_disk_mb,
            },
        }
        if monitor is not None:
            try:
                payload["host_health"] = monitor.stats()
            except Exception:  # noqa: BLE001
                payload["host_health"] = {}
        if manager is not None and hasattr(manager, "stats"):
            try:
                payload["mcp"] = manager.stats()
            except Exception:  # noqa: BLE001
                payload["mcp"] = {}
        return ToolResult(json_dumps(payload))

    def master_plan(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        limit = args.get("limit")
        active = args.get("active_workers")
        try:
            active_workers = int(active) if active is not None else health.active()
        except (TypeError, ValueError):
            active_workers = health.active()
        plan = master.plan(limit=int(limit) if limit is not None else None, active_workers=active_workers)
        payload = master.record(ctx.session, plan)
        payload["active_workers"] = active_workers
        return ToolResult(json_dumps(payload), meta={"master_decision": plan.decision})

    return [
        ToolSpec(
            name="health_check",
            description=(
                "Check live system resources (CPU load, memory, disk), active workers, host health, "
                "and running MCP sessions. Returns the safe worker capacity for right now."
            ),
            parameters={
                "type": "object",
                "properties": {"requested_workers": {"type": "integer"}},
            },
            handler=health_check,
            action="local",
        ),
        ToolSpec(
            name="master_plan",
            description=(
                "Master orchestration step: decide execute (direct tool batch), delegate (campaign "
                "worker tasks), plan, wait, or finish, using live worker capacity and campaign/coverage "
                "state. Records a master/plan event."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "limit": {"type": "integer"},
                    "active_workers": {"type": "integer"},
                },
            },
            handler=master_plan,
            action="local",
        ),
    ]
