"""Model-facing planner tools."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def build_planning_tools(controller: Any) -> list[ToolSpec]:
    def next_actions(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        actions, deferred = controller.next_batch(limit=args.get("limit"))
        return ToolResult(
            json_dumps(
                {
                    "actions": [
                        {
                            "capability": action.capability,
                            "tool": action.tool,
                            "args": action.args,
                            "obligation_ids": action.obligation_ids,
                            "property": action.property,
                            "subject": action.subject,
                            "rationale": action.rationale,
                            "cost": action.cost,
                            "risk": action.risk,
                            "host": action.host,
                            "voi": action.metadata.get("voi"),
                        }
                        for action in actions
                    ],
                    "deferred": [
                        {
                            "obligation_id": item["obligation"]["id"],
                            "property": item["obligation"]["property"],
                            "subject": item["obligation"]["subject"],
                            "score": item["score"],
                            "reason": item["reason"],
                        }
                        for item in deferred[:10]
                    ],
                }
            )
        )

    def plan_stats(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return ToolResult(
            json_dumps(
                {
                    "controller": controller.summary(),
                    "attempts": controller.ledger.stats() if controller.ledger else {},
                }
            )
        )

    return [
        ToolSpec(
            name="next_actions",
            description="Return the planner's ranked executable actions and the obligations that need LLM judgment.",
            parameters={"type": "object", "properties": {"limit": {"type": "integer"}}},
            handler=next_actions,
            action="local",
        ),
        ToolSpec(
            name="plan_stats",
            description="Show planner coverage, executable/deferred counts, and attempt-ledger stats.",
            parameters={"type": "object", "properties": {}},
            handler=plan_stats,
            action="local",
        ),
    ]
