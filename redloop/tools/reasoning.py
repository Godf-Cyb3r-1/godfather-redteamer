"""Model-facing chain analysis."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..reason.chains import find_chains
from ..reason.executor import ChainExecutor
from ..util import json_dumps


def build_chain_tools() -> list[ToolSpec]:
    def chain_analysis(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        chains = find_chains(ctx.graph, limit=int(args.get("limit") or 10)) if ctx.graph is not None else []
        return ToolResult(
            json_dumps(
                {
                    "count": len(chains),
                    "chains": [
                        {
                            "score": chain.score,
                            "impact": chain.impact,
                            "rationale": chain.rationale,
                            "targets": chain.targets,
                            "knowledge_ids": chain.knowledge_ids,
                            "steps": [
                                {
                                    "capability": step.capability,
                                    "finding_id": step.finding_id,
                                    "title": step.title,
                                    "severity": step.severity,
                                    "confidence": step.confidence,
                                    "evidence_ids": step.evidence_ids,
                                }
                                for step in chain.steps
                            ],
                        }
                        for chain in chains
                    ],
                }
            )
        )

    def chain_execute(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        if ctx.graph is None:
            return ToolResult("graph is not available", is_error=True)
        chains = find_chains(ctx.graph, limit=max(10, int(args.get("chain_index") or 0) + 1))
        index = max(0, int(args.get("chain_index") or 0))
        if index >= len(chains):
            return ToolResult(f"chain index {index} is out of range ({len(chains)} chain(s))", is_error=True)
        executor = ChainExecutor(
            ctx,
            max_steps=int(args.get("max_steps") or 6),
            stop_on_denial=bool(args.get("stop_on_denial", True)),
        )
        report = executor.execute(
            chains[index],
            step_actions=args.get("step_actions") or None,
            dry_run=bool(args.get("dry_run", False)),
        )
        return ToolResult(json_dumps(report.as_dict()))

    return [
        ToolSpec(
            name="chain_analysis",
            description="Compose confirmed findings into ranked attack chains (info leak -> auth bypass -> data/ATO/RCE).",
            parameters={"type": "object", "properties": {"limit": {"type": "integer"}}},
            handler=chain_analysis,
            action="local",
        ),
        ToolSpec(
            name="chain_execute",
            description="Execute one ranked chain step by step with policy checks, evidence capture, and stop conditions.",
            parameters={
                "type": "object",
                "properties": {
                    "chain_index": {"type": "integer"},
                    "max_steps": {"type": "integer"},
                    "dry_run": {"type": "boolean"},
                    "stop_on_denial": {"type": "boolean"},
                    "step_actions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "tool": {"type": "string"},
                                "args": {"type": "object"},
                            },
                        },
                    },
                },
            },
            handler=chain_execute,
            action="local",
        ),
    ]
