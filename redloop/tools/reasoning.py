"""Model-facing chain analysis."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..reason.chains import find_chains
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

    return [
        ToolSpec(
            name="chain_analysis",
            description="Compose confirmed findings into ranked attack chains (info leak -> auth bypass -> data/ATO/RCE).",
            parameters={"type": "object", "properties": {"limit": {"type": "integer"}}},
            handler=chain_analysis,
            action="local",
        )
    ]
