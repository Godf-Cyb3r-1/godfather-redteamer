"""Model-facing coverage tools."""

from __future__ import annotations

from typing import Any

from .obligations import STATUSES, ObligationStore
from .analyze import analyze
from ..tools.base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def build_coverage_tools(store: ObligationStore) -> list[ToolSpec]:
    def list_obligations(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = store.list(
            status=args.get("status"),
            prop=args.get("property"),
            limit=int(args.get("limit") or 100),
        )
        return ToolResult(json_dumps({"count": len(rows), "obligations": rows}))

    def next_obligations(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = store.gaps(limit=int(args.get("limit") or 10))
        return ToolResult(json_dumps({"count": len(rows), "obligations": rows}))

    def update_obligation(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            row = store.update(
                str(args.get("id") or ""),
                status=args.get("status"),
                evidence=list(args.get("evidence") or []) if args.get("evidence") is not None else None,
                note=args.get("note"),
            )
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        if not row:
            return ToolResult("obligation not found", is_error=True)
        return ToolResult(json_dumps(row))

    def coverage_stats(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return ToolResult(json_dumps(store.stats()))

    return [
        ToolSpec(
            name="list_obligations",
            description="List coverage obligations (tests owed) filtered by status or property.",
            parameters={
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": STATUSES},
                    "property": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=list_obligations,
            action="coverage",
        ),
        ToolSpec(
            name="next_obligations",
            description="Return the highest-value open coverage obligations to test next.",
            parameters={"type": "object", "properties": {"limit": {"type": "integer"}}},
            handler=next_obligations,
            action="coverage",
        ),
        ToolSpec(
            name="update_obligation",
            description="Mark an obligation covered, blocked, inconclusive, or not applicable, with evidence.",
            parameters={
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "status": {"type": "string", "enum": STATUSES},
                    "evidence": {"type": "array", "items": {"type": "string"}},
                    "note": {"type": "string"},
                },
                "required": ["id"],
            },
            handler=update_obligation,
            action="coverage",
        ),
        ToolSpec(
            name="coverage_stats",
            description="Count coverage obligations by status and property.",
            parameters={"type": "object", "properties": {}},
            handler=coverage_stats,
            action="coverage",
        ),
    ]


def build_coverage_audit_tool(store: ObligationStore, graph: Any, config: Any) -> ToolSpec:
    def coverage_audit(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        report = analyze(graph, config, store.list(limit=10000), t=int(args.get("t") or 2))
        return ToolResult(json_dumps(report))

    return ToolSpec(
        name="coverage_audit",
        description="Algorithmic pairwise coverage audit over observed principals, tenants, ownership, methods, and content types. Use before finishing.",
        parameters={
            "type": "object",
            "properties": {"t": {"type": "integer"}},
        },
        handler=coverage_audit,
        action="coverage",
    )
