"""Session and scope utility tools."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..findings import FindingStore
from ..util import json_dumps


def build_misc_tools() -> list[ToolSpec]:
    def scope_status(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        payload = ctx.scope.status()
        payload["policy"] = {
            "allow_active": ctx.config.allow_active,
            "shell_mode": ctx.config.shell_mode,
            "http_approval": ctx.config.http_approval,
            "allow_mcp": ctx.config.allow_mcp,
        }
        return ToolResult(json_dumps(payload))

    def session_info(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return ToolResult(json_dumps(ctx.session.status()))

    def list_tools(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = [
            {"name": spec.name, "description": spec.description.splitlines()[0], "action": spec.action}
            for spec in ctx.registry.specs()
        ]
        return ToolResult(json_dumps({"count": len(rows), "tools": rows}))

    def finish(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        summary = str(args.get("summary") or "").strip()
        if not summary:
            return ToolResult("summary is required", is_error=True)
        force = bool(args.get("force"))
        if not force and ctx.config.redteam and ctx.role in {"exploit", "validator"}:
            findings = FindingStore(ctx.engagement_dir).list(limit=1)
            evidence_dir = ctx.engagement_dir / "evidence"
            evidence = list(evidence_dir.glob("*.json")) if evidence_dir.exists() else []
            if evidence and not findings:
                return ToolResult(
                    "Closure gate: this session captured evidence but recorded no finding. "
                    "Call record_finding with the evidence IDs, or call finish again with force=true "
                    "and a reason explaining why no finding is justified.",
                    is_error=True,
                    meta={"closure_gate": True, "evidence_count": len(evidence)},
                )
        return ToolResult(
            summary,
            meta={
                "finished": True,
                "status": args.get("status") or "complete",
                "forced": force,
                "force_reason": str(args.get("reason") or ""),
            },
        )

    return [
        ToolSpec(
            name="scope_status",
            description="Show the authorization boundary, allowed actions, request budget, and safety settings.",
            parameters={"type": "object", "properties": {}},
            handler=scope_status,
            action="local",
        ),
        ToolSpec(
            name="session_info",
            description="Show the current session id, role, parent, and engagement directory.",
            parameters={"type": "object", "properties": {}},
            handler=session_info,
            action="local",
        ),
        ToolSpec(
            name="list_tools",
            description="List the tools available to this agent.",
            parameters={"type": "object", "properties": {}},
            handler=list_tools,
            action="local",
        ),
        ToolSpec(
            name="finish",
            description="End the run with a concise summary of what was tested, found, and left open.",
            parameters={
                "type": "object",
                "properties": {
                    "summary": {"type": "string"},
                    "status": {"type": "string", "enum": ["complete", "blocked", "aborted"]},
                    "force": {"type": "boolean"},
                    "reason": {"type": "string"},
                },
                "required": ["summary"],
            },
            handler=finish,
            action="local",
        ),
    ]
