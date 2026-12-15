"""Run-control tools."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec


def build_misc_tools() -> list[ToolSpec]:
    def finish(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        summary = str(args.get("summary") or "").strip()
        if not summary:
            return ToolResult("summary is required", is_error=True)
        force = bool(args.get("force"))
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
