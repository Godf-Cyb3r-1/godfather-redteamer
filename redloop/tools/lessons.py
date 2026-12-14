"""Model-facing lesson recording and review."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def build_lesson_tools() -> list[ToolSpec]:
    def record_lesson(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        if ctx.lessons is None:
            return ToolResult("lesson store is unavailable", is_error=True)
        text = str(args.get("text") or "").strip()
        if not text:
            return ToolResult("text is required", is_error=True)
        tags = [str(item) for item in (args.get("tags") or [])]
        applies_to = [str(item) for item in (args.get("applies_to") or [])]
        result = ctx.lessons.record(
            text,
            tags=tags,
            applies_to=applies_to,
            source=str(args.get("source") or "model"),
        )
        if result is None:
            return ToolResult("lesson was too short to record", is_error=True)
        return ToolResult(json_dumps(result))

    def list_lessons(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        if ctx.lessons is None:
            return ToolResult("lesson store is unavailable", is_error=True)
        rows = ctx.lessons.top(limit=int(args.get("limit") or 20))
        return ToolResult(json_dumps({"count": len(rows), "lessons": rows}))

    return [
        ToolSpec(
            name="record_lesson",
            description=(
                "Record a general lesson learned from a mistake or operator feedback. "
                "Deduplicated; injected into future agent prompts."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "applies_to": {"type": "array", "items": {"type": "string"}},
                    "source": {"type": "string"},
                },
                "required": ["text"],
            },
            handler=record_lesson,
            action="local",
        ),
        ToolSpec(
            name="list_lessons",
            description="List the learned lessons and their IDs.",
            parameters={
                "type": "object",
                "properties": {"limit": {"type": "integer"}},
            },
            handler=list_lessons,
            action="local",
        ),
    ]
