"""Sandboxed shell tool."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..exec.sandbox import detect, run_sandboxed
from ..util import json_dumps


def build_sandbox_tools() -> list[ToolSpec]:
    def backends(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return ToolResult(json_dumps({"backends": [item.__dict__ for item in detect()]}))

    def sandboxed_shell(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        command = str(args.get("command") or "").strip()
        if not command:
            return ToolResult("command is required", is_error=True)
        if not detect():
            return ToolResult(
                "no sandbox backend available; install bubblewrap/firejail/docker via tool_ensure",
                is_error=True,
            )
        result = run_sandboxed(
            command,
            ctx.config.workspace,
            timeout=min(max(float(args.get("timeout") or 60), 1), 600),
            backend=args.get("backend"),
            image=str(args.get("image") or "python:3.12-slim"),
        )
        return ToolResult(json_dumps(result), is_error=not result.get("ok", False))

    return [
        ToolSpec(
            name="sandbox_backends",
            description="List available sandbox backends (bubblewrap, firejail, docker).",
            parameters={"type": "object", "properties": {}},
            handler=backends,
            action="local",
        ),
        ToolSpec(
            name="sandboxed_shell",
            description="Run a shell command inside bubblewrap/firejail/docker. Network access is retained; filesystem access is confined.",
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "number"},
                    "backend": {"type": "string", "enum": ["bwrap", "firejail", "docker"]},
                    "image": {"type": "string"},
                },
                "required": ["command"],
            },
            handler=sandboxed_shell,
            action="shell",
        ),
    ]
