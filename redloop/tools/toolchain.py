"""Model-facing toolchain status, plan, and dynamic installation."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..toolchain import Toolchain
from ..util import json_dumps


def build_toolchain_tools() -> list[ToolSpec]:
    def status(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        names = args.get("names")
        return ToolResult(json_dumps(Toolchain().status(names)))

    def plan(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        name = str(args.get("name") or "")
        if not name:
            return ToolResult("name is required", is_error=True)
        return ToolResult(json_dumps(Toolchain().plan(name)))

    def ensure(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        name = str(args.get("name") or "")
        if not name:
            return ToolResult("name is required", is_error=True)
        install = bool(args.get("install", False))
        if install and not ctx.config.allow_install:
            return ToolResult(
                "dynamic installation is disabled; run --mode auto or set allow_install=true",
                is_error=True,
            )
        result = Toolchain().ensure(name, install=install)
        return ToolResult(json_dumps(result), is_error=not result.get("ok", False))

    return [
        ToolSpec(
            name="tool_status",
            description="Check installed CLI tools and the common baseline (curl, git, jq, rg, nmap).",
            parameters={
                "type": "object",
                "properties": {"names": {"type": "array", "items": {"type": "string"}}},
            },
            handler=status,
            action="local",
        ),
        ToolSpec(
            name="tool_plan",
            description="Return the OS-specific installation plan for an external tool without executing it.",
            parameters={
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
            handler=plan,
            action="local",
        ),
        ToolSpec(
            name="tool_ensure",
            description="Ensure a tool is installed; with install=true and auto mode, execute the OS-specific plan on demand.",
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "install": {"type": "boolean"},
                },
                "required": ["name"],
            },
            handler=ensure,
            action="shell",
        ),
    ]
