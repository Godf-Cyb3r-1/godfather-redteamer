"""Sandboxed shell tool."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..certs import runtime_bundle_for_config
from ..exec.instabox import run_instabox
from ..exec.sandbox import detect, run_sandboxed
from ..util import json_dumps


def build_sandbox_tools() -> list[ToolSpec]:
    def backends(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = [item.__dict__ for item in detect()]
        settings = dict(getattr(ctx.config, "instabox", {}) or {})
        if settings.get("accounts_file") and settings.get("machine"):
            rows.append(
                {
                    "backend": "instabox",
                    "path": str(settings.get("python") or "python"),
                    "note": f"remote InstaBox machine {settings.get('machine')}",
                }
            )
        return ToolResult(json_dumps({"backends": rows}))

    def instabox_shell(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        command = str(args.get("command") or "").strip()
        if not command:
            return ToolResult("command is required", is_error=True)
        settings = dict(getattr(ctx.config, "instabox", {}) or {})
        if not settings.get("accounts_file") or not settings.get("machine"):
            return ToolResult(
                "InstaBox is not configured. Set config.instabox.python, accounts_file, and machine.",
                is_error=True,
            )
        result = run_instabox(
            settings,
            command,
            timeout=min(max(float(args.get("timeout") or 60), 1), 600),
            machine=str(args.get("machine") or "") or None,
            account=str(args.get("account") or "") or None,
        )
        return ToolResult(json_dumps(result), is_error=not result.get("ok", False))

    def sandboxed_shell(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        command = str(args.get("command") or "").strip()
        if not command:
            return ToolResult("command is required", is_error=True)
        if str(args.get("backend") or "") == "instabox":
            return instabox_shell(ctx, args)
        if not detect():
            return ToolResult(
                "no local sandbox backend available; install docker (preferred), bubblewrap, or firejail, or configure instabox_shell",
                is_error=True,
            )
        cert_runtime = runtime_bundle_for_config(ctx.config)
        result = run_sandboxed(
            command,
            ctx.config.workspace,
            timeout=min(max(float(args.get("timeout") or 60), 1), 600),
            backend=args.get("backend"),
            image=str(args.get("image") or "python:3.12-slim"),
            cert_runtime=cert_runtime,
        )
        return ToolResult(json_dumps(result), is_error=not result.get("ok", False))

    return [
        ToolSpec(
            name="sandbox_backends",
            description="List available sandbox backends (InstaBox remote, bubblewrap, firejail, docker).",
            parameters={"type": "object", "properties": {}},
            handler=backends,
            action="local",
        ),
        ToolSpec(
            name="sandboxed_shell",
            description="Run a shell command inside the sandbox. Docker is preferred for external security CLI tools; workspace is mounted at /work. Network access is retained; host filesystem is confined.",
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "timeout": {"type": "number"},
                    "backend": {"type": "string", "enum": ["instabox", "bwrap", "firejail", "docker"]},
                    "image": {"type": "string"},
                },
                "required": ["command"],
            },
            handler=sandboxed_shell,
            action="shell",
        ),
        ToolSpec(
            name="instabox_shell",
            description="Run a command on a configured InstaBox machine without Docker on the local host.",
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "machine": {"type": "string"},
                    "account": {"type": "string"},
                    "timeout": {"type": "number"},
                },
                "required": ["command"],
            },
            handler=instabox_shell,
            action="shell",
        ),
    ]
