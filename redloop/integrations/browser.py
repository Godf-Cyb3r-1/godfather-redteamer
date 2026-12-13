"""Browser and intercepting-proxy wrappers for local MCP servers."""

from __future__ import annotations

from typing import Any

from ..tools.base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def _mcp(ctx: ToolContext, server: str, tool: str, arguments: dict[str, Any]) -> ToolResult:
    if not ctx.config.allow_mcp:
        return ToolResult("MCP is disabled (use --allow-mcp / auto mode)", is_error=True)
    if server not in (ctx.config.mcp_servers or {}):
        return ToolResult(f"MCP server {server!r} is not configured", is_error=True)
    allowed = (ctx.config.mcp_allowed or {}).get(server)
    if allowed is None:
        return ToolResult(f"MCP server {server!r} has no allowlist entry", is_error=True)
    if "*" not in allowed and tool not in allowed:
        return ToolResult(f"MCP tool {server}/{tool} is not allowlisted", is_error=True)
    return ctx.registry.execute("mcp_call", {"server": server, "tool": tool, "arguments": arguments}, ctx)


def _browser_server(ctx: ToolContext, engine: str, mode: str) -> str:
    specific = f"{engine}-{mode}"
    if specific in (ctx.config.mcp_servers or {}):
        return specific
    return engine


def build_browser_tools() -> list[ToolSpec]:
    def browser_open(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        decision = ctx.scope.check_url(url)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        engine = str(args.get("engine") or "playwright")
        mode = str(args.get("mode") or "headless")
        server = _browser_server(ctx, engine, mode)
        if engine == "chrome-devtools":
            return _mcp(ctx, server, "new_page", {"url": url, "background": False})
        return _mcp(ctx, server, "browser_navigate", {"url": url})

    def browser_action(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        engine = str(args.get("engine") or "playwright")
        mode = str(args.get("mode") or "headless")
        server = _browser_server(ctx, engine, mode)
        tool = str(args.get("tool") or "")
        payload = args.get("arguments") or {}
        if not tool:
            return ToolResult("tool is required", is_error=True)
        if not isinstance(payload, dict):
            return ToolResult("arguments must be an object", is_error=True)
        return _mcp(ctx, server, tool, payload)

    def proxy_control(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        action = str(args.get("action") or "")
        if not action:
            return ToolResult("action is required", is_error=True)
        payload = args.get("payload")
        if payload is not None and not isinstance(payload, dict):
            return ToolResult("payload must be an object", is_error=True)
        return _mcp(ctx, "mitm-studio", "mitm_studio", {"action": action, "payload": payload})

    return [
        ToolSpec(
            name="browser_open",
            description="Open an in-scope URL in Playwright or Chrome DevTools, choosing a headless or headed server profile.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "engine": {"type": "string", "enum": ["playwright", "chrome-devtools"]},
                    "mode": {"type": "string", "enum": ["headless", "headed"]},
                },
                "required": ["url"],
            },
            handler=browser_open,
            action="recon",
        ),
        ToolSpec(
            name="browser_action",
            description="Call a browser MCP tool (snapshot, click, network requests, evaluate) with an explicit engine and mode.",
            parameters={
                "type": "object",
                "properties": {
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                    "engine": {"type": "string", "enum": ["playwright", "chrome-devtools"]},
                    "mode": {"type": "string", "enum": ["headless", "headed"]},
                },
                "required": ["tool"],
            },
            handler=browser_action,
            action="recon",
        ),
        ToolSpec(
            name="proxy_control",
            description="Control the local MITM Studio proxy: start/stop, traffic, rules, edits, and sending.",
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "payload": {"type": "object"},
                },
                "required": ["action"],
            },
            handler=proxy_control,
            action="recon",
        ),
    ]
