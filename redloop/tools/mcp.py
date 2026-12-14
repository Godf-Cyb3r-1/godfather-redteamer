"""MCP tools: discovery and calls, gated by allowlists."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..mcp_client import MCPError
from ..mcp_scope import check_mcp_call
from ..util import json_dumps


def _content_text(result: dict[str, Any]) -> str:
    parts = []
    for block in result.get("content") or []:
        if not isinstance(block, dict):
            parts.append(str(block))
            continue
        btype = block.get("type")
        if btype == "text":
            parts.append(str(block.get("text") or ""))
        elif btype in {"image", "audio"}:
            parts.append(f"[{btype}: {block.get('mimeType', 'unknown')}]")
        elif btype == "resource":
            resource = block.get("resource") or {}
            parts.append(str(resource.get("text") or resource.get("uri") or "[resource]"))
        else:
            parts.append(json_dumps(block))
    has_text = any(part.strip() and not part.startswith("[") for part in parts)
    if result.get("structuredContent") is not None and not has_text:
        parts.append(json_dumps(result["structuredContent"]))
    return "\n".join(parts).strip() or "(no content)"


def build_mcp_tools(manager: Any) -> list[ToolSpec]:
    def mcp_list_tools(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        server = str(args.get("server") or "")
        try:
            tools = manager.list_tools(server)
        except MCPError as exc:
            return ToolResult(str(exc), is_error=True)
        rows = [
            {
                "name": t.get("name"),
                "description": (t.get("description") or "")[:300],
                "inputSchema": t.get("inputSchema"),
            }
            for t in tools
        ]
        return ToolResult(json_dumps({"server": server, "count": len(rows), "tools": rows}))

    def mcp_call(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        server = str(args.get("server") or "")
        tool = str(args.get("tool") or "")
        arguments = args.get("arguments") or {}
        if not isinstance(arguments, dict):
            return ToolResult("arguments must be an object", is_error=True)
        denial = check_mcp_call(ctx, server, tool, arguments)
        if denial:
            return ToolResult(denial, is_error=True, meta={"scope_denied": True})
        try:
            result = manager.call(server, tool, arguments)
        except MCPError as exc:
            return ToolResult(str(exc), is_error=True)
        text = _content_text(result)
        return ToolResult(text, is_error=bool(result.get("isError")), meta={"server": server, "tool": tool})

    return [
        ToolSpec(
            name="mcp_list_tools",
            description="List tools exposed by a configured MCP server.",
            parameters={
                "type": "object",
                "properties": {"server": {"type": "string"}},
                "required": ["server"],
            },
            handler=mcp_list_tools,
            action="mcp",
        ),
        ToolSpec(
            name="mcp_call",
            description="Call a tool on a configured MCP server. Server/tool must be allowlisted or approved.",
            parameters={
                "type": "object",
                "properties": {
                    "server": {"type": "string"},
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["server", "tool"],
            },
            handler=mcp_call,
            action="mcp",
        ),
    ]
