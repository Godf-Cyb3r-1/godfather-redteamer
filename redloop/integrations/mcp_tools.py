"""Wrappers for the local knowledge/skills/tooling MCP servers."""

from __future__ import annotations

import hashlib
from typing import Any

from ..config import Config
from ..mcp_client import MCPManager
from ..tools.base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps
from ..world import schema

PHASE_VALUES = ["scope", "map", "hunt", "support", "escalate", "validate", "report"]
PHASE_ALIASES = {
    "scope": "scope",
    "intake": "scope",
    "setup": "scope",
    "map": "map",
    "recon": "map",
    "reconnaissance": "map",
    "surface": "map",
    "mapping": "map",
    "enumeration": "map",
    "discovery": "map",
    "hunt": "hunt",
    "test": "hunt",
    "testing": "hunt",
    "exploit": "hunt",
    "exploitation": "hunt",
    "attack": "hunt",
    "support": "support",
    "escalate": "escalate",
    "escalation": "escalate",
    "validate": "validate",
    "validation": "validate",
    "verify": "validate",
    "verification": "validate",
    "report": "report",
    "reporting": "report",
}


def _normalize_phase(value: Any) -> str:
    text = str(value or "").strip().lower().replace(" ", "-")
    if not text:
        return ""
    if text in PHASE_VALUES:
        return text
    return PHASE_ALIASES.get(text, "")


def _mcp(
    ctx: ToolContext | None,
    manager: Any,
    server: str,
    tool: str,
    arguments: dict[str, Any],
) -> ToolResult:
    if ctx is None or not ctx.config.allow_mcp:
        return ToolResult("MCP is disabled (use --allow-mcp)", is_error=True)
    if server not in (ctx.config.mcp_servers or {}):
        return ToolResult(f"MCP server {server!r} is not configured", is_error=True)
    allowed = (ctx.config.mcp_allowed or {}).get(server)
    if allowed is None:
        return ToolResult(f"MCP server {server!r} has no allowlist entry", is_error=True)
    if "*" not in allowed and tool not in allowed:
        return ToolResult(f"MCP tool {server}/{tool} is not allowlisted", is_error=True)
    if ctx.registry is not None:
        result = ctx.registry.execute(
            "mcp_call",
            {"server": server, "tool": tool, "arguments": arguments},
            ctx,
        )
        if not (result.is_error and str(result.content).startswith("Unknown tool: mcp_call")):
            return result
    if manager is None or not hasattr(manager, "call"):
        return ToolResult("MCP call bridge is unavailable", is_error=True)
    from ..mcp_client import MCPError
    from ..tools.mcp import _content_text

    try:
        raw = manager.call(server, tool, arguments)
    except MCPError as exc:
        return ToolResult(str(exc), is_error=True)
    return ToolResult(
        _content_text(raw),
        is_error=bool(raw.get("isError")),
        meta={"server": server, "tool": tool},
    )


def build_mcp_integration_tools(manager: MCPManager | None, config: Config) -> list[ToolSpec]:
    if manager is None:
        return []

    def knowledge_recall(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        payload = {"question": str(args.get("question") or "")}
        if args.get("repo"):
            payload["repo"] = str(args["repo"])
        payload["max_tokens"] = int(args.get("max_tokens") or 2500)
        return _mcp(ctx, manager, "graphicle", "recall_project", payload)

    def knowledge_ingest(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        question = str(args.get("question") or "")
        if not question:
            return ToolResult("question is required", is_error=True)
        payload = {"question": question, "max_tokens": int(args.get("max_tokens") or 2500)}
        if args.get("repo"):
            payload["repo"] = str(args["repo"])
        result = _mcp(ctx, manager, "graphicle", "recall_project", payload)
        if result.is_error:
            return result
        if ctx.graph is None:
            return ToolResult("graph is not available", is_error=True)
        node_id = "knowledge:" + hashlib.sha256(question.encode()).hexdigest()[:16]
        ctx.graph.upsert_node(
            node_id,
            schema.KNOWLEDGE,
            question[:200],
            props={"text": result.content[:20000], "source": "graphicle"},
            provenance=[f"session:{ctx.session.id}"],
        )
        ctx.graph.upsert_edge(f"session:{ctx.session.id}", node_id, schema.INFORMS)
        return ToolResult(json_dumps({"node": node_id, "chars": len(result.content), "content": result.content[:4000]}))

    def knowledge_chain(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        payload = {
            "source": str(args.get("source") or ""),
            "target": str(args.get("target") or ""),
            "max_hops": int(args.get("max_hops") or 8),
        }
        if args.get("repo"):
            payload["repo"] = str(args["repo"])
        return _mcp(ctx, manager, "graphicle", "shortest_path", payload)

    def knowledge_neighbors(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        payload = {"label": str(args.get("label") or args.get("node_id") or "")}
        if args.get("repo"):
            payload["repo"] = str(args["repo"])
        payload["token_budget"] = int(args.get("token_budget") or 1500)
        return _mcp(ctx, manager, "graphicle", "get_neighbors", payload)

    def skills_plan(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        payload = {
            "task": str(args.get("task") or ""),
            "authorized": True,
            "max_load": int(args.get("max_load") or 3),
        }
        phase = _normalize_phase(args.get("phase"))
        if phase:
            payload["phase"] = phase
        if args.get("hints"):
            payload["hints"] = list(args["hints"])
        result = _mcp(ctx, manager, "skills-picker", "plan_skills", payload)
        installed = str(getattr(ctx, "skills_index", "") or "").strip()
        if result.is_error or not installed:
            return result
        # The external catalog may recommend cards that are not installed in
        # this runtime. Show the exact local ids so `skill` calls succeed.
        return ToolResult(
            result.content
            + "\n\n[INSTALLED REDLOOP SKILLS — pass these exact ids to `skill`]\n"
            + installed,
            meta=result.meta,
            evidence_id=result.evidence_id,
        )

    def tools_recommend(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        payload = {"task": str(args.get("task") or "")}
        if args.get("installed_only"):
            payload["installed_only"] = True
        return _mcp(ctx, manager, "tool-enforcer", "recommend_tools", payload)

    def tools_check(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return _mcp(ctx, manager, "tool-enforcer", "check_tools", {"names": list(args.get("names") or [])})

    return [
        ToolSpec(
            name="knowledge_recall",
            description="Retrieve source evidence and reviewed memory from the local project knowledge graph (graphicle).",
            parameters={
                "type": "object",
                "properties": {
                    "question": {"type": "string"},
                    "repo": {"type": "string"},
                    "max_tokens": {"type": "integer"},
                },
                "required": ["question"],
            },
            handler=knowledge_recall,
            action="local",
        ),
        ToolSpec(
            name="knowledge_chain",
            description="Find the shortest path between two concepts in the local code graph (graphicle).",
            parameters={
                "type": "object",
                "properties": {
                    "source": {"type": "string"},
                    "target": {"type": "string"},
                    "repo": {"type": "string"},
                    "max_hops": {"type": "integer"},
                },
                "required": ["source", "target"],
            },
            handler=knowledge_chain,
            action="local",
        ),
        ToolSpec(
            name="knowledge_ingest",
            description="Recall source evidence from graphicle and store it as a Knowledge node for chain correlation.",
            parameters={
                "type": "object",
                "properties": {
                    "question": {"type": "string"},
                    "repo": {"type": "string"},
                    "max_tokens": {"type": "integer"},
                },
                "required": ["question"],
            },
            handler=knowledge_ingest,
            action="local",
        ),
        ToolSpec(
            name="knowledge_neighbors",
            description="List graph neighbors of a node in the local code graph (graphicle).",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string"},
                    "node_id": {"type": "string"},
                    "repo": {"type": "string"},
                    "token_budget": {"type": "integer"},
                },
            },
            handler=knowledge_neighbors,
            action="local",
        ),
        ToolSpec(
            name="skills_plan",
            description=(
                "Ask the local skills index for the phased skill plan, cards to load now, "
                "and next milestone. phase is one of scope, map, hunt, support, escalate, "
                "validate, report; recon/surface are accepted and mapped to map."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "task": {"type": "string"},
                    "phase": {"type": "string"},
                    "hints": {"type": "array", "items": {"type": "string"}},
                    "max_load": {"type": "integer"},
                },
                "required": ["task"],
            },
            handler=skills_plan,
            action="local",
        ),
        ToolSpec(
            name="tools_recommend",
            description="Map a testing task to external tools from the local catalog (tool-enforcer), with install plans.",
            parameters={
                "type": "object",
                "properties": {
                    "task": {"type": "string"},
                    "installed_only": {"type": "boolean"},
                },
                "required": ["task"],
            },
            handler=tools_recommend,
            action="local",
        ),
        ToolSpec(
            name="tools_check",
            description="Check whether named external tools are installed on this machine.",
            parameters={
                "type": "object",
                "properties": {"names": {"type": "array", "items": {"type": "string"}}},
                "required": ["names"],
            },
            handler=tools_check,
            action="local",
        ),
    ]
