"""Subagent delegation as a tool."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..findings import FindingStore
from ..loop import AgentLoop
from ..policy import AutoApprover, DenyApprover, Policy
from ..prompts import build_system_prompt
from ..roles import ROLE_DESCRIPTIONS, ROLE_TOOL_SETS
from ..session import Session
from ..util import json_dumps


def build_subagent_tool() -> ToolSpec:
    def spawn(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        role = str(args.get("role") or "").lower()
        task = str(args.get("task") or "").strip()
        if role not in ROLE_DESCRIPTIONS:
            return ToolResult(
                f"unknown role {role!r}; choose one of {sorted(ROLE_DESCRIPTIONS)}", is_error=True
            )
        if not task:
            return ToolResult("task is required", is_error=True)
        if ctx.depth >= ctx.config.max_subagent_depth:
            return ToolResult("subagent depth limit reached", is_error=True)
        try:
            max_turns = min(max(int(args.get("max_turns") or 12), 1), 30)
        except (TypeError, ValueError):
            max_turns = 12

        allowed = ROLE_TOOL_SETS.get(role)
        child_registry = ctx.registry.subset(allowed)
        child_prompt = build_system_prompt(
            role,
            ctx.scope,
            ctx.config,
            child_registry.names(),
            mcp_summary="",
            skills_index=ctx.skills_index,
        )
        child = Session.create(
            home=ctx.config.home,
            task=task,
            role=role,
            provider_name=getattr(ctx.provider, "name", "unknown"),
            model=ctx.config.model,
            scope=ctx.scope,
            system_prompt=child_prompt,
            cwd=ctx.config.workspace,
            parent=ctx.session.id,
        )
        if isinstance(ctx.approver, AutoApprover):
            approver = AutoApprover(ctx.approver.allow)
        else:
            # A child must not block the parent's terminal on approval prompts.
            approver = DenyApprover()
        child_policy = Policy(ctx.config, ctx.scope, approver, depth=ctx.depth + 1)
        loop = AgentLoop(
            session=child,
            provider=ctx.provider,
            registry=child_registry,
            scope=ctx.scope,
            config=ctx.config,
            role=role,
            policy=child_policy,
            system_prompt=child_prompt,
            depth=ctx.depth + 1,
            skills_index=ctx.skills_index,
            graph=ctx.graph,
            coverage=ctx.coverage,
            context_store=ctx.context_store,
        )
        try:
            summary = loop.run(task, max_turns=max_turns)
        except Exception as exc:  # noqa: BLE001
            return ToolResult(f"subagent {role} failed: {type(exc).__name__}: {exc}", is_error=True)

        findings = [f for f in FindingStore(ctx.engagement_dir).list(limit=500) if f.get("session_id") == child.id]
        return ToolResult(
            json_dumps(
                {
                    "role": role,
                    "session_id": child.id,
                    "summary": summary,
                    "findings": [
                        {
                            "id": f["id"],
                            "title": f["title"],
                            "severity": f["severity"],
                            "status": f["status"],
                        }
                        for f in findings
                    ],
                }
            ),
            meta={"child_session": child.id, "role": role},
        )

    return ToolSpec(
        name="spawn_subagent",
        description=(
            "Start a specialist child session with a narrower tool set and return its summary. "
            "Roles: " + ", ".join(f"{k} ({v})" for k, v in ROLE_DESCRIPTIONS.items())
        ),
        parameters={
            "type": "object",
            "properties": {
                "role": {"type": "string", "enum": sorted(ROLE_DESCRIPTIONS)},
                "task": {"type": "string"},
                "max_turns": {"type": "integer"},
            },
            "required": ["role", "task"],
        },
        handler=spawn,
        action="subagent",
    )
