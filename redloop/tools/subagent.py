"""Subagent delegation as a tool."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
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


def build_parallel_subagent_tool() -> ToolSpec:
    def run_one(ctx: ToolContext, role: str, task: str, max_turns: int) -> dict[str, Any]:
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
        summary = loop.run(task, max_turns=max_turns)
        findings = [f for f in FindingStore(ctx.engagement_dir).list(limit=500) if f.get("session_id") == child.id]
        return {
            "role": role,
            "session_id": child.id,
            "summary": summary,
            "findings": [
                {"id": f["id"], "title": f["title"], "severity": f["severity"], "status": f["status"]}
                for f in findings
            ],
        }

    def spawn_many(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        tasks = args.get("tasks") or []
        if not isinstance(tasks, list) or not tasks:
            return ToolResult("tasks is required", is_error=True)
        if ctx.depth >= ctx.config.max_subagent_depth:
            return ToolResult("subagent depth limit reached", is_error=True)
        limit = min(len(tasks), max(1, int(ctx.config.parallel_workers)))
        prepared = []
        for item in tasks[:limit]:
            role = str((item or {}).get("role") or "").lower()
            task = str((item or {}).get("task") or "").strip()
            if role not in ROLE_DESCRIPTIONS or not task:
                return ToolResult(f"invalid worker task: {item!r}", is_error=True)
            try:
                max_turns = min(max(int((item or {}).get("max_turns") or 10), 1), 30)
            except (TypeError, ValueError):
                max_turns = 10
            prepared.append((role, task, max_turns))
        results = []
        with ThreadPoolExecutor(max_workers=limit) as pool:
            futures = {pool.submit(run_one, ctx, role, task, turns): role for role, task, turns in prepared}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    results.append({"role": futures[future], "error": f"{type(exc).__name__}: {exc}"})
        return ToolResult(json_dumps({"workers": results}), meta={"workers": len(results)})

    return ToolSpec(
        name="spawn_workers",
        description="Run multiple specialist child sessions concurrently (recon/analyst/exploit/validator), each with its own session and restricted tools.",
        parameters={
            "type": "object",
            "properties": {
                "tasks": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "role": {"type": "string", "enum": sorted(ROLE_DESCRIPTIONS)},
                            "task": {"type": "string"},
                            "max_turns": {"type": "integer"},
                        },
                        "required": ["role", "task"],
                    },
                }
            },
            "required": ["tasks"],
        },
        handler=spawn_many,
        action="subagent",
    )
