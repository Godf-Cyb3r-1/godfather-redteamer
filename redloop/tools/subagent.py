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
from ..workflow import WorkflowState

QA_LABELS = ("WHAT:", "HOW:", "WHY:", "EVIDENCE:", "GAPS:")


def _qa_gaps(summary: str, child: Session, findings: list[dict[str, Any]]) -> list[str]:
    gaps = []
    upper = (summary or "").upper()
    for label in QA_LABELS:
        if label not in upper:
            gaps.append(f"missing section {label}")
    if len(summary or "") < 80:
        gaps.append("summary is too short to explain the work")
    if not findings and "EV_" not in upper and "FIND_" not in upper:
        gaps.append("no evidence IDs, finding IDs, or recorded findings")
    calls = sum(1 for event in child.events() if event.get("type") == "tool/call")
    if calls == 0:
        gaps.append("no tool calls were made")
    return gaps


def _finish_status(child: Session) -> str:
    status = "complete"
    for event in child.events():
        if event.get("type") != "tool/result":
            continue
        data = event.get("data") or {}
        if data.get("name") != "finish":
            continue
        status = str((data.get("meta") or {}).get("status") or status)
    return status


def _qa_feedback(task: str, gaps: list[str]) -> str:
    lines = [
        "DELEGATION QA FAILED. Your previous answer did not satisfy the lead.",
        f"Original objective: {task}",
        "Fix these gaps:",
        *[f"- {gap}" for gap in gaps],
        "Continue the work with tools. Do not just describe it. End with WHAT/HOW/WHY/EVIDENCE/GAPS.",
    ]
    return "\n".join(lines)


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
            mcp_summary=", ".join(sorted((ctx.config.mcp_servers or {}).keys())),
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
            engagement_dir_override=ctx.session.engagement_dir,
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
            cookies=ctx.cookies,
            signals=ctx.signals,
            knowledge=ctx.knowledge,
            workflow=WorkflowState(),
            lessons=ctx.lessons,
        )
        try:
            summary = loop.run(task, max_turns=max_turns)
        except Exception as exc:  # noqa: BLE001
            return ToolResult(f"subagent {role} failed: {type(exc).__name__}: {exc}", is_error=True)

        findings = [f for f in FindingStore(ctx.engagement_dir).list(limit=500) if f.get("session_id") == child.id]
        qa_rounds = 0
        qa_gaps = _qa_gaps(summary, child, findings)
        while qa_gaps and qa_rounds < max(0, int(ctx.config.delegation_qa_rounds)):
            qa_rounds += 1
            summary = loop.run(_qa_feedback(task, qa_gaps), max_turns=max_turns)
            findings = [f for f in FindingStore(ctx.engagement_dir).list(limit=500) if f.get("session_id") == child.id]
            qa_gaps = _qa_gaps(summary, child, findings)
        if qa_gaps and ctx.lessons is not None:
            try:
                ctx.lessons.record(
                    "Delegation QA gap: " + "; ".join(qa_gaps),
                    tags=["delegation", "qa"],
                    applies_to=["recon", "surface", "test", "validate", "report"],
                    source=f"subagent:{role}",
                )
            except Exception:
                pass
        return ToolResult(
            json_dumps(
                {
                    "role": role,
                    "session_id": child.id,
                    "status": _finish_status(child),
                    "summary": summary,
                    "qa_rounds": qa_rounds,
                    "qa_gaps": qa_gaps,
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
            meta={"child_session": child.id, "role": role, "qa_rounds": qa_rounds},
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
            mcp_summary=", ".join(sorted((ctx.config.mcp_servers or {}).keys())),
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
            engagement_dir_override=ctx.session.engagement_dir,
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
            cookies=ctx.cookies,
            signals=ctx.signals,
            knowledge=ctx.knowledge,
            workflow=WorkflowState(),
            lessons=ctx.lessons,
        )
        summary = loop.run(task, max_turns=max_turns)
        findings = [f for f in FindingStore(ctx.engagement_dir).list(limit=500) if f.get("session_id") == child.id]
        qa_rounds = 0
        qa_gaps = _qa_gaps(summary, child, findings)
        while qa_gaps and qa_rounds < max(0, int(ctx.config.delegation_qa_rounds)):
            qa_rounds += 1
            summary = loop.run(_qa_feedback(task, qa_gaps), max_turns=max_turns)
            findings = [f for f in FindingStore(ctx.engagement_dir).list(limit=500) if f.get("session_id") == child.id]
            qa_gaps = _qa_gaps(summary, child, findings)
        if qa_gaps and ctx.lessons is not None:
            try:
                ctx.lessons.record(
                    "Delegation QA gap: " + "; ".join(qa_gaps),
                    tags=["delegation", "qa"],
                    applies_to=["recon", "surface", "test", "validate", "report"],
                    source=f"subagent:{role}",
                )
            except Exception:
                pass
        return {
            "role": role,
            "session_id": child.id,
            "status": _finish_status(child),
            "summary": summary,
            "qa_rounds": qa_rounds,
            "qa_gaps": qa_gaps,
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
