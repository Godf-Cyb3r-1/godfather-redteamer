"""Model-facing workflow plan recorder."""

from __future__ import annotations

from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def build_workflow_tool() -> ToolSpec:
    def workflow_plan(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        workflow = ctx.workflow
        if workflow is None:
            return ToolResult("workflow state is not enabled for this run", is_error=True)
        if not workflow.skills_reviewed:
            return ToolResult(
                "Call skills_plan(task=...) or skill(id=...) and review the skill output first.",
                is_error=True,
                meta={"workflow_gate": True},
            )
        objective = str(args.get("objective") or "").strip()
        steps = [str(item).strip() for item in (args.get("steps") or []) if str(item).strip()]
        skills = [str(item).strip() for item in (args.get("skills") or []) if str(item).strip()]
        obligations = [str(item).strip() for item in (args.get("obligations") or []) if str(item).strip()]
        cited_lessons = [str(item).strip() for item in (args.get("lessons") or []) if str(item).strip()]
        if not objective:
            return ToolResult("objective is required", is_error=True)
        if not steps:
            return ToolResult("steps must contain at least one action", is_error=True)
        if not skills:
            skills = ["none"]
        if ctx.lessons is not None:
            applicable = ctx.lessons.top(limit=10)
            applicable_ids = {str(row["id"]) for row in applicable}
            if applicable_ids and not (set(cited_lessons) & applicable_ids):
                return ToolResult(
                    "Cite at least one applicable learned lesson ID in `lessons` "
                    "(see [LEARNED LESSONS] in the prompt) before recording the plan.",
                    is_error=True,
                    meta={"workflow_gate": True},
                )
        workflow.objective = objective
        workflow.skills = skills
        workflow.steps = steps
        workflow.lessons = cited_lessons
        workflow.plan_recorded = True
        ctx.session.append(
            "workflow/plan",
            {
                "objective": objective,
                "skills": skills,
                "lessons": cited_lessons,
                "steps": steps,
                "obligations": obligations,
            },
        )
        return ToolResult(
            json_dumps(
                {
                    "recorded": True,
                    "objective": objective,
                    "skills": skills,
                    "lessons": cited_lessons,
                    "steps": steps,
                    "obligations": obligations,
                }
            ),
            meta={"workflow_plan": True},
        )

    return ToolSpec(
        name="workflow_plan",
        description=(
            "Record the mandatory workflow plan after reviewing skills. "
            "Provide the objective, skills used, learned lesson IDs being applied, "
            "ordered steps, and obligation IDs."
        ),
        parameters={
            "type": "object",
            "properties": {
                "objective": {"type": "string"},
                "skills": {"type": "array", "items": {"type": "string"}},
                "lessons": {"type": "array", "items": {"type": "string"}},
                "steps": {"type": "array", "items": {"type": "string"}},
                "obligations": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["objective", "steps"],
        },
        handler=workflow_plan,
        action="local",
    )
