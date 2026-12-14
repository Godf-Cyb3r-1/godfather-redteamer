"""Mandatory skills -> plan -> execute workflow state and gate."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class WorkflowState:
    skills_reviewed: bool = False
    plan_recorded: bool = False
    skills: list[str] = field(default_factory=list)
    objective: str = ""
    steps: list[str] = field(default_factory=list)


SKILL_TOOLS = {"skills_plan", "skill", "list_skills"}
PLAN_TOOLS = {"workflow_plan"}
READ_ONLY_TOOLS = {
    "scope_status",
    "session_info",
    "list_tools",
    "list_skills",
    "list_obligations",
    "next_obligations",
    "coverage_stats",
    "coverage_audit",
    "plan_stats",
    "next_actions",
    "campaign_status",
    "campaign_next",
    "campaign_plan",
    "list_findings",
    "get_finding",
    "finding_stats",
    "list_evidence",
    "read_evidence",
    "knowledge_recall",
    "knowledge_chain",
    "knowledge_neighbors",
    "tool_status",
    "tool_plan",
    "tools_recommend",
    "tools_check",
    "mcp_list_tools",
    "finish",
}


def check_workflow(workflow: WorkflowState | None, name: str) -> tuple[bool, str]:
    """Return (allowed, reason) for the current workflow stage."""
    if workflow is None or workflow.plan_recorded:
        return True, ""
    if not workflow.skills_reviewed:
        if name in SKILL_TOOLS or name in READ_ONLY_TOOLS:
            return True, ""
        return (
            False,
            "skills review missing. Call skills_plan(task=...) or skill(id=...) first, "
            "record the skill IDs, then call workflow_plan.",
        )
    if name in SKILL_TOOLS or name in PLAN_TOOLS or name in READ_ONLY_TOOLS:
        return True, ""
    return (
        False,
        "plan missing. Call workflow_plan(objective=..., skills=[...], steps=[...], "
        "obligations=[...]) before executing or delegating.",
    )
