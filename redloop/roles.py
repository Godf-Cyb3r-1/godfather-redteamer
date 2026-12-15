"""Specialist roles and their tool scopes."""

from __future__ import annotations

_HARNESS = {
    "finish",
    "skill",
    "list_skills",
    "workflow_plan",
    "record_lesson",
    "list_lessons",
    "capture_evidence",
    "list_evidence",
    "read_evidence",
    "proof_frame",
    "record_finding",
    "list_findings",
    "get_finding",
    "update_finding",
    "finding_stats",
    "list_obligations",
    "next_obligations",
    "update_obligation",
    "coverage_stats",
    "coverage_audit",
    "mcp_list_tools",
    "mcp_call",
    "sandbox_backends",
    "sandboxed_shell",
    "instabox_shell",
    "shell",
}

ROLE_TOOL_SETS: dict[str, set[str] | None] = {
    "lead": None,
    "recon": set(_HARNESS),
    "analyst": set(_HARNESS)
    | {"chain_analysis", "chain_execute", "next_actions", "plan_stats"},
    "exploit": set(_HARNESS)
    | {"chain_analysis", "chain_execute", "next_actions", "plan_stats"},
    "validator": set(_HARNESS)
    | {"chain_analysis", "chain_execute", "next_actions", "plan_stats"},
    "reporter": {
        "finish",
        "skill",
        "list_skills",
        "workflow_plan",
        "record_lesson",
        "list_lessons",
        "proof_frame",
        "list_evidence",
        "read_evidence",
        "list_findings",
        "get_finding",
        "finding_stats",
        "list_obligations",
        "coverage_stats",
        "coverage_audit",
        "chain_analysis",
        "write_report",
    },
}

ROLE_DESCRIPTIONS = {
    "recon": "Map the assigned target surface using MCP browser/traffic servers and tool-enforcer-selected CLI tools in a Docker sandbox.",
    "analyst": "Drive observations to evidence-backed findings using tool-enforcer-selected tools and MCP browser/traffic servers.",
    "exploit": "Authorized red-team exploitation to the strongest demonstrable impact using MCP browser/traffic servers and sandboxed CLI tools.",
    "validator": "Independent reproduction with annotated proof frames, CVSS, severity, and OWASP mapping.",
    "reporter": "Human-toned HTML/LaTeX report with cover, executive summary, OWASP matrix, and detailed findings.",
}
