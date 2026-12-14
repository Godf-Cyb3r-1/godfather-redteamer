"""Classify user chat intent and answer status questions from local state.

A chat question such as "how many findings?" must not launch a new campaign.
The UI and CLI route questions here, where the answer comes from the finding
store, coverage store, campaign plan, graph, and session log. Nothing is sent to
the target and no model call is made.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from .campaign import CampaignStore, PHASES
from .coverage.obligations import ObligationStore
from .findings import FindingStore
from .session import Session
from .world import schema
from .world.graph import GraphStore

QUESTION_STARTS = (
    "any",
    "what",
    "which",
    "how many",
    "how much",
    "show",
    "list",
    "status",
    "summary",
    "progress",
    "coverage",
    "report",
    "phase",
    "tasks",
    "where",
    "did you",
    "have you",
    "is there",
    "are there",
)
RUN_STARTS = (
    "run",
    "start",
    "scan",
    "continue",
    "resume",
    "go",
    "proceed",
    "test",
    "exploit",
    "validate",
    "recon",
    "map",
    "crawl",
    "enumerate",
    "hunt",
    "investigate",
    "check",
    "find",
    "search",
    "probe",
    "fuzz",
)


def classify_intent(text: str) -> str:
    """Return btw, question, run, objective, or empty."""
    raw = str(text or "").strip()
    if not raw:
        return "empty"
    lowered = raw.lower()
    if lowered.startswith("/btw"):
        return "btw"
    normalized = lowered.strip(" \t\r\n?!.")
    if not normalized:
        return "empty"
    if normalized in {
        "findings",
        "results",
        "status",
        "progress",
        "summary",
        "coverage",
        "report",
        "tasks",
        "next",
        "campaign",
    }:
        return "question"
    if any(normalized.startswith(start + " ") or normalized == start for start in QUESTION_STARTS):
        return "question"
    if re.search(
        r"\b(how many|how much|any|count|number of|status of|what about|show me|list the)\b",
        normalized,
    ) and re.search(
        r"\b(findings?|results?|issues?|bugs?|vulns?|vulnerabilities?|endpoints?|hosts?|coverage|tasks?|campaign)\b",
        normalized,
    ):
        return "question"
    if re.match(
        r"^(run|start|scan|continue|resume|go|proceed|test|exploit|validate|recon|map|crawl|enumerate|hunt|investigate|check|find|search|probe|fuzz)\b",
        normalized,
    ):
        return "run"
    return "objective"


def load_session(home: str | Path, session_id: str | None = None) -> Session | None:
    base = Path(home)
    if session_id:
        try:
            return Session.load(base, session_id)
        except Exception:
            return None
    try:
        rows = Session.list(base, limit=1)
    except Exception:
        return None
    if not rows:
        return None
    try:
        return Session.load(base, rows[0]["id"])
    except Exception:
        return None


def campaign_phase(store: CampaignStore) -> str:
    for phase in PHASES:
        tasks = store.list(phase=phase)
        if any(task["status"] in {"pending", "running"} for task in tasks):
            return phase
    return "done" if store.count() else "none"


def _findings_block(engagement_dir: Path) -> list[str]:
    try:
        findings = FindingStore(engagement_dir).list(limit=1000)
    except Exception:
        return ["**Findings:** unavailable."]
    if not findings:
        return ["**Findings:** none recorded."]
    by_severity = Counter(str(f.get("severity") or "info") for f in findings)
    actionable = [
        f
        for f in findings
        if str(f.get("severity") or "").lower() != "info"
        and str(f.get("status") or "").lower() == "confirmed"
    ]
    severity_text = ", ".join(
        f"{count} {name}"
        for name, count in sorted(
            by_severity.items(),
            key=lambda item: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(item[0], 5),
        )
    )
    lines = [
        f"**Findings:** {len(findings)} total; {len(actionable)} actionable confirmed; {severity_text}."
    ]
    for finding in findings[:6]:
        lines.append(
            f"- `{finding.get('id')}` {finding.get('title')} "
            f"({finding.get('severity')}, {finding.get('status')})"
        )
    return lines


def _coverage_block(engagement_dir: Path) -> list[str]:
    try:
        stats = ObligationStore(engagement_dir).stats()
    except Exception:
        return []
    by_status = stats.get("by_status") or {}
    total = int(stats.get("total") or 0)
    closed = int(by_status.get("covered") or 0) + int(by_status.get("na") or 0)
    open_count = int(by_status.get("open") or 0) + int(by_status.get("inconclusive") or 0)
    ratio = float(stats.get("coverage_ratio") or 0.0)
    return [
        f"**Coverage:** {closed}/{total} closed ({ratio:.1%}); "
        f"{open_count} open; {int(by_status.get('blocked') or 0)} blocked."
    ]


def _surface_block(engagement_dir: Path) -> list[str]:
    graph_path = engagement_dir / "graph.db"
    if not graph_path.exists():
        return []
    try:
        graph = GraphStore(graph_path)
        hosts = graph.list_nodes(schema.HOST, limit=10000)
        endpoints = graph.list_nodes(schema.ENDPOINT, limit=10000)
        parameters = graph.list_nodes(schema.PARAMETER, limit=10000)
    except Exception:
        return []
    return [
        f"**Surface:** {len(hosts)} hosts, {len(endpoints)} endpoints, {len(parameters)} parameters."
    ]


def _campaign_block(engagement_dir: Path) -> list[str]:
    campaign_path = engagement_dir / "campaign.db"
    if not campaign_path.exists():
        return []
    try:
        store = CampaignStore(engagement_dir)
        counts = store.counts().get("by_status") or {}
        phase = campaign_phase(store)
    except Exception:
        return []
    lines = [
        f"**Campaign:** phase {phase}; {int(counts.get('pending') or 0)} pending, "
        f"{int(counts.get('running') or 0)} running, {int(counts.get('done') or 0)} done, "
        f"{int(counts.get('blocked') or 0)} blocked."
    ]
    if phase not in {"done", "none"}:
        try:
            tasks = [
                task
                for task in store.list(phase=phase)
                if task["status"] in {"pending", "running"}
            ][:3]
        except Exception:
            tasks = []
        for task in tasks:
            lines.append(f"- next: {task.get('role')} — {task.get('objective')}")
    return lines


def _run_block(session: Session) -> list[str]:
    try:
        events = list(session.events())
    except Exception:
        return []
    ends = [event for event in events if event.get("type") == "continuous/end"]
    if ends:
        data = ends[-1].get("data") or {}
        cycles = data.get("cycles") or []
        return [
            f"**Last run:** stop={data.get('stop_reason') or 'unknown'}, "
            f"cycles={len(cycles)}, elapsed={round(float(data.get('elapsed_seconds') or 0))}s."
        ]
    turns = [event for event in events if event.get("type") == "turn/end"]
    if turns:
        data = turns[-1].get("data") or {}
        return [f"**Last turn:** {data.get('reason') or 'unknown'}."]
    return []


def answer_state(
    home: str | Path,
    session_id: str | None = None,
    active: bool | None = None,
    question: str = "",
) -> str:
    """Answer a findings/coverage/campaign/status question from local state."""
    session = load_session(home, session_id)
    if session is None:
        return (
            "No engagement session yet. Add a target and start a run; after that I can answer "
            "findings, coverage, campaign, and surface questions from its state."
        )
    engagement_dir = Path(session.engagement_dir)
    lines: list[str] = []
    if active is not None:
        lines.append(f"**Run:** {'active' if active else 'stopped'}.")
    lines.extend(_findings_block(engagement_dir))
    lines.extend(_coverage_block(engagement_dir))
    lines.extend(_surface_block(engagement_dir))
    lines.extend(_campaign_block(engagement_dir))
    lines.extend(_run_block(session))
    return "\n".join(lines)
