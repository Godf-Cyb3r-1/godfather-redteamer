"""Classify chat intent and answer from local state.

The chat surface must decide whether a message is a status question, a control
command, a side note, a greeting, or a new campaign objective. State questions
are answered locally without a model call or target traffic. General questions
fall back to a read-only model answer in the web UI. Objectives are handed back
to the normal run/campaign path.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .campaign import CampaignStore, PHASES
from .coverage.obligations import ObligationStore
from .findings import FindingStore
from .session import Session
from .world import schema
from .world.graph import GraphStore


@dataclass(frozen=True)
class Intent:
    kind: str  # btw | question | stop | greeting | help | run | objective | empty
    topic: str = "general"
    topics: tuple[str, ...] = ()
    reason: str = ""


TOPIC_PATTERNS: tuple[tuple[str, str], ...] = (
    ("findings", r"\b(findings?|results?|issues?|bugs?|vulns?|vulnerabilities?)\b"),
    ("coverage", r"\b(coverage|obligations?|gaps?|covered|closed|na)\b"),
    ("campaign", r"\b(campaign|phase|tasks?|next|orchestrat\w*|plan)\b"),
    ("surface", r"\b(surface|hosts?|endpoints?|parameters?|assets?|recon)\b"),
    ("report", r"\b(report|writeup|write-up)\b"),
    ("activity", r"\b(activity|doing|working|progress|tool calls?|tools?|last tool|busy|tested|tests?)\b"),
    ("run", r"\b(runs?|stopped|stop|why stop|last run|elapsed|cycles?)\b"),
    ("status", r"\b(status|summary|overview|state|health)\b"),
)

QUESTION_STARTS = (
    "any",
    "what",
    "which",
    "how many",
    "how much",
    "how",
    "why",
    "when",
    "who",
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
    "is it",
    "are they",
    "can you",
    "could you",
    "would you",
    "tell me",
)

RUN_VERBS = (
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
    "find",
    "search",
    "probe",
    "fuzz",
    "check",
    "keep going",
    "write",
    "generate",
    "create",
    "produce",
    "compile",
    "export",
)

STOP_WORDS = ("stop", "pause", "halt", "cancel", "abort", "kill", "quit")
GREETINGS = (
    "hi",
    "hello",
    "hey",
    "yo",
    "thanks",
    "thank you",
    "good morning",
    "good afternoon",
    "good evening",
    "ok",
    "okay",
    "cool",
)
HELP_WORDS = ("help", "commands", "what can you do", "how do i use", "usage")


def detect_topics(text: str) -> list[str]:
    lowered = str(text or "").lower()
    return [topic for topic, pattern in TOPIC_PATTERNS if re.search(pattern, lowered)]


def detect_topic(text: str) -> str:
    topics = detect_topics(text)
    return topics[0] if topics else "general"


def classify(text: str) -> Intent:
    raw = str(text or "").strip()
    if not raw:
        return Intent("empty")
    lowered = raw.lower()
    if lowered.startswith("/btw"):
        return Intent("btw", reason="explicit side note")
    normalized = lowered.strip(" \t\r\n?!.")
    if not normalized:
        return Intent("empty")
    if normalized in STOP_WORDS or any(normalized.startswith(word + " ") for word in STOP_WORDS):
        return Intent("stop", reason="control command")
    if re.match(r"^(can|could|would) you (please )?(stop|pause|halt|cancel|abort|quit)\b", normalized):
        return Intent("stop", reason="polite stop request")
    if normalized in GREETINGS or any(
        normalized.startswith(greeting + " ")
        for greeting in ("hi", "hello", "hey", "thanks", "thank you", "good")
    ):
        return Intent("greeting", reason="small talk")
    if normalized in HELP_WORDS or normalized.startswith("what can you do"):
        return Intent("help", reason="capability question")
    if normalized in {"findings", "results", "status", "progress", "summary", "coverage", "report", "tasks", "next", "campaign", "surface", "activity"}:
        return Intent("question", topic=detect_topic(normalized), reason="single status noun")

    topics = detect_topics(normalized)
    topic = topics[0] if topics else "general"
    starts_question = any(
        normalized.startswith(start + " ") or normalized == start for start in QUESTION_STARTS
    )
    starts_run = any(
        normalized.startswith(verb + " ") or normalized == verb for verb in RUN_VERBS
    )
    question_mark = "?" in raw

    if topic != "general":
        # "test the findings page" is a run, not a status question.
        if starts_run and not starts_question:
            return Intent("run", topic=topic, topics=tuple(topics), reason=f"imperative with {topic} noun")
        return Intent("question", topic=topic, topics=tuple(topics), reason=f"status topic {topic}")

    if starts_question or question_mark:
        return Intent("question", topic="general", reason="interrogative")
    if starts_run:
        return Intent("run", topic="general", reason="imperative")
    return Intent("objective", topic="general", reason="new objective")


def classify_intent(text: str) -> str:
    """Compatibility wrapper used by the CLI."""
    return classify(text).kind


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
        return [
            "**Campaign:** none yet. Say `continue` to resume; the lead will seed recon/surface tasks."
        ]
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


def _report_block(engagement_dir: Path) -> list[str]:
    reports_dir = engagement_dir / "reports"
    if not reports_dir.exists():
        return ["**Report:** none written yet."]
    reports = sorted(path for path in reports_dir.glob("*") if path.is_file())
    if not reports:
        return ["**Report:** none written yet."]
    lines = ["**Report:**"]
    for path in reports[-3:]:
        lines.append(f"- `{path}` ({path.stat().st_size} bytes)")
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
    return ["**Run:** no completed turn yet."]


def _activity_block(session: Session) -> list[str]:
    try:
        events = list(session.events())
    except Exception:
        return []
    calls: list[dict[str, Any]] = []
    results: dict[str, dict[str, Any]] = {}
    for event in events:
        data = event.get("data") or {}
        if event.get("type") == "tool/call":
            calls.append(data)
        elif event.get("type") == "tool/result":
            results[str(data.get("call_id"))] = data
    recent = calls[-3:]
    if not recent:
        return ["**Recent activity:** none yet."]
    lines = ["**Recent activity:**"]
    for call in recent:
        result = results.get(str(call.get("call_id")))
        if result is None:
            state = "running"
        elif result.get("is_error"):
            state = "error"
        else:
            state = "ok"
        lines.append(f"- `{call.get('name')}` — {state}")
    return lines


def answer_state(
    home: str | Path,
    session_id: str | None = None,
    active: bool | None = None,
    question: str = "",
    topic: str = "all",
) -> str:
    """Answer a findings/coverage/campaign/status question from local state."""
    session = load_session(home, session_id)
    if session is None:
        return (
            "No engagement session yet. Add a target and start a run; after that I can answer "
            "findings, coverage, campaign, surface, report, and activity questions from its state."
        )
    engagement_dir = Path(session.engagement_dir)
    blocks: dict[str, Any] = {
        "findings": lambda: _findings_block(engagement_dir),
        "coverage": lambda: _coverage_block(engagement_dir),
        "surface": lambda: _surface_block(engagement_dir),
        "campaign": lambda: _campaign_block(engagement_dir),
        "report": lambda: _report_block(engagement_dir),
        "run": lambda: _run_block(session),
        "activity": lambda: _activity_block(session),
    }
    if isinstance(topic, (list, tuple)):
        selected = [name for name in topic if name in blocks]
        if not selected:
            selected = ["status"]
    elif topic == "all":
        selected = ["run", "findings", "coverage", "surface", "campaign", "report"]
    elif topic == "status":
        selected = ["run", "findings", "coverage", "campaign"]
    elif topic == "activity":
        selected = ["run", "campaign", "activity"]
    else:
        selected = [topic] if topic in blocks else ["status"]
    lines: list[str] = []
    if active is not None:
        lines.append(f"**Run:** {'active' if active else 'stopped'}.")
    for name in selected:
        lines.extend(blocks[name]())
    return "\n".join(lines)
