"""Classify chat intent and build the engagement dossier.

The classifier decides whether a message is a question, a control command, a
side note, a greeting, or a new campaign objective. It does not contain canned
answers. Questions are passed to the read-only chat agent together with the
dossier built here: findings, coverage, obligations, assets, campaign tasks,
report paths, recent tool calls, evidence, and recent agent messages. The agent
answers from that context; objectives go back to the normal run/campaign path.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .campaign import CampaignStore, PHASES
from .coverage.obligations import ObligationStore
from .findings import FindingStore
from .lessons import LessonStore
from .session import Session
from .targets import looks_like_mx, normalize_host
from .world import schema
from .world.graph import GraphStore


@dataclass(frozen=True)
class Intent:
    kind: str  # btw | learn | question | stop | greeting | help | run | objective | empty
    topic: str = "general"
    topics: tuple[str, ...] = ()
    reason: str = ""


TOPIC_PATTERNS: tuple[tuple[str, str], ...] = (
    ("findings", r"\b(findings?|results?|issues?|bugs?|vulns?|vulnerabilities?)\b"),
    ("coverage", r"\b(coverage|obligations?|gaps?|covered|closed|na)\b"),
    ("campaign", r"\b(campaign|phase|tasks?|next|orchestrat\w*|plan)\b"),
    ("surface", r"\b(surface|hosts?|subdomains?|endpoints?|parameters?|assets?|urls?|targets?|recon)\b"),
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
    "summarize",
    "summarise",
    "explain",
    "describe",
    "compare",
    "review",
    "analyze",
    "analyse",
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
    "call",
    "open",
    "use",
    "visit",
    "browse",
    "fetch",
    "navigate",
    "launch",
    "execute",
    "perform",
    "capture",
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
    if lowered.startswith("/learn"):
        return Intent("learn", reason="operator lesson")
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
    if (
        re.search(r"\b(test|tested|tests|request|requested|hit|visited|scanned)\b", normalized)
        and re.search(r"\b[a-z0-9.-]+\.(?:com|net|org|io|dev|app|co|ai|gov|edu)\b", normalized)
    ):
        if "surface" not in topics:
            topics.insert(0, "surface")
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
    """Load an explicitly selected session.

    No session id means no session context: chat/memory must never
    silently fall back to the newest stored session.
    """
    if not session_id:
        return None
    try:
        return Session.load(Path(home), session_id)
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
    for finding in findings[:20]:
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


def _assets_block(session: Session) -> list[str]:
    engagement_dir = Path(session.engagement_dir)
    tested: dict[tuple[str, str], dict[str, Any]] = {}
    host_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"requests": 0, "statuses": Counter()}
    )
    discovered_hosts: list[str] = []
    parameters: list[dict[str, Any]] = []
    graph_path = engagement_dir / "graph.db"
    if graph_path.exists():
        try:
            graph = GraphStore(graph_path)
            for node in graph.list_nodes(schema.HOST, limit=10000):
                key = str(node.get("key") or "")
                raw_host = key.split(":", 1)[1] if key.startswith("host:") else key
                host, reason = normalize_host(raw_host)
                if not reason and not looks_like_mx(host):
                    discovered_hosts.append(host)
            for node in graph.list_nodes(schema.PARAMETER, limit=10000):
                props = node.get("props") or {}
                parameters.append(
                    {
                        "name": props.get("name"),
                        "location": props.get("location"),
                        "endpoint": props.get("endpoint"),
                    }
                )
            for observation in graph.list_nodes(schema.OBSERVATION, limit=10000):
                props = observation.get("props") or {}
                if str(props.get("kind") or "") != "http":
                    continue
                url = str(props.get("url") or "")
                if not url:
                    continue
                method = str(props.get("method") or "GET").upper()
                status = props.get("status")
                raw_host = urlsplit(url).hostname or ""
                host, reason = normalize_host(raw_host)
                if reason or looks_like_mx(host):
                    continue
                tested[(method, url)] = {
                    "method": method,
                    "url": url,
                    "status": status,
                    "host": host,
                }
                host_stats[host]["requests"] += 1
                host_stats[host]["statuses"][status] += 1
        except Exception:
            pass
    if not tested:
        try:
            from .evidence import EvidenceStore

            for evidence in EvidenceStore(engagement_dir).list(limit=1000):
                metadata = evidence.get("metadata") or {}
                url = str(metadata.get("url") or "")
                if not url:
                    continue
                method = str(metadata.get("method") or "GET").upper()
                status = metadata.get("status")
                raw_host = urlsplit(url).hostname or ""
                host, reason = normalize_host(raw_host)
                if reason or looks_like_mx(host):
                    continue
                tested[(method, url)] = {
                    "method": method,
                    "url": url,
                    "status": status,
                    "host": host,
                }
                host_stats[host]["requests"] += 1
                host_stats[host]["statuses"][status] += 1
        except Exception:
            pass
    if not tested:
        return ["**Assets tested:** none recorded yet."]

    roots: list[str] = []
    for target in (session.meta.get("scope") or {}).get("targets") or []:
        if str(target.get("kind") or "") == "domain":
            root = str(target.get("value") or "").lower().rstrip(".")
            if root:
                roots.append(root)
    subdomains = sorted(
        host for host in host_stats if any(host.endswith("." + root) for root in roots)
    )
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for info in tested.values():
        parts = urlsplit(info["url"])
        base = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        key = (info["method"], base)
        entry = grouped.setdefault(
            key,
            {
                "method": info["method"],
                "url": base,
                "host": info["host"],
                "count": 0,
                "statuses": Counter(),
            },
        )
        entry["count"] += 1
        entry["statuses"][info["status"]] += 1
    request_count = sum(stats["requests"] for stats in host_stats.values())
    lines = [
        f"**Assets tested:** {len(host_stats)} hosts, {len(grouped)} endpoint families, "
        f"{request_count} requests."
    ]
    if roots:
        subdomain_text = ", ".join(f"`{host}`" for host in subdomains[:40]) if subdomains else "none."
        lines.append(f"**Subdomains tested:** {subdomain_text}")
        untested = sorted(
            host
            for host in discovered_hosts
            if host not in host_stats
            and any(host.endswith("." + root) for root in roots)
        )
        if untested:
            lines.append(
                "**Subdomains discovered (not yet tested):** "
                + ", ".join(f"`{host}`" for host in untested[:40])
            )
    lines.append("**Hosts:**")
    for host in sorted(host_stats, key=lambda item: -host_stats[item]["requests"])[:20]:
        stats = host_stats[host]
        statuses = ", ".join(
            f"{key}×{count}" for key, count in stats["statuses"].most_common(5)
        )
        lines.append(f"- `{host}` — {stats['requests']} request(s); {statuses}")
    lines.append("**Endpoints tested (sample):**")
    for info in sorted(grouped.values(), key=lambda item: (item["host"], item["url"]))[:40]:
        statuses = ", ".join(
            f"{key}×{count}" for key, count in info["statuses"].most_common(5)
        )
        lines.append(
            f"- `{info['method']} {info['url']}` — {info['count']} request(s); {statuses}"
        )
    if len(grouped) > 40:
        lines.append(f"- … {len(grouped) - 40} more")
    lines.append("**Parameters observed (sample):**")
    for param in parameters[:40]:
        lines.append(
            f"- `{param.get('name')}` ({param.get('location')}) on `{param.get('endpoint')}`"
        )
    if not parameters:
        lines.append("- none")
    return lines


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
    try:
        tasks = store.list(limit=20)
    except Exception:
        tasks = []
    for task in tasks:
        lines.append(
            f"- [{task.get('status')}] {task.get('phase')}/{task.get('role')}: "
            f"{task.get('objective')} (target: {task.get('target') or 'n/a'})"
        )
    return lines


def _lessons_block(home: Path) -> list[str]:
    try:
        rows = LessonStore(home / "lessons.db").top(limit=12)
    except Exception:
        return []
    if not rows:
        return []
    lines = ["**Learned lessons:**"]
    for row in rows:
        lines.append(f"- `{row['id']}` {row['text']}")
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
    recent = calls[-20:]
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
        args = call.get("arguments") or {}
        detail = (
            args.get("url")
            or args.get("domain")
            or args.get("host")
            or args.get("command")
            or ""
        )
        if not detail and isinstance(args.get("payload"), dict):
            detail = args["payload"].get("url") or args["payload"].get("domain") or ""
        suffix = f" · `{str(detail)[:180]}`" if detail else ""
        lines.append(f"- `{call.get('name')}` — {state}{suffix}")
    return lines


def _evidence_block(engagement_dir: Path) -> list[str]:
    try:
        from .evidence import EvidenceStore

        rows = EvidenceStore(engagement_dir).list(limit=200)
    except Exception:
        return []
    if not rows:
        return ["**Recent evidence:** none recorded."]
    lines = ["**Recent evidence:**"]
    for evidence in rows[:40]:
        metadata = evidence.get("metadata") or {}
        status = metadata.get("status")
        url = metadata.get("url") or evidence.get("label") or ""
        suffix = f" -> {status}" if status is not None else ""
        lines.append(f"- `{evidence.get('id')}` {url}{suffix}")
    return lines


def _obligations_block(engagement_dir: Path) -> list[str]:
    try:
        rows = ObligationStore(engagement_dir).list(status="open", limit=40)
    except Exception:
        return []
    if not rows:
        return ["**Open obligations:** none."]
    lines = [f"**Open obligations:** {len(rows)} shown (priority order)."]
    for obligation in rows[:30]:
        lines.append(
            f"- {obligation.get('property')} on {obligation.get('subject')} "
            f"(priority {obligation.get('priority')})"
        )
    return lines


def _messages_block(session: Session) -> list[str]:
    try:
        events = list(session.events())
    except Exception:
        return []
    messages = []
    for event in events:
        if event.get("type") != "assistant/message":
            continue
        content = (event.get("data") or {}).get("content")
        if content:
            messages.append(str(content))
    if not messages:
        return []
    lines = ["**Recent agent messages:**"]
    for message in messages[-5:]:
        lines.append(f"- {message[:500].replace(chr(10), ' ')}")
    return lines


def state_context(
    home: str | Path,
    session_id: str | None = None,
    active: bool | None = None,
    question: str = "",
) -> str:
    """Build the full engagement dossier used by the chat agent.

    This is context, not a canned answer. The chat agent reads it and answers
    whatever the user asked.
    """
    session = load_session(home, session_id)
    if session is None:
        return (
            "No engagement session yet. Add a target and start a run; after that the chat agent "
            "can inspect findings, coverage, campaign tasks, assets, evidence, and logs."
        )
    engagement_dir = Path(session.engagement_dir)
    lines = [
        "# Engagement dossier",
        f"Session: {session.id}",
        f"Task: {session.meta.get('task') or '(none)'}",
        f"Role: {session.meta.get('role') or '(none)'}",
        f"Engagement: {session.meta.get('scope', {}).get('engagement') or '(none)'}",
        f"Authorized by: {session.meta.get('scope', {}).get('authorized_by') or '(none)'}",
    ]
    if active is not None:
        lines.append(f"**Run:** {'active' if active else 'stopped'}")
    if question:
        lines.append(f"User question: {question}")
    lines.append("")
    for block in (
        _run_block(session),
        _findings_block(engagement_dir),
        _coverage_block(engagement_dir),
        _obligations_block(engagement_dir),
        _assets_block(session),
        _campaign_block(engagement_dir),
        _report_block(engagement_dir),
        _activity_block(session),
        _evidence_block(engagement_dir),
        _lessons_block(Path(home)),
        _messages_block(session),
    ):
        lines.extend(block)
    return "\n".join(lines)


def answer_state(
    home: str | Path,
    session_id: str | None = None,
    active: bool | None = None,
    question: str = "",
    **_: Any,
) -> str:
    """Backward-compatible context builder; chat answers are model-generated."""
    return state_context(home, session_id, active, question)
