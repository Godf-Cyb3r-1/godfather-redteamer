"""Task classification and phased skill planning.

The planner is deliberately opinionated:

* it loads the few skills that match the observed signals, not the taxonomy;
* it defers chain skills until the first primitive is confirmed;
* it keeps scope, validation, and reporting in the plan even when they are not
  loaded yet, so the agent cannot skip them;
* every recommended ID is resolved against the live index, so the native
  ``skill`` tool can actually load it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .intents import INTENTS, Intent
from .search import SkillsIndex, SkillsIndexError

PHASES: Tuple[str, ...] = (
    "scope",
    "map",
    "hunt",
    "support",
    "escalate",
    "validate",
    "report",
)
PHASE_RANK: Dict[str, int] = {name: index for index, name in enumerate(PHASES)}
PHASE_GOALS: Dict[str, str] = {
    "scope": "Confirm authorization, scope, pacing, and stop conditions.",
    "map": "Map the smallest owned surface that can carry the hypothesis.",
    "hunt": "Test the primary class and prove one concrete primitive.",
    "support": "Pull exact payloads or tables only when the sink context is known.",
    "escalate": "Chain the confirmed primitive into higher impact.",
    "validate": "Reproduce, capture evidence, score, and run the rejection gates.",
    "report": "Write the platform-shaped submission with impact first.",
}

OFFENSIVE_PHASES = {"scope", "map", "hunt", "support", "escalate"}
BROAD_ROUTERS = ("hack", "bb-methodology", "bug-bounty", "bb-local-toolkit", "osint-methodology")
NEVER_AUTO = ("hunt-dispatch",)
# Their chain fields are workflow continuations, not attack escalations.  They
# belong in the phase plan, never in "deferred until a primitive is confirmed".
NON_DEFERRED_INTENTS = {
    "engagement_scope",
    "methodology",
    "validation",
    "reporting",
    "evidence",
    "payload_support",
    "recon",
    "recon_scope_triage",
}

_SCOPE_CONFIRMED_RE = re.compile(
    r"\b(authori[sz]ed|in[- ]scope|scope (is )?(confirmed|written)|"
    r"permission to test|rules of engagement|program policy|roe)\b",
    re.I,
)
_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{2,80}")


@dataclass
class Match:
    intent: Intent
    score: float
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0


@dataclass
class Selection:
    id: str
    why: str
    source: str
    intent: str = ""


# ----------------------------------------------------------------------
# Classification
# ----------------------------------------------------------------------
def classify(task: str, hints: Sequence[str] = ()) -> List[Match]:
    """Score every curated intent against the task text."""
    text = _normalize_text(task, hints)
    if not text:
        return []

    matches: List[Match] = []
    for order, intent in enumerate(INTENTS):
        evidence: List[str] = []
        seen: Set[str] = set()
        for pattern in intent.patterns:
            try:
                found = re.search(pattern, text, re.I)
            except re.error:
                continue
            if not found:
                continue
            snippet = found.group(0).strip() or intent.label
            key = snippet.lower()
            if key not in seen:
                seen.add(key)
                evidence.append(snippet)
        if not evidence:
            continue
        score = len(evidence) * intent.boost
        confidence = min(0.97, (0.5 + 0.15 * (len(evidence) - 1)) * min(1.2, intent.boost))
        matches.append(
            Match(
                intent=intent,
                score=round(score, 2),
                evidence=evidence[:6],
                confidence=round(confidence, 2),
            )
        )
    return _sort_matches(matches)


def _sort_matches(matches: List[Match]) -> List[Match]:
    order = {intent.key: index for index, intent in enumerate(INTENTS)}
    return sorted(
        matches,
        key=lambda item: (-item.score, -item.confidence, order.get(item.intent.key, 999)),
    )


def find_mentions(index: SkillsIndex, text: str) -> List[str]:
    """Return skill IDs the user named directly, in first-seen order."""
    found: List[str] = []
    for raw in _ID_RE.findall((text or "").lower()):
        resolved = index.resolve(raw)
        if resolved and resolved not in found:
            found.append(resolved)
    return found


def scope_is_explicit(text: str) -> bool:
    return bool(_SCOPE_CONFIRMED_RE.search(text or ""))


# ----------------------------------------------------------------------
# Confirmation state
# ----------------------------------------------------------------------
def confirmed_context(
    index: SkillsIndex,
    confirmed: Sequence[str],
    matches: Sequence[Match],
) -> Tuple[Set[str], Set[str]]:
    """Map confirmed primitives to skill IDs and intent keys."""
    ids: Set[str] = set()
    keys: Set[str] = set()
    cleaned = [item.strip() for item in confirmed if item and item.strip()]
    if not cleaned:
        return ids, keys

    for item in cleaned:
        resolved = index.resolve(item)
        if resolved:
            ids.add(resolved)

    confirmed_text = " ".join(cleaned)
    for match in classify(confirmed_text):
        keys.add(match.intent.key)
    for item in cleaned:
        low = item.lower()
        for match in matches:
            if low == match.intent.key or low == match.intent.label.lower():
                keys.add(match.intent.key)

    for intent in INTENTS:
        all_ids = set(
            intent.prereq
            + intent.primary
            + intent.secondary
            + intent.recon
            + intent.support
            + intent.chains
        )
        if ids & all_ids:
            keys.add(intent.key)
    return ids, keys


def collect_chains(
    matches: Sequence[Match],
    confirmed_keys: Set[str],
    confirmed_ids: Set[str],
) -> List[Dict[str, Any]]:
    """Aggregate deferred escalation skills across the matched intents."""
    if matches and matches[0].intent.key in (
        "reporting",
        "validation",
        "evidence",
        "methodology",
    ):
        return []
    aggregated: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    for match in matches[:4]:
        intent = match.intent
        if intent.key in NON_DEFERRED_INTENTS:
            continue
        eligible = intent.key in confirmed_keys or any(
            skill_id in confirmed_ids for skill_id in intent.primary
        )
        for chain_id in intent.chains:
            item = aggregated.get(chain_id)
            if item is None:
                item = {
                    "id": chain_id,
                    "from": [],
                    "when": [],
                    "eligible": False,
                }
                aggregated[chain_id] = item
                order.append(chain_id)
            if intent.label not in item["from"]:
                item["from"].append(intent.label)
            if intent.confirm and intent.confirm not in item["when"]:
                item["when"].append(intent.confirm)
            item["eligible"] = item["eligible"] or eligible
    return [aggregated[chain_id] for chain_id in order]


# ----------------------------------------------------------------------
# Text helpers
# ----------------------------------------------------------------------
def _normalize_text(task: str, hints: Sequence[str]) -> str:
    parts = [task or ""]
    parts.extend(str(item) for item in hints if item)
    return re.sub(r"\s+", " ", " ".join(parts)).strip().lower()


def _short(text: str, limit: int) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _size_hint(byte_size: Optional[int]) -> str:
    if not isinstance(byte_size, int) or byte_size <= 0:
        return "unknown"
    if byte_size < 6_000:
        return "small"
    if byte_size < 30_000:
        return "medium"
    return "large"


# ----------------------------------------------------------------------
# Skill references and phase candidates
# ----------------------------------------------------------------------
def _skill_ref(
    index: SkillsIndex,
    skill_id: str,
    why: str,
    source: str,
    intent_key: str = "",
) -> Optional[Dict[str, Any]]:
    resolved = index.resolve(skill_id)
    if not resolved:
        return None
    entry = index.skills[resolved]
    description = entry.get("description") or entry.get("summary") or ""
    byte_size = entry.get("byte_size")
    return {
        "id": resolved,
        "name": entry.get("name") or resolved,
        "phase": entry.get("phase") or "topic",
        "size": _size_hint(byte_size if isinstance(byte_size, int) else None),
        "bytes": byte_size if isinstance(byte_size, int) else None,
        "description": _short(description, 190),
        "why": why,
        "source": source,
        "intent": intent_key,
    }


def _operational_matches(matches: Sequence[Match]) -> List[Match]:
    filtered = [
        match
        for match in matches
        if match.intent.key not in ("engagement_scope", "methodology", "general")
    ]
    return filtered or list(matches[:1])


def _phase_candidates(
    phase: str,
    matches: Sequence[Match],
    chains: Sequence[Dict[str, Any]],
    platform: str,
) -> List[Tuple[str, str, str, str]]:
    """Return ``(skill_id, why, source, intent_key)`` for a phase handoff."""
    out: List[Tuple[str, str, str, str]] = []

    def add(skill_id: str, why: str, source: str, intent_key: str = "") -> None:
        if skill_id and all(item[0] != skill_id for item in out):
            out.append((skill_id, why, source, intent_key))

    operational = _operational_matches(matches)

    if phase == "scope":
        add("bb-engagement", "phase gate: authorization, scope, and stop conditions", "phase", "engagement_scope")
        add("bb-evidence", "know what a reproducible observation must contain", "phase", "evidence")
    elif phase == "map":
        for match in operational[:2]:
            for skill_id in match.intent.recon:
                add(skill_id, f"map the surface for {match.intent.label}", "phase", match.intent.key)
        if not out:
            add("recon-for-sec", "phase map: asset and endpoint discovery", "phase", "recon")
            add("hunt-source-leak", "check build artifacts before active testing", "phase", "source_leak")
    elif phase == "hunt":
        for match in operational[:2]:
            label = match.intent.label
            for skill_id in match.intent.prereq:
                add(skill_id, f"prerequisite for {label}", "phase", match.intent.key)
            for skill_id in match.intent.primary:
                add(skill_id, f"phase hunt: {label}", "phase", match.intent.key)
        if not out:
            add("hack", "pick a vulnerability class before loading a deep card", "phase", "general")
    elif phase == "support":
        add("security-arsenal", "exact payloads, bypass tables, and wordlists", "phase", "payload_support")
        for match in operational[:2]:
            for skill_id in match.intent.support:
                add(skill_id, f"support playbook for {match.intent.label}", "phase", match.intent.key)
    elif phase == "escalate":
        eligible = [item for item in chains if item.get("eligible")]
        for item in eligible:
            add(item["id"], _chain_why(item), "phase", item["id"])
        if not out:
            for item in chains[:2]:
                add(item["id"], _chain_why(item) + " (tentative: confirm the primitive first)", "phase", item["id"])
        if not out:
            add("triage-validation", "confirm the primitive before attempting escalation", "phase", "validation")
    elif phase == "validate":
        add("triage-validation", "pre-submission gates, novelty, and severity", "phase", "validation")
        add("bb-evidence", "evidence checklist: baseline, action, delta, reproduction", "phase", "evidence")
    elif phase == "report":
        add("report-writing", "report structure, tone, impact statement, and scoring", "phase", "reporting")
        if platform.strip().lower() == "bugcrowd":
            add("bugcrowd-reporting", "Bugcrowd VRT mapping and severity rebuttals", "phase", "reporting")
        add("evidence-hygiene", "redact cookies and third-party PII before attaching evidence", "phase", "evidence")
    return out


def _chain_why(item: Dict[str, Any]) -> str:
    sources = " / ".join(item.get("from") or [])
    when = "; ".join(item.get("when") or [])
    if sources and when:
        return f"Escalation from {sources}. Load only after: {when}."
    return f"Escalation card from {sources or 'the matched intent'}."


# ----------------------------------------------------------------------
# Selection
# ----------------------------------------------------------------------
def _select_core(
    index: SkillsIndex,
    text: str,
    matches: Sequence[Match],
    mentions: Sequence[str],
    phase: Optional[str],
    max_load: int,
    authorized: bool,
    include: Sequence[str],
    chains: Sequence[Dict[str, Any]],
    platform: str,
) -> Tuple[List[Selection], List[str]]:
    warnings: List[str] = []
    core: List[Selection] = []
    seen: Set[str] = set()

    def add(skill_id: str, why: str, source: str, intent_key: str = "") -> None:
        resolved = index.resolve(skill_id)
        if not resolved:
            warnings.append(f"curated skill not in index: {skill_id}")
            return
        if resolved in seen:
            return
        seen.add(resolved)
        core.append(Selection(resolved, why, source, intent_key))

    for skill_id in include:
        add(skill_id, "explicitly requested", "requested")

    for skill_id in list(mentions)[:2]:
        add(skill_id, "named in the task", "mention")

    if phase:
        for skill_id, why, source, intent_key in _phase_candidates(
            phase, matches, chains, platform
        ):
            add(skill_id, why, source, intent_key)
    else:
        operational = _operational_matches(matches)
        top_key = matches[0].intent.key if matches else "general"
        if top_key in ("reporting", "validation", "evidence"):
            focus = matches[0].intent
            label = focus.label
            for skill_id in focus.prereq:
                add(skill_id, f"prerequisite for {label}", "prereq", focus.key)
            for skill_id in focus.primary:
                add(skill_id, f"primary card for {label}", "primary", focus.key)
            bugcrowd = platform.strip().lower() == "bugcrowd" or "bugcrowd" in text
            for skill_id in focus.secondary:
                if skill_id == "bugcrowd-reporting" and not bugcrowd:
                    continue
                if len(core) >= max_load:
                    break
                add(skill_id, f"second angle for {label}", "secondary", focus.key)
            for skill_id in focus.support:
                if len(core) >= max_load:
                    break
                add(skill_id, f"support card for {label}", "support", focus.key)
        else:
            for match in operational[:3]:
                label = match.intent.label
                for skill_id in match.intent.prereq:
                    add(skill_id, f"prerequisite for {label}", "prereq", match.intent.key)
                for skill_id in match.intent.primary:
                    add(skill_id, f"primary card for {label}", "primary", match.intent.key)
            for match in operational[:2]:
                label = match.intent.label
                for skill_id in match.intent.secondary:
                    if len(core) >= max_load:
                        break
                    add(skill_id, f"second angle for {label}", "secondary", match.intent.key)

    if not core:
        add("hack", "fallback router: no curated card resolved", "fallback", "general")
        add("bb-methodology", "orientation if the task is still ambiguous", "fallback", "methodology")

    core = core[:max_load]

    top_key = matches[0].intent.key if matches else "general"
    wants_gate = (
        phase not in ("report", "validate")
        and top_key not in ("reporting", "validation", "evidence", "methodology", "payload_support")
        and not authorized
        and not scope_is_explicit(text)
        and "bb-engagement" not in seen
    )
    if wants_gate:
        core.insert(
            0,
            Selection(
                "bb-engagement",
                "authorization and scope gate (208 bytes) before touching the target",
                "gate",
                "engagement_scope",
            ),
        )
        seen.add("bb-engagement")
        if len(core) > max_load + 1:
            core = core[: max_load + 1]

    return core, warnings


def build_plan(
    index: SkillsIndex,
    task: str,
    hints: Sequence[str] = (),
    phase: Optional[str] = None,
    confirmed: Sequence[str] = (),
    platform: str = "",
    max_load: int = 3,
    authorized: bool = False,
    include: Sequence[str] = (),
) -> Dict[str, Any]:
    """Classify ``task`` and return a phased, loadable skill plan."""
    task = (task or "").strip()
    if not task:
        raise SkillsIndexError("task must not be empty")
    if phase and phase not in PHASES:
        raise SkillsIndexError(
            f"phase must be one of: {', '.join(PHASES)} (got {phase!r})"
        )
    try:
        max_load = int(max_load)
    except (TypeError, ValueError):
        max_load = 3
    max_load = max(1, min(5, max_load))

    if isinstance(hints, str):
        hints = [hints]
    if isinstance(confirmed, str):
        confirmed = [confirmed]
    if isinstance(include, str):
        include = [include]
    cleaned_hints = [str(item).strip() for item in hints if str(item).strip()]
    if platform and platform.strip():
        cleaned_hints.append(platform.strip())
    text = _normalize_text(task, cleaned_hints)

    matches = classify(task, cleaned_hints)
    if not matches:
        general = next(intent for intent in INTENTS if intent.key == "general")
        matches = [Match(general, 0.2, ["no curated pattern matched"], 0.2)]
    mentions = find_mentions(index, text)
    for skill_id in mentions:
        for intent in INTENTS:
            if skill_id in intent.primary and not any(
                match.intent.key == intent.key for match in matches
            ):
                matches.append(
                    Match(intent, 1.0, [f"mentioned:{skill_id}"], 0.7)
                )
    matches = _sort_matches(matches)
    top = matches[0]

    confirmed_ids, confirmed_keys = confirmed_context(index, confirmed, matches)
    effective_phase = phase
    if (
        effective_phase is None
        and (confirmed_ids or confirmed_keys)
        and top.intent.key not in ("reporting", "validation", "evidence", "methodology")
    ):
        effective_phase = "escalate"

    chains = collect_chains(matches, confirmed_keys, confirmed_ids)
    core, warnings = _select_core(
        index=index,
        text=text,
        matches=matches,
        mentions=mentions,
        phase=effective_phase,
        max_load=max_load,
        authorized=authorized,
        include=include,
        chains=chains,
        platform=platform,
    )

    load_now: List[Dict[str, Any]] = []
    for selection in core:
        ref = _skill_ref(
            index, selection.id, selection.why, selection.source, selection.intent
        )
        if ref:
            load_now.append(ref)
        else:
            warnings.append(f"dropped unloadable skill: {selection.id}")

    phase_plan, active_phase = _build_phase_plan(
        index, matches, load_now, chains, platform, effective_phase
    )
    chain_items = _chain_output(index, chains, load_now)
    avoid_for_now, deferred_count = _build_avoid(index, matches, load_now, chains)
    next_skills = _build_next(index, matches, chains, load_now, active_phase, platform)

    intent_items: List[Dict[str, Any]] = []
    for match in matches[:6]:
        intent_items.append(
            {
                "key": match.intent.key,
                "label": match.intent.label,
                "confidence": match.confidence,
                "score": match.score,
                "evidence": match.evidence,
                "focus": match.intent.focus,
                "confirm": match.intent.confirm,
                "primary": index.filter_existing(match.intent.primary),
                "chains": index.filter_existing(match.intent.chains),
            }
        )

    loaded_ids = ", ".join(ref["id"] for ref in load_now) or "nothing"
    summary = f"{top.intent.label}. Load now: {loaded_ids}."
    deferred = [item["id"] for item in chains if not item["eligible"]]
    if deferred:
        summary += f" Deferred until confirmed: {', '.join(deferred[:3])}."
    summary = _short(summary, 420)

    notes: List[str] = [
        "Skill IDs are directory names. Load load_now entries with the native skill tool.",
        f"Every ID was resolved against {len(index.skills)} indexed skills; unloadable IDs are dropped.",
    ]
    if any(ref["id"].startswith("hunt-") or ref["id"] in ("security-arsenal",) for ref in load_now):
        notes.append(
            "For exact payloads with provenance, use the payload-gen-helper MCP "
            "(suggest_payloads) instead of inventing strings."
        )
    if any(ref["source"] == "gate" for ref in load_now):
        notes.append(
            "bb-engagement is a 208-byte gate: confirm the program policy, scope, "
            "and rate limits before sending traffic."
        )
    if deferred_count:
        notes.append(
            "Chain cards are deferred by design; loading them before the first "
            "primitive reproduces biases the test toward unproven impact."
        )
    if top.confidence < 0.5:
        notes.append(
            "Low confidence: add a target/tech hint, or use search_skills before "
            "committing to this plan."
        )

    return {
        "task": task,
        "profile": {
            "confidence": top.confidence,
            "phase": active_phase or effective_phase or "hunt",
            "summary": summary,
            "intents": intent_items,
        },
        "load_now": load_now,
        "phase_plan": phase_plan,
        "chains": chain_items,
        "avoid_for_now": avoid_for_now,
        "next_skills": next_skills,
        "notes": notes,
        "warnings": warnings,
        "index": {
            "skills": len(index.skills),
            "generated_at": index.meta.get("generated_at"),
            "source": index.meta.get("source"),
            "roots": len(index.meta.get("roots") or []),
        },
    }


# ----------------------------------------------------------------------
# Phase plan
# ----------------------------------------------------------------------
def _build_phase_plan(
    index: SkillsIndex,
    matches: Sequence[Match],
    load_now: Sequence[Dict[str, Any]],
    chains: Sequence[Dict[str, Any]],
    platform: str,
    override_phase: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    entries: Dict[str, List[Dict[str, Any]]] = {name: [] for name in PHASES}
    placed: Set[str] = set()

    def place(ref: Optional[Dict[str, Any]], phase: str) -> None:
        if not ref or ref["id"] in placed:
            return
        placed.add(ref["id"])
        entries[phase].append(ref)

    for ref in load_now:
        phase = _phase_for_ref(ref)
        if override_phase == "escalate" and ref.get("source") == "phase":
            phase = "escalate"
        place(ref, phase)

    for match in _operational_matches(matches)[:3]:
        label = match.intent.label
        for skill_id in match.intent.recon:
            place(
                _skill_ref(index, skill_id, f"map the surface for {label}", "plan", match.intent.key),
                "map",
            )
        for skill_id in match.intent.prereq:
            place(
                _skill_ref(index, skill_id, f"prerequisite for {label}", "plan", match.intent.key),
                "hunt",
            )
        for skill_id in match.intent.primary:
            place(
                _skill_ref(index, skill_id, f"hunt {label}", "plan", match.intent.key),
                "hunt",
            )
        for skill_id in match.intent.secondary:
            place(
                _skill_ref(index, skill_id, f"second angle for {label}", "plan", match.intent.key),
                "hunt",
            )
        for skill_id in match.intent.support:
            place(
                _skill_ref(index, skill_id, f"support playbook for {label}", "plan", match.intent.key),
                "support",
            )

    place(
        _skill_ref(index, "triage-validation", "every candidate runs the gates before writing", "plan", "validation"),
        "validate",
    )
    place(
        _skill_ref(index, "bb-evidence", "evidence discipline for the eventual report", "plan", "evidence"),
        "validate",
    )
    place(
        _skill_ref(index, "report-writing", "turn a validated finding into a submission", "plan", "reporting"),
        "report",
    )
    if platform.strip().lower() == "bugcrowd":
        place(
            _skill_ref(index, "bugcrowd-reporting", "Bugcrowd VRT and severity shape", "plan", "reporting"),
            "report",
        )

    if entries["hunt"] or entries["map"]:
        place(
            _skill_ref(index, "bb-engagement", "authorization gate for any live test", "plan", "engagement_scope"),
            "scope",
        )

    active_ids = {ref["id"] for ref in load_now}
    active_phases = {
        phase
        for phase in PHASES
        if any(item["id"] in active_ids for item in entries[phase])
    }
    eligible = any(item["eligible"] for item in chains)

    plan: List[Dict[str, Any]] = []
    for phase in PHASES:
        if phase in active_phases:
            status = "now"
        elif phase == "validate":
            status = "done" if "triage-validation" in active_ids else "next"
        elif phase == "report":
            status = "later"
        elif phase == "escalate":
            status = "next" if eligible else "later"
        else:
            status = "as_needed"
        plan.append(
            {
                "phase": phase,
                "goal": PHASE_GOALS[phase],
                "status": status,
                "skills": entries[phase],
            }
        )

    ranks = [PHASE_RANK[phase] for phase in active_phases]
    active_phase = PHASES[max(ranks)] if ranks else None
    return plan, active_phase


def _phase_for_ref(ref: Dict[str, Any]) -> str:
    skill_id = ref["id"]
    phase = str(ref.get("phase") or "")
    if skill_id in ("bb-engagement",):
        return "scope"
    if skill_id in ("bb-methodology", "bb-memory"):
        return "map"
    if skill_id in ("triage-validation", "bb-evidence"):
        return "validate"
    if skill_id == "evidence-hygiene":
        return "validate" if ref.get("intent") in ("validation", "evidence") else "report"
    if skill_id in ("report-writing", "bugcrowd-reporting"):
        return "report"
    if phase in PHASES:
        return phase
    if phase == "recon":
        return "map"
    if phase == "meta":
        return "map" if ref.get("source") in ("primary", "secondary") else "hunt"
    return "hunt"


# ----------------------------------------------------------------------
# Deferred work and handoff
# ----------------------------------------------------------------------
def _chain_output(
    index: SkillsIndex,
    chains: Sequence[Dict[str, Any]],
    load_now: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    loaded = {ref["id"] for ref in load_now}
    items: List[Dict[str, Any]] = []
    for item in chains:
        if item["id"] in loaded:
            continue
        ref = _skill_ref(index, item["id"], _chain_why(item), "chain", item["id"])
        if not ref:
            continue
        items.append(
            {
                "id": ref["id"],
                "name": ref["name"],
                "size": ref["size"],
                "bytes": ref["bytes"],
                "description": ref["description"],
                "from": item["from"],
                "when": item["when"],
                "eligible": item["eligible"],
                "why": ref["why"],
            }
        )
    items.sort(key=lambda item: not item["eligible"])
    return items


def _build_avoid(
    index: SkillsIndex,
    matches: Sequence[Match],
    load_now: Sequence[Dict[str, Any]],
    chains: Sequence[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], int]:
    selected = {ref["id"] for ref in load_now}
    seen: Set[str] = set(selected)
    out: List[Dict[str, Any]] = []

    def add(skill_id: str, why: str) -> None:
        resolved = index.resolve(skill_id)
        if not resolved or resolved in seen:
            return
        seen.add(resolved)
        entry = index.skills[resolved]
        byte_size = entry.get("byte_size")
        out.append(
            {
                "id": resolved,
                "name": entry.get("name") or resolved,
                "size": _size_hint(byte_size if isinstance(byte_size, int) else None),
                "bytes": byte_size if isinstance(byte_size, int) else None,
                "why": why,
            }
        )

    deferred = 0
    for item in chains:
        if item["eligible"]:
            continue
        deferred += 1
        add(item["id"], _chain_why(item) + " Deferred by the planner until then.")

    for match in matches[:3]:
        for skill_id in match.intent.avoid:
            add(
                skill_id,
                f"Alternate or legacy card for {match.intent.label}; the selected "
                "card already covers this task.",
            )

    top_key = matches[0].intent.key if matches else "general"
    narrow = any(
        ref["id"]
        not in (
            "bb-engagement",
            "bb-evidence",
            "hack",
            "bb-methodology",
            "bug-bounty",
            "bb-local-toolkit",
            "osint-methodology",
        )
        for ref in load_now
    )
    if narrow and top_key not in ("methodology", "general"):
        add("hack", "Broad P0 router; a narrower card is already loaded.")
        add(
            "bb-methodology",
            "Session-level orchestrator; the planner already picked the phase. "
            "Load only if you get stuck.",
        )
        add(
            "bug-bounty",
            "Large end-to-end workflow; use only when you want the whole playbook.",
        )
        add(
            "bb-local-toolkit",
            "Large local-tooling variant; not needed for this narrow task.",
        )
        add("hunt-dispatch", "Internal /hunt dispatcher; not a direct workflow card.")
        if top_key != "recon":
            add(
                "osint-methodology",
                "Broad OSINT umbrella; recon-for-sec is the narrower pipeline.",
            )

    return out[:10], deferred


def _build_next(
    index: SkillsIndex,
    matches: Sequence[Match],
    chains: Sequence[Dict[str, Any]],
    load_now: Sequence[Dict[str, Any]],
    active_phase: Optional[str],
    platform: str,
) -> Dict[str, Any]:
    loaded = {ref["id"] for ref in load_now}

    def clean(ids: Iterable[str]) -> List[str]:
        out: List[str] = []
        for skill_id in ids:
            resolved = index.resolve(skill_id)
            if resolved and resolved not in loaded and resolved not in out:
                out.append(resolved)
        return out[:3]

    top = matches[0].intent if matches else None
    eligible = [item for item in chains if item["eligible"]]
    bugcrowd = ["bugcrowd-reporting"] if platform.strip().lower() == "bugcrowd" else []

    if top and top.key == "methodology" and not eligible:
        return {
            "when": "after bb-methodology names the current phase",
            "ids": [],
            "reason": "Call plan_skills again with phase=<scope|map|hunt|support|"
            "escalate|validate|report> and the target details.",
            "later": [],
        }

    if top and top.key in ("recon", "recon_scope_triage"):
        return {
            "when": "after a live, owned host is confirmed",
            "ids": clean(["hunt-source-leak", "hunt-spa-api"]),
            "reason": "Turn the host list into endpoints and parameters before "
            "selecting a vulnerability class.",
            "later": clean(["triage-validation"]),
        }

    if active_phase == "report":
        return {
            "when": "now",
            "ids": clean(["evidence-hygiene", "triage-validation"]),
            "reason": "Final redaction and submission checklist pass.",
            "later": [],
        }

    if active_phase == "validate":
        return {
            "when": "after the finding passes triage",
            "ids": clean(["report-writing"] + bugcrowd),
            "reason": "Only the submission remains; do not reopen hunting.",
            "later": [],
        }

    if eligible:
        return {
            "when": "now — a primitive is confirmed",
            "ids": clean([item["id"] for item in eligible][:2] + ["triage-validation"]),
            "reason": "Chain the confirmed primitive once, then validate the "
            "combined impact.",
            "later": clean(["report-writing"]),
        }

    if active_phase == "escalate":
        return {
            "when": "now — load the chain that matches the proven primitive",
            "ids": clean([item["id"] for item in chains][:2] + ["triage-validation"]),
            "reason": "Escalation only makes sense after the primitive reproduces.",
            "later": clean(["report-writing"]),
        }

    when = top.confirm if top and top.confirm else "the first primitive is confirmed"
    return {
        "when": f"after {when}",
        "ids": clean([item["id"] for item in chains][:2] + ["triage-validation"]),
        "reason": "Do not load chain cards before the primitive reproduces; they "
        "bias the hunt toward unproven impact.",
        "later": clean(["report-writing"]),
    }


__all__ = [
    "Match",
    "PHASES",
    "PHASE_GOALS",
    "PHASE_RANK",
    "Selection",
    "build_plan",
    "classify",
    "collect_chains",
    "confirmed_context",
    "find_mentions",
    "scope_is_explicit",
]
