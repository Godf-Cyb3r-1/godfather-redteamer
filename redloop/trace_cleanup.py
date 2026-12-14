"""Opt-in cleanup of RedLoop's own local trace files.

Only files under ``REDLOOP_HOME`` are eligible: a session's event/chat/inbox
logs, its artifact directory, and the UI run log for the current run. Findings,
evidence, reports, and any target-side logs are deliberately kept.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .findings import FindingStore

SESSION_TRACE_FILES = (
    "events.jsonl",
    "chat.jsonl",
    "inbox.jsonl",
    "inbox.processing.jsonl",
)


def confirmed_exploit_findings(engagement_dir: str | Path) -> list[dict[str, Any]]:
    """Non-info findings in confirmed state; the trigger for trace cleanup."""
    if not engagement_dir:
        return []
    try:
        findings = FindingStore(engagement_dir).list(status="confirmed", limit=1000)
    except Exception:  # noqa: BLE001 - missing store means nothing to trigger on
        return []
    return [
        finding
        for finding in findings
        if str(finding.get("severity") or "").lower() not in {"", "info"}
    ]


def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def cleanup_session_traces(
    home: str | Path,
    session: Any,
    run_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Delete allowlisted local trace files for one session/run."""
    home_path = Path(home).resolve()
    sessions_root = (home_path / "sessions").resolve()
    session_dir = Path(session.dir).resolve()
    if session_dir.parent != sessions_root:
        raise ValueError("session directory is outside REDLOOP_HOME/sessions")
    removed: list[str] = []
    for name in SESSION_TRACE_FILES:
        path = session_dir / name
        if path.is_file():
            path.unlink()
            removed.append(str(path.relative_to(home_path)))
    artifacts = session_dir / "artifacts"
    if artifacts.is_dir() and _within(artifacts, session_dir):
        for child in artifacts.iterdir():
            if child.is_file():
                child.unlink()
                removed.append(str(child.relative_to(home_path)))
    if run_dir:
        candidate = Path(run_dir).resolve()
        if _within(candidate, (home_path / "ui-runs").resolve()):
            run_log = candidate / "run.log"
            if run_log.is_file():
                run_log.unlink()
                removed.append(str(run_log.relative_to(home_path)))
    return {
        "removed": sorted(removed),
        "count": len(removed),
        "kept": ["session.json", "findings", "evidence", "reports"],
    }


def maybe_cleanup_traces(
    config: Any,
    session: Any,
    run_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """Run local trace cleanup only when enabled and exploitation is confirmed."""
    if not bool(getattr(config, "cleanup_traces", False)):
        return None
    findings = confirmed_exploit_findings(getattr(session, "engagement_dir", ""))
    if not findings:
        return None
    result = cleanup_session_traces(
        getattr(config, "home", None) or Path(session.dir).parents[1],
        session,
        run_dir,
    )
    result["trigger_findings"] = [str(f.get("id") or "") for f in findings]
    return result
