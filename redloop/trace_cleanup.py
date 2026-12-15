"""Opt-in cleanup of RedLoop's own local run traces.

All run details live in the local SQLite store under ``REDLOOP_HOME``
(``redloop.db``).  Cleanup removes only the selected session's event, chat,
inbox, and artifact rows plus the log for the current UI run.  The session
metadata row, findings, evidence, reports, and any target-side logs are
deliberately kept.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .findings import FindingStore
from .localstore import LocalStore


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
    run_id: str | None = None,
) -> dict[str, Any]:
    """Delete local run-detail rows for one session and current UI run log."""
    home_path = Path(home).resolve()
    expected_db = (home_path / "redloop.db").resolve()
    store = getattr(session, "store", None)
    if store is None:
        store = LocalStore(home_path)
    elif Path(store.path).resolve() != expected_db:
        raise ValueError("session store is outside REDLOOP_HOME")
    session_id = str(getattr(session, "id", "") or "")
    if not session_id:
        raise ValueError("session id is required")
    counts = store.cleanup_session_traces(session_id)
    removed: list[str] = []
    if counts.get("events"):
        removed.append(f"events:{counts['events']}")
    if counts.get("chat"):
        removed.append(f"chat:{counts['chat']}")
    if counts.get("inbox"):
        removed.append(f"inbox:{counts['inbox']}")
    if counts.get("artifacts"):
        removed.append(f"artifacts:{counts['artifacts']}")

    cleared_log = False
    if run_id and store.clear_run_log(str(run_id)):
        removed.append(f"ui_run_log:{run_id}")
        cleared_log = True

    # Also remove a legacy UI run.log file if one still exists inside the
    # allowed local ui-runs directory.
    if run_dir:
        candidate = Path(run_dir).resolve()
        if _within(candidate, (home_path / "ui-runs").resolve()):
            legacy_log = candidate / "run.log"
            if legacy_log.is_file():
                legacy_log.unlink()
                removed.append(str(legacy_log.relative_to(home_path)))

    return {
        "removed": sorted(removed),
        "count": len(removed),
        "details": counts,
        "run_log_cleared": cleared_log,
        "kept": ["session metadata", "findings", "evidence", "reports"],
    }


def maybe_cleanup_traces(
    config: Any,
    session: Any,
    run_dir: str | Path | None = None,
    run_id: str | None = None,
) -> dict[str, Any] | None:
    """Run local trace cleanup only when enabled and exploitation is confirmed."""
    if not bool(getattr(config, "cleanup_traces", False)):
        return None
    findings = confirmed_exploit_findings(getattr(session, "engagement_dir", ""))
    if not findings:
        return None
    home = (
        getattr(config, "home", None)
        or getattr(session, "home", None)
        or Path(getattr(session, "dir", "")).parents[1]
    )
    result = cleanup_session_traces(home, session, run_dir, run_id=run_id)
    result["trigger_findings"] = [str(f.get("id") or "") for f in findings]
    return result
