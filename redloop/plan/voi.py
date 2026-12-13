"""Value-of-information ranking and the attempt ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .capabilities import PlannedAction, build_action
from ..config import Config
from ..util import ensure_dir, iso_ts, json_dumps

IMPACT = {
    "tenant.isolation": 10,
    "authz.object": 9,
    "authz.function": 8,
    "business.invariant": 8,
    "authz.field": 7,
    "input.mass_assignment": 7,
    "data.exposure": 6,
    "state.transition": 6,
    "race.condition": 5,
    "cache.deception": 5,
    "input.injection": 6,
    "state.idempotency": 5,
    "http.method": 3,
    "transport.tls": 3,
    "recon.coverage": 3,
}

LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS attempts (
  id TEXT PRIMARY KEY,
  obligation_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_obligation ON attempts(obligation_id);
"""


class AttemptLedger:
    def __init__(self, engagement_dir: str | Path):
        self.db_path = ensure_dir(Path(engagement_dir)) / "plan.db"
        with self._conn() as conn:
            conn.executescript(LEDGER_SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def record(
        self,
        obligation_ids: list[str],
        tool: str,
        args: dict[str, Any],
        status: str,
        note: str = "",
    ) -> None:
        args_hash = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]
        now = iso_ts()
        with self._conn() as conn:
            for obligation_id in obligation_ids:
                attempt_id = f"att_{int(time.time())}_{obligation_id[-8:]}_{args_hash[:6]}"
                conn.execute(
                    "INSERT OR REPLACE INTO attempts(id, obligation_id, tool, args_hash, status, note, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (attempt_id, obligation_id, tool, args_hash, status, note, now),
                )

    def recent(self, obligation_id: str, tool: str | None = None, within_seconds: int = 3600) -> int:
        cutoff = time.time() - within_seconds
        with self._conn() as conn:
            if tool:
                rows = conn.execute(
                    "SELECT COUNT(*) n FROM attempts WHERE obligation_id=? AND tool=? AND created_at>=?",
                    (obligation_id, tool, iso_ts(cutoff)),
                ).fetchone()
            else:
                rows = conn.execute(
                    "SELECT COUNT(*) n FROM attempts WHERE obligation_id=? AND created_at>=?",
                    (obligation_id, iso_ts(cutoff)),
                ).fetchone()
        return int(rows["n"])

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            by_tool = conn.execute("SELECT tool, COUNT(*) n FROM attempts GROUP BY tool").fetchall()
            by_status = conn.execute("SELECT status, COUNT(*) n FROM attempts GROUP BY status").fetchall()
            total = conn.execute("SELECT COUNT(*) n FROM attempts").fetchone()["n"]
        return {
            "total": total,
            "by_tool": {row["tool"]: row["n"] for row in by_tool},
            "by_status": {row["status"]: row["n"] for row in by_status},
        }

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM attempts ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(row) for row in rows]


def score(
    obligation: dict[str, Any],
    action: PlannedAction | None,
    subject_counts: dict[str, int],
    ledger: AttemptLedger | None,
    signal_boost: float = 0.0,
) -> float:
    prop = str(obligation.get("property") or "")
    priority = float(obligation.get("priority") or 5)
    impact = IMPACT.get(prop, 4)
    related = subject_counts.get(str(obligation.get("subject") or ""), 1)
    info_gain = min(2.0, related * 0.35)
    cost = action.cost if action else 2.0
    risk = action.risk if action else 0.5
    repeats = ledger.recent(str(obligation.get("id") or ""), action.tool if action else None) if ledger else 0
    return round(priority * 0.55 + impact * 0.45 + info_gain - cost * 0.15 - risk * 0.4 - repeats * 1.5 + signal_boost, 4)


def rank(
    obligations: list[dict[str, Any]],
    graph: Any,
    config: Config,
    ledger: AttemptLedger | None,
    limit: int = 20,
    signals: Any = None,
) -> list[dict[str, Any]]:
    subject_counts: dict[str, int] = {}
    for obligation in obligations:
        subject = str(obligation.get("subject") or "")
        subject_counts[subject] = subject_counts.get(subject, 0) + 1

    ranked = []
    signal_rows = signals.top(limit=40) if signals is not None else []
    for obligation in obligations:
        if obligation.get("status") not in {"open", "inconclusive"}:
            continue
        action = build_action(obligation, graph, config)
        subject = str(obligation.get("subject") or "")
        boost = 0.0
        for signal in signal_rows:
            target = str(signal.get("target") or "")
            if target and (target in subject or subject in target):
                boost += 1.2
        ranked.append(
            {
                "obligation": obligation,
                "action": action,
                "score": score(obligation, action, subject_counts, ledger, signal_boost=min(2.5, boost)),
                "executable": action is not None,
            }
        )
    ranked.sort(key=lambda item: item["score"], reverse=True)
    return ranked[: max(1, limit)]
