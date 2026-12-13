"""Observation signals: compact blackboard entries for the planner and LLM."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..util import ensure_dir, iso_ts, json_dumps

OBJECTIVE_RE = re.compile(r"\b(?:FLAG|CTF|flag|ctf|SECRET|secret)\{[^}\r\n]{4,200}\}")


SCHEMA = """
CREATE TABLE IF NOT EXISTS signals (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  evidence_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signals_kind ON signals(kind);
"""


class SignalStore:
    def __init__(self, engagement_dir: str | Path):
        self.db_path = ensure_dir(Path(engagement_dir)) / "signals.db"
        with self._conn() as conn:
            conn.executescript(SCHEMA)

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
        kind: str,
        target: str,
        detail: str,
        severity: str = "info",
        evidence_id: str | None = None,
    ) -> None:
        digest = hashlib.sha256((kind + "|" + target + "|" + detail).encode()).hexdigest()[:16]
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO signals(id, kind, target, detail, severity, evidence_id, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (f"sig:{digest}", kind, target, detail[:4000], severity, evidence_id, iso_ts()),
            )

    def top(self, limit: int = 20, kinds: list[str] | None = None) -> list[dict[str, Any]]:
        with self._conn() as conn:
            if kinds:
                placeholders = ",".join("?" for _ in kinds)
                rows = conn.execute(
                    f"SELECT * FROM signals WHERE kind IN ({placeholders}) ORDER BY created_at DESC LIMIT ?",
                    (*kinds, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM signals ORDER BY created_at DESC LIMIT ?", (int(limit),)).fetchall()
        return [dict(row) for row in rows]

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            rows = conn.execute("SELECT kind, COUNT(*) n FROM signals GROUP BY kind").fetchall()
            total = conn.execute("SELECT COUNT(*) n FROM signals").fetchone()["n"]
        return {"total": total, "by_kind": {row["kind"]: row["n"] for row in rows}}


def observe_tool(
    store: SignalStore,
    tool: str,
    args: dict[str, Any],
    content: str,
    is_error: bool,
    evidence_id: str | None = None,
) -> None:
    if is_error:
        if any(token in content for token in ("SCOPE DENIED", "DENIED", "circuit open")):
            store.record("blocked", str(args.get("url") or args.get("host") or ""), content[:500], "low", evidence_id)
        return
    try:
        payload = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        payload = {}
    objective_hits = sorted(set(OBJECTIVE_RE.findall(content or "")))[:5]
    if objective_hits:
        target_hint = str(args.get("url") or args.get("host") or args.get("domain") or args.get("bucket") or "")
        store.record(
            "objective_candidate",
            target_hint,
            json_dumps({"matches": objective_hits, "tool": tool})[:2000],
            "high",
            evidence_id,
        )
    target = str(
        args.get("url")
        or args.get("host")
        or args.get("domain")
        or args.get("bucket")
        or args.get("path")
        or ""
    )
    if tool in {"auth_compare", "auth_matrix"}:
        diff = payload.get("status_diff") or payload.get("diff_count") or payload.get("keys_only_a") or payload.get("keys_only_b")
        if diff:
            store.record("authorization_differential", target, json_dumps(payload)[:2000], "high", evidence_id)
    elif tool == "id_enumerate":
        if payload.get("differential") or payload.get("hits"):
            store.record("idor_enumeration", target, json_dumps(payload)[:2000], "high", evidence_id)
    elif tool in {"input_probe", "mass_assignment_probe", "state_probe", "ssrf_probe", "xxe_probe", "upload_probe", "deserialization_probe"}:
        if payload.get("differential"):
            store.record("active_differential", target, json_dumps(payload)[:2000], "high", evidence_id)
    elif tool in {"fsm_probe", "csrf_probe", "session_fixation_probe", "oauth_redirect_probe", "mfa_probe", "sso_probe"}:
        suspicious = (
            payload.get("differential")
            or payload.get("candidate")
            or payload.get("fixation_suspected")
            or payload.get("redirect_acceptance")
            or payload.get("weak_codes_accepted")
            or payload.get("unsigned_accepted")
        )
        if suspicious:
            store.record("auth_flow_signal", target, json_dumps(payload)[:2000], "high", evidence_id)
    elif tool == "cloud_bucket_probe":
        if payload.get("public_listing"):
            store.record("public_bucket", target, json_dumps(payload)[:2000], "high", evidence_id)
    elif tool == "js_sourcemap":
        if payload.get("secrets") or payload.get("paths"):
            store.record("source_leak", target, json_dumps(payload)[:2000], "medium", evidence_id)
    elif tool == "http_request":
        body = str(payload.get("body_preview") or "")
        lowered = body.lower()
        pii_keys = [key for key in ("email", "phone", "ssn", "address", "invoice", "password", "token") if f'"{key}"' in lowered]
        if pii_keys:
            store.record("data_exposure_candidate", target, f"keys={pii_keys}", "medium", evidence_id)
        if payload.get("status") in {200, 401, 403} and any(key in target.lower() for key in ("admin", "internal", "debug", "export")):
            store.record("high_value_surface", target, f"status={payload.get('status')}", "medium", evidence_id)
