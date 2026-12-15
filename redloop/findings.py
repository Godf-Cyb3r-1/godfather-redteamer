"""Engagement finding store (SQLite) and its tools."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .tools.base import ToolContext, ToolResult, ToolSpec
from .util import ensure_dir, iso_ts, json_dumps

SEVERITIES = ["critical", "high", "medium", "low", "info"]
OBJECTIVE_RE = re.compile(r"\b(?:FLAG|CTF|flag|ctf|SECRET|secret)\{[^}\r\n]{4,200}\}")
STATUSES = ["hypothesis", "confirmed", "reported", "fixed", "accepted", "risk"]
CONFIDENCES = ["low", "medium", "high"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    target TEXT NOT NULL,
    confidence TEXT NOT NULL,
    cwe TEXT,
    cvss REAL,
    cvss_vector TEXT,
    description TEXT NOT NULL,
    impact TEXT,
    reproduction TEXT,
    evidence_ids TEXT,
    remediation TEXT,
    references_json TEXT,
    session_id TEXT,
    created_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
"""


class FindingStore:
    def __init__(self, engagement_dir: Path):
        self.dir = ensure_dir(Path(engagement_dir))
        self.db_path = self.dir / "findings.db"
        with self._conn() as conn:
            conn.executescript(SCHEMA)
            try:
                conn.execute("ALTER TABLE findings ADD COLUMN cvss_vector TEXT")
            except sqlite3.OperationalError:
                pass

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for key in ("evidence_ids", "references_json"):
            raw = item.pop(key, None)
            target = "evidence_ids" if key == "evidence_ids" else "references"
            try:
                item[target] = json.loads(raw) if raw else []
            except Exception:
                item[target] = []
        return item

    def create(
        self,
        title: str,
        severity: str,
        target: str,
        description: str,
        impact: str = "",
        reproduction: str = "",
        evidence_ids: list[str] | None = None,
        confidence: str = "medium",
        cwe: str = "",
        cvss: float | None = None,
        cvss_vector: str = "",
        remediation: str = "",
        references: list[str] | None = None,
        status: str = "hypothesis",
        session_id: str = "",
        created_by: str = "",
    ) -> tuple[dict[str, Any], bool]:
        severity = severity.lower()
        status = status.lower()
        confidence = confidence.lower()
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if confidence not in CONFIDENCES:
            raise ValueError(f"confidence must be one of {CONFIDENCES}")

        with self._conn() as conn:
            existing = conn.execute(
                "SELECT * FROM findings WHERE lower(title)=lower(?) AND lower(target)=lower(?) "
                "AND status != 'fixed' LIMIT 1",
                (title.strip(), target.strip()),
            ).fetchone()
            if existing:
                return self._row(existing), True

            finding_id = f"find_{int(time.time())}_{secrets.token_hex(3)}"
            now = iso_ts()
            conn.execute(
                "INSERT INTO findings (id, created_at, updated_at, title, severity, status, target, "
                "confidence, cwe, cvss, cvss_vector, description, impact, reproduction, evidence_ids, remediation, "
                "references_json, session_id, created_by) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    finding_id,
                    now,
                    now,
                    title.strip(),
                    severity,
                    status,
                    target.strip(),
                    confidence,
                    cwe,
                    cvss,
                    cvss_vector,
                    description,
                    impact,
                    reproduction,
                    json.dumps(evidence_ids or []),
                    remediation,
                    json.dumps(references or []),
                    session_id,
                    created_by,
                ),
            )
            row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
            return self._row(row), False

    def list(
        self,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if status:
            clauses.append("status = ?")
            params.append(status.lower())
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        order = (
            "ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC"
        )
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM findings {where} {order} LIMIT ?", (*params, int(limit))
            ).fetchall()
        return [self._row(row) for row in rows]

    def confirmed_impact(self, limit: int = 200) -> list[dict[str, Any]]:
        """Confirmed findings with impact (exclude informational findings)."""
        return [
            row
            for row in self.list(status="confirmed", limit=int(limit))
            if str(row.get("severity") or "").lower() != "info"
        ]

    def get(self, finding_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return self._row(row) if row else None

    def update(self, finding_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = {
            "title",
            "severity",
            "status",
            "target",
            "confidence",
            "cwe",
            "cvss",
            "cvss_vector",
            "description",
            "impact",
            "reproduction",
            "remediation",
        }
        sets = []
        values: list[Any] = []
        for key, value in fields.items():
            if key in allowed and value is not None:
                if key == "severity" and str(value).lower() not in SEVERITIES:
                    raise ValueError(f"severity must be one of {SEVERITIES}")
                if key == "status" and str(value).lower() not in STATUSES:
                    raise ValueError(f"status must be one of {STATUSES}")
                if key == "confidence" and str(value).lower() not in CONFIDENCES:
                    raise ValueError(f"confidence must be one of {CONFIDENCES}")
                sets.append(f"{key} = ?")
                values.append(str(value).lower() if key in {"severity", "status", "confidence"} else value)
        if "evidence_ids" in fields and fields["evidence_ids"] is not None:
            sets.append("evidence_ids = ?")
            values.append(json.dumps(fields["evidence_ids"]))
        if "references" in fields and fields["references"] is not None:
            sets.append("references_json = ?")
            values.append(json.dumps(fields["references"]))
        if not sets:
            return self.get(finding_id)
        sets.append("updated_at = ?")
        values.append(iso_ts())
        values.append(finding_id)
        with self._conn() as conn:
            conn.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id = ?", values)
        return self.get(finding_id)

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            by_sev = conn.execute("SELECT severity, COUNT(*) n FROM findings GROUP BY severity").fetchall()
            by_status = conn.execute("SELECT status, COUNT(*) n FROM findings GROUP BY status").fetchall()
            total = conn.execute("SELECT COUNT(*) n FROM findings").fetchone()["n"]
        return {
            "total": total,
            "by_severity": {row["severity"]: row["n"] for row in by_sev},
            "by_status": {row["status"]: row["n"] for row in by_status},
        }


def record_objective_finding(
    store: FindingStore,
    tool: str,
    args: dict[str, Any],
    content: str,
    evidence_id: str | None,
    session_id: str = "",
) -> dict[str, Any] | None:
    """Create a finding when a tool result contains an objective marker."""
    if not evidence_id or tool in {"read_evidence", "list_evidence", "record_finding", "update_finding"}:
        return None
    matches = OBJECTIVE_RE.findall(content or "")
    if not matches:
        return None
    target = str(args.get("url") or args.get("host") or args.get("domain") or args.get("bucket") or "")
    finding, _ = store.create(
        title="Objective marker recovered",
        severity="high",
        target=target,
        description=(
            "A flag/secret-style objective marker was observed in a tool result. "
            "Review the attached evidence; do not paste the marker into reports."
        ),
        impact="The marker indicates the objective was reached in an authorized test.",
        reproduction=f"{tool} returned an objective marker for {target}",
        evidence_ids=[evidence_id],
        confidence="high",
        status="confirmed",
        session_id=session_id,
        created_by="harness",
    )
    return finding


def build_finding_tools(store: FindingStore) -> list[ToolSpec]:
    def record(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            finding, deduped = store.create(
                title=str(args.get("title") or ""),
                severity=str(args.get("severity") or ""),
                target=str(args.get("target") or ""),
                description=str(args.get("description") or ""),
                impact=str(args.get("impact") or ""),
                reproduction=str(args.get("reproduction") or ""),
                evidence_ids=list(args.get("evidence_ids") or []),
                confidence=str(args.get("confidence") or "medium"),
                cwe=str(args.get("cwe") or ""),
                cvss=float(args["cvss"]) if args.get("cvss") is not None else None,
                cvss_vector=str(args.get("cvss_vector") or ""),
                remediation=str(args.get("remediation") or ""),
                references=list(args.get("references") or []),
                status=str(args.get("status") or "hypothesis"),
                session_id=ctx.session.id,
                created_by=ctx.role,
            )
        except ValueError as exc:
            return ToolResult(f"Invalid finding: {exc}", is_error=True)
        return ToolResult(
            json_dumps({"finding": finding, "deduped": deduped}),
            meta={"finding_id": finding["id"], "severity": finding["severity"]},
        )

    def list_findings(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        rows = store.list(
            severity=args.get("severity"),
            status=args.get("status"),
            limit=int(args.get("limit") or 100),
        )
        return ToolResult(json_dumps({"count": len(rows), "findings": rows}))

    def get_finding(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        finding = store.get(str(args.get("id") or ""))
        if not finding:
            return ToolResult("finding not found", is_error=True)
        return ToolResult(json_dumps(finding))

    def update_finding(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        finding_id = str(args.get("id") or "")
        fields = {k: v for k, v in args.items() if k != "id"}
        try:
            finding = store.update(finding_id, **fields)
        except ValueError as exc:
            return ToolResult(f"Invalid update: {exc}", is_error=True)
        if not finding:
            return ToolResult("finding not found", is_error=True)
        return ToolResult(json_dumps(finding))

    def finding_stats(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return ToolResult(json_dumps(store.stats()))

    return [
        ToolSpec(
            name="record_finding",
            description="Create or deduplicate a finding. Evidence is mandatory for confirmed status; without it use hypothesis.",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "target": {"type": "string"},
                    "description": {"type": "string"},
                    "impact": {"type": "string"},
                    "reproduction": {"type": "string"},
                    "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    "confidence": {"type": "string", "enum": CONFIDENCES},
                    "cwe": {"type": "string"},
                    "cvss": {"type": "number"},
                    "cvss_vector": {"type": "string"},
                    "remediation": {"type": "string"},
                    "references": {"type": "array", "items": {"type": "string"}},
                    "status": {"type": "string", "enum": STATUSES},
                },
                "required": ["title", "severity", "target", "description"],
            },
            handler=record,
            action="findings",
        ),
        ToolSpec(
            name="list_findings",
            description="List findings, optionally filtered by severity or status.",
            parameters={
                "type": "object",
                "properties": {
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "status": {"type": "string", "enum": STATUSES},
                    "limit": {"type": "integer"},
                },
            },
            handler=list_findings,
            action="findings",
        ),
        ToolSpec(
            name="get_finding",
            description="Read one finding by id.",
            parameters={"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
            handler=get_finding,
            action="findings",
        ),
        ToolSpec(
            name="update_finding",
            description="Update a finding's status, severity, evidence, or prose fields.",
            parameters={
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "status": {"type": "string", "enum": STATUSES},
                    "target": {"type": "string"},
                    "confidence": {"type": "string", "enum": CONFIDENCES},
                    "cwe": {"type": "string"},
                    "cvss": {"type": "number"},
                    "cvss_vector": {"type": "string"},
                    "description": {"type": "string"},
                    "impact": {"type": "string"},
                    "reproduction": {"type": "string"},
                    "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    "remediation": {"type": "string"},
                    "references": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["id"],
            },
            handler=update_finding,
            action="findings",
        ),
        ToolSpec(
            name="finding_stats",
            description="Count findings by severity and status.",
            parameters={"type": "object", "properties": {}},
            handler=finding_stats,
            action="findings",
        ),
    ]
