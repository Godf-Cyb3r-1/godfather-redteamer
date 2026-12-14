"""Persistent lessons learned from tool failures, QA gaps, and operator feedback."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .util import ensure_dir, iso_ts

SCHEMA = """
CREATE TABLE IF NOT EXISTS lessons (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  text TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  applies_to TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lessons_updated ON lessons(updated_at);
"""

DEFAULT_LESSONS: list[dict[str, Any]] = [
    {
        "text": (
            "Normalize discovered hostnames before probing: strip mailboxes, URLs, and wildcards; "
            "reject MX-only names; dedupe; scope-check; and resolve each candidate."
        ),
        "tags": ["recon", "hosts", "scope", "normalize"],
        "applies_to": ["recon", "surface", "test"],
    },
    {
        "text": (
            "Never silently skip an in-scope host because it looks internal or corporate. "
            "Resolve it and confirm alive, or record it as unresolved with the reason."
        ),
        "tags": ["recon", "hosts", "scope", "corp"],
        "applies_to": ["recon", "surface", "test"],
    },
    {
        "text": (
            "Validate tool argument types before calling. Arrays must be arrays, not JSON-stringified "
            "lists, and numeric/list fields must match the declared schema."
        ),
        "tags": ["tools", "schema"],
        "applies_to": ["recon", "surface", "test", "validate", "report"],
    },
    {
        "text": (
            "Follow the workflow order: skills review -> workflow_plan -> execute. "
            "State-only tools are allowed before the plan; execution and delegation are not."
        ),
        "tags": ["workflow", "planning"],
        "applies_to": ["recon", "surface", "test", "validate", "report"],
    },
    {
        "text": (
            "Respect campaign phase gates. If a task cannot be tested because of scope, credentials, "
            "or a missing capability, mark it blocked with the exact reason."
        ),
        "tags": ["campaign", "workflow"],
        "applies_to": ["recon", "surface", "test", "validate", "report"],
    },
]

TOOL_LESSONS: list[tuple[str, str, str]] = [
    (
        "invalid ports",
        "port_check ports must be an integer array. Parse JSON arrays or comma lists before calling.",
        "tools",
    ),
    (
        "SCOPE DENIED",
        "A scope denial is final for that target. Do not retry it through another tool; record it out of scope.",
        "scope",
    ),
    (
        "WORKFLOW GATE",
        "Complete the workflow gate before execution: skills_plan/skill, then workflow_plan.",
        "workflow",
    ),
    (
        "CAMPAIGN GATE",
        "Respect the campaign phase gate. Complete the current phase or mark the task blocked.",
        "campaign",
    ),
    (
        "DNS lookup failed",
        "A DNS failure means unresolved, not alive. Record the host as unresolved and do not probe it as live.",
        "dns",
    ),
    (
        "MCP server",
        "Ensure the MCP server is configured and enabled before using its tools; do not silently fall back.",
        "mcp",
    ),
    (
        "invalid literal for int",
        "Normalize numeric and list arguments to the tool schema before calling.",
        "tools",
    ),
]


class LessonStore:
    def __init__(self, path: str | Path):
        base = Path(path)
        self.db_path = base if base.suffix == ".db" else base / "lessons.db"
        if self.db_path.parent and not self.db_path.parent.exists():
            ensure_dir(self.db_path.parent)
        with self._conn() as conn:
            conn.executescript(SCHEMA)
        self.seed_defaults()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        for key in ("tags", "applies_to"):
            try:
                data[key] = json.loads(data.get(key) or "[]")
            except json.JSONDecodeError:
                data[key] = []
        return data

    def count(self) -> int:
        with self._conn() as conn:
            return int(conn.execute("SELECT COUNT(*) n FROM lessons").fetchone()["n"])

    def record(
        self,
        text: str,
        tags: list[str] | None = None,
        applies_to: list[str] | None = None,
        source: str = "",
    ) -> dict[str, Any] | None:
        text = " ".join(str(text or "").split())
        if len(text) < 12:
            return None
        fingerprint = hashlib.sha256(text.lower().encode()).hexdigest()[:32]
        now = iso_ts()
        lesson_id = f"les_{int(time.time())}_{secrets.token_hex(3)}"
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT * FROM lessons WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE lessons SET count=count+1, updated_at=? WHERE id=?",
                    (now, existing["id"]),
                )
                row = conn.execute(
                    "SELECT * FROM lessons WHERE id=?", (existing["id"],)
                ).fetchone()
                return self._row(row)
            conn.execute(
                "INSERT INTO lessons(id, fingerprint, text, tags, applies_to, source, count, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    lesson_id,
                    fingerprint,
                    text,
                    json.dumps(sorted(set(tags or []))),
                    json.dumps(sorted(set(applies_to or []))),
                    source,
                    1,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM lessons WHERE id=?", (lesson_id,)).fetchone()
            return self._row(row)

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM lessons ORDER BY count DESC, updated_at DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [self._row(row) for row in rows]

    def top(
        self,
        tags: list[str] | None = None,
        applies_to: list[str] | None = None,
        limit: int = 8,
    ) -> list[dict[str, Any]]:
        rows = self.list(limit=200)
        wanted_tags = set(tags or [])
        wanted_phases = set(applies_to or [])
        selected = []
        for row in rows:
            if wanted_tags and not (set(row.get("tags") or []) & wanted_tags):
                continue
            row_phases = set(row.get("applies_to") or [])
            if wanted_phases and row_phases and not (row_phases & wanted_phases):
                continue
            selected.append(row)
            if len(selected) >= int(limit):
                break
        return selected

    def prompt_block(self, role: str = "", phase: str = "", limit: int = 8) -> str:
        rows = self.top(applies_to=[phase] if phase else None, limit=limit)
        if not rows:
            return ""
        lines = ["[LEARNED LESSONS — cite applicable IDs in workflow_plan]"]
        for row in rows:
            lines.append(f"- {row['id']}: {row['text']}")
        return "\n".join(lines)

    def seed_defaults(self) -> None:
        if self.count() > 0:
            return
        for lesson in DEFAULT_LESSONS:
            self.record(
                lesson["text"],
                tags=lesson["tags"],
                applies_to=lesson["applies_to"],
                source="seed",
            )

    def observe_tool_result(self, tool: str, args: dict[str, Any], result: Any) -> None:
        content = str(getattr(result, "content", "") or "")
        if not content:
            return
        for needle, lesson, tag in TOOL_LESSONS:
            if needle.lower() in content.lower():
                self.record(
                    lesson,
                    tags=[tag, "lesson"],
                    applies_to=["recon", "surface", "test", "validate", "report"],
                    source=f"tool:{tool}",
                )
                break
