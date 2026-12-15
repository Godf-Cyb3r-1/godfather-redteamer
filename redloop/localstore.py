"""Local SQLite store for RedLoop run details.

All session metadata, event logs, chat messages, inbox entries, tool
artifacts, and UI run records/logs live in one local SQLite database under
``REDLOOP_HOME`` (default ``~/.redloop/redloop.db``).  Nothing here is meant
to be committed or shared with the repository.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from .util import ensure_dir, iso_ts, json_dumps, slugify

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    task TEXT NOT NULL DEFAULT '',
    role TEXT,
    provider TEXT,
    model TEXT,
    scope_path TEXT,
    scope_hash TEXT,
    scope_json TEXT NOT NULL DEFAULT '{}',
    engagement_dir TEXT,
    cwd TEXT,
    parent TEXT,
    system_prompt TEXT,
    meta_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_created ON sessions(created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_scope ON sessions(scope_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_parent ON sessions(parent);

CREATE TABLE IF NOT EXISTS run_events (
    session_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    time REAL NOT NULL,
    type TEXT NOT NULL,
    data_json TEXT NOT NULL,
    PRIMARY KEY (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_run_events_session_time ON run_events(session_id, time);

CREATE TABLE IF NOT EXISTS run_chat (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    time TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'answer',
    intent TEXT NOT NULL DEFAULT '',
    topic TEXT NOT NULL DEFAULT '',
    question TEXT NOT NULL DEFAULT '',
    answer TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_run_chat_session ON run_chat(session_id, id);

CREATE TABLE IF NOT EXISTS run_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    text TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_run_inbox_session ON run_inbox(session_id, id);

CREATE TABLE IF NOT EXISTS run_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(session_id, name)
);
CREATE INDEX IF NOT EXISTS idx_run_artifacts_session ON run_artifacts(session_id, id);

CREATE TABLE IF NOT EXISTS ui_runs (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    session_id TEXT,
    scope_json TEXT,
    config_json TEXT,
    log TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    returncode INTEGER
);
"""


def local_db_path(home: str | Path) -> Path:
    path = Path(home).expanduser()
    if path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
        return path
    return path / "redloop.db"


class LocalStore:
    def __init__(self, home: str | Path):
        path = Path(home).expanduser()
        if path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
            self.path = path
            self.home = path.parent
        else:
            self.home = path
            self.path = path / "redloop.db"
        ensure_dir(self.path.parent)
        with self._conn() as conn:
            conn.executescript(SCHEMA)
        self._migrate_legacy()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------- sessions
    def create_session(self, meta: dict[str, Any]) -> None:
        now = str(meta.get("created_at") or iso_ts())
        meta = {**meta, "created_at": now}
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO sessions (id, created_at, task, role, provider, model, scope_path, scope_hash, "
                "scope_json, engagement_dir, cwd, parent, system_prompt, meta_json, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET created_at=excluded.created_at, task=excluded.task, "
                "role=excluded.role, provider=excluded.provider, model=excluded.model, "
                "scope_path=excluded.scope_path, scope_hash=excluded.scope_hash, scope_json=excluded.scope_json, "
                "engagement_dir=excluded.engagement_dir, cwd=excluded.cwd, parent=excluded.parent, "
                "system_prompt=excluded.system_prompt, meta_json=excluded.meta_json, updated_at=excluded.updated_at",
                (
                    str(meta["id"]),
                    now,
                    str(meta.get("task") or ""),
                    meta.get("role"),
                    meta.get("provider"),
                    meta.get("model"),
                    meta.get("scope_path"),
                    meta.get("scope_hash"),
                    json_dumps(meta.get("scope") or {}),
                    meta.get("engagement_dir"),
                    meta.get("cwd"),
                    meta.get("parent"),
                    meta.get("system_prompt"),
                    json_dumps(meta),
                    now,
                ),
            )

    def update_session(self, meta: dict[str, Any]) -> None:
        if not self.get_session(str(meta.get("id") or "")):
            self.create_session(meta)
            return
        now = iso_ts()
        with self._conn() as conn:
            conn.execute(
                "UPDATE sessions SET task=?, role=?, provider=?, model=?, scope_path=?, scope_hash=?, "
                "scope_json=?, engagement_dir=?, cwd=?, parent=?, system_prompt=?, meta_json=?, updated_at=? "
                "WHERE id=?",
                (
                    str(meta.get("task") or ""),
                    meta.get("role"),
                    meta.get("provider"),
                    meta.get("model"),
                    meta.get("scope_path"),
                    meta.get("scope_hash"),
                    json_dumps(meta.get("scope") or {}),
                    meta.get("engagement_dir"),
                    meta.get("cwd"),
                    meta.get("parent"),
                    meta.get("system_prompt"),
                    json_dumps(meta),
                    now,
                    str(meta.get("id")),
                ),
            )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        if not session_id:
            return None
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        if row is None:
            return None
        try:
            meta = json.loads(row["meta_json"] or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except (json.JSONDecodeError, TypeError):
            meta = {}
        meta.setdefault("id", row["id"])
        meta.setdefault("created_at", row["created_at"])
        return meta

    def list_sessions(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, created_at, role, model, task, parent FROM sessions "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "role": row["role"],
                "model": row["model"],
                "task": (row["task"] or "")[:100],
                "parent": row["parent"],
            }
            for row in rows
        ]

    def latest_engagement_dir(self, scope_hash: str) -> str | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT engagement_dir FROM sessions WHERE scope_hash=? AND engagement_dir IS NOT NULL "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (scope_hash,),
            ).fetchone()
        return str(row["engagement_dir"]) if row and row["engagement_dir"] else None

    # --------------------------------------------------------------- events
    def append_event(self, session_id: str, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM run_events WHERE session_id=?",
                (session_id,),
            ).fetchone()
            seq = int(row["max_seq"] or 0) + 1
            conn.execute(
                "INSERT INTO run_events(session_id, seq, time, type, data_json) VALUES (?,?,?,?,?)",
                (session_id, seq, now, event_type, json_dumps(data)),
            )
        return {"seq": seq, "time": now, "type": event_type, "data": data}

    def read_events(self, session_id: str) -> Iterable[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT seq, time, type, data_json FROM run_events WHERE session_id=? ORDER BY seq",
                (session_id,),
            ).fetchall()
        for row in rows:
            try:
                data = json.loads(row["data_json"] or "{}")
            except (json.JSONDecodeError, TypeError):
                data = {}
            yield {"seq": int(row["seq"]), "time": float(row["time"]), "type": row["type"], "data": data}

    def event_count(self, session_id: str) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM run_events WHERE session_id=?",
                (session_id,),
            ).fetchone()
        return int(row["max_seq"] or 0) if row else 0

    def delete_events(self, session_id: str) -> int:
        with self._conn() as conn:
            cursor = conn.execute("DELETE FROM run_events WHERE session_id=?", (session_id,))
            return int(cursor.rowcount or 0)

    # ----------------------------------------------------------------- chat
    def append_chat(
        self,
        session_id: str,
        question: str,
        answer: str,
        kind: str = "answer",
        intent: str = "",
        topic: str = "",
    ) -> dict[str, Any]:
        now = iso_ts()
        row = {
            "time": now,
            "kind": kind,
            "intent": intent,
            "topic": topic,
            "question": question,
            "answer": answer,
        }
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO run_chat(session_id, time, kind, intent, topic, question, answer, payload_json) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (session_id, now, kind, intent, topic, question, answer, json_dumps(row)),
            )
        return row

    def list_chat(self, session_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT time, kind, intent, topic, question, answer FROM run_chat "
                "WHERE session_id=? ORDER BY id DESC LIMIT ?",
                (session_id, int(limit)),
            ).fetchall()
        rows = list(reversed(rows))
        return [
            {
                "time": row["time"],
                "kind": row["kind"],
                "intent": row["intent"],
                "topic": row["topic"],
                "question": row["question"],
                "answer": row["answer"],
            }
            for row in rows
        ]

    def delete_chat(self, session_id: str) -> int:
        with self._conn() as conn:
            cursor = conn.execute("DELETE FROM run_chat WHERE session_id=?", (session_id,))
            return int(cursor.rowcount or 0)

    # ---------------------------------------------------------------- inbox
    def add_inbox(self, session_id: str, text: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = dict(data or {})
        payload["text"] = text
        now = iso_ts()
        created = str(payload.get("time") or now)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO run_inbox(session_id, created_at, text, payload_json) VALUES (?,?,?,?)",
                (session_id, created, text, json_dumps(payload)),
            )
        return payload

    def list_inbox(self, session_id: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT payload_json, text FROM run_inbox WHERE session_id=? ORDER BY id",
                (session_id,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            try:
                item = json.loads(row["payload_json"] or "{}")
                if not isinstance(item, dict):
                    item = {}
            except (json.JSONDecodeError, TypeError):
                item = {}
            item.setdefault("text", row["text"])
            items.append(item)
        return items

    def drain_inbox(self, session_id: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                "SELECT payload_json, text FROM run_inbox WHERE session_id=? ORDER BY id",
                (session_id,),
            ).fetchall()
            if rows:
                conn.execute("DELETE FROM run_inbox WHERE session_id=?", (session_id,))
        items: list[dict[str, Any]] = []
        for row in rows:
            try:
                item = json.loads(row["payload_json"] or "{}")
                if not isinstance(item, dict):
                    item = {}
            except (json.JSONDecodeError, TypeError):
                item = {}
            item.setdefault("text", row["text"])
            items.append(item)
        return items

    def delete_inbox(self, session_id: str) -> int:
        with self._conn() as conn:
            cursor = conn.execute("DELETE FROM run_inbox WHERE session_id=?", (session_id,))
            return int(cursor.rowcount or 0)

    # ------------------------------------------------------------ artifacts
    def save_artifact(self, session_id: str, kind: str, content: str, ext: str = ".txt") -> str:
        name = f"{int(time.time())}-{slugify(kind, 24)}-{secrets.token_hex(2)}{ext}"
        now = iso_ts()
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO run_artifacts(session_id, name, kind, content, created_at) VALUES (?,?,?,?,?)",
                (session_id, name, kind, content, now),
            )
        return f"artifact://{session_id}/{name}"

    def list_artifacts(self, session_id: str) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, name, kind, created_at, length(content) AS chars FROM run_artifacts "
                "WHERE session_id=? ORDER BY id DESC",
                (session_id,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "kind": row["kind"],
                "created_at": row["created_at"],
                "chars": row["chars"],
                "ref": f"artifact://{session_id}/{row['name']}",
            }
            for row in rows
        ]

    def get_artifact(self, session_id: str, name: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT name, kind, content, created_at FROM run_artifacts WHERE session_id=? AND name=?",
                (session_id, name),
            ).fetchone()
        if row is None:
            return None
        return {
            "name": row["name"],
            "kind": row["kind"],
            "content": row["content"],
            "created_at": row["created_at"],
            "ref": f"artifact://{session_id}/{row['name']}",
        }

    def delete_artifacts(self, session_id: str) -> int:
        with self._conn() as conn:
            cursor = conn.execute("DELETE FROM run_artifacts WHERE session_id=?", (session_id,))
            return int(cursor.rowcount or 0)

    # -------------------------------------------------------------- UI runs
    def create_run(
        self,
        run_id: str,
        *,
        scope: dict[str, Any] | None = None,
        config: dict[str, Any] | None = None,
        session_id: str = "",
        log: str = "",
    ) -> None:
        now = iso_ts()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO ui_runs(id, created_at, updated_at, session_id, scope_json, config_json, log, status, returncode) "
                "VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET session_id=excluded.session_id, scope_json=excluded.scope_json, "
                "config_json=excluded.config_json, log=excluded.log, status=excluded.status, updated_at=excluded.updated_at",
                (
                    run_id,
                    now,
                    now,
                    session_id or None,
                    json_dumps(scope) if scope is not None else None,
                    json_dumps(config) if config is not None else None,
                    log,
                    "running",
                    None,
                ),
            )

    def update_run(self, run_id: str, **fields: Any) -> None:
        if not run_id:
            return
        allowed = {
            "session_id",
            "scope",
            "config",
            "log",
            "status",
            "returncode",
        }
        updates: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "scope":
                updates.append("scope_json=?")
                values.append(json_dumps(value) if value is not None else None)
            elif key == "config":
                updates.append("config_json=?")
                values.append(json_dumps(value) if value is not None else None)
            else:
                updates.append(f"{key}=?")
                values.append(value)
        if not updates:
            return
        updates.append("updated_at=?")
        values.append(iso_ts())
        values.append(run_id)
        with self._conn() as conn:
            conn.execute(f"UPDATE ui_runs SET {', '.join(updates)} WHERE id=?", values)

    def append_run_log(self, run_id: str, chunk: str) -> None:
        if not run_id or not chunk:
            return
        with self._conn() as conn:
            conn.execute(
                "UPDATE ui_runs SET log=COALESCE(log, '') || ?, updated_at=? WHERE id=?",
                (chunk, iso_ts(), run_id),
            )

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        if not run_id:
            return None
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM ui_runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            return None
        return dict(row)

    def get_run_scope(self, run_id: str) -> dict[str, Any] | None:
        run = self.get_run(run_id)
        if not run or not run.get("scope_json"):
            return None
        try:
            value = json.loads(run["scope_json"])
            return value if isinstance(value, dict) else None
        except (json.JSONDecodeError, TypeError):
            return None

    def get_run_config(self, run_id: str) -> dict[str, Any] | None:
        run = self.get_run(run_id)
        if not run or not run.get("config_json"):
            return None
        try:
            value = json.loads(run["config_json"])
            return value if isinstance(value, dict) else None
        except (json.JSONDecodeError, TypeError):
            return None

    def get_run_log(self, run_id: str, limit: int = 30000) -> str:
        run = self.get_run(run_id)
        if not run:
            return ""
        text = str(run.get("log") or "")
        return text[-limit:] if limit and len(text) > limit else text

    def clear_run_log(self, run_id: str) -> bool:
        if not run_id:
            return False
        with self._conn() as conn:
            cursor = conn.execute("UPDATE ui_runs SET log='', updated_at=? WHERE id=?", (iso_ts(), run_id))
            return bool(cursor.rowcount)

    def delete_run(self, run_id: str) -> None:
        if not run_id:
            return
        with self._conn() as conn:
            conn.execute("DELETE FROM ui_runs WHERE id=?", (run_id,))

    # -------------------------------------------------------------- cleanup
    def cleanup_session_traces(self, session_id: str) -> dict[str, Any]:
        """Delete local trace rows for one session, keeping its metadata row."""
        counts = {
            "events": self.delete_events(session_id),
            "chat": self.delete_chat(session_id),
            "inbox": self.delete_inbox(session_id),
            "artifacts": self.delete_artifacts(session_id),
        }
        return counts

    # -------------------------------------------------------------- legacy
    def _migrate_legacy(self) -> None:
        """Import old file-backed sessions if they exist on disk.

        Earlier RedLoop versions stored sessions as JSON/JSONL files under
        ``$REDLOOP_HOME/sessions``.  This one-time import keeps old local
        history available in SQLite without recreating those files.
        """
        root = self.home / "sessions"
        if not root.is_dir():
            return
        try:
            entries = sorted(root.iterdir())
        except OSError:
            return
        for path in entries:
            meta_path = path / "session.json"
            if not meta_path.is_file():
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(meta, dict) or not meta.get("id"):
                continue
            session_id = str(meta["id"])
            if self.get_session(session_id):
                continue
            try:
                self.create_session(meta)
                events_path = path / "events.jsonl"
                if events_path.is_file():
                    for line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        try:
                            event = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(event, dict):
                            self.append_event(
                                session_id,
                                str(event.get("type") or "legacy/event"),
                                event.get("data") if isinstance(event.get("data"), dict) else {"value": event.get("data")},
                            )
                chat_path = path / "chat.jsonl"
                if chat_path.is_file():
                    for line in chat_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        try:
                            item = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(item, dict):
                            self.append_chat(
                                session_id,
                                str(item.get("question") or ""),
                                str(item.get("answer") or ""),
                                kind=str(item.get("kind") or "answer"),
                                intent=str(item.get("intent") or ""),
                                topic=str(item.get("topic") or ""),
                            )
                inbox_path = path / "inbox.jsonl"
                if inbox_path.is_file():
                    for line in inbox_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        try:
                            item = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(item, dict):
                            self.add_inbox(session_id, str(item.get("text") or ""), item)
                artifacts_dir = path / "artifacts"
                if artifacts_dir.is_dir():
                    for artifact in sorted(artifacts_dir.iterdir()):
                        if artifact.is_file():
                            self.save_artifact(
                                session_id,
                                artifact.stem,
                                artifact.read_text(encoding="utf-8", errors="replace"),
                                ext=artifact.suffix or ".txt",
                            )
            except Exception:  # noqa: BLE001 - legacy migration must never break startup
                continue
