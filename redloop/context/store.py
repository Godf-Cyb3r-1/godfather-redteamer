"""Persisted context DAG nodes, summaries, and compiled bundles."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from ..util import ensure_dir, iso_ts, json_dumps

SCHEMA = """
CREATE TABLE IF NOT EXISTS context_nodes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  text TEXT NOT NULL,
  tokens INTEGER NOT NULL,
  salience REAL NOT NULL DEFAULT 0.5,
  confidence REAL NOT NULL DEFAULT 1.0,
  parents TEXT NOT NULL DEFAULT '[]',
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  expires_at TEXT
);
CREATE TABLE IF NOT EXISTS context_edges (
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  type TEXT NOT NULL,
  PRIMARY KEY (src, dst, type)
);
CREATE TABLE IF NOT EXISTS context_bundles (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  turn INTEGER NOT NULL,
  step INTEGER NOT NULL,
  token_count INTEGER NOT NULL,
  message_count INTEGER NOT NULL,
  node_count INTEGER NOT NULL,
  bundle_hash TEXT NOT NULL,
  messages TEXT NOT NULL,
  selected TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bundles_session ON context_bundles(session_id);
"""


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, len(text) // 4)


class ContextStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        ensure_dir(self.path.parent)
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def put_node(
        self,
        kind: str,
        text: str,
        parents: Iterable[str] = (),
        metadata: dict[str, Any] | None = None,
        salience: float = 0.5,
        confidence: float = 1.0,
        expires_at: str | None = None,
    ) -> str:
        digest = hashlib.sha256((kind + "|" + text).encode()).hexdigest()[:16]
        node_id = f"ctx:{digest}"
        parents = list(dict.fromkeys(parents))
        with self._conn() as conn:
            existing = conn.execute("SELECT id FROM context_nodes WHERE id = ?", (node_id,)).fetchone()
            if not existing:
                conn.execute(
                    "INSERT OR IGNORE INTO context_nodes(id, kind, text, tokens, salience, confidence, parents, "
                    "metadata, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        node_id,
                        kind,
                        text,
                        estimate_tokens(text),
                        float(salience),
                        float(confidence),
                        json.dumps(parents),
                        json.dumps(metadata or {}, ensure_ascii=False, default=str),
                        iso_ts(),
                        expires_at,
                    ),
                )
        for parent in parents:
            self.link(parent, node_id, "SUMMARIZES")
        return node_id

    def put_source_node(
        self,
        node_id: str,
        kind: str,
        text: str,
        metadata: dict[str, Any] | None = None,
        salience: float = 0.5,
    ) -> str:
        """Persist an event/graph/obligation node with its canonical id."""
        with self._conn() as conn:
            existing = conn.execute("SELECT id FROM context_nodes WHERE id = ?", (node_id,)).fetchone()
            if not existing:
                conn.execute(
                    "INSERT OR IGNORE INTO context_nodes(id, kind, text, tokens, salience, confidence, parents, "
                    "metadata, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        node_id,
                        kind,
                        text[:40_000],
                        estimate_tokens(text),
                        float(salience),
                        1.0,
                        "[]",
                        json.dumps(metadata or {}, ensure_ascii=False, default=str),
                        iso_ts(),
                        None,
                    ),
                )
        return node_id

    def link(self, src: str, dst: str, edge_type: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO context_edges(src, dst, type) VALUES (?,?,?)",
                (src, dst, edge_type),
            )

    def save_bundle(
        self,
        session_id: str,
        turn: int,
        step: int,
        messages: list[dict[str, Any]],
        selected: list[str],
    ) -> dict[str, Any]:
        bundle_id = (
            f"bundle:{int(time.time())}:{step}:"
            f"{hashlib.sha256(json_dumps(messages).encode()).hexdigest()[:8]}:{secrets.token_hex(2)}"
        )
        text = json_dumps(messages)
        token_count = sum(estimate_tokens(str(m.get("content") or "")) for m in messages)
        bundle_hash = hashlib.sha256(text.encode()).hexdigest()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO context_bundles(id, session_id, turn, step, token_count, message_count, "
                "node_count, bundle_hash, messages, selected, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    bundle_id,
                    session_id,
                    int(turn),
                    int(step),
                    token_count,
                    len(messages),
                    len(selected),
                    bundle_hash,
                    text,
                    json.dumps(selected),
                    iso_ts(),
                ),
            )
        return {
            "id": bundle_id,
            "token_count": token_count,
            "message_count": len(messages),
            "node_count": len(selected),
            "hash": bundle_hash,
        }

    def list_bundles(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, session_id, turn, step, token_count, message_count, node_count, created_at "
                "FROM context_bundles ORDER BY created_at DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_bundle(self, bundle_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM context_bundles WHERE id = ?", (bundle_id,)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["messages"] = json.loads(item["messages"])
        item["selected"] = json.loads(item["selected"])
        return item

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            nodes = conn.execute("SELECT COUNT(*) n FROM context_nodes").fetchone()["n"]
            bundles = conn.execute("SELECT COUNT(*) n FROM context_bundles").fetchone()["n"]
            edges = conn.execute("SELECT COUNT(*) n FROM context_edges").fetchone()["n"]
        return {"nodes": nodes, "edges": edges, "bundles": bundles, "path": str(self.path)}
