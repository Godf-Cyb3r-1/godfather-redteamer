"""SQLite property graph with idempotent upserts and traversal."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from . import schema
from ..util import ensure_dir

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS graph_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  key TEXT NOT NULL,
  props TEXT NOT NULL DEFAULT '{}',
  confidence REAL NOT NULL DEFAULT 1.0,
  provenance TEXT NOT NULL DEFAULT '[]',
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(type);
CREATE INDEX IF NOT EXISTS idx_nodes_key ON nodes(key);
CREATE TABLE IF NOT EXISTS edges (
  id TEXT PRIMARY KEY,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  type TEXT NOT NULL,
  props TEXT NOT NULL DEFAULT '{}',
  confidence REAL NOT NULL DEFAULT 1.0,
  provenance TEXT NOT NULL DEFAULT '[]',
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  UNIQUE(src, dst, type)
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst);
CREATE INDEX IF NOT EXISTS idx_edges_type ON edges(type);
"""


def _loads(value: str | None, default: Any) -> Any:
    try:
        return json.loads(value or "")
    except Exception:
        return default


def _union(left: Iterable[str], right: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen = set()
    for item in list(left) + list(right):
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


class GraphStore:
    def __init__(self, path: str | Path):
        self.db_path = Path(path)
        ensure_dir(self.db_path.parent)
        self._lock = threading.RLock()
        self._init()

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

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                "INSERT OR REPLACE INTO graph_meta(key, value) VALUES('schema_version', ?)",
                (str(schema.SCHEMA_VERSION),),
            )

    def reset(self) -> None:
        with self._conn() as conn:
            conn.executescript("DROP TABLE IF EXISTS edges; DROP TABLE IF EXISTS nodes;")
        self._init()

    def upsert_node(
        self,
        node_id: str,
        node_type: str,
        key: str,
        props: dict[str, Any] | None = None,
        confidence: float = 1.0,
        provenance: Iterable[str] = (),
    ) -> None:
        with self._lock:
            self._upsert_node(node_id, node_type, key, props, confidence, provenance)

    def _upsert_node(
        self,
        node_id: str,
        node_type: str,
        key: str,
        props: dict[str, Any] | None = None,
        confidence: float = 1.0,
        provenance: Iterable[str] = (),
    ) -> None:
        props = props or {}
        now = time.time()
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO nodes(id, type, key, props, confidence, provenance, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (
                        node_id,
                        node_type,
                        key,
                        json.dumps(props, ensure_ascii=False, default=str),
                        float(confidence),
                        json.dumps(list(dict.fromkeys(provenance))),
                        now,
                        now,
                    ),
                )
                return
            old_props = _loads(row["props"], {})
            merged = {**old_props, **props}
            merged_prov = _union(_loads(row["provenance"], []), provenance)
            conn.execute(
                "UPDATE nodes SET type=?, key=?, props=?, confidence=?, provenance=?, last_seen=? WHERE id=?",
                (
                    node_type,
                    key,
                    json.dumps(merged, ensure_ascii=False, default=str),
                    max(float(row["confidence"] or 0), float(confidence)),
                    json.dumps(merged_prov),
                    now,
                    node_id,
                ),
            )

    def upsert_edge(
        self,
        src: str,
        dst: str,
        edge_type: str,
        props: dict[str, Any] | None = None,
        confidence: float = 1.0,
        provenance: Iterable[str] = (),
    ) -> None:
        with self._lock:
            self._upsert_edge(src, dst, edge_type, props, confidence, provenance)

    def _upsert_edge(
        self,
        src: str,
        dst: str,
        edge_type: str,
        props: dict[str, Any] | None = None,
        confidence: float = 1.0,
        provenance: Iterable[str] = (),
    ) -> None:
        props = props or {}
        edge_id = hashlib.sha256(f"{src}|{dst}|{edge_type}".encode()).hexdigest()[:24]
        now = time.time()
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM edges WHERE id = ?", (edge_id,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO edges(id, src, dst, type, props, confidence, provenance, first_seen, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        edge_id,
                        src,
                        dst,
                        edge_type,
                        json.dumps(props, ensure_ascii=False, default=str),
                        float(confidence),
                        json.dumps(list(dict.fromkeys(provenance))),
                        now,
                        now,
                    ),
                )
                return
            merged = {**_loads(row["props"], {}), **props}
            merged_prov = _union(_loads(row["provenance"], []), provenance)
            conn.execute(
                "UPDATE edges SET props=?, confidence=?, provenance=?, last_seen=? WHERE id=?",
                (
                    json.dumps(merged, ensure_ascii=False, default=str),
                    max(float(row["confidence"] or 0), float(confidence)),
                    json.dumps(merged_prov),
                    now,
                    edge_id,
                ),
            )

    def ensure_node(
        self,
        node_id: str,
        node_type: str,
        key: str,
        props: dict[str, Any] | None = None,
        provenance: Iterable[str] = (),
    ) -> str:
        self.upsert_node(node_id, node_type, key, props=props, provenance=provenance)
        return node_id

    def _node(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "type": row["type"],
            "key": row["key"],
            "props": _loads(row["props"], {}),
            "confidence": row["confidence"],
            "provenance": _loads(row["provenance"], []),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        }

    def _edge(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "src": row["src"],
            "dst": row["dst"],
            "type": row["type"],
            "props": _loads(row["props"], {}),
            "confidence": row["confidence"],
            "provenance": _loads(row["provenance"], []),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        }

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        return self._node(row) if row else None

    def list_nodes(
        self,
        node_type: str | None = None,
        query: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if node_type:
            clauses.append("type = ?")
            params.append(node_type)
        if query:
            clauses.append("(id LIKE ? OR key LIKE ? OR props LIKE ?)")
            like = f"%{query}%"
            params.extend([like, like, like])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM nodes {where} ORDER BY type, key LIMIT ?",
                (*params, int(limit)),
            ).fetchall()
        return [self._node(row) for row in rows]

    def list_edges(
        self,
        edge_type: str | None = None,
        src: str | None = None,
        dst: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        for column, value in (("type", edge_type), ("src", src), ("dst", dst)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM edges {where} ORDER BY type, src, dst LIMIT ?",
                (*params, int(limit)),
            ).fetchall()
        return [self._edge(row) for row in rows]

    def neighbors(self, node_id: str, depth: int = 1) -> dict[str, Any]:
        depth = max(1, min(int(depth), 4))
        nodes: dict[str, dict[str, Any]] = {}
        edges: dict[str, dict[str, Any]] = {}
        frontier = {node_id}
        seen = {node_id}
        for _ in range(depth):
            if not frontier:
                break
            next_frontier: set[str] = set()
            for current in frontier:
                for edge in self.list_edges(src=current, limit=1000) + self.list_edges(dst=current, limit=1000):
                    edges[edge["id"]] = edge
                    for other in (edge["src"], edge["dst"]):
                        if other not in seen:
                            seen.add(other)
                            next_frontier.add(other)
            frontier = next_frontier
        for nid in seen:
            node = self.get_node(nid)
            if node:
                nodes[nid] = node
        return {"root": node_id, "nodes": list(nodes.values()), "edges": list(edges.values())}

    def path(self, src: str, dst: str, max_depth: int = 8) -> dict[str, Any] | None:
        """Shortest directed path over all edge types."""
        adjacency: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for edge in self.list_edges(limit=10000):
            adjacency.setdefault(edge["src"], []).append((edge["dst"], edge))
        queue = [(src, [])]
        visited = {src}
        while queue:
            current, trail = queue.pop(0)
            if current == dst:
                node_ids = [src] + [step[0] for step in trail]
                return {"path": node_ids, "edges": [step[1] for step in trail]}
            if len(trail) >= max_depth:
                continue
            for nxt, edge in adjacency.get(current, []):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, trail + [(nxt, edge)]))
        return None

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            node_rows = conn.execute("SELECT type, COUNT(*) n FROM nodes GROUP BY type ORDER BY type").fetchall()
            edge_rows = conn.execute("SELECT type, COUNT(*) n FROM edges GROUP BY type ORDER BY type").fetchall()
            total_nodes = conn.execute("SELECT COUNT(*) n FROM nodes").fetchone()["n"]
            total_edges = conn.execute("SELECT COUNT(*) n FROM edges").fetchone()["n"]
        return {
            "nodes": total_nodes,
            "edges": total_edges,
            "node_types": {row["type"]: row["n"] for row in node_rows},
            "edge_types": {row["type"]: row["n"] for row in edge_rows},
            "path": str(self.db_path),
        }

    def export(self) -> dict[str, Any]:
        return {
            "schema_version": schema.SCHEMA_VERSION,
            "nodes": self.list_nodes(limit=100000),
            "edges": self.list_edges(limit=100000),
        }
