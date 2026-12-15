"""Obligation store and generation from the world graph."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import properties
from . import lattice
from ..intake.openapi import STATE_ACTIONS
from ..util import ensure_dir, iso_ts
from ..world import schema

STATUSES = ["open", "running", "covered", "blocked", "inconclusive", "na"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS obligations (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  subject TEXT NOT NULL,
  property TEXT NOT NULL,
  context TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'open',
  priority REAL NOT NULL DEFAULT 5,
  evidence TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obl_status ON obligations(status);
CREATE INDEX IF NOT EXISTS idx_obl_property ON obligations(property);
CREATE INDEX IF NOT EXISTS idx_obl_subject ON obligations(subject);
"""


def _path_action(path: str) -> str | None:
    tokens = [token for token in re.split(r"[/_\-\s]", str(path or "").lower()) if token]
    for token in reversed(tokens):
        if token in STATE_ACTIONS:
            return token
    return None


def _object_from_path(path: str) -> str:
    for segment in reversed(str(path or "").strip("/").split("/")):
        raw = segment
        segment = segment.strip("{}").strip()
        if raw != segment or not segment or segment.isdigit() or segment in {"api", "v1", "v2", "v3", "v4", "rest"}:
            continue
        if segment.lower() in STATE_ACTIONS or segment.lower() in {"id", "uuid", "slug", "key"}:
            continue
        if segment.endswith("s") and len(segment) > 3:
            segment = segment[:-1]
        return segment[:1].upper() + segment[1:]
    return "Object"


STATIC_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".webp", ".avif", ".mp4", ".pdf",
)
STATIC_SEGMENTS = ("/static/", "/assets/", "/css/", "/js/", "/images/", "/img/", "/fonts/")


def _is_static(path: str) -> bool:
    lower = str(path or "").lower()
    return lower.endswith(STATIC_SUFFIXES) or any(segment in lower for segment in STATIC_SEGMENTS)


def _authz_relevant(path: str, method: str, params: list[dict[str, Any]]) -> bool:
    if _is_static(path):
        return False
    if method in properties.WRITE_METHODS or params:
        return True
    lower = str(path or "").lower()
    if any(hint in lower for hint in properties.HIGH_VALUE_PATH_HINTS):
        return True
    if "{" in lower or re.search(r"/\d+(?:/|$)", lower):
        return True
    return False


def _fingerprint(subject: str, prop: str, context: dict[str, Any]) -> str:
    material = subject + "|" + prop + "|" + json.dumps(context, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(material.encode()).hexdigest()


class ObligationStore:
    def __init__(self, engagement_dir: str | Path):
        self.dir = ensure_dir(Path(engagement_dir))
        self.db_path = self.dir / "coverage.db"
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        for key in ("context", "evidence"):
            try:
                item[key] = json.loads(item.get(key) or "{}")
            except Exception:
                item[key] = {} if key == "context" else []
        return item

    def upsert(
        self,
        subject: str,
        prop: str,
        context: dict[str, Any],
        priority: float = 5.0,
    ) -> tuple[dict[str, Any], bool]:
        fingerprint = _fingerprint(subject, prop, context)
        now = iso_ts()
        with self._conn() as conn:
            existing = conn.execute("SELECT * FROM obligations WHERE fingerprint = ?", (fingerprint,)).fetchone()
            if existing:
                conn.execute(
                    "UPDATE obligations SET priority = MAX(priority, ?), updated_at = ? WHERE id = ?",
                    (float(priority), now, existing["id"]),
                )
                row = conn.execute("SELECT * FROM obligations WHERE id = ?", (existing["id"],)).fetchone()
                return self._row(row), False
            obligation_id = f"obl_{int(time.time())}_{secrets.token_hex(3)}"
            conn.execute(
                "INSERT INTO obligations(id, fingerprint, subject, property, context, status, priority, "
                "evidence, note, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    obligation_id,
                    fingerprint,
                    subject,
                    prop,
                    json.dumps(context, ensure_ascii=False, sort_keys=True),
                    "open",
                    float(priority),
                    "[]",
                    "",
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM obligations WHERE id = ?", (obligation_id,)).fetchone()
            return self._row(row), True

    def list(
        self,
        status: str | None = None,
        prop: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if prop:
            clauses.append("property = ?")
            params.append(prop)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM obligations {where} ORDER BY priority DESC, created_at ASC LIMIT ?",
                (*params, int(limit)),
            ).fetchall()
        return [self._row(row) for row in rows]

    def get(self, obligation_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM obligations WHERE id = ?", (obligation_id,)).fetchone()
        return self._row(row) if row else None

    def update(
        self,
        obligation_id: str,
        status: str | None = None,
        evidence: list[str] | None = None,
        note: str | None = None,
    ) -> dict[str, Any] | None:
        if status is not None and status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        sets = []
        values: list[Any] = []
        if status:
            sets.append("status = ?")
            values.append(status)
        if evidence is not None:
            sets.append("evidence = ?")
            values.append(json.dumps(evidence))
        if note is not None:
            sets.append("note = ?")
            values.append(note)
        if not sets:
            return self.get(obligation_id)
        sets.append("updated_at = ?")
        values.append(iso_ts())
        values.append(obligation_id)
        with self._conn() as conn:
            conn.execute(f"UPDATE obligations SET {', '.join(sets)} WHERE id = ?", values)
        return self.get(obligation_id)

    def stats(self) -> dict[str, Any]:
        with self._conn() as conn:
            by_status = conn.execute("SELECT status, COUNT(*) n FROM obligations GROUP BY status").fetchall()
            by_prop = conn.execute("SELECT property, COUNT(*) n FROM obligations GROUP BY property").fetchall()
            total = conn.execute("SELECT COUNT(*) n FROM obligations").fetchone()["n"]
        obligations = self.list(limit=10000)
        return {
            "total": total,
            "by_status": {row["status"]: row["n"] for row in by_status},
            "by_property": {row["property"]: row["n"] for row in by_prop},
            "dimensions": lattice.dimension_summary(obligations),
            "coverage_ratio": lattice.coverage_ratio(obligations),
        }

    def gaps(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM obligations WHERE status IN ('open','inconclusive') "
                "ORDER BY priority DESC, created_at ASC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [self._row(row) for row in rows]

    def summary(self, limit: int = 8) -> str:
        stats = self.stats()
        if not stats["total"]:
            return "No coverage obligations yet. Generate them with `coverage generate`."
        open_count = stats["by_status"].get("open", 0) + stats["by_status"].get("inconclusive", 0)
        top = sorted(stats["by_property"].items(), key=lambda kv: kv[1], reverse=True)[:limit]
        top_text = ", ".join(f"{name}={count}" for name, count in top)
        return (
            f"Open obligations: {open_count}/{stats['total']}. "
            f"By property: {top_text}. Call list_obligations for the frontier."
        )

    def generate_from_graph(self, graph: Any, scope: Any = None, config: Any = None) -> dict[str, Any]:
        generated = generate_obligations(graph, config)
        created = 0
        for item in generated:
            _, is_new = self.upsert(
                item["subject"],
                item["property"],
                item["context"],
                item["priority"],
            )
            if is_new:
                created += 1
        return {
            "generated": len(generated),
            "new": created,
            "total": self.stats()["total"],
            "top": self.gaps(limit=8),
        }


def _canonical_path(path: str) -> str:
    """Collapse literal object IDs so one endpoint family owes one obligation set."""
    path = re.sub(r"/\d+(?=/|$)", "/{id}", str(path or ""))
    path = re.sub(r"/[0-9a-f]{16,}(?=/|$)", "/{token}", path, flags=re.IGNORECASE)
    return path


def generate_obligations(graph: Any, config: Any = None) -> list[dict[str, Any]]:
    """Derive obligations from Endpoint, Parameter, Service, and Host nodes."""
    out: list[dict[str, Any]] = []
    has_identities = bool(getattr(config, "identities", None) or {})
    seen: set[tuple[Any, ...]] = set()
    endpoints = graph.list_nodes(schema.ENDPOINT, limit=10000)
    parameters = graph.list_nodes(schema.PARAMETER, limit=10000)
    services = graph.list_nodes(schema.SERVICE, limit=10000)
    hosts = graph.list_nodes(schema.HOST, limit=10000)

    params_by_endpoint: dict[str, list[dict[str, Any]]] = {}
    for param in parameters:
        endpoint = str(param["props"].get("endpoint") or "")
        if endpoint:
            params_by_endpoint.setdefault(endpoint, []).append(param)

    def add(endpoint: dict[str, Any], prop: str, context: dict[str, Any]) -> None:
        props = endpoint["props"]
        path = str(props.get("path") or "")
        method = str(props.get("method") or "GET").upper()
        base = {
            "endpoint": endpoint["id"],
            "host": props.get("host"),
            "path": path,
            "method": method,
        }
        base.update(context)
        seen_key = (
            method,
            _canonical_path(path),
            prop,
            context.get("parameter"),
            context.get("location"),
        )
        if seen_key in seen:
            return
        seen.add(seen_key)
        definition = properties.PROPERTIES[prop]
        priority = definition.base_priority
        if method in properties.WRITE_METHODS:
            priority += 1
        if any(hint in path.lower() for hint in properties.HIGH_VALUE_PATH_HINTS):
            priority += 1
        if context.get("tenant") and context.get("peer_tenant") and context["tenant"] != context["peer_tenant"]:
            priority += 2
        base["reason"] = definition.test_hint
        out.append(
            {
                "subject": endpoint["id"],
                "property": prop,
                "context": base,
                "priority": min(10.0, max(1.0, priority)),
            }
        )

    for endpoint in endpoints:
        props = endpoint["props"]
        method = str(props.get("method") or "GET").upper()
        path = str(props.get("path") or "")
        params = params_by_endpoint.get(endpoint["id"], [])

        authz_relevant = _authz_relevant(path, method, params)
        if authz_relevant:
            # Unauthenticated object access is still testable (public/IDOR).
            for context in lattice.identity_contexts(config, "authz.object"):
                add(endpoint, "authz.object", context)
            if has_identities:
                for context in lattice.identity_contexts(config, "authz.field"):
                    add(endpoint, "authz.field", context)
                for context in lattice.identity_contexts(config, "tenant.isolation"):
                    add(endpoint, "tenant.isolation", context)
        if not _is_static(path):
            add(endpoint, "http.method", {"method": method})
        if method in {"GET", "HEAD"} and authz_relevant:
            for context in lattice.identity_contexts(config, "authz.field"):
                add(endpoint, "data.exposure", {"principal": context.get("principal", "unknown")})
            add(endpoint, "cache.deception", {"principal": "unknown"})
        if method in properties.WRITE_METHODS:
            add(endpoint, "state.idempotency", {"state": "unknown"})
            add(endpoint, "race.condition", {"concurrency": "parallel"})
            add(endpoint, "business.invariant", {"state": "unknown", "role": "unknown"})
        action = _path_action(path)
        if action:
            add(endpoint, "state.transition", {"state": action, "role": "unknown", "object": _object_from_path(path)})
            if method in properties.WRITE_METHODS:
                add(endpoint, "state.idempotency", {"state": action})
                add(endpoint, "race.condition", {"concurrency": "parallel", "state": action})
        lower_path = path.lower()
        if any(token in lower_path for token in ("login", "signin", "sign-in", "session")):
            add(endpoint, "auth.csrf", {"flow": "login"})
            add(endpoint, "auth.session", {"identity": "configured"})
        if any(token in lower_path for token in ("mfa", "otp", "2fa", "totp", "verify")):
            add(endpoint, "auth.mfa", {"factor": "otp"})
        if any(token in lower_path for token in ("oauth", "authorize", "consent", "callback")):
            add(endpoint, "oauth.redirect", {"client": "unknown"})
        if any(token in lower_path for token in ("saml", "sso", "assertion", "acs", "metadata")):
            add(endpoint, "auth.sso", {"flow": "saml"})
        if lower_path.endswith(".js") or lower_path.endswith(".mjs"):
            add(endpoint, "recon.sourcemap", {"artifact": "javascript"})
        if has_identities and any(hint in path.lower() for hint in properties.HIGH_VALUE_PATH_HINTS):
            for context in lattice.identity_contexts(config, "authz.function"):
                add(endpoint, "authz.function", context)
        for param in params:
            pprops = param["props"]
            add(
                endpoint,
                "input.injection",
                {
                    "parameter": pprops.get("name"),
                    "location": pprops.get("location"),
                    "encoding": "unknown",
                },
            )
            add(
                endpoint,
                "input.ssti",
                {
                    "parameter": pprops.get("name"),
                    "location": pprops.get("location"),
                    "encoding": "unknown",
                },
            )
            if pprops.get("location") == "body":
                add(
                    endpoint,
                    "input.mass_assignment",
                    {"parameter": pprops.get("name"), "field": pprops.get("name"), "principal": "unknown"},
                )
            param_name = str(pprops.get("name") or "").lower()
            if any(token in param_name for token in ("filter", "search", "query", "sort", "order", "where", "field", "select", "include")):
                add(
                    endpoint,
                    "data.orm_leak",
                    {"parameter": pprops.get("name"), "location": pprops.get("location")},
                )
            if any(token in param_name for token in ("url", "uri", "callback", "webhook", "next", "redirect", "image", "fetch", "proxy", "target")):
                add(
                    endpoint,
                    "input.ssrf",
                    {"parameter": pprops.get("name"), "location": pprops.get("location")},
                )
        if any(token in lower_path for token in ("upload", "avatar", "attachment", "import", "file")):
            add(endpoint, "upload.insecure", {"surface": "upload"})
        if any(token in lower_path for token in ("soap", "xml", "import", "feed")):
            add(endpoint, "input.xxe", {"surface": "xml"})
        if any(token in lower_path for token in ("deserialize", "session", "remember", "import", "rpc")):
            add(endpoint, "input.deserialization", {"surface": "serialized"})

    for service in services:
        port = int(service["props"].get("port") or 0)
        if port in {443, 8443}:
            out.append(
                {
                    "subject": service["id"],
                    "property": "transport.tls",
                    "context": {"host": service["props"].get("host"), "port": port},
                    "priority": properties.PROPERTIES["transport.tls"].base_priority,
                }
            )
            out.append(
                {
                    "subject": service["id"],
                    "property": "transport.http2",
                    "context": {"host": service["props"].get("host"), "port": port},
                    "priority": properties.PROPERTIES["transport.http2"].base_priority,
                }
            )

    for host in hosts:
        name = str(host.get("key") or "")
        out.append(
            {
                "subject": host["id"],
                "property": "recon.coverage",
                "context": {"host": name, "surface": "unknown"},
                "priority": properties.PROPERTIES["recon.coverage"].base_priority,
            }
        )
        if "." in name and not name.replace(".", "").isdigit():
            out.append(
                {
                    "subject": host["id"],
                    "property": "recon.passive_dns",
                    "context": {"host": name, "surface": "passive"},
                    "priority": properties.PROPERTIES["recon.passive_dns"].base_priority,
                }
            )
        if any(token in name.lower() for token in ("s3", "storage", "blob", "bucket", "cdn", "assets")):
            out.append(
                {
                    "subject": host["id"],
                    "property": "cloud.bucket",
                    "context": {"host": name, "provider": "auto"},
                    "priority": properties.PROPERTIES["cloud.bucket"].base_priority,
                }
            )

    return out
