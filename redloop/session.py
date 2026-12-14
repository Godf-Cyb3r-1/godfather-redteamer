"""Sessions, engagement paths, and message projection."""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .events import EventLog
from .scope import Scope
from .util import ensure_dir, iso_ts, read_json, slugify, write_json


def default_home() -> Path:
    return Path.home() / ".redloop"


def new_session_id() -> str:
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return f"{ts}-{secrets.token_hex(2)}"


def engagement_dir(home: Path, scope: Scope, session_id: str | None = None) -> Path:
    """Directory holding one scan's engagement state (graph, findings,
    coverage, campaign, evidence, context store).

    State is scoped to a session: a new session id gets an isolated
    directory under the scope root, so a fresh scan never inherits a
    previous scan's graph, findings, obligations, or campaign tasks.
    Resuming the same session reuses its directory. Omitting
    ``session_id`` returns the legacy scope-level root (used by
    scope-based CLI views over older data).
    """
    base = home / "engagements" / f"{slugify(scope.engagement)}-{scope.hash[:8]}"
    return base / session_id if session_id else base


def latest_engagement_dir(home: Path, scope: Scope) -> Path:
    """Engagement directory of the newest session with this scope.

    Used by scope-based CLI views (report/graph/coverage listings) now
    that state lives per session. Falls back to the legacy scope root.
    """
    root = sessions_root(Path(home))
    best: tuple[float, str, Path] | None = None
    if root.exists():
        for path in root.iterdir():
            meta_path = path / "session.json"
            if not meta_path.exists():
                continue
            try:
                meta = read_json(meta_path)
            except Exception:  # noqa: BLE001
                continue
            if meta.get("scope_hash") != scope.hash or not meta.get("engagement_dir"):
                continue
            stamp = 0.0
            try:
                stamp = datetime.fromisoformat(str(meta.get("created_at") or "")).timestamp()
            except (ValueError, TypeError):
                try:
                    stamp = meta_path.stat().st_mtime
                except OSError:
                    stamp = 0.0
            candidate = (stamp, path.name, Path(meta["engagement_dir"]))
            if best is None or candidate[:2] > best[:2]:
                best = candidate
    if best is not None:
        return best[2]
    return engagement_dir(home, scope)


def sessions_root(home: Path) -> Path:
    return home / "sessions"


class Session:
    def __init__(self, session_dir: Path, meta: dict[str, Any], log: EventLog):
        self.dir = session_dir
        self.meta = meta
        self.id = meta["id"]
        self.log = log
        self.engagement_dir = Path(meta["engagement_dir"])

    @classmethod
    def create(
        cls,
        home: Path,
        task: str,
        role: str,
        provider_name: str,
        model: str,
        scope: Scope,
        system_prompt: str,
        cwd: str | Path,
        parent: str | None = None,
        session_id: str | None = None,
        engagement_dir_override: str | Path | None = None,
    ) -> "Session":
        session_id = session_id or new_session_id()
        session_dir = ensure_dir(sessions_root(home) / session_id)
        ensure_dir(session_dir / "artifacts")
        if engagement_dir_override is not None:
            # Subagents share their parent scan's state directory explicitly.
            eng_dir = ensure_dir(Path(engagement_dir_override))
        else:
            eng_dir = ensure_dir(engagement_dir(home, scope, session_id=session_id))
        ensure_dir(eng_dir / "evidence")
        write_json(eng_dir / "scope.json", scope.raw)
        meta = {
            "id": session_id,
            "created_at": iso_ts(),
            "task": task,
            "role": role,
            "provider": provider_name,
            "model": model,
            "scope_path": scope.path,
            "scope_hash": scope.hash,
            "scope": scope.raw,
            "engagement_dir": str(eng_dir),
            "cwd": str(Path(cwd).resolve()),
            "parent": parent,
            "system_prompt": system_prompt,
        }
        write_json(session_dir / "session.json", meta)
        log = EventLog(session_dir / "events.jsonl")
        session = cls(session_dir, meta, log)
        session.append("session/start", meta)
        return session

    @classmethod
    def load(cls, home: Path, session_id: str) -> "Session":
        session_dir = sessions_root(home) / session_id
        meta = read_json(session_dir / "session.json")
        return cls(session_dir, meta, EventLog(session_dir / "events.jsonl"))

    @classmethod
    def list(cls, home: Path, limit: int = 30) -> list[dict[str, Any]]:
        root = sessions_root(home)
        if not root.exists():
            return []
        rows = []
        for p in sorted(root.iterdir(), reverse=True):
            meta_path = p / "session.json"
            if not meta_path.exists():
                continue
            try:
                meta = read_json(meta_path)
            except Exception:
                continue
            rows.append(
                {
                    "id": meta.get("id"),
                    "created_at": meta.get("created_at"),
                    "role": meta.get("role"),
                    "model": meta.get("model"),
                    "task": (meta.get("task") or "")[:100],
                    "parent": meta.get("parent"),
                }
            )
            if len(rows) >= limit:
                break
        return rows

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        return self.log.append(event_type, data)

    def events(self) -> Iterable[dict[str, Any]]:
        return self.log.read()

    def messages(self) -> list[dict[str, Any]]:
        """Project the durable log into OpenAI-compatible messages.

        The system prompt is supplied by the loop, not stored here. If a
        process died between an assistant tool call and its result, a synthetic
        tool message keeps the history valid for the next provider request.
        """
        out: list[dict[str, Any]] = []
        pending_calls: dict[str, dict[str, Any]] = {}
        for ev in self.events():
            etype = ev.get("type")
            data = ev.get("data") or {}
            if etype == "user/message":
                out.append({"role": "user", "content": str(data.get("content", ""))})
            elif etype == "assistant/message":
                content = data.get("content")
                calls = data.get("tool_calls") or []
                if calls:
                    out.append(
                        {
                            "role": "assistant",
                            "content": content if content else None,
                            "tool_calls": [
                                {
                                    "id": c.get("id"),
                                    "type": "function",
                                    "function": {
                                        "name": c.get("name"),
                                        "arguments": json.dumps(c.get("arguments") or {}, ensure_ascii=False),
                                    },
                                }
                                for c in calls
                            ],
                        }
                    )
                    for call in calls:
                        if call.get("id"):
                            pending_calls[str(call["id"])] = call
                elif content:
                    out.append({"role": "assistant", "content": content})
            elif etype == "tool/result":
                call_id = str(data.get("call_id") or "")
                pending_calls.pop(call_id, None)
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": data.get("call_id"),
                        "content": str(data.get("content", "")),
                    }
                )
        for call_id, call in pending_calls.items():
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": (
                        "[missing tool result: the process stopped before this call completed. "
                        "Do not assume the effect happened; re-check before retrying.]"
                    ),
                }
            )
        return out

    def final_text(self) -> str:
        text = ""
        for ev in self.events():
            if ev.get("type") == "assistant/message":
                data = ev.get("data") or {}
                if data.get("content") and not data.get("tool_calls"):
                    text = str(data["content"])
        return text

    def artifact(self, kind: str, content: str, ext: str = ".txt") -> Path:
        name = f"{int(time.time())}-{slugify(kind, 24)}-{secrets.token_hex(2)}{ext}"
        path = ensure_dir(self.dir / "artifacts") / name
        path.write_text(content, encoding="utf-8", errors="replace")
        return path

    def status(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.meta.get("role"),
            "model": self.meta.get("model"),
            "task": self.meta.get("task"),
            "parent": self.meta.get("parent"),
            "events": self.log.seq,
            "dir": str(self.dir),
            "engagement_dir": str(self.engagement_dir),
            "scope": {
                "engagement": (self.meta.get("scope") or {}).get("engagement"),
                "authorized_by": (self.meta.get("scope") or {}).get("authorized_by"),
                "expires": (self.meta.get("scope") or {}).get("expires"),
                "targets": [
                    item.get("value")
                    for item in ((self.meta.get("scope") or {}).get("targets") or [])
                    if isinstance(item, dict)
                ],
            },
        }

    def export(self) -> dict[str, Any]:
        return {"meta": self.meta, "events": list(self.events())}
