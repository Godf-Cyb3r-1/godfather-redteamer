"""Sessions, engagement paths, and message projection (local SQLite run store)."""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from typing import Any, Iterable

from .events import EventLog
from .localstore import LocalStore
from .scope import Scope
from .util import ensure_dir, iso_ts, slugify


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
    try:
        stored = LocalStore(Path(home)).latest_engagement_dir(scope.hash)
    except Exception:  # noqa: BLE001
        stored = None
    if stored:
        return Path(stored)
    return engagement_dir(home, scope)


def sessions_root(home: Path) -> Path:
    """Legacy path helper kept for compatibility; new sessions live in SQLite."""
    return Path(home) / "sessions"


class Session:
    def __init__(self, home: Path, meta: dict[str, Any], store: LocalStore, log: EventLog):
        self.home = Path(home)
        self.store = store
        self.dir = sessions_root(self.home) / str(meta["id"])
        self.meta = meta
        self.id = str(meta["id"])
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
        home = Path(home)
        store = LocalStore(home)
        session_id = session_id or new_session_id()
        if engagement_dir_override is not None:
            # Subagents share their parent scan's state directory explicitly.
            eng_dir = ensure_dir(Path(engagement_dir_override))
        else:
            eng_dir = ensure_dir(engagement_dir(home, scope, session_id=session_id))
        ensure_dir(eng_dir / "evidence")
        created_at = iso_ts()
        meta = {
            "id": session_id,
            "created_at": created_at,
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
        store.create_session(meta)
        log = EventLog(store, session_id)
        session = cls(home, meta, store, log)
        session.append("session/start", meta)
        return session

    @classmethod
    def load(cls, home: Path, session_id: str) -> "Session":
        home = Path(home)
        store = LocalStore(home)
        meta = store.get_session(session_id)
        if not meta:
            raise FileNotFoundError(f"session not found: {session_id}")
        return cls(home, meta, store, EventLog(store, str(meta["id"])))

    @classmethod
    def list(cls, home: Path, limit: int = 30) -> list[dict[str, Any]]:
        return LocalStore(Path(home)).list_sessions(limit=limit)

    def save(self) -> None:
        self.store.update_session(self.meta)

    def update_meta(self, **updates: Any) -> None:
        self.meta.update(updates)
        self.save()

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        return self.log.append(event_type, data)

    def events(self) -> Iterable[dict[str, Any]]:
        return self.log.read()

    def chat_log(self, limit: int = 200) -> list[dict[str, Any]]:
        return self.store.list_chat(self.id, limit=limit)

    def append_chat(
        self,
        question: str,
        answer: str,
        kind: str = "answer",
        intent: str = "",
        topic: str = "",
    ) -> dict[str, Any]:
        return self.store.append_chat(self.id, question, answer, kind=kind, intent=intent, topic=topic)

    def enqueue_inbox(self, text: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.store.add_inbox(self.id, text, data)

    def inbox_items(self) -> list[dict[str, Any]]:
        return self.store.list_inbox(self.id)

    def drain_inbox(self) -> list[dict[str, Any]]:
        return self.store.drain_inbox(self.id)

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

    def artifact(self, kind: str, content: str, ext: str = ".txt") -> str:
        return self.store.save_artifact(self.id, kind, content, ext=ext)

    def artifacts(self) -> list[dict[str, Any]]:
        return self.store.list_artifacts(self.id)

    def status(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.meta.get("role"),
            "model": self.meta.get("model"),
            "task": self.meta.get("task"),
            "parent": self.meta.get("parent"),
            "events": self.log.seq,
            "dir": str(self.dir),
            "db": str(self.store.path),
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
