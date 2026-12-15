"""Append-only session event log backed by the local SQLite run store."""

from __future__ import annotations

from typing import Any, Iterator

from .localstore import LocalStore


class EventLog:
    def __init__(self, store: LocalStore, session_id: str):
        self.store = store
        self.session_id = session_id
        self.path = store.path

    @property
    def seq(self) -> int:
        return self.store.event_count(self.session_id)

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        return self.store.append_event(self.session_id, event_type, data)

    def sync(self) -> None:
        # SQLite commits each append immediately; nothing extra to flush.
        return

    def read(self) -> Iterator[dict[str, Any]]:
        yield from self.store.read_events(self.session_id)

    def tail(self, n: int = 20) -> list[dict[str, Any]]:
        events = list(self.read())
        return events[-n:]
