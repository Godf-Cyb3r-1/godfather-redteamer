"""Append-only session event log."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Iterator


class EventLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = self._read_last_seq()

    def _read_last_seq(self) -> int:
        if not self.path.exists():
            return 0
        last = 0
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = int(json.loads(line)["seq"])
                except (ValueError, KeyError, TypeError):
                    continue
        return last

    @property
    def seq(self) -> int:
        return self._seq

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        event = {"seq": self._seq, "time": time.time(), "type": event_type, "data": data}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
            fh.flush()
        return event

    def sync(self) -> None:
        if not self.path.exists():
            return
        try:
            with open(self.path, "r+b") as fh:
                os.fsync(fh.fileno())
        except (OSError, ValueError):
            # Windows can reject fsync on a read handle; durability is still
            # provided by the flushed append, so do not fail the turn.
            return

    def read(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue

    def tail(self, n: int = 20) -> list[dict[str, Any]]:
        events = list(self.read())
        return events[-n:]
