"""Health-aware parallel scheduler for planner actions."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any

from ..tools.base import ToolResult


@dataclass
class HostHealth:
    latency_ms: float = 0.0
    successes: int = 0
    errors: int = 0
    consecutive_errors: int = 0
    open_until: float = 0.0


class HealthMonitor:
    def __init__(self, failure_threshold: int = 5, cooldown_seconds: float = 30.0):
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._hosts: dict[str, HostHealth] = {}

    def _state(self, host: str) -> HostHealth:
        return self._hosts.setdefault(host or "unknown", HostHealth())

    def record(self, host: str, ok: bool, latency_ms: float) -> None:
        with self._lock:
            state = self._state(host)
            if ok:
                state.successes += 1
                state.consecutive_errors = 0
                state.latency_ms = (state.latency_ms * 0.7) + (latency_ms * 0.3) if state.latency_ms else latency_ms
            else:
                state.errors += 1
                state.consecutive_errors += 1
                if state.consecutive_errors >= self.failure_threshold:
                    state.open_until = time.monotonic() + self.cooldown_seconds

    def available(self, host: str) -> bool:
        with self._lock:
            state = self._state(host)
            if state.open_until and time.monotonic() < state.open_until:
                return False
            if state.open_until and time.monotonic() >= state.open_until:
                state.open_until = 0.0
                state.consecutive_errors = 0
            return True

    def limit(self, host: str) -> int:
        with self._lock:
            state = self._state(host)
            if state.consecutive_errors >= 2 or state.latency_ms > 5000:
                return 1
            if state.latency_ms > 1500:
                return 2
            return 4

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                host: {
                    "latency_ms": round(state.latency_ms, 1),
                    "successes": state.successes,
                    "errors": state.errors,
                    "consecutive_errors": state.consecutive_errors,
                    "circuit_open": bool(state.open_until and time.monotonic() < state.open_until),
                }
                for host, state in self._hosts.items()
            }


class Scheduler:
    def __init__(self, monitor: HealthMonitor | None = None, max_workers: int = 8):
        self.monitor = monitor or HealthMonitor()
        self.max_workers = max(1, max_workers)

    def run(self, actions: list[Any], ctx: Any) -> list[dict[str, Any]]:
        grouped: dict[str, list[Any]] = {}
        skipped: list[dict[str, Any]] = []
        for action in actions:
            host = getattr(action, "host", "") or "unknown"
            if not self.monitor.available(host):
                skipped.append(
                    {
                        "action": action,
                        "result": ToolResult(
                            f"circuit open for {host}; action deferred",
                            is_error=True,
                            meta={"circuit_open": True},
                        ),
                        "duration_ms": 0,
                    }
                )
                continue
            grouped.setdefault(host, []).append(action)

        scheduled: list[Any] = []
        for host, host_actions in grouped.items():
            scheduled.extend(host_actions[: self.monitor.limit(host)])
            if len(host_actions) > self.monitor.limit(host):
                for extra in host_actions[self.monitor.limit(host):]:
                    skipped.append(
                        {
                            "action": extra,
                            "result": ToolResult(f"concurrency limit for {host}; deferred", is_error=True),
                            "duration_ms": 0,
                        }
                    )

        results: dict[int, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=min(self.max_workers, max(1, len(scheduled)))) as pool:
            futures = {pool.submit(self._execute, action, ctx): idx for idx, action in enumerate(scheduled)}
            for future in as_completed(futures):
                results[futures[future]] = future.result()
        ordered = [results[i] for i in range(len(scheduled)) if i in results]
        return ordered + skipped

    def _execute(self, action: Any, ctx: Any) -> dict[str, Any]:
        started = time.monotonic()
        spec = ctx.registry.get(action.tool)
        if spec is None:
            result = ToolResult(f"unknown capability tool: {action.tool}", is_error=True)
        else:
            allowed = True
            reason = ""
            if ctx.policy is not None:
                allowed, reason = ctx.policy.require(spec, action.args)
            if not allowed:
                result = ToolResult(f"DENIED: {reason}", is_error=True)
            else:
                result = ctx.registry.execute(action.tool, action.args, ctx)
        elapsed = int((time.monotonic() - started) * 1000)
        self.monitor.record(getattr(action, "host", "") or "unknown", not result.is_error, elapsed)
        return {"action": action, "result": result, "duration_ms": elapsed}
