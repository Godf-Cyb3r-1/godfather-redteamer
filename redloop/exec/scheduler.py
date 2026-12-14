"""Health-aware parallel scheduler for planner actions."""

from __future__ import annotations

import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Any

from ..tools.base import ToolResult
from .resources import SystemHealth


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
    """Health-aware scheduler with resource-based dynamic concurrency.

    Host health (latency/errors/circuit) and system health (CPU load, memory,
    disk, active workers) both gate submission. Actions are submitted in waves;
    before each wave the available slots are recomputed, so new workers are
    added only while the host is healthy and deferred when it is not.
    """

    def __init__(
        self,
        monitor: HealthMonitor | None = None,
        max_workers: int = 8,
        system_health: SystemHealth | None = None,
    ):
        self.monitor = monitor or HealthMonitor()
        self.max_workers = max(1, int(max_workers))
        self.system = system_health or SystemHealth(hard_limit=self.max_workers)
        self.last_capacity: dict[str, Any] = {}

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
            limit = self.monitor.limit(host)
            scheduled.extend(host_actions[:limit])
            for extra in host_actions[limit:]:
                skipped.append(
                    {
                        "action": extra,
                        "result": ToolResult(
                            f"concurrency limit for {host}; deferred", is_error=True
                        ),
                        "duration_ms": 0,
                    }
                )

        results: dict[int, dict[str, Any]] = {}
        deferred: dict[int, dict[str, Any]] = {}
        queue = list(enumerate(scheduled))
        capacity_history: list[dict[str, Any]] = []
        start_capacity = self.system.capacity(
            requested=self.max_workers, active=self.system.active()
        )
        self.last_capacity = start_capacity.as_dict()
        self._note(ctx, "scheduler.start", start_capacity, len(queue))
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures: dict[Any, tuple[int, Any]] = {}
            while queue or futures:
                while queue:
                    capacity = self.system.capacity(
                        requested=self.max_workers,
                        active=len(futures) + self.system.active(),
                    )
                    capacity_history.append(capacity.as_dict())
                    if capacity.additional <= 0:
                        break
                    for _ in range(min(capacity.additional, len(queue))):
                        idx, action = queue.pop(0)
                        futures[pool.submit(self._execute, action, ctx)] = (idx, action)
                if not futures:
                    capacity = self.system.capacity(
                        requested=self.max_workers, active=self.system.active()
                    )
                    for idx, action in queue:
                        deferred[idx] = {
                            "action": action,
                            "result": ToolResult(
                                "resource pressure: "
                                f"{capacity.reason}; action deferred until health recovers",
                                is_error=True,
                                meta={"resource_deferred": True, "capacity": capacity.as_dict()},
                            ),
                            "duration_ms": 0,
                        }
                    self._note(ctx, "scheduler.deferred", capacity, len(queue))
                    queue = []
                    break
                done, _ = wait(
                    list(futures.keys()), return_when=FIRST_COMPLETED, timeout=0.5
                )
                for future in done:
                    idx, action = futures.pop(future)
                    try:
                        results[idx] = future.result()
                    except Exception as exc:  # noqa: BLE001
                        results[idx] = {
                            "action": action,
                            "result": ToolResult(
                                f"scheduler worker crashed: {type(exc).__name__}: {exc}",
                                is_error=True,
                            ),
                            "duration_ms": 0,
                        }
        final_capacity = self.system.capacity(
            requested=self.max_workers, active=self.system.active()
        )
        self.last_capacity = final_capacity.as_dict()
        self._note(ctx, "scheduler.end", final_capacity, len(deferred))
        ordered = [results[i] for i in range(len(scheduled)) if i in results]
        ordered += [deferred[i] for i in sorted(deferred)]
        return ordered + skipped

    @staticmethod
    def _note(ctx: Any, phase: str, capacity: Any, queued: int) -> None:
        session = getattr(ctx, "session", None)
        if session is None or not hasattr(session, "append"):
            return
        try:
            session.append(
                "system/health",
                {
                    "context": phase,
                    "queued": int(queued),
                    **capacity.as_dict(),
                },
            )
        except Exception:  # noqa: BLE001 - observability must not break execution
            pass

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

    def stats(self) -> dict[str, Any]:
        return {
            "max_workers": self.max_workers,
            "hosts": self.monitor.stats(),
            "system": self.system.stats(),
            "last_capacity": self.last_capacity,
        }
