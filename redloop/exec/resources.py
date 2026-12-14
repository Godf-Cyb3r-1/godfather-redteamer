"""System resource health and resource-aware worker admission.

Workers, scheduler batches, and subagent delegations ask this module how many
parallel slots are safe right now. Capacity is recomputed from live CPU load,
available memory, free disk, and the number of workers already running; it is
never a fixed promise. This keeps dynamic worker additions from exhausting a
small host (phones, laptops, CI runners) while still scaling up when healthy.
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _read_meminfo() -> tuple[float | None, float | None, float | None]:
    """Return (total_mb, available_mb, used_pct) from /proc/meminfo."""
    path = Path("/proc/meminfo")
    if not path.exists():
        return None, None, None
    total_kb = 0
    available_kb = 0
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                available_kb = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None, None, None
    if total_kb <= 0:
        return None, None, None
    available = max(0, available_kb)
    total_mb = total_kb / 1024.0
    available_mb = available / 1024.0
    used_pct = max(0.0, min(100.0, (1.0 - available / total_kb) * 100.0))
    return total_mb, available_mb, used_pct


@dataclass(frozen=True)
class SystemSnapshot:
    at: float
    cpu_count: int
    load1: float | None
    load_per_cpu: float | None
    memory_total_mb: float | None
    memory_available_mb: float | None
    memory_used_pct: float | None
    disk_free_mb: float | None
    threads: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "at": self.at,
            "cpu_count": self.cpu_count,
            "load1": None if self.load1 is None else round(self.load1, 2),
            "load_per_cpu": None if self.load_per_cpu is None else round(self.load_per_cpu, 2),
            "memory_total_mb": None if self.memory_total_mb is None else round(self.memory_total_mb, 1),
            "memory_available_mb": None if self.memory_available_mb is None else round(self.memory_available_mb, 1),
            "memory_used_pct": None if self.memory_used_pct is None else round(self.memory_used_pct, 1),
            "disk_free_mb": None if self.disk_free_mb is None else round(self.disk_free_mb, 1),
            "threads": self.threads,
        }


@dataclass(frozen=True)
class WorkerCapacity:
    requested: int
    hard_limit: int
    workers: int          # total concurrent workers permitted right now
    additional: int       # extra workers this call may add beyond active
    active: int
    status: str           # healthy | guarded | throttled | critical | saturated
    reason: str
    metrics: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "hard_limit": self.hard_limit,
            "workers": self.workers,
            "additional": self.additional,
            "active": self.active,
            "status": self.status,
            "reason": self.reason,
            "metrics": dict(self.metrics),
        }


class SystemHealth:
    """Live host resource sampler plus a thread-safe active-worker counter."""

    def __init__(
        self,
        disk_path: str | Path | None = None,
        min_free_memory_mb: int = 256,
        min_free_disk_mb: int = 200,
        hard_limit: int = 8,
    ):
        self.disk_path = Path(disk_path) if disk_path else Path.home()
        self.min_free_memory_mb = max(32, int(min_free_memory_mb))
        self.min_free_disk_mb = max(32, int(min_free_disk_mb))
        self.hard_limit = max(1, int(hard_limit))
        self._lock = threading.RLock()
        self._active = 0

    def snapshot(self) -> SystemSnapshot:
        cpu_count = max(1, os.cpu_count() or 1)
        load1: float | None = None
        try:
            if hasattr(os, "getloadavg"):
                load1 = float(os.getloadavg()[0])
        except (OSError, AttributeError):
            load1 = None
        load_per_cpu = (load1 / cpu_count) if load1 is not None else None
        total_mb, available_mb, used_pct = _read_meminfo()
        disk_free_mb: float | None = None
        try:
            usage = shutil.disk_usage(self.disk_path if self.disk_path.exists() else Path.home())
            disk_free_mb = usage.free / (1024.0 * 1024.0)
        except (OSError, ValueError):
            disk_free_mb = None
        return SystemSnapshot(
            at=time.time(),
            cpu_count=cpu_count,
            load1=load1,
            load_per_cpu=load_per_cpu,
            memory_total_mb=total_mb,
            memory_available_mb=available_mb,
            memory_used_pct=used_pct,
            disk_free_mb=disk_free_mb,
            threads=threading.active_count(),
        )

    def active(self) -> int:
        with self._lock:
            return self._active

    def capacity(self, requested: int = 3, active: int | None = None) -> WorkerCapacity:
        requested = max(1, int(requested))
        hard = min(requested, self.hard_limit)
        snap = self.snapshot()
        with self._lock:
            active_count = self._active if active is None else max(0, int(active))
        cap = hard
        status = "healthy"
        reasons: list[str] = []

        def tighten(limit: int, new_status: str, reason: str) -> None:
            nonlocal cap, status
            cap = min(cap, max(1, limit))
            order = {"healthy": 0, "guarded": 1, "throttled": 2, "critical": 3, "saturated": 4}
            if order.get(new_status, 0) > order.get(status, 0):
                status = new_status
            reasons.append(reason)

        if snap.load_per_cpu is not None:
            if snap.load_per_cpu >= 1.5:
                tighten(1, "critical", f"load {snap.load_per_cpu:.2f}/cpu is critical")
            elif snap.load_per_cpu >= 0.9:
                tighten(max(1, (snap.cpu_count + 1) // 2), "throttled", f"load {snap.load_per_cpu:.2f}/cpu is high")
            elif snap.load_per_cpu >= 0.6:
                tighten(max(1, snap.cpu_count - 1), "guarded", f"load {snap.load_per_cpu:.2f}/cpu is elevated")
        if snap.memory_available_mb is not None:
            free = snap.memory_available_mb
            if free < self.min_free_memory_mb:
                tighten(1, "critical", f"only {free:.0f} MB memory available")
            elif free < self.min_free_memory_mb * 2:
                tighten(2, "throttled", f"{free:.0f} MB memory available")
            elif free < max(1024, self.min_free_memory_mb * 4):
                tighten(max(1, hard - 1), "guarded", f"{free:.0f} MB memory available")
        if snap.disk_free_mb is not None and snap.disk_free_mb < self.min_free_disk_mb:
            tighten(1, "critical", f"only {snap.disk_free_mb:.0f} MB disk free")

        cap = max(0, min(cap, hard))
        additional = max(0, cap - active_count)
        if active_count >= cap:
            status = "saturated"
            if not reasons:
                reasons.append(f"{active_count} worker(s) already active")
            else:
                reasons.append(f"{active_count} worker(s) active; no additional slots")
        if not reasons:
            reasons.append("resources healthy")
        reason = "; ".join(reasons)
        metrics = snap.as_dict()
        metrics["active_workers"] = active_count
        return WorkerCapacity(
            requested=requested,
            hard_limit=hard,
            workers=cap,
            additional=additional,
            active=active_count,
            status=status,
            reason=reason,
            metrics=metrics,
        )

    def reserve(self, requested: int) -> tuple[WorkerCapacity, int]:
        """Atomically claim up to ``requested`` additional worker slots."""
        with self._lock:
            cap = self.capacity(requested=requested, active=self._active)
            granted = min(cap.additional, max(0, cap.requested))
            self._active += granted
            return cap, granted

    def release(self, count: int = 1) -> None:
        with self._lock:
            self._active = max(0, self._active - max(0, int(count)))

    def stats(self) -> dict[str, Any]:
        with self._lock:
            active = self._active
        cap = self.capacity(requested=self.hard_limit, active=active)
        return {
            "snapshot": self.snapshot().as_dict(),
            "active_workers": active,
            "capacity": cap.as_dict(),
            "limits": {
                "hard_limit": self.hard_limit,
                "min_free_memory_mb": self.min_free_memory_mb,
                "min_free_disk_mb": self.min_free_disk_mb,
            },
        }
