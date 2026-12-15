"""JSON-safe views of instabox SDK models."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional

import instabox


def _asdict(obj: Any) -> Dict[str, Any]:
    if obj is None:
        return {}
    if dataclasses.is_dataclass(obj):
        return {
            field.name: _jsonable(getattr(obj, field.name))
            for field in dataclasses.fields(obj)
            if field.name != "raw"
        }
    return dict(obj)


def _jsonable(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return _asdict(value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, bytes):
        return {"bytes": len(value)}
    return value


def error_info(error: Optional[instabox.ErrorInfo]) -> Optional[Dict[str, Any]]:
    if error is None:
        return None
    return _asdict(error)


def machine_summary(
    machine: instabox.Machine,
    *,
    account: Optional[str] = None,
) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": machine.id,
        "name": machine.name,
        "state": machine.state,
        "desired_state": machine.desired_state,
        "ready": machine.ready,
        "running": machine.running,
        "free": machine.free,
        "org_id": machine.org_id,
        "template": machine.template_id,
        "template_version": machine.template_version,
        "snapshot_id": machine.snapshot_id or None,
        "spec": _asdict(machine.spec),
        "auto_suspend_after_seconds": machine.auto_suspend_after_seconds,
        "max_run_minutes": machine.max_run_minutes,
        "metadata": dict(machine.metadata or {}),
        "guest_user": machine.guest_user,
        "created_at": machine.created_at,
        "updated_at": machine.updated_at,
        "processes_preserved": machine.processes_preserved,
        "host_unreachable": machine.host_unreachable,
        "last_error": error_info(machine.last_error),
    }
    if account:
        data["account"] = account
    if machine.archive_at:
        data["archive_at"] = machine.archive_at
    if machine.delete_at:
        data["delete_at"] = machine.delete_at
    if machine.lease is not None:
        data["lease"] = _asdict(machine.lease)
    if machine.queue is not None:
        data["queue"] = _asdict(machine.queue)
    return data


def operation_summary(operation: instabox.Operation) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "id": operation.id,
        "machine_id": operation.machine_id,
        "type": operation.type,
        "state": operation.state,
        "phase": operation.phase,
        "error": error_info(operation.error),
    }
    scheduled_at = operation.raw.get("scheduledAt") if operation.raw else None
    if scheduled_at:
        data["scheduled_at"] = scheduled_at
    return data


def exec_summary(
    result: instabox.ExecResult,
    *,
    max_output_chars: int,
) -> Dict[str, Any]:
    stdout, stdout_cut = _clip(result.stdout, max_output_chars)
    stderr, stderr_cut = _clip(result.stderr, max_output_chars)
    return {
        "ok": result.exit_code == 0 and not result.timed_out,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "signal": result.signal,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_truncated_by_mcp": stdout_cut,
        "stderr_truncated_by_mcp": stderr_cut,
    }


def _clip(text: str, limit: int) -> "tuple[str, bool]":
    if limit <= 0 or len(text) <= limit:
        return text, False
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]", True


def template_summary(template: instabox.Template) -> Dict[str, Any]:
    data = {
        "id": template.id,
        "version": template.version,
        "description": template.description,
        "arch": template.arch,
        "latest": template.latest,
        "creatable": template.creatable,
        "default_spec": _asdict(template.default_spec),
        "sizes": [_asdict(item) for item in template.sizes],
        "capabilities": list(template.capabilities or []),
        "gpu": template.gpu,
        "gpu_mode": template.gpu_mode,
        "gpu_types": [_asdict(item) for item in template.gpu_types],
    }
    if template.minimum_lease is not None:
        data["minimum_lease"] = _asdict(template.minimum_lease)
    return data


def snapshot_summary(snapshot: instabox.Snapshot) -> Dict[str, Any]:
    return {
        "id": snapshot.id,
        "name": snapshot.name,
        "status": snapshot.status,
        "source_machine_id": snapshot.source_machine_id,
        "template": snapshot.template_id,
        "org_id": snapshot.org_id,
        "description": snapshot.description,
        "error": snapshot.error or None,
        "created_at": snapshot.created_at,
    }


def file_entry_summary(entry: instabox.FileEntry) -> Dict[str, Any]:
    return {
        "name": entry.name,
        "type": entry.type,
        "size": entry.size,
        "mode": entry.mode,
        "modified_at": entry.mod_time,
        "target": entry.target or None,
    }


def written_file_summary(value: Any) -> Dict[str, Any]:
    return _asdict(value)


def state_counts(machines: List[instabox.Machine]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for machine in machines:
        counts[machine.state] = counts.get(machine.state, 0) + 1
    return dict(sorted(counts.items()))
