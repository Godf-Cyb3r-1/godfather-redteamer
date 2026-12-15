from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _s(d: Mapping[str, Any], key: str) -> str:
    v = d.get(key)
    return v if isinstance(v, str) else ""


def _i(d: Mapping[str, Any], key: str) -> int:
    v = d.get(key)
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _opt_i(d: Mapping[str, Any], key: str) -> Optional[int]:
    v = d.get(key)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _opt_s(d: Mapping[str, Any], key: str) -> Optional[str]:
    v = d.get(key)
    return v if isinstance(v, str) and v else None


@dataclass(frozen=True)
class MachineSpec:
    vcpus: int
    mem_mib: int
    persistent_disk_gib: int
    root_disk_gib: int = 0
    # A GPU sandbox's GPUs: 0 and None on a sandbox without one.
    gpus: int = 0
    gpu_type: Optional[str] = None

    @classmethod
    def from_dict(cls, d: Optional[Mapping[str, Any]]) -> MachineSpec:
        d = d or {}
        return cls(
            vcpus=_i(d, "vcpus"),
            mem_mib=_i(d, "memMiB"),
            persistent_disk_gib=_i(d, "persistentDiskGiB"),
            root_disk_gib=_i(d, "rootDiskGiB"),
            gpus=_i(d, "gpus"),
            gpu_type=_opt_s(d, "gpuType"),
        )


def _f(d: Mapping[str, Any], key: str) -> float:
    v = d.get(key)
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0


@dataclass(frozen=True)
class MinimumLease:
    """What a macOS template's Mac lease costs: a whole Mac for the org for at
    least ``hours``, at ``hour_usd`` per Mac-hour with its sandboxes' vCPUs
    and memory included, ``minimum_usd`` for the minimum."""

    hours: int
    hour_usd: float
    minimum_usd: float

    @classmethod
    def from_dict(cls, d: Optional[Mapping[str, Any]]) -> Optional[MinimumLease]:
        if not d:
            return None
        return cls(hours=_i(d, "hours"), hour_usd=_f(d, "hourUSD"), minimum_usd=_f(d, "minimumUSD"))


@dataclass(frozen=True)
class MachineLease:
    """The Mac lease a macOS sandbox runs under: billed at least until
    ``charge_until``; ``hour_usd`` is the lease's price per Mac-hour, its
    sandboxes' vCPUs and memory included."""

    id: int
    started_at: str
    charge_until: str
    hour_usd: float

    @classmethod
    def from_dict(cls, d: Optional[Mapping[str, Any]]) -> Optional[MachineLease]:
        if not d:
            return None
        return cls(
            id=_i(d, "id"),
            started_at=_s(d, "startedAt"),
            charge_until=_s(d, "chargeUntil"),
            hour_usd=_f(d, "hourUSD"),
        )


def retry_after_seconds(err: Mapping[str, Any]) -> Optional[float]:
    v = err.get("retryAfterSeconds")
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else None


@dataclass(frozen=True)
class ErrorInfo:
    code: str
    message: str
    request_id: str
    retryable: bool
    operation_id: Optional[str]
    retry_after: Optional[float] = None

    @classmethod
    def from_dict(cls, d: Optional[Mapping[str, Any]]) -> Optional[ErrorInfo]:
        if not d:
            return None
        return cls(
            code=_s(d, "code"),
            message=_s(d, "message"),
            request_id=_s(d, "requestId"),
            retryable=bool(d.get("retryable")),
            operation_id=d.get("operationId"),
            retry_after=retry_after_seconds(d),
        )


@dataclass(frozen=True)
class MachineQueue:
    """A sandbox's live GPU queue entry (``Machine.queue``): a create or start with
    ``queue`` found no GPU of its type free, so the sandbox waits, stopped, for one.

    ``kind`` is ``create`` (a create from a template: a cancel or an expiry deletes the
    sandbox, which has no data yet) or ``start`` (a cancel or an expiry leaves it stopped
    with its disks). ``state`` is ``queued`` or ``dispatched`` (it has its GPU and is
    starting). ``position`` is its place in line, from 1 (0 while dispatched)."""

    id: str
    kind: str
    gpu_type: str
    gpus: int
    state: str
    position: int
    enqueued_at: str
    expires_at: str
    cancelling: bool = False

    @classmethod
    def from_dict(cls, d: Optional[Mapping[str, Any]]) -> Optional[MachineQueue]:
        if not d:
            return None
        return cls(
            id=_s(d, "id"),
            kind=_s(d, "kind"),
            gpu_type=_s(d, "gpuType"),
            gpus=_i(d, "gpus"),
            state=_s(d, "state"),
            position=_i(d, "position"),
            enqueued_at=_s(d, "enqueuedAt"),
            expires_at=_s(d, "expiresAt"),
            cancelling=bool(d.get("cancelling")),
        )


@dataclass(frozen=True)
class GPUQueueEntry:
    """One entry of ``client.gpu_queue.list()``. ``state`` is ``queued`` or ``dispatched``
    while it is live, then ``placed``, ``expired``, ``cancelled`` or ``failed``; ``reason``
    says why an ended one ended (``queue_expired``, ``user``, ``machine_deleted``, or a
    failed start's error code)."""

    id: str
    org_id: str
    machine_id: str
    machine_name: str
    kind: str
    gpu_type: str
    gpus: int
    state: str
    position: int
    enqueued_at: str
    expires_at: str
    resolved_at: Optional[str]
    reason: str
    cancelling: bool
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @property
    def live(self) -> bool:
        """Still waiting (``queued``) or starting (``dispatched``)."""
        return self.state in ("queued", "dispatched")

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> GPUQueueEntry:
        return cls(
            id=_s(d, "id"),
            org_id=_s(d, "orgId"),
            machine_id=_s(d, "machineId"),
            machine_name=_s(d, "machineName"),
            kind=_s(d, "kind"),
            gpu_type=_s(d, "gpuType"),
            gpus=_i(d, "gpus"),
            state=_s(d, "state"),
            position=_i(d, "position"),
            enqueued_at=_s(d, "enqueuedAt"),
            expires_at=_s(d, "expiresAt"),
            resolved_at=_opt_s(d, "resolvedAt"),
            reason=_s(d, "reason"),
            cancelling=bool(d.get("cancelling")),
            raw=dict(d),
        )


@dataclass(frozen=True)
class GPUQueuePage:
    entries: List[GPUQueueEntry]
    next_cursor: Optional[str]


@dataclass(frozen=True)
class Machine:
    id: str
    name: str
    state: str
    desired_state: str
    template_id: str
    template_version: str
    spec: MachineSpec
    ready: bool
    metadata: Dict[str, str]
    org_id: str
    operation_id: Optional[str]
    last_error: Optional[ErrorInfo]
    created_at: str
    raw: Dict[str, Any] = field(repr=False, compare=False)
    snapshot_id: str = ""
    guest_user: str = ""
    auto_suspend_after_seconds: Optional[int] = None
    max_run_minutes: Optional[int] = None
    archive_at: Optional[str] = None
    delete_at: Optional[str] = None
    processes_preserved: Optional[bool] = None
    free: bool = False
    updated_at: str = ""
    lease: Optional[MachineLease] = None
    # The sandbox's host is not answering (since host_last_seen_at): ready is
    # False and operations fail with host_unavailable until it answers again.
    host_unreachable: bool = False
    host_last_seen_at: Optional[str] = None
    # The sandbox waits in the GPU queue (a create or start with queue): stopped, until a
    # GPU of its type frees up. None otherwise.
    queue: Optional[MachineQueue] = None

    @property
    def running(self) -> bool:
        """Running and ready for ``exec`` and files."""
        return self.state == "running" and self.ready

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Machine:
        tmpl = d.get("template") or {}
        runtime = d.get("runtime") or {}
        preserved = runtime.get("processesPreserved")
        return cls(
            id=_s(d, "id"),
            name=_s(d, "name"),
            state=_s(d, "state"),
            desired_state=_s(d, "desiredState"),
            template_id=_s(tmpl, "id"),
            template_version=_s(tmpl, "version"),
            spec=MachineSpec.from_dict(d.get("spec")),
            ready=bool(runtime.get("ready")),
            metadata=dict(d.get("metadata") or {}),
            org_id=_s(d, "orgId"),
            operation_id=d.get("operationId"),
            last_error=ErrorInfo.from_dict(d.get("lastError")),
            created_at=_s(d, "createdAt"),
            raw=dict(d),
            snapshot_id=_s(d.get("snapshot") or {}, "id"),
            guest_user=_s(d, "guestUser"),
            auto_suspend_after_seconds=_opt_i(d, "autoSuspendAfterSeconds"),
            max_run_minutes=_opt_i(d, "maxRunMinutes"),
            archive_at=_opt_s(d, "archiveAt"),
            delete_at=_opt_s(d, "deleteAt"),
            processes_preserved=preserved if isinstance(preserved, bool) else None,
            free=bool(d.get("free")),
            updated_at=_s(d, "updatedAt"),
            lease=MachineLease.from_dict(d.get("lease")),
            host_unreachable=bool(runtime.get("hostUnreachable")),
            host_last_seen_at=_opt_s(runtime, "hostLastSeenAt"),
            queue=MachineQueue.from_dict(d.get("queue")),
        )


@dataclass(frozen=True)
class Operation:
    id: str
    machine_id: str
    type: str
    state: str
    phase: str
    error: Optional[ErrorInfo]
    machine: Optional[Machine]
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @property
    def done(self) -> bool:
        return self.state in ("succeeded", "failed")

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Operation:
        m = d.get("machine")
        return cls(
            id=_s(d, "id"),
            machine_id=_s(d, "machineId"),
            type=_s(d, "type"),
            state=_s(d, "state"),
            phase=_s(d, "phase"),
            error=ErrorInfo.from_dict(d.get("error")),
            machine=Machine.from_dict(m) if isinstance(m, dict) else None,
            raw=dict(d),
        )


@dataclass(frozen=True)
class ExecResult:
    stdout: str
    stderr: str
    exit_code: int
    timed_out: bool
    truncated: bool
    signal: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> ExecResult:
        return cls(
            stdout=_s(d, "stdout"),
            stderr=_s(d, "stderr"),
            exit_code=_i(d, "exitCode"),
            timed_out=bool(d.get("timedOut")),
            truncated=bool(d.get("truncated")),
            signal=_s(d, "signal"),
        )


@dataclass(frozen=True)
class ComputerUseImage:
    mime_type: str
    data: bytes


@dataclass(frozen=True)
class ComputerUseResult:
    """A computer-use tool's result: its text parts joined by newlines, its images decoded.
    ``is_error``: the tool failed, and ``text`` says why."""

    text: str
    images: List[ComputerUseImage]
    is_error: bool
    structured_content: Any = None


@dataclass(frozen=True)
class TemplateGPUType:
    """A GPU type a GPU template offers (``Template.gpu_types``): ``machines.create(...,
    gpu=type)`` or ``gpu=f"{type}:{n}"`` with ``n`` one of ``counts``. ``sizes`` are per GPU
    (N GPUs get N times the vCPUs and memory); a create naming no size gets the first.
    ``default``: this template is the one a create with this type and no ``template`` gets.
    ``queued``: GPUs of the type waiting in the GPU queue now (None: the server has no queue)."""

    type: str
    model: str
    mem_gib: int
    sizes: List[MachineSpec]
    max_per_machine: int
    counts: List[int] = field(default_factory=list)
    default: bool = False
    queued: Optional[int] = None

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> TemplateGPUType:
        return cls(
            type=_s(d, "type"),
            model=_s(d, "model"),
            mem_gib=_i(d, "memGiB"),
            sizes=[MachineSpec.from_dict(x) for x in d.get("sizes") or []],
            max_per_machine=_i(d, "maxPerMachine"),
            counts=[n for n in d.get("counts") or [] if isinstance(n, int)],
            default=bool(d.get("default")),
            queued=_opt_i(d, "queued"),
        )


@dataclass(frozen=True)
class Template:
    id: str
    version: str
    description: str
    arch: str
    default_spec: MachineSpec
    capabilities: List[str]
    creatable: bool
    raw: Dict[str, Any] = field(repr=False, compare=False)
    sizes: List[MachineSpec] = field(default_factory=list)
    minimum_lease: Optional[MinimumLease] = None
    latest: bool = False
    gpu: bool = False
    # "vm" or "metal" on a GPU template (the server leaves it out for vm); None otherwise.
    gpu_mode: Optional[str] = None
    gpu_types: List[TemplateGPUType] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Template:
        gpu = bool(d.get("gpu"))
        return cls(
            id=_s(d, "id"),
            version=_s(d, "version"),
            description=_s(d, "description"),
            arch=_s(d, "arch"),
            default_spec=MachineSpec.from_dict(d.get("defaultSpec")),
            capabilities=list(d.get("capabilities") or []),
            creatable=bool(d.get("creatable")),
            raw=dict(d),
            sizes=[MachineSpec.from_dict(x) for x in d.get("sizes") or []],
            minimum_lease=MinimumLease.from_dict(d.get("minimumLease")),
            latest=bool(d.get("latest")),
            gpu=gpu,
            gpu_mode=(_opt_s(d, "gpuMode") or "vm") if gpu else None,
            gpu_types=[TemplateGPUType.from_dict(x) for x in d.get("gpuTypes") or []],
        )


@dataclass(frozen=True)
class Snapshot:
    id: str
    name: str
    status: str
    source_machine_id: str
    template_id: str
    org_id: str
    description: str
    error: str
    created_at: str
    raw: Dict[str, Any] = field(repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Snapshot:
        return cls(
            id=_s(d, "id"),
            name=_s(d, "name"),
            status=_s(d, "status"),
            source_machine_id=_s(d, "sourceMachineId"),
            template_id=_s(d.get("template") or {}, "id"),
            org_id=_s(d, "orgId"),
            description=_s(d, "description"),
            error=_s(d, "error"),
            created_at=_s(d, "createdAt"),
            raw=dict(d),
        )


@dataclass(frozen=True)
class MachinePage:
    machines: List[Machine]
    next_cursor: Optional[str]


@dataclass(frozen=True)
class FileEntry:
    name: str
    type: str
    size: int
    mode: str
    mod_time: str
    target: str

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> FileEntry:
        return cls(
            name=_s(d, "name"),
            type=_s(d, "type"),
            size=_i(d, "size"),
            mode=_s(d, "mode"),
            mod_time=_s(d, "modTime"),
            target=_s(d, "target"),
        )


@dataclass(frozen=True)
class FileWritten:
    path: str
    size: int
    sha256: str
    mode: str
    created: bool

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> FileWritten:
        return cls(
            path=_s(d, "path"),
            size=_i(d, "size"),
            sha256=_s(d, "sha256"),
            mode=_s(d, "mode"),
            created=bool(d.get("created")),
        )


@dataclass(frozen=True)
class UploadResult:
    """What ``files.upload`` sent."""

    path: str  # the sandbox directory the files went into (absolute, symlinks resolved)
    files: int  # regular files uploaded (directories and symlinks are not counted)
    bytes: int  # size of the gzipped tar that was sent


@dataclass(frozen=True)
class DownloadResult:
    """What ``files.download`` brought."""

    path: str  # the local directory the files went into
    remote_path: str  # the sandbox directory (absolute, symlinks resolved)
    files: int  # regular files written
    bytes: int  # size of the gzipped tar that was received
