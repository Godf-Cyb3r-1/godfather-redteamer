from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shlex
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import quote

import httpx

from . import _guest as guest
from ._errors import (
    APIConnectionError,
    APIError,
    AuthenticationError,
    ConflictError,
    InstaboxError,
    NotFoundError,
    OperationFailedError,
    PermissionDeniedError,
    ServerError,
    WaitTimeoutError,
    error_from_response,
)
from ._transfer import (
    CHUNK_BYTES,
    PackStream,
    WriteData,
    as_bytes,
    as_iterator,
    chunk_bytes,
    list_local,
    local_error,
    rechunk,
    transfer_error,
    unpack_local,
)
from ._types import (
    ComputerUseImage,
    ComputerUseResult,
    DownloadResult,
    ExecResult,
    FileEntry,
    FileWritten,
    GPUQueueEntry,
    GPUQueuePage,
    Machine,
    MachinePage,
    MachineQueue,
    Operation,
    Snapshot,
    Template,
    UploadResult,
)

__all__ = [
    "Client",
    "DEFAULT_BASE_URL",
    "DEFAULT_TEMPLATE",
    "FileStream",
    "MAX_STDIN_BYTES",
    "MAX_UPLOAD_BYTES",
]

DEFAULT_BASE_URL = "https://api.instabox.sh"
DEFAULT_TEMPLATE = "agent-browser"
_LONG_POLL_SECONDS = 25
_MAX_POLL_FAILURES = 5
_MAX_LIST_PAGES = 1000
# How often a sandbox waiting in the GPU queue is read.
_QUEUE_POLL_SECONDS = 5.0

#: The largest file ``PUT /v1/machines/{id}/files`` takes: 5 GiB.
MAX_UPLOAD_BYTES = 5 * 1024 * 1024 * 1024
#: The API's limit on an exec request's ``stdin``, in UTF-8 bytes; more, or bytes that are not
#: UTF-8, are staged in a temporary file in the sandbox first.
MAX_STDIN_BYTES = 1024 * 1024
# The most files.write moves on a server without the file routes (in base64 over exec).
_MAX_EXEC_WRITE_BYTES = 10 * 1024 * 1024
# Exec fallback chunk sizes: base64 plus quoting fits the API's 64 KiB command limit, and an
# encoded read chunk its 1 MiB stdout limit.
_WRITE_CHUNK_B64 = 48 * 1024
_READ_CHUNK_BYTES = 512 * 1024
# The unpacking exec of an upload and the packing exec of a download: the exec maximum.
_TRANSFER_EXEC_SECONDS = 600
# A relative path: PUT .../files refuses it with 400 before touching the sandbox.
_PROBE_PATH = "instabox-sdk-route-probe"


def _retry_after(v: Optional[str]) -> Optional[float]:
    try:
        return float(v) if v else None
    except ValueError:
        return None


def _idempotency_key(key: Optional[str]) -> str:
    return key or "ik_" + uuid.uuid4().hex


def _q(segment: str) -> str:
    return quote(segment, safe="")


def _transient(err: Exception) -> bool:
    if isinstance(err, APIConnectionError):
        return True
    return isinstance(err, APIError) and (err.retryable or (err.status or 0) >= 500)


def _route_missing(err: BaseException) -> bool:
    """A server without the file routes: 405, or 404 ``route not found`` (or a bare 404 that is
    not the API's error envelope)."""
    if not isinstance(err, APIError):
        return False
    if err.status == 405:
        return True
    if err.status != 404:
        return False
    if not isinstance(err.body, dict) or "error" not in err.body:
        return True
    return err.code == "not_found" and err.message == "route not found"


def _arg(path: str) -> str:
    """A path quoted for the shell; a relative one starting with ``-`` gets ``./``."""
    return shlex.quote("./" + path if path.startswith("-") else path)


def _stdin_text(data: Union[str, bytes]) -> Optional[str]:
    """``data`` as the exec request's ``stdin`` text, or None when it must be staged: over
    ``MAX_STDIN_BYTES``, or bytes that are not strict UTF-8 (a leading BOM is kept)."""
    if isinstance(data, str):
        return data if len(data.encode("utf-8")) <= MAX_STDIN_BYTES else None
    if len(data) > MAX_STDIN_BYTES:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


class Client:
    """An instabox API client.

    ``api_key`` defaults to ``INSTABOX_API_KEY``; ``base_url`` to ``INSTABOX_API_URL``,
    else https://api.instabox.sh.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        key = api_key or os.environ.get("INSTABOX_API_KEY")
        if not key:
            raise AuthenticationError(
                "no API key: pass api_key or set INSTABOX_API_KEY", code="missing_api_key"
            )
        self._api_key = key
        url = base_url or os.environ.get("INSTABOX_API_URL") or DEFAULT_BASE_URL
        self.base_url = url.rstrip("/")
        self._timeout = timeout
        self._owns_http = http_client is None
        self._http = http_client or httpx.Client(timeout=timeout)
        self.machines = Machines(self)
        self.operations = Operations(self)
        self.templates = Templates(self)
        self.snapshots = Snapshots(self)
        self.files = Files(self)
        self.gpu_queue = GPUQueue(self)
        self.computer_use = ComputerUse(self)

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _headers(
        self,
        raw: bool,
        idempotency_key: Optional[str],
        content: bool,
        extra: Optional[Mapping[str, str]],
    ) -> Dict[str, str]:
        headers = {
            "Accept": "application/octet-stream" if raw else "application/json",
            "User-Agent": "instabox-python",
        }
        headers.update(extra or {})
        if self._api_key.startswith("ibk_"):
            headers["X-API-Key"] = self._api_key
        else:
            headers["Authorization"] = "Bearer " + self._api_key
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if content:
            headers["Content-Type"] = "application/octet-stream"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Any = None,
        idempotency_key: Optional[str] = None,
        timeout: Optional[float] = None,
        content: Union[bytes, Iterator[bytes], None] = None,
        raw: bool = False,
        headers: Optional[Mapping[str, str]] = None,
    ) -> Any:
        """One request. ``content`` may be an iterator of chunks: httpx sends it as it is read,
        chunked, without keeping it (it never follows redirects, so it has no copy to keep)."""
        hdrs = self._headers(raw, idempotency_key, content is not None, headers)
        try:
            resp = self._http.request(
                method,
                self.base_url + path,
                json=json,
                params=params,
                content=content,
                headers=hdrs,
                timeout=timeout if timeout is not None else self._timeout,
            )
        except httpx.HTTPError as e:
            raise APIConnectionError(f"{method} {path}: {e}") from e
        if raw and resp.is_success:
            return resp.content
        _raise_for(resp)
        try:
            return resp.json() if resp.content.strip() else None
        except ValueError:
            return None

    def _open(
        self, method: str, path: str, *, params: Any = None, timeout: Optional[float] = None
    ) -> httpx.Response:
        """A request whose successful response body is left to be streamed (close it)."""
        req = self._http.build_request(
            method,
            self.base_url + path,
            params=params,
            headers=self._headers(True, None, False, None),
            timeout=timeout if timeout is not None else self._timeout,
        )
        try:
            resp = self._http.send(req, stream=True)
        except httpx.HTTPError as e:
            raise APIConnectionError(f"{method} {path}: {e}") from e
        if resp.is_success:
            return resp
        try:
            resp.read()
        except httpx.HTTPError as e:
            raise APIConnectionError(f"{method} {path}: {e}") from e
        finally:
            resp.close()
        _raise_for(resp)
        return resp  # not reached


def _raise_for(resp: httpx.Response) -> None:
    if resp.is_success:
        return
    try:
        body = resp.json() if resp.content.strip() else None
    except ValueError:
        body = None
    raise error_from_response(
        resp.status_code, body, resp.text, _retry_after(resp.headers.get("Retry-After"))
    )


class Operations:
    def __init__(self, client: Client) -> None:
        self._c = client

    def get(self, operation_id: str) -> Operation:
        return Operation.from_dict(self._c._request("GET", f"/v1/operations/{_q(operation_id)}"))

    def wait(self, operation_id: str, *, timeout: float = 600) -> Operation:
        """Long-poll an operation until it succeeds; raises OperationFailedError if it fails."""
        deadline = time.monotonic() + timeout
        failures = 0
        delay = 0.25
        last: Optional[Operation] = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WaitTimeoutError(f"operation {operation_id} not done after {timeout:g}s")
            wait = max(1, min(_LONG_POLL_SECONDS, int(remaining)))
            began = time.monotonic()
            try:
                data = self._c._request(
                    "GET",
                    f"/v1/operations/{_q(operation_id)}",
                    params={"wait": f"{wait}s"},
                    # The request never outlives the caller's timeout.
                    timeout=min(wait + 15, remaining),
                )
            except (APIError, APIConnectionError) as e:
                if isinstance(e, APIConnectionError) and time.monotonic() >= deadline:
                    raise WaitTimeoutError(
                        f"operation {operation_id} not done after {timeout:g}s"
                    ) from e
                failures += 1
                if not _transient(e) or failures >= _MAX_POLL_FAILURES:
                    raise
                time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
                delay = min(delay * 2, 2)
                continue
            failures = 0
            op = Operation.from_dict(data)
            if time.monotonic() >= deadline:
                # A response that lands past the deadline never counts, whatever it says.
                raise WaitTimeoutError(
                    f"operation {operation_id} not done after {timeout:g}s (state {op.state})"
                )
            if op.state == "failed":
                err = op.error
                raise OperationFailedError(
                    err.message if err else f"{op.type} failed",
                    code=(err.code if err else "") or "operation_failed",
                    request_id=err.request_id if err else None,
                    retryable=err.retryable if err else False,
                    operation_id=op.id,
                    retry_after=err.retry_after if err else None,
                    body=op.raw,
                )
            if op.done:
                return op
            changed = last is None or (op.state, op.phase) != (last.state, last.phase)
            last = op
            if not changed and time.monotonic() - began < 1:
                time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
                delay = min(delay * 1.5, 1)


class Machines:
    def __init__(self, client: Client) -> None:
        self._c = client

    def create(
        self,
        name: Optional[str] = None,
        *,
        template: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        vcpus: Optional[int] = None,
        mem_mib: Optional[int] = None,
        persistent_disk_gib: Optional[int] = None,
        metadata: Optional[Mapping[str, str]] = None,
        org_id: Optional[str] = None,
        auto_suspend_after_seconds: Optional[int] = None,
        archive_seconds: Optional[int] = None,
        delete_after_seconds: Optional[int] = None,
        desired_state: Optional[str] = None,
        fail_fast: bool = False,
        accept_minimum_lease: bool = False,
        model: Optional[str] = None,
        gpu: Optional[str] = None,
        queue: bool = False,
        queue_max_wait_seconds: Optional[int] = None,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Machine:
        """Create a sandbox (default template agent-browser; with ``gpu``, the GPU type's
        template) and, with ``wait``, wait until
        it is running and ready (or, with ``desired_state="stopped"``, created).
        ``name`` defaults to ``py-<random>``. ``template`` may carry a version as
        ``id@version``. ``auto_suspend_after_seconds`` is the idle pause (0: never, where the
        plan allows; the sandbox then reports ``auto_suspend_after_seconds=None``);
        ``archive_seconds`` stops and ``delete_after_seconds`` deletes the
        sandbox that many seconds from now. With ``fail_fast`` a create no host has room for
        is refused at once (``503 no_capacity``) instead of failing its operation later.
        A macOS sandbox leases a whole Mac to its org for at least 24 hours, billed whatever
        the sandbox does: its create needs ``accept_minimum_lease=True``
        (``400 minimum_lease_required`` without it). ``model`` is accepted and ignored: every
        Mac is the same.
        ``gpu`` asks for GPUs, ``"TYPE"`` or ``"TYPE:COUNT"`` (``"l4"``, ``"h100:2"``; paid plans).
        With ``queue`` (or ``queue_max_wait_seconds``, 60-86400, default 3600) a GPU create
        that finds no GPU of the type free waits in the GPU queue instead of failing with
        ``no_capacity``: the sandbox is created stopped with ``Machine.queue`` set and starts
        when a GPU frees up. With ``wait`` it waits for that too, up to ``timeout`` (pass a
        timeout as long as the queue wait; a ``WaitTimeoutError`` leaves it queued, and
        ``gpu_queue.cancel(m.queue.id)`` stops waiting). An entry that ends without the
        sandbox running raises ``APIError`` with the entry's reason as its code
        (``queue_expired``: past the wait the sandbox is deleted)."""
        body: Dict[str, Any] = {"name": name or "py-" + secrets.token_hex(4)}
        if snapshot_id:
            body["snapshotId"] = snapshot_id
        elif template or not gpu:
            # With gpu and no template, the GPU type picks its own (the server's default
            # GPU template); agent-browser is not one.
            body["templateId"] = template or DEFAULT_TEMPLATE
        for k, v in (
            ("vcpus", vcpus),
            ("memMiB", mem_mib),
            ("persistentDiskGiB", persistent_disk_gib),
            ("orgId", org_id),
            ("archiveSeconds", archive_seconds),
            ("deleteAfterSeconds", delete_after_seconds),
            ("desiredState", desired_state),
        ):
            if v:
                body[k] = v
        if auto_suspend_after_seconds is not None:
            body["autoSuspendAfterSeconds"] = auto_suspend_after_seconds
        if fail_fast:
            body["failFast"] = True
        if accept_minimum_lease:
            body["acceptMinimumLease"] = True
        if gpu:
            body["gpu"] = gpu
        q = _queue_body(queue, queue_max_wait_seconds)
        if q is not None:
            body["queue"] = q
        if metadata:
            body["metadata"] = dict(metadata)
        op = Operation.from_dict(
            self._c._request(
                "POST", "/v1/machines", json=body, idempotency_key=_idempotency_key(idempotency_key)
            )
        )
        if not wait:
            return self.get(op.machine_id)
        started = time.monotonic()
        self._c.operations.wait(op.id, timeout=timeout)
        if desired_state == "stopped":
            return self.get(op.machine_id)
        left = max(1, timeout - (time.monotonic() - started))
        if q is not None:
            m = self.get(op.machine_id)
            if m.queue is not None:
                self._wait_queued(m.id, left, m.queue, m.org_id)
                left = max(1, timeout - (time.monotonic() - started))
        return self.wait_ready(op.machine_id, timeout=left)

    def list(self, *, metadata: Optional[Mapping[str, str]] = None) -> List[Machine]:
        """Every sandbox of your orgs (all pages), optionally filtered by metadata."""
        out: List[Machine] = []
        cursor: Optional[str] = None
        seen: Set[str] = set()
        for _ in range(_MAX_LIST_PAGES):
            page = self.list_page(cursor=cursor, metadata=metadata)
            out.extend(page.machines)
            if not page.next_cursor or page.next_cursor in seen:
                return out
            cursor = page.next_cursor
            seen.add(cursor)
        raise InstaboxError(f"machine list did not end after {_MAX_LIST_PAGES} pages")

    def list_page(
        self,
        *,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        metadata: Optional[Mapping[str, str]] = None,
    ) -> MachinePage:
        params: List[Tuple[str, str]] = []
        if cursor:
            params.append(("cursor", cursor))
        if limit:
            params.append(("limit", str(limit)))
        for k in sorted(metadata or {}):
            params.append(("metadata", f"{k}:{metadata[k]}"))  # type: ignore[index]
        data = self._c._request("GET", "/v1/machines", params=params or None)
        return MachinePage(
            machines=[Machine.from_dict(m) for m in data.get("machines") or []],
            next_cursor=data.get("nextCursor"),
        )

    def get(self, machine: str) -> Machine:
        """Get a sandbox by ID or name."""
        return Machine.from_dict(self._c._request("GET", f"/v1/machines/{_q(machine)}"))

    def update(
        self,
        machine: str,
        *,
        name: Optional[str] = None,
        metadata: Optional[Mapping[str, str]] = None,
        auto_suspend_after_seconds: Optional[int] = None,
        max_run_minutes: Optional[int] = None,
        vcpus: Optional[int] = None,
        mem_mib: Optional[int] = None,
        persistent_disk_gib: Optional[int] = None,
        cancel_scheduled: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Machine:
        """Change a sandbox (``PATCH``, synchronous): rename it, replace its metadata
        (``{}`` clears it), set its idle pause (``auto_suspend_after_seconds``; 0: never) or
        its maximum continuous run (``max_run_minutes``; -1: unlimited), all in any state;
        change its size (``vcpus`` and ``mem_mib`` to another of the workspace's sizes)
        while it is stopped, applied at its next start; or set its disk
        (``persistent_disk_gib``): a running sandbox's grows online, a stopped one's at its
        next start, and it shrinks only while stopped (``resize()`` wraps this).
        ``cancel_scheduled`` cancels the stop or delete a macOS sandbox has scheduled for the
        end of its Mac lease's 24 hours. Absent fields are unchanged. Returns the updated
        sandbox."""
        body: Dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if metadata is not None:
            body["metadata"] = dict(metadata)
        if auto_suspend_after_seconds is not None:
            body["autoSuspendAfterSeconds"] = auto_suspend_after_seconds
        if max_run_minutes is not None:
            body["maxRunMinutes"] = max_run_minutes
        for k, v in (
            ("vcpus", vcpus),
            ("memMiB", mem_mib),
            ("persistentDiskGiB", persistent_disk_gib),
        ):
            if v:
                body[k] = v
        if cancel_scheduled:
            body["cancelScheduled"] = True
        if not body:
            raise ValueError("update: nothing to change")
        data = self._c._request(
            "PATCH",
            f"/v1/machines/{_q(self._id(machine))}",
            json=body,
            idempotency_key=_idempotency_key(idempotency_key),
        )
        return Machine.from_dict(data)

    def wake(self, machine: str) -> Machine:
        """Make sure an idle-paused sandbox is back before using it: records activity on a
        running sandbox, or waits (up to 45 s) for an automatic pause and its resume to
        finish. A sandbox paused or stopped on purpose is not woken: ``start()`` it."""
        return Machine.from_dict(
            self._c._request("POST", f"/v1/machines/{_q(self._id(machine))}/wake", timeout=75)
        )

    def ensure_running(
        self, machine: str, *, accept_minimum_lease: bool = False, timeout: float = 600
    ) -> Machine:
        """Return the sandbox running and ready: a stopped or paused one is started (a paused
        one resumes where it left off), one that is starting is waited for, and one that is
        still stopping or pausing is let finish, then started. A start someone else began
        in the meantime (``409 operation_conflict``) is watched instead of raised, once.
        ``timeout`` bounds the whole call: every request, sleep and wait in it is capped by
        what is left of it (a request is not even sent once it has passed), and past it the
        call raises ``WaitTimeoutError``, also when the read that lands late finds the
        sandbox ready. A start the call sent just before timing out may still go
        through. ``accept_minimum_lease``: set True to accept a new 24-hour Mac lease when
        it starts a macOS sandbox whose lease ended."""
        deadline = time.monotonic() + timeout
        late = f"sandbox {machine} not running after {timeout:g}s"

        def remaining() -> float:
            return max(0.0, deadline - time.monotonic())

        spent = False  # the last nap used up what was left of the timeout

        def nap(seconds: float) -> None:
            nonlocal spent
            budget = remaining()
            time.sleep(min(seconds, budget))
            spent = budget <= seconds

        def read(target: str) -> Machine:
            m = self._get_before(target, deadline, late)
            if spent or time.monotonic() >= deadline:
                raise WaitTimeoutError(f"{late} (state {m.state})")
            return m

        m = read(machine)
        retried = False
        while True:
            if m.running:
                return m
            if m.state in ("stopping", "suspending"):
                if m.operation_id:
                    try:
                        self._c.operations.wait(m.operation_id, timeout=remaining())
                    except OperationFailedError:
                        pass  # the sandbox stays as it is; the next read says what to do
                nap(0.5 if m.operation_id else 1)
                m = read(m.id)
                continue
            if m.state in ("stopped", "suspended"):
                try:
                    op = self._start_before(m.id, deadline, late, accept_minimum_lease)
                except ConflictError as e:
                    if e.code != "operation_conflict" or retried:
                        raise
                    retried = True  # someone else is starting it: watch that instead
                    nap(0.5)
                    m = read(m.id)
                    continue
                self._c.operations.wait(op.id, timeout=remaining())
            try:
                return self.wait_ready(m.id, timeout=remaining())
            except APIError as e:
                if e.code not in ("machine_stopped", "machine_suspended") or retried:
                    raise
                retried = True  # a stale read right after the start: look again, once
                nap(0.5)
                m = read(m.id)
                if m.state in ("stopped", "suspended"):
                    raise  # still down after its own start: report it, never start it twice

    def _get_before(self, machine: str, deadline: float, late: str) -> Machine:
        """``get`` whose request is not sent past ``deadline`` and cannot outlive it; a
        connection timeout at the deadline, or a response that lands past it whatever it
        says, is a ``WaitTimeoutError``."""
        left = deadline - time.monotonic()
        if left <= 0:
            raise WaitTimeoutError(late)
        try:
            data = self._c._request(
                "GET", f"/v1/machines/{_q(machine)}", timeout=min(self._c._timeout, left)
            )
        except APIConnectionError as e:
            if time.monotonic() >= deadline:
                raise WaitTimeoutError(late) from e
            raise
        m = Machine.from_dict(data)
        if time.monotonic() >= deadline:
            raise WaitTimeoutError(f"{late} (state {m.state})")
        return m

    def _start_before(
        self, machine_id: str, deadline: float, late: str, accept_minimum_lease: bool = False
    ) -> Operation:
        """``start(wait=False)`` whose request is capped by ``deadline`` like ``_get_before``;
        a start cut off by the deadline may still go through on the server, and one accepted
        only past the deadline is a ``WaitTimeoutError`` too."""
        left = deadline - time.monotonic()
        if left <= 0:
            raise WaitTimeoutError(late)
        try:
            body: Dict[str, Any] = {"acceptMinimumLease": True} if accept_minimum_lease else {}
            op = self._mutate(
                "POST", machine_id, "/start", body, None, timeout=min(self._c._timeout, left)
            )
        except APIConnectionError as e:
            if time.monotonic() >= deadline:
                raise WaitTimeoutError(f"{late} (the start it sent may still go through)") from e
            raise
        if time.monotonic() >= deadline:
            raise WaitTimeoutError(f"{late} (the start it sent was accepted late: {op.id})")
        return op

    def start(
        self,
        machine: str,
        *,
        accept_minimum_lease: bool = False,
        rescue: bool = False,
        queue: bool = False,
        queue_max_wait_seconds: Optional[int] = None,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Operation:
        """Start a stopped or paused sandbox; with ``wait``, until it is running and ready.
        A macOS sandbox whose Mac lease ended starts a new 24-hour lease: it needs
        ``accept_minimum_lease=True`` (``400 minimum_lease_required`` without it).
        ``rescue=True`` boots a stopped sandbox without running its data-init.d hooks
        (``/usr/local/lib/instabox/data-init.d``), so a hook that blocks the boot can be
        fixed from inside; the next start runs them again. A running sandbox is
        ``409 operation_conflict`` (stop it first), and so is a paused one (resume it, then
        stop it). ``queue`` (or ``queue_max_wait_seconds``) has a stopped GPU sandbox wait
        in the GPU queue when no GPU is free, as ``create``'s; past the wait it stays
        stopped with its disks."""
        body: Dict[str, Any] = {"acceptMinimumLease": True} if accept_minimum_lease else {}
        if rescue:
            body["rescue"] = True
        q = _queue_body(queue, queue_max_wait_seconds)
        if q is not None:
            body["queue"] = q
        op = self._mutate("POST", machine, "/start", body, idempotency_key)
        if wait:
            started = time.monotonic()
            op = self._c.operations.wait(op.id, timeout=timeout)
            qm = self.get(op.machine_id) if q is not None else None
            if qm is not None and qm.queue is not None:
                left = max(1, timeout - (time.monotonic() - started))
                self._wait_queued(op.machine_id, left, qm.queue, qm.org_id)
            self.wait_ready(op.machine_id, timeout=max(1, timeout - (time.monotonic() - started)))
        return op

    def stop(
        self,
        machine: str,
        *,
        shutdown_timeout: Optional[int] = None,
        now: bool = False,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Operation:
        """Stop a running sandbox: programs end, files are kept. ``shutdown_timeout`` (seconds)
        is how long a clean shutdown may take before the sandbox is forced off. A macOS
        sandbox inside its Mac lease's 24-hour minimum is only scheduled to stop at its end
        (the operation's ``raw["scheduledAt"]``) unless ``now``; the minimum is billed either
        way."""
        body: Dict[str, Any] = {}
        if shutdown_timeout:
            body["timeoutSeconds"] = shutdown_timeout
        suffix = "/stop?now=true" if now else "/stop"
        op = self._mutate("POST", machine, suffix, body, idempotency_key)
        return self._c.operations.wait(op.id, timeout=timeout) if wait else op

    def restore(
        self,
        machine: str,
        snapshot: Optional[str] = None,
        *,
        stopped: bool = False,
        accept_minimum_lease: bool = False,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Operation:
        """Put a sandbox's disks back to a snapshot's, in place.

        The sandbox keeps its ID, name, hostname and URLs; everything on its
        disks since the snapshot is lost. ``snapshot`` is the snapshot's ID
        (default: the one the sandbox was created from). It boots the restored
        disks unless ``stopped``; with ``wait``, waits until it is running and
        ready (or stopped). Booting a macOS sandbox whose Mac lease ended needs
        ``accept_minimum_lease=True``, as ``start`` does.
        """
        body: Dict[str, Any] = {}
        if snapshot:
            body["snapshotId"] = snapshot
        if stopped:
            body["desiredState"] = "stopped"
        if accept_minimum_lease:
            body["acceptMinimumLease"] = True
        op = self._mutate("POST", machine, "/restore", body, idempotency_key)
        if wait:
            started = time.monotonic()
            op = self._c.operations.wait(op.id, timeout=timeout)
            if not stopped:
                left = max(1, timeout - (time.monotonic() - started))
                self.wait_ready(op.machine_id, timeout=left)
        return op

    def resize(
        self,
        machine: str,
        disk_gib: int,
        *,
        restart: bool = False,
        accept_minimum_lease: bool = False,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Machine:
        """Resize the sandbox's disk (``/data``) to ``disk_gib`` GiB.

        A running sandbox grows online, with no restart; a stopped one is
        resized at its next start. Shrinking, a paused sandbox, or an image
        that can't grow online need a stop: with ``restart`` the sandbox is
        stopped, resized and started again (files stay; running processes
        don't): by the server in one operation when it advertises
        ``resizeRestart`` (it finishes even if this process dies), else
        by this client; without ``restart`` :class:`ConflictError` (``operation_conflict``, or
        ``grow_needs_stop`` when a running sandbox can't grow online). A
        shrink its data doesn't fit (used + 10%, at least 1 GiB) raises
        :class:`ConflictError` with code ``disk_too_small`` and leaves the
        disk unchanged; with ``restart`` the sandbox is started again at its
        old size first. ``accept_minimum_lease``: set True to accept a new 24-hour Mac
        lease when restarting a macOS sandbox whose lease ended.
        """
        m = self.get(machine)
        if disk_gib == m.spec.persistent_disk_gib:
            return m
        key = _idempotency_key(idempotency_key)

        def patch(k: str) -> Machine:
            return Machine.from_dict(
                self._c._request(
                    "PATCH",
                    f"/v1/machines/{_q(m.id)}",
                    json={"persistentDiskGiB": disk_gib},
                    idempotency_key=k,
                )
            )

        if m.state == "stopped" or not restart:
            return patch(key)
        if self._c._request("GET", "/v1/me").get("resizeRestart"):
            # The server stops, resizes and starts it in one operation
            # (apply "restart"), or grows it online.
            data = self._c._request(
                "PATCH",
                f"/v1/machines/{_q(m.id)}",
                json={"persistentDiskGiB": disk_gib, "apply": "restart"},
                idempotency_key=key,
            )
            if "machineId" not in data:
                return Machine.from_dict(data)
            try:
                self._c.operations.wait(data["id"], timeout=timeout)
            except OperationFailedError as e:
                if e.code != "disk_too_small":
                    raise
                # The server's 409 when a stopped sandbox's PATCH doesn't fit.
                raise ConflictError(
                    e.message,
                    code=e.code,
                    status=409,
                    request_id=e.request_id,
                    operation_id=e.operation_id,
                    body=e.body,
                ) from e
            return self.get(m.id)
        if m.state == "running" and disk_gib > m.spec.persistent_disk_gib:
            try:
                return patch(key)
            except ConflictError as e:
                # grow_needs_stop; a server before it: operation_conflict
                if e.code != "grow_needs_stop" and not (
                    e.code == "operation_conflict" and "disks grow only while stopped" in e.message
                ):
                    raise
        if m.state == "suspended":
            self.start(m.id, timeout=timeout, idempotency_key=key + "-wake")
        self.stop(m.id, now=True, timeout=timeout, idempotency_key=key + "-stop")
        try:
            patch(key + "-stopped")
        finally:
            self.start(
                m.id,
                accept_minimum_lease=accept_minimum_lease,
                timeout=timeout,
                idempotency_key=key + "-start",
            )
        return self.get(m.id)

    def delete(
        self,
        machine: str,
        *,
        confirm: Optional[str] = None,
        now: bool = False,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Operation:
        """Delete a sandbox, its system files and its storage (snapshots are kept).
        ``confirm`` guards against deleting the wrong one: the sandbox's ID or exact name,
        sent as ``X-Confirm-Delete``; a mismatch is ``409 delete_confirmation_required``
        and nothing is deleted. Left out, ``machine`` (the ID or name the call names) is
        sent, as keys that must confirm a delete require. A running macOS sandbox inside its
        Mac lease's 24-hour minimum is only scheduled for deletion at its end (the
        operation's ``raw["scheduledAt"]``) unless ``now``."""
        headers = {"X-Confirm-Delete": machine if confirm is None else confirm}
        suffix = "?now=true" if now else ""
        op = self._mutate("DELETE", machine, suffix, None, idempotency_key, headers=headers)
        return self._c.operations.wait(op.id, timeout=timeout) if wait else op

    def pause(
        self,
        machine: str,
        *,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Operation:
        """Pause (suspend) a running sandbox, keeping its memory and running programs."""
        op = self._mutate("POST", machine, "/suspend", None, idempotency_key)
        return self._c.operations.wait(op.id, timeout=timeout) if wait else op

    def resume(
        self,
        machine: str,
        *,
        wait: bool = True,
        timeout: float = 600,
        idempotency_key: Optional[str] = None,
    ) -> Operation:
        """Resume a paused sandbox where it left off; with ``wait``, until it is ready."""
        op = self._mutate("POST", machine, "/resume", None, idempotency_key)
        if wait:
            started = time.monotonic()
            op = self._c.operations.wait(op.id, timeout=timeout)
            self.wait_ready(op.machine_id, timeout=max(1, timeout - (time.monotonic() - started)))
        return op

    def wait_queued(self, machine: str, *, timeout: float = 3600) -> Machine:
        """Wait while the sandbox is in the GPU queue (``Machine.queue``), until it has its
        GPU and is running (it may not be ready yet: ``wait_ready`` waits for that). A
        sandbox not queued is returned as it is. When its entry ends without it running
        (expired, cancelled, its start failed), raises ``APIError`` whose code is the
        entry's reason (``queue_expired``, ``user``, ``machine_deleted``, a refusal's code).
        A ``WaitTimeoutError`` leaves the entry queued."""
        return self._wait_queued(machine, timeout, None, None)

    def _wait_queued(
        self, machine: str, timeout: float, last: Optional[MachineQueue], org_id: Optional[str]
    ) -> Machine:
        """``wait_queued``; ``last`` is the sandbox's entry as already read, if it was, and
        ``org_id`` its org. The org is kept from each read: once the sandbox is gone (a
        create's, deleted when its wait ends) its ended entry is still looked up there."""
        deadline = time.monotonic() + timeout
        late = f"sandbox {machine} still queued for a GPU after {timeout:g}s"
        while True:
            try:
                m = self._get_before(machine, deadline, late)
            except NotFoundError:
                if last is None:
                    raise
                raise self._queue_ended(last, None, org_id) from None
            if m.org_id:
                org_id = m.org_id
            if m.queue is not None:
                last = m.queue
            elif m.state == "running" or last is None:
                return m
            elif m.state not in ("starting", "creating"):
                raise self._queue_ended(last, m, org_id)
            if time.monotonic() + _QUEUE_POLL_SECONDS > deadline:
                raise WaitTimeoutError(late)
            time.sleep(_QUEUE_POLL_SECONDS)

    def _queue_ended(
        self, q: MachineQueue, m: Optional[Machine], org_id: Optional[str]
    ) -> APIError:
        """The error of a queue entry that ended without its sandbox running, looked up in
        the sandbox's org (the newest three pages of it)."""
        entry: Optional[GPUQueueEntry] = None
        try:
            cursor: Optional[str] = None
            for _ in range(3):
                page = self._c.gpu_queue.list(org_id=org_id, limit=200, cursor=cursor)
                entry = next((e for e in page.entries if e.id == q.id), None)
                if entry is not None or not page.next_cursor:
                    break
                cursor = page.next_cursor
        except InstaboxError:
            pass
        reason = entry.reason if entry and entry.reason else ""
        state = entry.state if entry else ""
        what = {
            "expired": "no GPU freed up within the wait",
            "cancelled": "the request was cancelled",
            "failed": "the start failed",
        }.get(state, "the request ended")
        left = (
            "it was deleted"
            if m is None or q.kind == "create"
            else f"it is {m.state} with its disks"
        )
        return APIError(
            f"sandbox stopped waiting for a {q.gpu_type} GPU: {what}; {left}",
            code=reason or ("queue_" + state if state else "queue_ended"),
            body=entry.raw if entry else None,
        )

    def wait_ready(self, machine: str, *, timeout: float = 300) -> Machine:
        """Poll until the sandbox is running and its guest reports ready. ``timeout`` bounds
        the whole call, each read's request included."""
        deadline = time.monotonic() + timeout
        late = f"sandbox {machine} not ready after {timeout:g}s"
        delay = 0.25
        while True:
            m = self._get_before(machine, deadline, late)
            if m.state == "running" and m.ready:
                return m
            if m.host_unreachable:
                # Its host is not answering: waiting would only run out the timeout.
                since = f" since {m.host_last_seen_at}" if m.host_last_seen_at else ""
                raise ServerError(
                    f"sandbox {machine} cannot be reached: its host has not answered{since}; "
                    "try again later (it is reachable again once its host answers)",
                    code="host_unavailable",
                    status=503,
                    retryable=True,
                    body=m.raw,
                )
            if m.state in ("error", "deleted", "deleting", "stopped", "suspended"):
                err = m.last_error if m.state == "error" else None
                idle = m.state in ("stopped", "suspended")
                hint = "; call machines.start() first" if idle else ""
                raise APIError(
                    err.message if err else f"sandbox is {m.state}{hint}",
                    code=(err.code if err else "") or "machine_" + m.state,
                    request_id=err.request_id if err else None,
                    body=m.raw,
                )
            if time.monotonic() + delay > deadline:
                raise WaitTimeoutError(
                    f"sandbox {machine} not ready after {timeout:g}s (state {m.state})"
                )
            time.sleep(delay)
            delay = min(delay * 1.5, 2)

    def exec(
        self,
        machine: str,
        command: Union[str, Sequence[str]],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        stdin: Union[str, bytes, bytearray, memoryview, None] = None,
        timeout: int = 60,
    ) -> ExecResult:
        """Run a command and return its output. A shell string runs with ``bash -lc``
        (the API's ``cmd``); an argv list runs the program with no shell (the API's
        ``argv``: each element reaches it as sent, no expansion or word splitting). A
        non-zero exit code is a result, not an error; ``timeout`` (seconds, at most 600)
        kills it with ``timed_out=True`` and ``exit_code=124``.

        ``stdin`` (str or bytes) reaches the command byte for byte: up to 1 MiB of UTF-8 goes
        in the request; more, or bytes that are not UTF-8, are first written to
        ``/tmp/.instabox-stdin-<hex>`` (mode 0600) and the command reads that file, which it
        removes as it starts (``instabox exec --stdin``'s way)."""
        body: Dict[str, Any] = {"timeoutSeconds": timeout}
        argv: Optional[List[str]] = None
        if isinstance(command, str):
            body["cmd"] = command
        else:
            argv = list(command)
            if not argv:
                raise ValueError("exec: argv must not be empty")
            for a in argv:
                if not isinstance(a, str):
                    raise TypeError(f"exec: argv elements must be str, not {type(a).__name__}")
            if not argv[0]:
                raise ValueError("exec: argv[0] (the program) must not be empty")
            body["argv"] = argv
        if cwd:
            body["cwd"] = cwd
        if env:
            body["envs"] = dict(env)
        staged: Optional[str] = None
        if stdin is not None:
            if isinstance(stdin, (bytearray, memoryview)):
                stdin = bytes(stdin)
            if not isinstance(stdin, (str, bytes)):
                raise TypeError(f"exec: stdin must be str or bytes, not {type(stdin).__name__}")
            text = _stdin_text(stdin)
            if text is not None:
                body["stdin"] = text
            else:
                raw = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
                staged = self._c.files._stage_stdin(machine, raw)
                if argv is None:
                    body["cmd"] = guest.stdin_prefix(staged) + body["cmd"]
                else:
                    # No shell to prefix: bash redirects stdin, removes the file, runs the argv.
                    body["argv"] = [
                        "bash",
                        "-c",
                        'exec <"$1" || exit 1; rm -f -- "$1"; shift; exec "$@"',
                        "_",
                        staged,
                        *argv,
                    ]
        try:
            try:
                # With the header the server answers 200 early and sends a byte now and then
                # while the command is quiet, so a proxy or NAT that drops idle connections
                # does not cut a long command.
                data = self._c._request(
                    "POST",
                    f"/v1/machines/{_q(machine)}/exec",
                    json=body,
                    timeout=timeout + 30,
                    headers={"X-Instabox-Exec-Keepalive": "1"},
                )
            except APIConnectionError as e:
                if isinstance(e.__cause__, (httpx.RemoteProtocolError, httpx.ReadError)):
                    raise APIConnectionError(
                        f"{e}: the connection ended while the command ran, and the server "
                        "stops a command whose request ends; the sandbox's command history "
                        "shows how far it got"
                    ) from e.__cause__
                raise
            # The 200 went out with the first keepalive byte: an error after it is in the body.
            err = data.get("error") if isinstance(data, dict) else None
            if isinstance(err, dict) and err.get("code") and "exitCode" not in data:
                status = data.get("status")
                raise error_from_response(
                    status if isinstance(status, int) and status >= 400 else 500, data, ""
                )
        finally:
            if staged:
                # The prefix removes the file as the command starts, but only if bash runs the
                # program at all: a syntax error anywhere in it stops bash before the prefix, and
                # a failed request may not have run it. So it is removed again, whatever happened.
                try:
                    self._c._request(
                        "POST",
                        f"/v1/machines/{_q(machine)}/exec",
                        json={"argv": ["rm", "-f", "--", staged], "timeoutSeconds": 30},
                    )
                except InstaboxError:
                    pass
        return ExecResult.from_dict(data)

    def _id(self, machine: str) -> str:
        return machine if machine.startswith("m_") else self.get(machine).id

    def _mutate(
        self,
        method: str,
        machine: str,
        suffix: str,
        body: Any,
        key: Optional[str],
        headers: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Operation:
        data = self._c._request(
            method,
            f"/v1/machines/{_q(self._id(machine))}{suffix}",
            json=body,
            idempotency_key=_idempotency_key(key),
            headers=headers,
            timeout=timeout,
        )
        return Operation.from_dict(data)


def _queue_body(queue: bool, max_wait_seconds: Optional[int]) -> Optional[Dict[str, Any]]:
    """The API's ``queue`` object: None without ``queue`` and ``max_wait_seconds``."""
    if max_wait_seconds is not None:
        return {"maxWaitSeconds": max_wait_seconds}
    return {} if queue else None


class ComputerUse:
    """The sandbox's computer-use MCP server (``instabox-computer-use mcp``, on Linux, macOS and
    Windows desktop templates): its tools read apps' accessibility trees, take screenshots, and
    click and type into windows. Each call starts the server anew in the sandbox, so what one
    call read does not carry to the next; the ``run_steps`` tool runs several actions in one
    call."""

    def __init__(self, client: Client) -> None:
        self._c = client

    def tools(self, machine: str, *, timeout: int = 60) -> List[Dict[str, Any]]:
        """The server's tools: ``name``, ``description`` and ``inputSchema`` each."""
        r = self._request(machine, "tools/list", None, timeout)
        return list(r.get("tools") or [])

    def call(
        self,
        machine: str,
        tool: str,
        arguments: Optional[Mapping[str, Any]] = None,
        *,
        timeout: int = 60,
    ) -> ComputerUseResult:
        """Calls one tool, for example ``call(box.id, "get_desktop_state")`` for a screenshot.
        A tool that fails returns ``is_error=True``; it does not raise."""
        if not isinstance(tool, str) or not tool:
            raise ValueError("call needs a tool name")
        if arguments is not None and not isinstance(arguments, Mapping):
            raise TypeError("a tool's arguments must be a mapping")
        r = self._request(
            machine, "tools/call", {"name": tool, "arguments": dict(arguments or {})}, timeout
        )
        content = r.get("content") or []
        return ComputerUseResult(
            text="\n".join(c.get("text", "") for c in content if c.get("type") == "text"),
            images=[
                ComputerUseImage(c.get("mimeType", ""), base64.b64decode(c.get("data", "")))
                for c in content
                if c.get("type") == "image"
            ],
            is_error=r.get("isError") is True,
            structured_content=r.get("structuredContent"),
        )

    def _request(self, machine: str, method: str, params: Any, timeout: int) -> Dict[str, Any]:
        msgs: List[Dict[str, Any]] = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "instabox-python", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": method},
        ]
        if params is not None:
            msgs[2]["params"] = params
        stdin = "".join(json.dumps(m) + "\n" for m in msgs)
        stdout, stderr, timed_out = self._exec_streamed(machine, stdin, timeout)
        if timed_out:
            raise APIError(
                f"the computer-use call ran past its timeout ({timeout} s)", code="command_timeout"
            )
        for line in stdout.splitlines():
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if not isinstance(msg, dict) or msg.get("id") != 2 or "method" in msg:
                continue
            err = msg.get("error")
            if isinstance(err, dict):
                raise APIError(
                    f"computer-use server: {err.get('message')} (code {err.get('code')})",
                    code="computer_use_error",
                )
            result = msg.get("result")
            return result if isinstance(result, dict) else {}
        tail = stderr.strip()[-500:]
        raise APIError(
            "the sandbox's computer-use server ended without answering; is its template one "
            "with computer use?" + (" " + tail if tail else ""),
            code="computer_use_unavailable",
        )

    def _exec_streamed(self, machine: str, stdin: str, timeout: int) -> Tuple[str, str, bool]:
        """The exec's stdout, stderr and whether it timed out, streamed: streamed output is not
        capped at 1 MiB, which one screenshot can pass."""
        path = f"/v1/machines/{_q(machine)}/exec"
        body = {"cmd": "instabox-computer-use mcp", "stdin": stdin, "timeoutSeconds": timeout}
        headers = self._c._headers(
            False, None, False, {"Accept": "text/event-stream, application/json"}
        )
        req = self._c._http.build_request(
            "POST", self._c.base_url + path, json=body, headers=headers, timeout=timeout + 30
        )
        try:
            resp = self._c._http.send(req, stream=True)
        except httpx.HTTPError as e:
            raise APIConnectionError(f"POST {path}: {e}") from e
        try:
            if not resp.is_success or not resp.headers.get("content-type", "").startswith(
                "text/event-stream"
            ):
                resp.read()
                _raise_for(resp)
                r = ExecResult.from_dict(resp.json())
                return r.stdout, r.stderr, r.timed_out
            out: Dict[str, List[str]] = {"stdout": [], "stderr": []}
            event, data = "", ""
            for line in resp.iter_lines():
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data += line[5:].strip()
                elif line == "":
                    if event in out:
                        out[event].append(json.loads(data).get("data", ""))
                    elif event == "exit":
                        timed_out = bool(json.loads(data).get("timedOut"))
                        return "".join(out["stdout"]), "".join(out["stderr"]), timed_out
                    elif event == "error":
                        err = json.loads(data)
                        code = (
                            (err.get("error") or {}).get("code") if isinstance(err, dict) else None
                        )
                        raise error_from_response(
                            503 if code == "host_unavailable" else 500, err, data
                        )
                    event, data = "", ""
        except httpx.HTTPError as e:
            raise APIConnectionError(f"POST {path}: {e}") from e
        finally:
            resp.close()
        raise APIConnectionError(f"POST {path}: the stream ended before the command finished")


class GPUQueue:
    """The GPU queue: GPU creates and starts that wait for a GPU (``queue=True``)."""

    def __init__(self, client: Client) -> None:
        self._c = client

    def list(
        self,
        *,
        state: Optional[str] = None,
        org_id: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> GPUQueuePage:
        """An org's GPU queue entries, newest first (``GET /v1/gpu-queue``). ``state`` keeps
        one state (``queued``, ``dispatched``, ``placed``, ``expired``, ``cancelled``,
        ``failed``); ``org_id`` defaults to the API key's org; ``limit`` is 1-200 (default
        50); ``cursor`` is a previous page's ``next_cursor``."""
        params: Dict[str, str] = {}
        for k, v in (("state", state), ("orgId", org_id), ("cursor", cursor)):
            if v:
                params[k] = v
        if limit:
            params["limit"] = str(limit)
        data = self._c._request("GET", "/v1/gpu-queue", params=params or None)
        return GPUQueuePage(
            entries=[GPUQueueEntry.from_dict(e) for e in data.get("entries") or []],
            next_cursor=data.get("nextCursor"),
        )

    def cancel(self, entry_id: str, *, idempotency_key: Optional[str] = None) -> GPUQueueEntry:
        """Stop waiting (``DELETE /v1/gpu-queue/{id}``). A ``create`` entry's sandbox is
        deleted (it never had data); a ``start`` entry's stays stopped with its disks. Never
        delete the sandbox to cancel: that destroys its disks. The answer is the entry,
        ``cancelled``, or still ``dispatched`` with ``cancelling`` when the sandbox was
        already starting (it is stopped, or deleted, when the start ends). An entry that
        already ended is ``409 operation_conflict``; an unknown one ``404``."""
        data = self._c._request(
            "DELETE",
            f"/v1/gpu-queue/{_q(entry_id)}",
            idempotency_key=_idempotency_key(idempotency_key),
        )
        return GPUQueueEntry.from_dict(data)


class Templates:
    def __init__(self, client: Client) -> None:
        self._c = client

    def list(self) -> List[Template]:
        data = self._c._request("GET", "/v1/templates")
        return [Template.from_dict(t) for t in data.get("templates") or []]


class Snapshots:
    def __init__(self, client: Client) -> None:
        self._c = client

    def list(self) -> List[Snapshot]:
        data = self._c._request("GET", "/v1/snapshots")
        return [Snapshot.from_dict(s) for s in data.get("snapshots") or []]

    def get(self, snapshot_id: str) -> Snapshot:
        return Snapshot.from_dict(self._c._request("GET", f"/v1/snapshots/{_q(snapshot_id)}"))

    def create(
        self,
        machine: str,
        name: str,
        *,
        description: Optional[str] = None,
        root_only: bool = False,
        idempotency_key: Optional[str] = None,
    ) -> Snapshot:
        """Save a sandbox as a snapshot. A running sandbox's snapshot starts ``pending``."""
        body: Dict[str, Any] = {"name": name}
        if description:
            body["description"] = description
        if root_only:
            body["rootOnly"] = True
        mid = self._c.machines._id(machine)
        data = self._c._request(
            "POST",
            f"/v1/machines/{_q(mid)}/snapshots",
            json=body,
            idempotency_key=_idempotency_key(idempotency_key),
        )
        return Snapshot.from_dict(data)

    def delete(
        self,
        snapshot_id: str,
        *,
        confirm: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> None:
        """Delete a snapshot. ``confirm`` (its ID or exact name, sent as ``X-Confirm-Delete``)
        guards against deleting the wrong one."""
        self._c._request(
            "DELETE",
            f"/v1/snapshots/{_q(snapshot_id)}",
            idempotency_key=_idempotency_key(idempotency_key),
            headers={"X-Confirm-Delete": confirm} if confirm is not None else None,
        )


class FileStream(Iterator[bytes]):
    """A file's bytes as they arrive (``files.read_stream``): iterate it for ``bytes`` chunks.
    ``size`` is the file's size when the server said it. Use it in a ``with`` block, or call
    ``close()``, to let the connection go when you stop before the end."""

    def __init__(
        self, chunks: Iterator[bytes], size: Optional[int], close: Callable[[], None]
    ) -> None:
        self.size = size
        self._chunks = chunks
        self._close = close
        self._closed = False

    def __iter__(self) -> FileStream:
        return self

    def __next__(self) -> bytes:
        if self._closed:
            raise StopIteration
        try:
            return next(self._chunks)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._close()

    def __enter__(self) -> FileStream:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _source_error(err: BaseException) -> InstaboxError:
    """An error from the caller's data as ``source_error`` (an InstaboxError passes as is)."""
    if isinstance(err, InstaboxError):
        return err
    e = transfer_error(f"reading the data to write failed: {err}", "source_error")
    e.__cause__ = err
    return e


def _too_large_for_exec() -> APIError:
    return transfer_error(
        f"data is larger than the {_MAX_EXEC_WRITE_BYTES}-byte limit of files.write on a "
        "server without the file routes",
        "file_too_large",
    )


def _no_routes() -> APIError:
    return transfer_error(
        "this server has no file routes (PUT /v1/machines/{id}/files) to stream to",
        "unsupported",
        status=404,
    )


def _file_too_large(path: str, limit: int) -> APIError:
    return transfer_error(
        f"{path} is larger than the {limit}-byte limit (max_bytes) of files.read",
        "file_too_large",
    )


def _invalid(what: str) -> APIError:
    return transfer_error(what, "invalid_response")


class Files:
    """Files of a running sandbox.

    ``write``, ``read``, ``read_bytes`` and ``read_stream`` move the bytes over the API's file
    routes (``PUT /v1/machines/{id}/files``, ``GET /v1/machines/{id}/files/content``), as
    ``instabox cp`` does, streaming any size up to 5 GiB; ``upload`` and ``download`` move a
    directory as one gzipped tar over the same routes, as ``instabox push`` and ``instabox
    pull`` do. On a server without the file routes they fall back to base64 chunks over exec.
    Writes run as the sandbox's user; reads as root when its sudo allows. A relative path is
    relative to the sandbox's HOME.
    """

    def __init__(self, client: Client) -> None:
        self._c = client
        # None: not known yet; False: the server has no file routes; True: it has them.
        self._routes: Optional[bool] = None
        self._homes: Dict[str, str] = {}

    @staticmethod
    def _route(machine: str) -> str:
        return f"/v1/machines/{_q(machine)}/files"

    def _absolute(self, machine: str, path: str) -> str:
        """The file routes take absolute paths; a relative one is relative to exec's working
        directory (HOME), looked up once per sandbox."""
        if path.startswith("/"):
            return path
        home = self._homes.get(machine)
        if home is None:
            r = self._c.machines.exec(machine, "printf '%s' \"$PWD\"")
            if not r.ok or r.truncated or not r.stdout.startswith("/"):
                raise _invalid("invalid working directory returned by exec")
            home = self._homes[machine] = r.stdout
        return home.rstrip("/") + "/" + path

    # --- reading -------------------------------------------------------------------------------

    def read(
        self, machine: str, path: str, *, max_bytes: Optional[int] = None, timeout: float = 300
    ) -> str:
        """A file's content as UTF-8 text (``UnicodeDecodeError`` if it is not)."""
        return self.read_bytes(machine, path, max_bytes=max_bytes, timeout=timeout).decode()

    def read_bytes(
        self, machine: str, path: str, *, max_bytes: Optional[int] = None, timeout: float = 300
    ) -> bytes:
        """A file's bytes, read into memory. With ``max_bytes``, a larger file raises
        ``APIError`` code ``file_too_large`` without being read; ``read_stream`` reads any size
        in bounded memory."""
        if max_bytes is not None and max_bytes < 0:
            raise ValueError("max_bytes must be at least 0")
        resp = self._open_content(machine, self._absolute(machine, path), timeout)
        if resp is None:
            size = self._exec_size(machine, path, max_bytes)
            return b"".join(self._exec_chunks(machine, path, size))
        s = self._counted(resp, path)
        with s:
            if max_bytes is not None and s.size is not None and s.size > max_bytes:
                raise _file_too_large(path, max_bytes)
            parts: List[bytes] = []
            n = 0
            for c in s:
                n += len(c)
                if max_bytes is not None and n > max_bytes:
                    raise _file_too_large(path, max_bytes)
                parts.append(c)
        return b"".join(parts)

    def read_stream(self, machine: str, path: str, *, timeout: float = 300) -> FileStream:
        """Open a file for reading as it arrives, with no size cap: iterate the returned
        ``FileStream`` for ``bytes`` chunks. A missing file (``NotFoundError``) or a directory
        (``ConflictError``, ``not_a_file``) raises here, before any byte; a stream that ends
        short of the file's size raises ``APIError`` code ``file_changed``. ``timeout`` is how
        long it may wait for the next bytes."""
        resp = self._open_content(machine, self._absolute(machine, path), timeout)
        if resp is None:
            size = self._exec_size(machine, path, None)
            return FileStream(self._exec_chunks(machine, path, size), size, lambda: None)
        return self._counted(resp, path)

    def _open_content(
        self, machine: str, abs_path: str, timeout: float
    ) -> Optional[httpx.Response]:
        """``GET .../files/content`` of ``abs_path``, its body left to stream; None when the
        server has no such route."""
        if self._routes is False:
            return None
        try:
            resp = self._c._open(
                "GET",
                self._route(machine) + "/content",
                params={"path": abs_path},
                timeout=timeout,
            )
        except APIError as e:
            if _route_missing(e):
                self._routes = False
                return None
            raise
        self._routes = True
        return resp

    def _counted(self, resp: httpx.Response, path: str) -> FileStream:
        """A response body as a FileStream that raises ``file_changed`` when it ends short of
        the Content-Length the server sent (a cut connection, or a file that shrank)."""
        declared: Optional[int] = None
        if not resp.headers.get("Content-Encoding"):
            try:
                declared = int(resp.headers.get("Content-Length", ""))
            except ValueError:
                declared = None

        def chunks() -> Iterator[bytes]:
            n = 0
            try:
                for c in resp.iter_bytes(CHUNK_BYTES):
                    n += len(c)
                    yield c
            except httpx.HTTPError as e:
                err = transfer_error(f"reading {path} stopped after {n} bytes: {e}", "file_changed")
                err.retryable = True
                raise err from e
            finally:
                resp.close()
            if declared is not None and n != declared:
                raise transfer_error(f"got {n} of {declared} bytes of {path}", "file_changed")

        return FileStream(chunks(), declared, resp.close)

    def _exec_size(self, machine: str, path: str, limit: Optional[int]) -> int:
        """A file's size over exec (a server without the file routes); checks ``limit``."""
        p = _arg(path)
        r = self._c.machines.exec(
            machine,
            f'[ -f {p} ] || {{ echo "no such file: "{p} >&2; exit 3; }}; '
            f"s=$(wc -c < {p}) || exit 1; printf '%s' $((s))",
        )
        if r.exit_code == 3:
            raise NotFoundError(f"{path} does not exist", code="not_found", status=404)
        if not r.ok or r.truncated:
            raise transfer_error(f"in the sandbox: {r.stderr.strip()}", "transfer_failed")
        try:
            size = int(r.stdout.strip())
        except ValueError:
            raise _invalid("invalid file size returned by exec") from None
        if limit is not None and size > limit:
            raise _file_too_large(path, limit)
        return size

    def _exec_chunks(self, machine: str, path: str, size: int) -> Iterator[bytes]:
        """A file's bytes over exec, in base64 chunks of 512 KiB, as they are read."""
        p = _arg(path)
        for off in range(0, size, _READ_CHUNK_BYTES):
            r = self._c.machines.exec(
                machine,
                f"dd if={p} bs={_READ_CHUNK_BYTES} skip={off // _READ_CHUNK_BYTES} count=1 "
                "2>/dev/null | base64 | tr -d '\\n'",
            )
            if not r.ok or r.truncated:
                raise transfer_error(f"in the sandbox: {r.stderr.strip()}", "transfer_failed")
            b = base64.b64decode(r.stdout)
            if len(b) != min(_READ_CHUNK_BYTES, size - off):
                raise transfer_error(f"{path} changed while it was read", "file_changed")
            yield b

    # --- writing -------------------------------------------------------------------------------

    def write(
        self,
        machine: str,
        path: str,
        data: WriteData,
        *,
        mode: Optional[str] = None,
        parents: bool = True,
        timeout: float = 300,
    ) -> FileWritten:
        """Write a file, replacing it atomically; ``parents`` creates missing directories.
        ``mode`` is octal, e.g. ``"0755"``.

        ``data`` is ``str`` (sent as UTF-8), bytes, a binary file object (``open(p, "rb")``)
        or any iterable of ``bytes`` (or ``str``) chunks, such as a generator. A file object or
        an iterable is sent as it is read, chunked, never held whole: up to the server's 5 GiB.
        The size and SHA-256 the server reports are checked against what was sent
        (``transfer_mismatch``). An exception from your data raises ``APIError`` code
        ``source_error`` (yours as ``__cause__``), and the file keeps its old content.
        ``timeout`` is how long the transfer may make no progress. On a server without the file
        routes the bytes go in base64 chunks over exec, at most 10 MiB (``file_too_large``)."""
        abs_path = self._absolute(machine, path)
        params: Dict[str, str] = {"path": abs_path}
        if parents:
            params["parents"] = "true"
        if mode:
            params["mode"] = mode
        body = as_bytes(data)
        if body is not None:
            w = self._put(machine, params, body, timeout)
            if w is not None:
                return w
            if len(body) > _MAX_EXEC_WRITE_BYTES:
                raise _too_large_for_exec()
            return self._write_exec(machine, path, body, mode, parents)
        src = as_iterator(data)
        try:
            if self._routes_available(machine):
                w = self._put(machine, params, src, timeout)
                if w is None:
                    raise _no_routes()
                return w
            body = self._collect(src, _MAX_EXEC_WRITE_BYTES)
        finally:
            close = getattr(src, "close", None)
            if callable(close):
                close()
        return self._write_exec(machine, path, body, mode, parents)

    def _routes_available(self, machine: str) -> bool:
        """True when the server has the file routes. A stream can be sent only once, so before
        the first one the route is probed with a relative path, which the server refuses (400)
        before touching the sandbox; a server without the route answers 404 or 405."""
        if self._routes is not None:
            return self._routes
        try:
            self._c._request("PUT", self._route(machine), params={"path": _PROBE_PATH}, content=b"")
        except APIError as e:
            if _route_missing(e):
                self._routes = False
                return False
            if e.status != 400:
                raise
        self._routes = True
        return True

    def _put(
        self,
        machine: str,
        params: Mapping[str, str],
        body: Union[bytes, Iterator[Any]],
        timeout: float,
    ) -> Optional[FileWritten]:
        """``PUT .../files`` of ``body``, checking the size and SHA-256 the server reports; None
        when the server has no such route. Bytes go in one request; an iterator is sent once,
        chunked, as it is read."""
        if self._routes is False:
            return None
        state: Dict[str, Any] = {"sent": 0, "err": None, "cause": None}
        h = hashlib.sha256()

        def stream(src: Iterator[Any]) -> Iterator[bytes]:
            while True:
                try:
                    c = next(src)
                except StopIteration:
                    return
                except BaseException as e:
                    state["err"] = _source_error(e)
                    state["cause"] = e if state["err"] is not e else e.__cause__
                    raise state["err"] from e
                try:
                    b = chunk_bytes(c)
                except TypeError as e:
                    state["err"] = e
                    raise
                state["sent"] += len(b)
                if state["sent"] > MAX_UPLOAD_BYTES:
                    state["err"] = transfer_error(
                        f"data is larger than the {MAX_UPLOAD_BYTES}-byte limit of files.write",
                        "too_large",
                        status=413,
                    )
                    raise state["err"]
                h.update(b)
                if b:
                    yield b

        if isinstance(body, bytes):
            content: Union[bytes, Iterator[bytes]] = body
            state["sent"] = len(body)
            h.update(body)
        else:
            content = stream(body)
        try:
            data = self._c._request(
                "PUT", self._route(machine), params=dict(params), content=content, timeout=timeout
            )
        except BaseException as e:
            err = state["err"]
            if err is not None:
                # httpcore re-raises it "from None", which drops the cause: put it back.
                raise err from state["cause"]
            if _route_missing(e):
                self._routes = False
                return None
            raise
        self._routes = True
        w = FileWritten.from_dict(data or {})
        want = h.hexdigest()
        if w.size != state["sent"] or w.sha256 != want:
            raise transfer_error(
                f"the sandbox received {w.size} bytes with sha256 {w.sha256 or '?'}; "
                f"sent {state['sent']} with {want}",
                "transfer_mismatch",
            )
        return w

    @staticmethod
    def _collect(src: Iterator[Any], limit: int) -> bytes:
        """Reads a stream into memory, at most ``limit`` bytes (the exec fallback)."""
        parts: List[bytes] = []
        n = 0
        while True:
            try:
                c = next(src)
            except StopIteration:
                break
            except BaseException as e:
                raise _source_error(e) from e
            b = chunk_bytes(c)
            n += len(b)
            if n > limit:
                raise _too_large_for_exec()
            parts.append(b)
        return b"".join(parts)

    def _write_exec(
        self, machine: str, path: str, data: bytes, mode: Optional[str], parents: bool
    ) -> FileWritten:
        """Writes in base64 chunks over exec to a temporary file beside the target, then moves
        it into place (a server without the file routes)."""
        p = _arg(path)
        tmp = _arg(f"{path}.instabox-{secrets.token_hex(4)}.tmp")
        b64 = base64.b64encode(data).decode()
        chunks = [b64[i : i + _WRITE_CHUNK_B64] for i in range(0, len(b64), _WRITE_CHUNK_B64)]
        # mv onto a directory would move the file into it: checked first, and again before mv.
        not_dir = f'if [ -d {p} ]; then echo "is a directory: "{p} >&2; exit 21; fi; '
        mkdir = f'mkdir -p -- "$(dirname -- {p})" && ' if parents else ""
        chmod = f" && chmod {shlex.quote(mode)} -- {p}" if mode else ""

        def check(r: ExecResult) -> None:
            if r.exit_code == 21:
                raise ConflictError(f"{path} is a directory", code="not_a_file", status=409)
            if not r.ok:
                raise transfer_error(
                    f"in the sandbox: {r.stderr.strip() or f'exit status {r.exit_code}'}",
                    "transfer_failed",
                )

        try:
            for i, c in enumerate(chunks or [""]):
                head = not_dir + mkdir if i == 0 else ""
                redirect = ">" if i == 0 else ">>"
                check(
                    self._c.machines.exec(
                        machine, f"{head}printf '%s' '{c}' | base64 -d {redirect} {tmp}"
                    )
                )
            check(self._c.machines.exec(machine, f"{not_dir}mv -f -- {tmp} {p}{chmod}"))
        except BaseException:
            try:
                self._c.machines.exec(machine, f"rm -f -- {tmp}")
            except InstaboxError:
                pass
            raise
        return FileWritten(
            path=path,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            mode=mode or "",
            created=False,
        )

    # --- directories ---------------------------------------------------------------------------

    def upload(
        self,
        machine: str,
        local_dir: Union[str, os.PathLike[str]],
        remote_dir: str,
        *,
        git: bool = True,
        all: bool = False,
    ) -> UploadResult:
        """Upload a local directory's contents into ``remote_dir`` in one call, as one gzipped
        tar, the way ``instabox push`` does: packed as it streams over ``PUT .../files`` to a
        temporary file, then unpacked in the sandbox with ``tar``. ``remote_dir`` (``~`` and
        relative paths from HOME) and its parents are created; files there that the upload
        names are replaced, others kept. In a git work tree only what git tracks is sent
        (``all=True`` adds untracked files git does not ignore; ``git=False`` sends
        everything). Symlinks go as symlinks; sockets, FIFOs and devices are skipped."""
        local = os.fspath(local_dir)
        try:
            os.stat(local)
        except OSError as e:
            raise local_error(e, local) from e
        if not os.path.isdir(local):
            raise transfer_error(
                f"{local} is not a directory; write a single file with files.write",
                "not_a_directory",
            )
        try:
            names = list_local(local, git=git, all=all)
        except OSError as e:
            raise local_error(e, local) from e
        packed = PackStream(local, names)
        sent = 0

        def counted() -> Iterator[bytes]:
            nonlocal sent
            try:
                for c in packed:
                    sent += len(c)
                    yield c
            except InstaboxError:
                raise
            except OSError as e:
                raise local_error(e, local) from e

        tmp = guest.TRANSFER_TMP_PREFIX + guest.random_hex()
        try:
            self._put_temp(machine, tmp, counted())
            out = self._transfer_exec(
                machine,
                guest.PUSH_FINISH_SCRIPT,
                {"IB_TMP": tmp, "IB_DEST": remote_dir},
                guest.PUSH_MARK,
            )
            f = out.split("\0")
            if f[0] != "ok" or len(f) < 2 or not f[1]:
                raise _invalid("unexpected output from the sandbox")
            return UploadResult(path=f[1], files=packed.files, bytes=sent)
        except BaseException:
            self._remove_quietly(machine, tmp)
            raise
        finally:
            packed.close()

    def download(
        self, machine: str, remote_dir: str, local_dir: Union[str, os.PathLike[str]]
    ) -> DownloadResult:
        """Download a sandbox directory's contents into ``local_dir`` in one call, as one
        gzipped tar, the way ``instabox pull`` packs it: ``tar`` in the sandbox (as root when
        sudo allows, as the file routes read), streamed back over ``GET .../files/content``
        and unpacked as it arrives. ``local_dir`` and its parents are created; existing files
        are replaced, others kept. Everything under ``remote_dir`` comes, dot files and empty
        directories included; symlinks arrive as symlinks. An entry that would land outside
        ``local_dir`` (an absolute path, ``..``, or a path through a symlink) is refused with
        ``invalid_response``."""
        local = os.fspath(local_dir)
        tmp = guest.TRANSFER_TMP_PREFIX + guest.random_hex()
        envs = {"IB_PATH": remote_dir}
        f = self._transfer_exec(machine, guest.pull_start_cmd(tmp), envs, guest.PULL_MARK).split(
            "\0"
        )
        if f[0] == "missing":
            raise NotFoundError(f"directory not found: {remote_dir}", code="not_found", status=404)
        if f[0] == "not_a_dir":
            raise transfer_error(
                f"{f[1] if len(f) > 1 else remote_dir} is not a directory; read a single file "
                "with files.read_bytes or files.read_stream",
                "not_a_directory",
            )
        try:
            size = int(f[2]) if f[0] == "dir" and len(f) > 2 and f[1] else -1
        except ValueError:
            size = -1
        if size < 0:
            raise _invalid("unexpected output from the sandbox")
        received = 0
        try:

            def counted() -> Iterator[bytes]:
                nonlocal received
                for c in self._fetch_temp(machine, tmp, size, envs):
                    received += len(c)
                    yield c

            try:
                files = unpack_local(counted(), local)
            except InstaboxError:
                raise
            except OSError as e:
                raise local_error(e, local) from e
            if received != size:
                raise transfer_error(
                    f"got {received} of {size} bytes of the archive", "file_changed"
                )
            return DownloadResult(path=local, remote_path=f[1], files=files, bytes=received)
        finally:
            try:
                self._c.machines.exec(machine, guest.pull_remove_cmd(tmp), env=envs)
            except InstaboxError:
                pass

    def _fetch_temp(
        self, machine: str, tmp: str, size: int, envs: Mapping[str, str]
    ) -> Iterator[bytes]:
        """The temporary archive's bytes: over the file route, or base64 chunks over exec."""
        resp = self._open_content(machine, tmp, 300)
        if resp is not None:
            with self._counted(resp, tmp) as s:
                yield from s
            return
        for off in range(0, size, guest.EXEC_CHUNK_BYTES):
            want = min(guest.EXEC_CHUNK_BYTES, size - off)
            out = self._transfer_exec(
                machine, guest.pull_chunk_cmd(tmp, off, want), envs, guest.PULL_MARK
            )
            b = base64.b64decode(out)
            if len(b) != want:
                raise transfer_error("the archive changed while it was read", "file_changed")
            yield b

    def _put_temp(self, machine: str, abs_path: str, src: Union[bytes, Iterator[bytes]]) -> None:
        """Puts ``src`` at the absolute temporary path (mode 0600): over the file route, or in
        base64 chunks over exec (``instabox push``'s fallback) on a server without it."""
        replayable = isinstance(src, bytes)
        if replayable or self._routes_available(machine):
            if self._put(machine, {"path": abs_path, "mode": "0600"}, src, 300) is not None:
                return
            if not replayable:
                raise _no_routes()
        chunks: Iterable[bytes] = [src] if isinstance(src, bytes) else src
        first = True
        for c in rechunk(chunks, guest.EXEC_CHUNK_BYTES):
            self._transfer_exec(
                machine,
                guest.PUSH_CHUNK_SCRIPT,
                {"IB_TMP": abs_path, "IB_FIRST": "1" if first else "0"},
                "",
                stdin=base64.b64encode(c).decode(),
            )
            first = False
        if first:
            self._transfer_exec(
                machine, guest.PUSH_CHUNK_SCRIPT, {"IB_TMP": abs_path, "IB_FIRST": "1"}, "", ""
            )

    def _transfer_exec(
        self,
        machine: str,
        cmd: str,
        envs: Mapping[str, str],
        mark: str,
        stdin: Optional[str] = None,
    ) -> str:
        """Runs a transfer script and returns its stdout after ``mark``. A non-zero exit raises
        ``transfer_failed`` (``PermissionDeniedError``, 403, when the sandbox refused access)."""
        r = self._c.machines.exec(
            machine, cmd, env=envs, stdin=stdin, timeout=_TRANSFER_EXEC_SECONDS
        )
        if r.timed_out:
            raise transfer_error(
                f"the transfer timed out after {_TRANSFER_EXEC_SECONDS} s in the sandbox",
                "request_timeout",
            )
        if r.exit_code != 0:
            msg = r.stderr.strip() or f"exit status {r.exit_code}"
            if "Permission denied" in msg or "Operation not permitted" in msg:
                raise PermissionDeniedError(
                    f"in the sandbox: {msg}", code="permission_denied", status=403
                )
            raise transfer_error(f"in the sandbox: {msg}", "transfer_failed")
        if not mark:
            return ""
        i = r.stdout.find(mark)
        if i < 0 or r.truncated:
            raise _invalid("unexpected output from the sandbox")
        return r.stdout[i + len(mark) :]

    def _stage_stdin(self, machine: str, data: bytes) -> str:
        """Stages bytes as a temporary file (mode 0600) for a command's stdin, as ``instabox
        exec --stdin`` does, and returns its path; the command removes it as it starts."""
        p = guest.STDIN_TMP_PREFIX + guest.random_hex()
        self._put_temp(machine, p, data)
        return p

    def _remove_quietly(self, machine: str, path: str) -> None:
        try:
            self._c.machines.exec(machine, ["rm", "-f", "--", path])
        except InstaboxError:
            pass

    # --- the rest ------------------------------------------------------------------------------

    def list(self, machine: str, path: str) -> List[FileEntry]:
        """The entries of a directory (not recursive), directories first."""
        abs_path = self._absolute(machine, path)
        data = self._c._request(
            "GET", f"/v1/machines/{_q(machine)}/files", params={"path": abs_path}
        )
        if data.get("type") != "dir":
            raise InstaboxError(f"not a directory: {path}")
        return [FileEntry.from_dict(e) for e in data.get("entries") or []]

    def exists(self, machine: str, path: str) -> bool:
        abs_path = self._absolute(machine, path)
        try:
            self._c._request("GET", f"/v1/machines/{_q(machine)}/files", params={"path": abs_path})
        except NotFoundError:
            return False
        return True

    def remove(self, machine: str, path: str) -> None:
        """Remove a file or a directory (recursively). A missing path is fine."""
        r = self._c.machines.exec(machine, ["rm", "-rf", "--", path])
        if not r.ok:
            raise InstaboxError(f"rm {path}: exit {r.exit_code}: {r.stderr.strip()}")
