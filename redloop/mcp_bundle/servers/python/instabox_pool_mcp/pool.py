"""Account pool and InstaBox operations.

Every network call goes through the InstaBox Python SDK.  Calls are executed in
worker threads so the MCP server can fan out across accounts/machines without
blocking its stdio loop.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import instabox

from .config import AccountConfig, PoolSettings, mask_key
from .errors import ToolError, api_error_details, exception_result
from .serializers import (
    exec_summary,
    file_entry_summary,
    machine_summary,
    operation_summary,
    snapshot_summary,
    state_counts,
    template_summary,
    written_file_summary,
)

FREE_TEMPLATES = {"agent-browser", "android", "omarchy", "ci"}
_NAME_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,40}$")
_MAX_EXEC_TIMEOUT = 600.0


@dataclass
class AccountRuntime:
    config: AccountConfig
    client: Any
    _semaphore: Optional[asyncio.Semaphore] = None
    _provision_lock: Optional[asyncio.Lock] = None

    def semaphore(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self.config.max_concurrency)
        return self._semaphore

    def provision_lock(self) -> asyncio.Lock:
        if self._provision_lock is None:
            self._provision_lock = asyncio.Lock()
        return self._provision_lock


@dataclass(frozen=True)
class ResolvedMachine:
    account: str
    machine: instabox.Machine

    @property
    def ref(self) -> str:
        return f"{self.account}:{self.machine.name}"

    @property
    def key(self) -> Tuple[str, str]:
        return (self.account, self.machine.id)


@dataclass
class CreateSpec:
    name: str
    account: AccountRuntime


class Pool:
    def __init__(
        self,
        settings: PoolSettings,
        *,
        client_factory: Optional[Callable[[AccountConfig], Any]] = None,
    ) -> None:
        self.settings = settings
        self._client_factory = client_factory or self._default_client
        self._accounts: Dict[str, AccountRuntime] = {}
        self._machine_locks: Dict[Tuple[str, str], asyncio.Lock] = {}
        for account in settings.accounts:
            self._accounts[account.alias] = AccountRuntime(
                config=account,
                client=self._client_factory(account),
            )

    @staticmethod
    def _default_client(account: AccountConfig) -> instabox.Client:
        return instabox.Client(
            api_key=account.api_key,
            base_url=account.base_url,
            timeout=30.0,
        )

    # ------------------------------------------------------------------
    # Basics
    # ------------------------------------------------------------------
    @property
    def aliases(self) -> List[str]:
        return list(self._accounts)

    def account(self, alias: str) -> AccountRuntime:
        runtime = self._accounts.get(alias)
        if runtime is None:
            configured = ", ".join(self.aliases) or "(none configured)"
            raise ToolError(
                f"Unknown account alias {alias!r}. Configured accounts: {configured}.",
                code="unknown_account",
            )
        return runtime

    def _machine_lock(self, account: str, machine_id: str) -> asyncio.Lock:
        key = (account, machine_id)
        lock = self._machine_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._machine_locks[key] = lock
        return lock

    async def _call(self, alias: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        runtime = self.account(alias)
        async with runtime.semaphore():
            return await asyncio.to_thread(fn, *args, **kwargs)

    async def _machines(self, alias: str) -> List[instabox.Machine]:
        result = await self._call(alias, self.account(alias).client.machines.list)
        return list(result or [])

    def close(self) -> None:
        for runtime in self._accounts.values():
            with contextlib.suppress(Exception):
                runtime.client.close()

    # ------------------------------------------------------------------
    # Account / machine inventory
    # ------------------------------------------------------------------
    async def account_status(self, alias: str) -> Dict[str, Any]:
        runtime = self.account(alias)
        row: Dict[str, Any] = {
            "alias": alias,
            "label": runtime.config.label,
            "key": mask_key(runtime.config.api_key),
            "base_url": runtime.config.base_url,
            "capacity": runtime.config.capacity,
            "max_concurrency": runtime.config.max_concurrency,
        }
        try:
            machines = await self._machines(alias)
        except Exception as exc:  # noqa: BLE001 - surfaced as structured data
            row.update(
                {
                    "machine_count": None,
                    "states": {},
                    "available_slots": None,
                    "machines": [],
                    "error": api_error_details(exc),
                }
            )
            return row
        count = len(machines)
        capacity = runtime.config.capacity
        row.update(
            {
                "machine_count": count,
                "states": state_counts(machines),
                "available_slots": None if capacity is None else max(0, capacity - count),
                "machines": [machine_summary(m, account=alias) for m in machines],
                "error": None,
            }
        )
        return row

    async def status(self) -> Dict[str, Any]:
        aliases = self.aliases
        rows = await asyncio.gather(
            *[self.account_status(alias) for alias in aliases],
            return_exceptions=True,
        )
        accounts: List[Dict[str, Any]] = []
        for alias, row in zip(aliases, rows):
            if isinstance(row, BaseException):
                accounts.append(
                    {
                        "alias": alias,
                        "machine_count": None,
                        "available_slots": None,
                        "error": api_error_details(row),
                    }
                )
            else:
                accounts.append(row)
        total_machines = sum(
            row.get("machine_count") or 0 for row in accounts if not row.get("error")
        )
        healthy = sum(1 for row in accounts if not row.get("error"))
        return {
            "ok": bool(accounts) and healthy == len(accounts),
            "account_count": len(accounts),
            "healthy_accounts": healthy,
            "total_machines": total_machines,
            "accounts": accounts,
        }

    async def list_all(self) -> Tuple[List[ResolvedMachine], List[Dict[str, Any]]]:
        aliases = self.aliases
        results = await asyncio.gather(
            *[self._machines(alias) for alias in aliases],
            return_exceptions=True,
        )
        machines: List[ResolvedMachine] = []
        errors: List[Dict[str, Any]] = []
        for alias, result in zip(aliases, results):
            if isinstance(result, BaseException):
                errors.append({"account": alias, "error": api_error_details(result)})
                continue
            machines.extend(ResolvedMachine(alias, machine) for machine in result)
        return machines, errors

    # ------------------------------------------------------------------
    # Reference resolution
    # ------------------------------------------------------------------
    @staticmethod
    def _split_ref(ref: str) -> Tuple[Optional[str], str]:
        if ":" in ref:
            prefix, rest = ref.split(":", 1)
            return prefix.strip(), rest.strip()
        return None, ref.strip()

    async def _get_in(self, alias: str, ref: str) -> ResolvedMachine:
        runtime = self.account(alias)
        try:
            machine = await self._call(alias, runtime.client.machines.get, ref)
        except instabox.NotFoundError as exc:
            raise ToolError(
                f"Machine {ref!r} was not found in account {alias!r}.",
                code="machine_not_found",
                details={"account": alias, "machine": ref},
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise ToolError(
                f"Could not resolve machine {ref!r} in account {alias!r}: {exc}",
                code="machine_lookup_failed",
                details={"account": alias, "machine": ref, "cause": api_error_details(exc)},
            ) from exc
        return ResolvedMachine(alias, machine)

    async def resolve(self, ref: str, account: Optional[str] = None) -> ResolvedMachine:
        ref = (ref or "").strip()
        if not ref:
            raise ToolError("A machine reference is required.", code="missing_machine")

        prefix, rest = self._split_ref(ref)
        if prefix is not None and prefix in self._accounts:
            if account and account != prefix:
                raise ToolError(
                    f"Machine reference {ref!r} names account {prefix!r}, but "
                    f"account {account!r} was also given.",
                    code="conflicting_account",
                )
            return await self._get_in(prefix, rest)
        if prefix is not None and prefix not in self._accounts:
            # Machine names and IDs cannot contain ':', so this is an account typo.
            raise ToolError(
                f"Unknown account alias {prefix!r} in machine reference {ref!r}. "
                f"Configured accounts: {', '.join(self.aliases) or '(none)'}.",
                code="unknown_account",
            )
        if account:
            return await self._get_in(account, rest)

        if rest.startswith("m_"):
            results = await asyncio.gather(
                *[self._get_in_optional(alias, rest) for alias in self.aliases],
                return_exceptions=True,
            )
            found = [item for item in results if isinstance(item, ResolvedMachine)]
            if len(found) == 1:
                return found[0]
            if len(found) > 1:
                raise ToolError(
                    f"Machine ID {rest!r} exists in multiple accounts; "
                    "qualify it as 'account:ID'.",
                    code="ambiguous_machine",
                    details={"candidates": [f"{m.account}:{m.machine.id}" for m in found]},
                )
            raise ToolError(
                f"Machine ID {rest!r} was not found in any configured account.",
                code="machine_not_found",
                details={"machine": rest},
            )

        machines, errors = await self.list_all()
        matches = [item for item in machines if item.machine.name == rest]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise ToolError(
                f"Machine name {rest!r} exists in {len(matches)} accounts. "
                "Use 'account:name' to choose one.",
                code="ambiguous_machine",
                details={
                    "candidates": [
                        f"{item.account}:{item.machine.name} ({item.machine.id})"
                        for item in matches
                    ]
                },
            )
        details: Dict[str, Any] = {"machine": rest}
        if errors:
            details["account_errors"] = errors
        raise ToolError(
            f"No machine named {rest!r} was found in any configured account.",
            code="machine_not_found",
            details=details,
        )

    async def _get_in_optional(self, alias: str, ref: str) -> Optional[ResolvedMachine]:
        try:
            return await self._get_in(alias, ref)
        except ToolError:
            return None

    async def resolve_many(
        self,
        refs: Sequence[str],
    ) -> Tuple[List[ResolvedMachine], List[Dict[str, Any]]]:
        """Resolve several refs against one inventory snapshot."""
        machines, errors = await self.list_all()
        problems: List[Dict[str, Any]] = list(errors)
        by_id: Dict[str, List[ResolvedMachine]] = {}
        by_name: Dict[str, List[ResolvedMachine]] = {}
        for item in machines:
            by_id.setdefault(item.machine.id, []).append(item)
            by_name.setdefault(item.machine.name, []).append(item)

        resolved: List[ResolvedMachine] = []
        seen: set = set()
        for ref in refs:
            ref = (ref or "").strip()
            if not ref:
                continue
            prefix, rest = self._split_ref(ref)
            if prefix is not None and prefix not in self._accounts:
                problems.append(
                    {
                        "machine": ref,
                        "error": {
                            "code": "unknown_account",
                            "message": f"Unknown account alias {prefix!r}.",
                        },
                    }
                )
                continue
            candidates: List[ResolvedMachine]
            if rest.startswith("m_"):
                candidates = by_id.get(rest, [])
            else:
                candidates = by_name.get(rest, [])
            if prefix is not None:
                candidates = [item for item in candidates if item.account == prefix]
            if not candidates:
                problems.append(
                    {
                        "machine": ref,
                        "error": {
                            "code": "machine_not_found",
                            "message": f"No machine matching {ref!r}.",
                        },
                    }
                )
                continue
            if len(candidates) > 1:
                problems.append(
                    {
                        "machine": ref,
                        "error": {
                            "code": "ambiguous_machine",
                            "message": (
                                f"{ref!r} matches machines in several accounts; "
                                "use 'account:name'."
                            ),
                            "candidates": [
                                f"{item.account}:{item.machine.name} ({item.machine.id})"
                                for item in candidates
                            ],
                        },
                    }
                )
                continue
            item = candidates[0]
            if item.key not in seen:
                seen.add(item.key)
                resolved.append(item)
        return resolved, problems

    async def resolve_targets(
        self,
        *,
        targets: Optional[Sequence[str]] = None,
        accounts: Optional[Sequence[str]] = None,
        exclude: Optional[Sequence[str]] = None,
    ) -> Tuple[List[ResolvedMachine], List[Dict[str, Any]]]:
        errors: List[Dict[str, Any]] = []
        for alias in accounts or []:
            self.account(alias)

        if targets:
            resolved, problems = await self.resolve_many(targets)
            errors.extend(problems)
            if accounts:
                allowed = set(accounts)
                filtered = [item for item in resolved if item.account in allowed]
                for item in resolved:
                    if item.account not in allowed:
                        errors.append(
                            {
                                "machine": item.ref,
                                "error": {
                                    "code": "account_filtered",
                                    "message": (
                                        f"Machine is in account {item.account!r}, "
                                        "outside the requested account filter."
                                    ),
                                },
                            }
                        )
                resolved = filtered
        else:
            machines, listing_errors = await self.list_all()
            errors.extend(listing_errors)
            allowed = set(accounts) if accounts else None
            resolved = [
                item for item in machines if allowed is None or item.account in allowed
            ]

        if exclude:
            exclusions, exclusion_errors = await self.resolve_many(exclude)
            errors.extend(exclusion_errors)
            keys = {item.key for item in exclusions}
            resolved = [item for item in resolved if item.key not in keys]

        # Deduplicate while preserving order.
        deduped: List[ResolvedMachine] = []
        seen: set = set()
        for item in resolved:
            if item.key not in seen:
                seen.add(item.key)
                deduped.append(item)
        return deduped, errors

    # ------------------------------------------------------------------
    # Create
    # ------------------------------------------------------------------
    def _create_kwargs(
        self,
        *,
        template: Optional[str],
        snapshot_id: Optional[str],
        metadata: Optional[Mapping[str, str]],
        desired_state: Optional[str],
        auto_suspend_seconds: Optional[int],
        delete_after_seconds: Optional[int],
        archive_seconds: Optional[int],
        vcpus: Optional[int],
        mem_mib: Optional[int],
    ) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {}
        if template:
            kwargs["template"] = template
        if snapshot_id:
            kwargs["snapshot_id"] = snapshot_id
        if metadata is not None:
            kwargs["metadata"] = dict(metadata)
        if desired_state:
            kwargs["desired_state"] = desired_state
        if auto_suspend_seconds is not None:
            kwargs["auto_suspend_after_seconds"] = auto_suspend_seconds
        if delete_after_seconds is not None:
            kwargs["delete_after_seconds"] = delete_after_seconds
        if archive_seconds is not None:
            kwargs["archive_seconds"] = archive_seconds
        if vcpus is not None:
            kwargs["vcpus"] = vcpus
        if mem_mib is not None:
            kwargs["mem_mib"] = mem_mib
        return kwargs

    async def _capacity_rows(self) -> List[Dict[str, Any]]:
        rows = await asyncio.gather(
            *[self.account_status(alias) for alias in self.aliases],
            return_exceptions=True,
        )
        out: List[Dict[str, Any]] = []
        for alias, row in zip(self.aliases, rows):
            if isinstance(row, BaseException):
                out.append(
                    {
                        "alias": alias,
                        "eligible": False,
                        "machine_count": None,
                        "capacity": self.account(alias).config.capacity,
                        "available_slots": None,
                        "error": api_error_details(row),
                    }
                )
                continue
            out.append(
                {
                    "alias": alias,
                    "eligible": row.get("error") is None
                    and (
                        self.account(alias).config.capacity is None
                        or (row.get("available_slots") or 0) > 0
                    ),
                    "machine_count": row.get("machine_count"),
                    "capacity": self.account(alias).config.capacity,
                    "available_slots": row.get("available_slots"),
                    "error": row.get("error"),
                    "machines": row.get("machines", []),
                }
            )
        return out

    @staticmethod
    def _capacity_error(rows: Sequence[Mapping[str, Any]], wanted: int) -> ToolError:
        compact = [
            {
                "alias": row.get("alias"),
                "machines": row.get("machine_count"),
                "capacity": row.get("capacity"),
                "available_slots": row.get("available_slots"),
                "error": (row.get("error") or {}).get("code")
                if isinstance(row.get("error"), Mapping)
                else None,
            }
            for row in rows
        ]
        return ToolError(
            f"No pool capacity for {wanted} machine(s). Free-tier workspaces allow one "
            "machine each, so add another API key/account to the pool or free a slot. "
            "Nothing was created.",
            code="no_pool_capacity",
            details={"accounts": compact},
        )

    async def _create_guarded(
        self,
        runtime: AccountRuntime,
        *,
        name: Optional[str],
        kwargs: Mapping[str, Any],
        wait: bool,
        timeout: float,
    ) -> ResolvedMachine:
        alpha = runtime.config.alias
        async with runtime.provision_lock():
            machines = await self._machines(alpha)
            capacity = runtime.config.capacity
            if capacity is not None and len(machines) >= capacity:
                raise ToolError(
                    f"Account {alpha!r} already has {len(machines)} machine(s), "
                    f"its configured capacity is {capacity}. Nothing was created.",
                    code="account_capacity_exceeded",
                    details={
                        "account": alpha,
                        "machines": len(machines),
                        "capacity": capacity,
                    },
                )
            if name and any(machine.name == name for machine in machines):
                raise ToolError(
                    f"Account {alpha!r} already has a machine named {name!r}.",
                    code="name_in_use",
                    details={"account": alpha, "name": name},
                )
            machine = await self._call(
                alpha,
                runtime.client.machines.create,
                name=name,
                wait=wait,
                timeout=timeout,
                **kwargs,
            )
            return ResolvedMachine(alpha, machine)

    async def create_machine(
        self,
        *,
        account: Optional[str] = None,
        name: Optional[str] = None,
        template: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        metadata: Optional[Mapping[str, str]] = None,
        desired_state: Optional[str] = None,
        auto_suspend_seconds: Optional[int] = None,
        delete_after_seconds: Optional[int] = None,
        archive_seconds: Optional[int] = None,
        vcpus: Optional[int] = None,
        mem_mib: Optional[int] = None,
        wait: bool = True,
        timeout: Optional[float] = None,
    ) -> ResolvedMachine:
        timeout = timeout if timeout is not None else self.settings.create_timeout
        kwargs = self._create_kwargs(
            template=template,
            snapshot_id=snapshot_id,
            metadata=metadata,
            desired_state=desired_state,
            auto_suspend_seconds=auto_suspend_seconds,
            delete_after_seconds=delete_after_seconds,
            archive_seconds=archive_seconds,
            vcpus=vcpus,
            mem_mib=mem_mib,
        )
        if account:
            runtime = self.account(account)
            return await self._create_guarded(
                runtime, name=name, kwargs=kwargs, wait=wait, timeout=timeout
            )

        rows = await self._capacity_rows()
        eligible = [row for row in rows if row["eligible"]]
        if name:
            eligible = [
                row
                for row in eligible
                if not any(m.get("name") == name for m in row.get("machines", []))
            ]
        if not eligible:
            raise self._capacity_error(rows, 1)
        eligible.sort(key=lambda row: (row.get("machine_count") or 0, row["alias"]))
        runtime = self.account(eligible[0]["alias"])
        return await self._create_guarded(
            runtime, name=name, kwargs=kwargs, wait=wait, timeout=timeout
        )

    async def create_many(
        self,
        *,
        count: Optional[int] = None,
        accounts: Optional[Sequence[str]] = None,
        names: Optional[Sequence[str]] = None,
        name_prefix: Optional[str] = None,
        template: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        metadata: Optional[Mapping[str, str]] = None,
        wait: bool = True,
        timeout: Optional[float] = None,
        allow_partial: bool = False,
    ) -> Dict[str, Any]:
        if template and snapshot_id:
            raise ToolError(
                "Pass either 'template' or 'snapshot_id', not both.",
                code="bad_arguments",
            )
        timeout = timeout if timeout is not None else self.settings.create_timeout
        kwargs = self._create_kwargs(
            template=template,
            snapshot_id=snapshot_id,
            metadata=metadata,
            desired_state=None,
            auto_suspend_seconds=None,
            delete_after_seconds=None,
            archive_seconds=None,
            vcpus=None,
            mem_mib=None,
        )

        if accounts:
            selected_aliases = []
            for alias in accounts:
                self.account(alias)
                if alias not in selected_aliases:
                    selected_aliases.append(alias)
            if count is None:
                count = len(selected_aliases)
            if count != len(selected_aliases):
                raise ToolError(
                    "When 'accounts' is given, 'count' must equal the number of "
                    "unique accounts (or be omitted).",
                    code="bad_arguments",
                )
        else:
            count = 1 if count is None else count
            if count < 1 or count > 64:
                raise ToolError("'count' must be between 1 and 64.", code="bad_arguments")
            rows = await self._capacity_rows()
            eligible = [row for row in rows if row["eligible"]]
            eligible.sort(key=lambda row: (row.get("machine_count") or 0, row["alias"]))
            if len(eligible) < count:
                if not allow_partial:
                    raise self._capacity_error(rows, count)
            selected_aliases = [row["alias"] for row in eligible[:count]]

        if not selected_aliases:
            raise ToolError("No accounts are available for the create.", code="no_pool_capacity")

        if names is not None:
            if len(names) != len(selected_aliases):
                raise ToolError(
                    f"'names' has {len(names)} entries but {len(selected_aliases)} "
                    "accounts were selected.",
                    code="bad_arguments",
                )
        else:
            prefix = name_prefix or "box"
            if not _NAME_PREFIX_RE.match(prefix):
                raise ToolError(
                    "'name_prefix' must be 1-41 letters, digits or '-', starting "
                    "with a letter or digit.",
                    code="bad_arguments",
                )
            prefix = prefix.lower()
            names = [
                f"{prefix}-{index + 1}-{secrets.token_hex(2)}"
                for index in range(len(selected_aliases))
            ]

        runtimes = [self.account(alias) for alias in selected_aliases]

        # Hold every selected account's provision lock, re-check, then create.
        async with contextlib.AsyncExitStack() as stack:
            for runtime in sorted(runtimes, key=lambda item: item.config.alias):
                await stack.enter_async_context(runtime.provision_lock())
            for runtime, name in zip(runtimes, names):
                machines = await self._machines(runtime.config.alias)
                capacity = runtime.config.capacity
                if capacity is not None and len(machines) >= capacity:
                    raise ToolError(
                        f"Account {runtime.config.alias!r} filled up while preparing "
                        f"the batch (capacity {capacity}). Nothing was created.",
                        code="account_capacity_exceeded",
                    )
                if any(machine.name == name for machine in machines):
                    raise ToolError(
                        f"Account {runtime.config.alias!r} already has a machine named "
                        f"{name!r}. Nothing was created.",
                        code="name_in_use",
                    )

            async def create_one(runtime: AccountRuntime, name: str) -> ResolvedMachine:
                machine = await self._call(
                    runtime.config.alias,
                    runtime.client.machines.create,
                    name=name,
                    wait=wait,
                    timeout=timeout,
                    **kwargs,
                )
                return ResolvedMachine(runtime.config.alias, machine)

            outcomes = await asyncio.gather(
                *[create_one(runtime, name) for runtime, name in zip(runtimes, names)],
                return_exceptions=True,
            )

        created: List[Dict[str, Any]] = []
        errors: List[Dict[str, Any]] = []
        for alias, outcome in zip(selected_aliases, outcomes):
            if isinstance(outcome, BaseException):
                errors.append(
                    {
                        "account": alias,
                        "error": api_error_details(outcome),
                    }
                )
            else:
                created.append(
                    {
                        "account": alias,
                        "machine": machine_summary(outcome.machine, account=alias),
                    }
                )
        return {
            "ok": not errors,
            "requested": count,
            "created": created,
            "errors": errors,
            "accounts_used": [item["account"] for item in created],
        }

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    async def _refresh(self, resolved: ResolvedMachine) -> instabox.Machine:
        return await self._call(
            resolved.account,
            self.account(resolved.account).client.machines.get,
            resolved.machine.id,
        )

    async def lifecycle_one(
        self,
        resolved: ResolvedMachine,
        operation: str,
        *,
        wait: bool = True,
        timeout: Optional[float] = None,
        now: bool = False,
    ) -> Dict[str, Any]:
        timeout = timeout if timeout is not None else self.settings.lifecycle_timeout
        alias = resolved.account
        runtime = self.account(alias)
        machines = runtime.client.machines
        machine_id = resolved.machine.id

        async with self._machine_lock(alias, machine_id):
            current = await self._refresh(resolved)
            steps: List[instabox.Operation] = []
            final_machine: Optional[instabox.Machine] = None

            if operation == "start":
                steps.append(
                    await self._call(
                        alias, machines.start, machine_id, wait=wait, timeout=timeout
                    )
                )
            elif operation == "stop":
                if current.state in ("suspended", "suspending"):
                    # InstaBox requires resume-then-stop for a paused machine.
                    steps.append(
                        await self._call(
                            alias, machines.resume, machine_id, wait=True, timeout=timeout
                        )
                    )
                steps.append(
                    await self._call(
                        alias, machines.stop, machine_id, wait=wait, timeout=timeout
                    )
                )
            elif operation == "reboot":
                # Power-cycle: ensure a known running state, stop, then start.
                final_machine = await self._call(
                    alias, machines.ensure_running, machine_id, timeout=timeout
                )
                steps.append(
                    await self._call(
                        alias, machines.stop, machine_id, wait=True, timeout=timeout
                    )
                )
                steps.append(
                    await self._call(
                        alias, machines.start, machine_id, wait=wait, timeout=timeout
                    )
                )
            elif operation == "suspend":
                steps.append(
                    await self._call(
                        alias, machines.pause, machine_id, wait=wait, timeout=timeout
                    )
                )
            elif operation == "resume":
                steps.append(
                    await self._call(
                        alias, machines.resume, machine_id, wait=wait, timeout=timeout
                    )
                )
            elif operation == "ensure_running":
                final_machine = await self._call(
                    alias, machines.ensure_running, machine_id, timeout=timeout
                )
            elif operation == "delete":
                steps.append(
                    await self._call(
                        alias,
                        machines.delete,
                        machine_id,
                        confirm=machine_id,
                        now=now,
                        wait=wait,
                        timeout=timeout,
                    )
                )
            else:
                raise ToolError(
                    f"Unsupported lifecycle operation {operation!r}.",
                    code="bad_arguments",
                )

            if final_machine is None and operation != "delete":
                if steps and steps[-1].machine is not None:
                    final_machine = steps[-1].machine
                else:
                    try:
                        final_machine = await self._refresh(resolved)
                    except Exception:  # noqa: BLE001 - operation result still useful
                        final_machine = None

            result: Dict[str, Any] = {
                "ok": True,
                "account": alias,
                "operation": operation,
                "machine_id": machine_id,
                "machine_name": resolved.machine.name,
                "steps": [operation_summary(step) for step in steps],
            }
            if final_machine is not None:
                result["machine"] = machine_summary(final_machine, account=alias)
            if operation == "delete":
                result["deleted"] = True
            return result

    async def lifecycle_many(
        self,
        targets: Sequence[ResolvedMachine],
        operation: str,
        *,
        wait: bool = True,
        timeout: Optional[float] = None,
        concurrency: Optional[int] = None,
        now: bool = False,
    ) -> List[Dict[str, Any]]:
        limit = concurrency or self.settings.max_parallel
        semaphore = asyncio.Semaphore(limit)

        async def run_one(item: ResolvedMachine) -> Dict[str, Any]:
            async with semaphore:
                try:
                    return await self.lifecycle_one(
                        item, operation, wait=wait, timeout=timeout, now=now
                    )
                except Exception as exc:  # noqa: BLE001 - one failure must not stop the fleet
                    return exception_result(
                        exc,
                        context={
                            "account": item.account,
                            "operation": operation,
                            "machine_id": item.machine.id,
                            "machine_name": item.machine.name,
                        },
                    )

        return list(
            await asyncio.gather(*[run_one(item) for item in targets])
        )

    # ------------------------------------------------------------------
    # Exec
    # ------------------------------------------------------------------
    async def exec_one(
        self,
        resolved: ResolvedMachine,
        command: Any,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        stdin: Optional[str] = None,
        timeout: Optional[float] = None,
        ensure_running: bool = True,
        max_output_chars: int = 50000,
    ) -> Dict[str, Any]:
        alias = resolved.account
        runtime = self.account(alias)
        machine_id = resolved.machine.id
        exec_timeout = min(
            timeout if timeout is not None else self.settings.exec_timeout,
            _MAX_EXEC_TIMEOUT,
        )

        if ensure_running:
            await self._call(
                alias,
                runtime.client.machines.ensure_running,
                machine_id,
                timeout=self.settings.lifecycle_timeout,
            )

        started = time.perf_counter()
        result = await self._call(
            alias,
            runtime.client.machines.exec,
            machine_id,
            command,
            cwd=cwd,
            env=dict(env) if env is not None else None,
            stdin=stdin,
            timeout=exec_timeout,
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        summary = exec_summary(result, max_output_chars=max_output_chars)
        summary.update(
            {
                "account": alias,
                "machine_id": machine_id,
                "machine_name": resolved.machine.name,
                "duration_ms": elapsed_ms,
            }
        )
        return summary

    async def exec_many(
        self,
        targets: Sequence[ResolvedMachine],
        command: Any,
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        stdin: Optional[str] = None,
        timeout: Optional[float] = None,
        ensure_running: bool = True,
        concurrency: Optional[int] = None,
        max_output_chars: int = 50000,
    ) -> List[Dict[str, Any]]:
        limit = concurrency or self.settings.max_parallel
        semaphore = asyncio.Semaphore(limit)

        async def run_one(item: ResolvedMachine) -> Dict[str, Any]:
            async with semaphore:
                try:
                    return await self.exec_one(
                        item,
                        command,
                        cwd=cwd,
                        env=env,
                        stdin=stdin,
                        timeout=timeout,
                        ensure_running=ensure_running,
                        max_output_chars=max_output_chars,
                    )
                except Exception as exc:  # noqa: BLE001
                    return exception_result(
                        exc,
                        context={
                            "account": item.account,
                            "machine_id": item.machine.id,
                            "machine_name": item.machine.name,
                        },
                    )

        return list(await asyncio.gather(*[run_one(item) for item in targets]))

    # ------------------------------------------------------------------
    # Other operations
    # ------------------------------------------------------------------
    async def get_machine(self, ref: str, account: Optional[str] = None) -> ResolvedMachine:
        resolved = await self.resolve(ref, account)
        machine = await self._refresh(resolved)
        return ResolvedMachine(resolved.account, machine)

    async def wait_ready(
        self, ref: str, account: Optional[str] = None, *, timeout: Optional[float] = None
    ) -> ResolvedMachine:
        resolved = await self.resolve(ref, account)
        timeout = timeout if timeout is not None else self.settings.lifecycle_timeout
        machine = await self._call(
            resolved.account,
            self.account(resolved.account).client.machines.wait_ready,
            resolved.machine.id,
            timeout=timeout,
        )
        return ResolvedMachine(resolved.account, machine)

    async def update_machine(
        self,
        ref: str,
        account: Optional[str] = None,
        *,
        name: Optional[str] = None,
        metadata: Optional[Mapping[str, str]] = None,
        auto_suspend_seconds: Optional[int] = None,
    ) -> ResolvedMachine:
        resolved = await self.resolve(ref, account)
        kwargs: Dict[str, Any] = {}
        if name is not None:
            kwargs["name"] = name
        if metadata is not None:
            kwargs["metadata"] = dict(metadata)
        if auto_suspend_seconds is not None:
            kwargs["auto_suspend_after_seconds"] = auto_suspend_seconds
        if not kwargs:
            raise ToolError(
                "Nothing to update: pass name, metadata, or auto_suspend_seconds.",
                code="bad_arguments",
            )
        machine = await self._call(
            resolved.account,
            self.account(resolved.account).client.machines.update,
            resolved.machine.id,
            **kwargs,
        )
        return ResolvedMachine(resolved.account, machine)

    async def list_templates(
        self,
        account: Optional[str] = None,
        *,
        latest_only: bool = True,
    ) -> Dict[str, Any]:
        alias = account or (self.aliases[0] if self.aliases else None)
        if alias is None:
            raise ToolError("No accounts are configured.", code="no_accounts")
        runtime = self.account(alias)
        templates = await self._call(alias, runtime.client.templates.list)
        items = [template_summary(template) for template in templates]
        if latest_only:
            items = [item for item in items if item.get("latest")]
        for item in items:
            item["free_plan_template"] = item["id"] in FREE_TEMPLATES
        return {"account": alias, "templates": items}

    # ------------------------------------------------------------------
    # Files
    # ------------------------------------------------------------------
    async def list_files(
        self, ref: str, account: Optional[str] = None, path: str = "."
    ) -> Dict[str, Any]:
        resolved = await self.resolve(ref, account)
        entries = await self._call(
            resolved.account,
            self.account(resolved.account).client.files.list,
            resolved.machine.id,
            path,
        )
        return {
            "account": resolved.account,
            "machine": resolved.machine.name,
            "path": path,
            "entries": [file_entry_summary(entry) for entry in entries],
        }

    async def read_file(
        self,
        ref: str,
        path: str,
        account: Optional[str] = None,
        *,
        max_bytes: int = 262144,
    ) -> Dict[str, Any]:
        resolved = await self.resolve(ref, account)
        data = await self._call(
            resolved.account,
            self.account(resolved.account).client.files.read_bytes,
            resolved.machine.id,
            path,
            max_bytes=max_bytes,
        )
        return {
            "account": resolved.account,
            "machine": resolved.machine.name,
            "path": path,
            "bytes": len(data),
            "data": data,
        }

    async def write_file(
        self,
        ref: str,
        path: str,
        content: bytes,
        account: Optional[str] = None,
        *,
        mode: Optional[str] = None,
        parents: bool = True,
    ) -> Dict[str, Any]:
        resolved = await self.resolve(ref, account)
        written = await self._call(
            resolved.account,
            self.account(resolved.account).client.files.write,
            resolved.machine.id,
            path,
            content,
            mode=mode,
            parents=parents,
        )
        return {
            "account": resolved.account,
            "machine": resolved.machine.name,
            "path": path,
            "written": written_file_summary(written),
        }

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------
    async def list_snapshots(self, account: Optional[str] = None) -> Dict[str, Any]:
        aliases = [account] if account else self.aliases
        if account:
            self.account(account)
        results = await asyncio.gather(
            *[
                self._call(alias, self.account(alias).client.snapshots.list)
                for alias in aliases
            ],
            return_exceptions=True,
        )
        snapshots: List[Dict[str, Any]] = []
        errors: List[Dict[str, Any]] = []
        for alias, result in zip(aliases, results):
            if isinstance(result, BaseException):
                errors.append({"account": alias, "error": api_error_details(result)})
                continue
            for snapshot in result:
                item = snapshot_summary(snapshot)
                item["account"] = alias
                snapshots.append(item)
        return {"ok": not errors, "snapshots": snapshots, "errors": errors}

    async def _find_snapshot(
        self, snapshot_id: str, account: Optional[str] = None
    ) -> Tuple[str, instabox.Snapshot]:
        if account:
            self.account(account)
            try:
                snapshot = await self._call(
                    account,
                    self.account(account).client.snapshots.get,
                    snapshot_id,
                )
                return account, snapshot
            except Exception as exc:  # noqa: BLE001
                raise ToolError(
                    f"Snapshot {snapshot_id!r} was not found in account {account!r}.",
                    code="snapshot_not_found",
                    details={"account": account, "cause": api_error_details(exc)},
                ) from exc
        aliases = self.aliases
        results = await asyncio.gather(
            *[
                self._call(alias, self.account(alias).client.snapshots.list)
                for alias in aliases
            ],
            return_exceptions=True,
        )
        matches: List[Tuple[str, instabox.Snapshot]] = []
        for alias, result in zip(aliases, results):
            if isinstance(result, BaseException):
                continue
            for snapshot in result:
                if snapshot.id == snapshot_id:
                    matches.append((alias, snapshot))
        if not matches:
            raise ToolError(
                f"Snapshot {snapshot_id!r} was not found in any configured account.",
                code="snapshot_not_found",
                details={"snapshot": snapshot_id},
            )
        if len(matches) > 1:
            raise ToolError(
                f"Snapshot ID {snapshot_id!r} appears in multiple accounts; pass "
                "'account' explicitly.",
                code="ambiguous_snapshot",
            )
        return matches[0]

    async def create_snapshot(
        self,
        ref: str,
        name: str,
        account: Optional[str] = None,
        *,
        description: Optional[str] = None,
        root_only: bool = False,
        wait: bool = True,
        timeout: float = 300.0,
    ) -> Dict[str, Any]:
        resolved = await self.resolve(ref, account)
        alias = resolved.account
        snapshot = await self._call(
            alias,
            self.account(alias).client.snapshots.create,
            resolved.machine.id,
            name,
            description=description,
            root_only=root_only,
        )
        if wait:
            deadline = asyncio.get_running_loop().time() + timeout
            while snapshot.status == "pending" and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(2.0)
                snapshot = await self._call(
                    alias,
                    self.account(alias).client.snapshots.get,
                    snapshot.id,
                )
            if snapshot.status == "pending":
                raise ToolError(
                    f"Snapshot {snapshot.id!r} is still pending after {timeout:g}s. "
                    "Poll again with instabox_list_snapshots.",
                    code="snapshot_timeout",
                    details={"snapshot": snapshot_summary(snapshot), "account": alias},
                )
            if snapshot.status == "failed":
                raise ToolError(
                    f"Snapshot {snapshot.id!r} failed: {snapshot.error or 'unknown error'}.",
                    code="snapshot_failed",
                    details={"snapshot": snapshot_summary(snapshot), "account": alias},
                )
        item = snapshot_summary(snapshot)
        item["account"] = alias
        return {"ok": True, "snapshot": item}

    async def delete_snapshot(
        self, snapshot_id: str, account: Optional[str] = None
    ) -> Dict[str, Any]:
        alias, snapshot = await self._find_snapshot(snapshot_id, account)
        await self._call(
            alias,
            self.account(alias).client.snapshots.delete,
            snapshot_id,
            confirm=snapshot_id,
        )
        return {"ok": True, "account": alias, "deleted": snapshot_id}

    async def restore_machine(
        self,
        ref: str,
        account: Optional[str] = None,
        *,
        snapshot_id: Optional[str] = None,
        stopped: bool = False,
        wait: bool = True,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        resolved = await self.resolve(ref, account)
        timeout = timeout if timeout is not None else self.settings.lifecycle_timeout
        operation = await self._call(
            resolved.account,
            self.account(resolved.account).client.machines.restore,
            resolved.machine.id,
            snapshot=snapshot_id,
            stopped=stopped,
            wait=wait,
            timeout=timeout,
        )
        result: Dict[str, Any] = {
            "ok": True,
            "account": resolved.account,
            "machine_id": resolved.machine.id,
            "machine_name": resolved.machine.name,
            "operation": operation_summary(operation),
        }
        if operation.machine is not None:
            result["machine"] = machine_summary(
                operation.machine, account=resolved.account
            )
        return result
