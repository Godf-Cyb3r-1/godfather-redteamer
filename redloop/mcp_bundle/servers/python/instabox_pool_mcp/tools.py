"""MCP tool definitions for the InstaBox account pool."""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Mapping, Optional, Sequence

from .errors import ToolError, exception_result
from .pool import Pool, ResolvedMachine
from .serializers import machine_summary, operation_summary

Handler = Callable[[Dict[str, Any]], Awaitable["ToolResult"]]


@dataclass
class ToolResult:
    text: str
    structured: Optional[Dict[str, Any]] = None
    is_error: bool = False


@dataclass
class Tool:
    name: str
    title: str
    description: str
    input_schema: Dict[str, Any]
    handler: Handler
    annotations: Dict[str, Any] = field(default_factory=dict)

    def describe(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
        }
        if self.annotations:
            data["annotations"] = self.annotations
        return data


class ToolRegistry:
    def __init__(self, tools: Sequence[Tool]) -> None:
        self._tools: Dict[str, Tool] = {tool.name: tool for tool in tools}

    @property
    def tools(self) -> List[Tool]:
        return list(self._tools.values())

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    async def invoke(self, name: str, arguments: Any) -> ToolResult:
        tool = self._tools.get(name)
        if tool is None:
            payload = {
                "ok": False,
                "error": {
                    "code": "unknown_tool",
                    "message": f"Unknown tool {name!r}.",
                },
            }
            return ToolResult(
                text=f"ERROR unknown_tool: Unknown tool {name!r}.",
                structured=payload,
                is_error=True,
            )
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            payload = {
                "ok": False,
                "error": {
                    "code": "bad_arguments",
                    "message": "Tool arguments must be a JSON object.",
                },
            }
            return ToolResult(
                text="ERROR bad_arguments: Tool arguments must be a JSON object.",
                structured=payload,
                is_error=True,
            )
        try:
            return await tool.handler(arguments)
        except ToolError as exc:
            payload = exc.payload()
            return ToolResult(
                text=f"ERROR {exc.code}: {exc}\n{json_text(payload)}",
                structured=payload,
                is_error=True,
            )
        except Exception as exc:  # noqa: BLE001 - MCP tool errors are results
            payload = exception_result(exc)
            error = payload["error"]
            return ToolResult(
                text=f"ERROR {error['code']}: {error['message']}\n{json_text(payload)}",
                structured=payload,
                is_error=True,
            )


# ----------------------------------------------------------------------
# Formatting helpers
# ----------------------------------------------------------------------
def json_text(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, default=str)


def _require_str(args: Mapping[str, Any], name: str) -> str:
    value = args.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"'{name}' is required and must be a non-empty string.", code="bad_arguments")
    return value.strip()


def _optional_str(args: Mapping[str, Any], name: str) -> Optional[str]:
    value = args.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ToolError(f"'{name}' must be a string.", code="bad_arguments")
    value = value.strip()
    return value or None


def _require_text(args: Mapping[str, Any], name: str) -> str:
    """Like _require_str but preserves whitespace and allows an empty string."""
    value = args.get(name)
    if not isinstance(value, str):
        raise ToolError(f"'{name}' is required and must be a string.", code="bad_arguments")
    return value


def _optional_text(args: Mapping[str, Any], name: str) -> Optional[str]:
    value = args.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ToolError(f"'{name}' must be a string.", code="bad_arguments")
    return value


def _bool_arg(args: Mapping[str, Any], name: str, default: bool) -> bool:
    value = args.get(name, default)
    if not isinstance(value, bool):
        raise ToolError(f"'{name}' must be true or false.", code="bad_arguments")
    return value


def _int_arg(
    args: Mapping[str, Any],
    name: str,
    default: Optional[int],
    *,
    minimum: int = 0,
    maximum: Optional[int] = None,
) -> Optional[int]:
    value = args.get(name, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError(f"'{name}' must be an integer.", code="bad_arguments")
    if value < minimum:
        raise ToolError(f"'{name}' must be >= {minimum}.", code="bad_arguments")
    if maximum is not None and value > maximum:
        raise ToolError(f"'{name}' must be <= {maximum}.", code="bad_arguments")
    return value


def _float_arg(
    args: Mapping[str, Any],
    name: str,
    default: Optional[float],
    *,
    minimum: float = 1.0,
    maximum: float = 3600.0,
) -> Optional[float]:
    value = args.get(name, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ToolError(f"'{name}' must be a number.", code="bad_arguments")
    value = float(value)
    if value < minimum or value > maximum:
        raise ToolError(
            f"'{name}' must be between {minimum:g} and {maximum:g}.", code="bad_arguments"
        )
    return value


def _string_map(args: Mapping[str, Any], name: str) -> Optional[Dict[str, str]]:
    value = args.get(name)
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ToolError(f"'{name}' must be an object of string values.", code="bad_arguments")
    result: Dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ToolError(f"'{name}' must be an object of string values.", code="bad_arguments")
        result[key] = item
    return result


def _string_list(args: Mapping[str, Any], name: str) -> Optional[List[str]]:
    value = args.get(name)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ToolError(f"'{name}' must be an array of strings.", code="bad_arguments")
    return [item.strip() for item in value if item.strip()]


def _command_from_args(args: Mapping[str, Any]) -> Any:
    command = args.get("command")
    argv = args.get("argv")
    if command is not None and argv is not None:
        raise ToolError("Pass either 'command' or 'argv', not both.", code="bad_arguments")
    if argv is not None:
        if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
            raise ToolError("'argv' must be an array of strings.", code="bad_arguments")
        if not argv:
            raise ToolError("'argv' must not be empty.", code="bad_arguments")
        return argv
    if command is not None:
        if not isinstance(command, str):
            raise ToolError("'command' must be a string.", code="bad_arguments")
        return command
    raise ToolError("Pass 'command' (shell string) or 'argv' (program + arguments).", code="bad_arguments")


def _max_output_chars(args: Mapping[str, Any]) -> int:
    value = _int_arg(
        args, "max_output_chars", 50000, minimum=1000, maximum=1000000
    )
    return int(value or 50000)


def _lifecycle_text(result: Mapping[str, Any]) -> str:
    if not result.get("ok"):
        error = result.get("error") or {}
        return (
            f"{result.get('operation', 'operation')} {result.get('account', '?')}:"
            f"{result.get('machine_name', '?')} failed: "
            f"{error.get('code', 'error')}: {error.get('message', '')}"
        )
    machine = result.get("machine") or {}
    state = machine.get("state", "?")
    return (
        f"{result.get('operation')}: {result.get('account')}:"
        f"{result.get('machine_name')} -> state={state}"
    )


def _exec_text(result: Mapping[str, Any]) -> str:
    if "error" in result:
        error = result["error"]
        return (
            f"exec on {result.get('account', '?')}:{result.get('machine_name', '?')} "
            f"failed: {error.get('code', 'error')}: {error.get('message', '')}"
        )
    lines = [
        f"{result.get('account')}:{result.get('machine_name')} "
        f"({result.get('machine_id')})",
        f"exit_code={result.get('exit_code')} timed_out={result.get('timed_out')} "
        f"truncated={result.get('truncated')} duration_ms={result.get('duration_ms')}",
    ]
    if result.get("stdout"):
        lines.append("--- stdout ---")
        lines.append(str(result["stdout"]).rstrip("\n"))
    if result.get("stderr"):
        lines.append("--- stderr ---")
        lines.append(str(result["stderr"]).rstrip("\n"))
    if not result.get("stdout") and not result.get("stderr"):
        lines.append("(no output)")
    return "\n".join(lines)


# ----------------------------------------------------------------------
# Schemas
# ----------------------------------------------------------------------
def _obj(
    properties: Mapping[str, Any],
    required: Optional[Sequence[str]] = None,
    **extra: Any,
) -> Dict[str, Any]:
    schema: Dict[str, Any] = {
        "type": "object",
        "properties": dict(properties),
        "additionalProperties": False,
    }
    if required:
        schema["required"] = list(required)
    schema.update(extra)
    return schema


_ACCOUNT = {
    "type": "string",
    "description": "Account alias from the configured pool (for example 'free-1'). Omit to resolve automatically.",
}
_MACHINE = {
    "type": "string",
    "description": "Machine ID ('m_...'), name, or 'account:name' / 'account:ID'. Bare names must be unique across the pool.",
}
_TARGETS = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Machine references. Omit to target all machines (or all machines in 'accounts').",
}
_ACCOUNTS = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Account aliases to target or filter by.",
}
_EXCLUDE = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Machine references to exclude from a fleet operation.",
}
_WAIT = {
    "type": "boolean",
    "default": True,
    "description": "Wait for the operation to finish before returning.",
}
_TIMEOUT = {
    "type": "number",
    "minimum": 1,
    "maximum": 3600,
    "default": 600,
    "description": "Seconds to wait for the operation.",
}
_CONCURRENCY = {
    "type": "integer",
    "minimum": 1,
    "maximum": 64,
    "default": 8,
    "description": "Maximum number of machines operated on at once.",
}
_METADATA = {
    "type": "object",
    "additionalProperties": {"type": "string"},
    "description": "String labels stored on the machine.",
}


def _read_only(open_world: bool = True) -> Dict[str, Any]:
    return {"readOnlyHint": True, "openWorldHint": open_world}


def _mutating(*, destructive: bool = False, idempotent: bool = False) -> Dict[str, Any]:
    return {
        "readOnlyHint": False,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": True,
    }


# ----------------------------------------------------------------------
# Tool builders
# ----------------------------------------------------------------------
def build_tools(pool: Pool) -> ToolRegistry:
    tools: List[Tool] = []

    async def pool_status(args: Dict[str, Any]) -> ToolResult:
        status = await pool.status()
        if status["account_count"] == 0:
            status["hint"] = (
                "No accounts configured. Set INSTABOX_API_KEYS='free-1=ibk_...,"
                "free-2=ibk_...' or INSTABOX_ACCOUNTS_FILE=/path/accounts.json."
            )
        lines = [
            f"InstaBox pool: {status['account_count']} account(s), "
            f"{status['total_machines']} machine(s), "
            f"{status['healthy_accounts']} healthy"
        ]
        for row in status["accounts"]:
            if row.get("error"):
                error = row["error"]
                lines.append(
                    f"- {row['alias']}: ERROR {error.get('code')}: {error.get('message')}"
                )
            else:
                states = ", ".join(
                    f"{name}={count}" for name, count in (row.get("states") or {}).items()
                ) or "no machines"
                capacity = "unlimited" if row.get("capacity") is None else row["capacity"]
                lines.append(
                    f"- {row['alias']}: {row.get('machine_count')}/{capacity} machines "
                    f"({states})"
                )
        if status.get("hint"):
            lines.append(status["hint"])
        return ToolResult(text="\n".join(lines), structured=status)

    tools.append(
        Tool(
            name="instabox_pool_status",
            title="InstaBox pool status",
            description=(
                "Show every configured InstaBox account (API key masked), its machines, "
                "states, capacity and any authentication/API error. Use this first to see "
                "which free-tier workspaces are available."
            ),
            input_schema=_obj({}),
            handler=pool_status,
            annotations=_read_only(),
        )
    )

    async def list_machines(args: Dict[str, Any]) -> ToolResult:
        account = _optional_str(args, "account")
        if account:
            pool.account(account)
        state = _optional_str(args, "state")
        machines, errors = await pool.list_all()
        if account:
            machines = [item for item in machines if item.account == account]
        if state:
            machines = [item for item in machines if item.machine.state == state]
        data = {
            "ok": not errors,
            "count": len(machines),
            "machines": [machine_summary(item.machine, account=item.account) for item in machines],
            "errors": errors,
        }
        if account:
            data["account_filter"] = account
        if state:
            data["state_filter"] = state
        if not machines and not errors:
            text = "No machines matched."
        else:
            lines = [f"{len(machines)} machine(s)"]
            for item in machines:
                m = item.machine
                lines.append(
                    f"- {item.account}:{m.name} ({m.id}) state={m.state} "
                    f"ready={m.ready} template={m.template_id} "
                    f"vcpus={m.spec.vcpus} mem_mib={m.spec.mem_mib}"
                )
            for problem in errors:
                lines.append(
                    f"- {problem['account']}: ERROR "
                    f"{problem['error'].get('code')}: {problem['error'].get('message')}"
                )
            text = "\n".join(lines)
        return ToolResult(text=text, structured=data)

    tools.append(
        Tool(
            name="instabox_list_machines",
            title="List InstaBox machines",
            description=(
                "List machines across every configured account (or one account), with "
                "state, readiness, template, size, metadata and last error. Also returns "
                "per-account errors instead of hiding them."
            ),
            input_schema=_obj(
                {"account": _ACCOUNT, "state": {"type": "string", "description": "Filter by state, e.g. running or suspended."}}
            ),
            handler=list_machines,
            annotations=_read_only(),
        )
    )

    async def get_machine(args: Dict[str, Any]) -> ToolResult:
        resolved = await pool.get_machine(_require_str(args, "machine"), _optional_str(args, "account"))
        data = {"ok": True, "account": resolved.account, "machine": machine_summary(resolved.machine, account=resolved.account)}
        return ToolResult(text=json_text(data), structured=data)

    tools.append(
        Tool(
            name="instabox_get_machine",
            title="Get one InstaBox machine",
            description="Fetch the current state of one machine by ID, name, or 'account:name'.",
            input_schema=_obj({"machine": _MACHINE, "account": _ACCOUNT}, required=["machine"]),
            handler=get_machine,
            annotations=_read_only(),
        )
    )

    async def create_machine(args: Dict[str, Any]) -> ToolResult:
        name = _optional_str(args, "name")
        template = _optional_str(args, "template")
        snapshot_id = _optional_str(args, "snapshot_id")
        if template and snapshot_id:
            raise ToolError("Pass either 'template' or 'snapshot_id', not both.", code="bad_arguments")
        resolved = await pool.create_machine(
            account=_optional_str(args, "account"),
            name=name,
            template=template,
            snapshot_id=snapshot_id,
            metadata=_string_map(args, "metadata"),
            desired_state=_optional_str(args, "desired_state"),
            auto_suspend_seconds=_int_arg(args, "auto_suspend_seconds", None, minimum=0),
            delete_after_seconds=_int_arg(args, "delete_after_seconds", None, minimum=60),
            archive_seconds=_int_arg(args, "archive_seconds", None, minimum=60),
            vcpus=_int_arg(args, "vcpus", None, minimum=1),
            mem_mib=_int_arg(args, "mem_mib", None, minimum=1),
            wait=_bool_arg(args, "wait", True),
            timeout=_float_arg(args, "timeout", None),
        )
        data = {
            "ok": True,
            "account": resolved.account,
            "machine": machine_summary(resolved.machine, account=resolved.account),
        }
        return ToolResult(
            text=(
                f"Created {resolved.account}:{resolved.machine.name} "
                f"({resolved.machine.id}) state={resolved.machine.state}"
            ),
            structured=data,
        )

    tools.append(
        Tool(
            name="instabox_create_machine",
            title="Create an InstaBox machine",
            description=(
                "Create one machine on a chosen account, or auto-select the least-loaded "
                "account that still has free-tier capacity. Free workspaces allow one "
                "machine each, so with N free API keys the pool can hold N machines. "
                "Waits until ready by default. Free templates: agent-browser, android, "
                "omarchy, ci."
            ),
            input_schema=_obj(
                {
                    "account": _ACCOUNT,
                    "name": {"type": "string", "description": "1-63 lowercase letters, digits or '-'. Unique within the account."},
                    "template": {"type": "string", "description": "Template ID, e.g. agent-browser, android, omarchy, ci."},
                    "snapshot_id": {"type": "string", "description": "Create from one of your snapshots instead of a template."},
                    "metadata": _METADATA,
                    "desired_state": {"type": "string", "enum": ["running", "stopped"], "description": "Create running (default) or stopped."},
                    "auto_suspend_seconds": {"type": "integer", "minimum": 0, "description": "Idle pause. Free plan is fixed at 1800; another value is refused."},
                    "delete_after_seconds": {"type": "integer", "minimum": 60, "maximum": 86400, "description": "Auto-delete deadline (60-86400s)."},
                    "archive_seconds": {"type": "integer", "minimum": 60, "maximum": 86400, "description": "Auto-stop deadline (60-86400s)."},
                    "vcpus": {"type": "integer", "minimum": 1, "description": "Paid plans only; free is fixed at 4."},
                    "mem_mib": {"type": "integer", "minimum": 1, "description": "Paid plans only; free is fixed at 8192."},
                    "wait": _WAIT,
                    "timeout": _TIMEOUT,
                }
            ),
            handler=create_machine,
            annotations=_mutating(),
        )
    )

    async def create_parallel(args: Dict[str, Any]) -> ToolResult:
        result = await pool.create_many(
            count=_int_arg(args, "count", None, minimum=1, maximum=64),
            accounts=_string_list(args, "accounts"),
            names=_string_list(args, "names"),
            name_prefix=_optional_str(args, "name_prefix"),
            template=_optional_str(args, "template"),
            snapshot_id=_optional_str(args, "snapshot_id"),
            metadata=_string_map(args, "metadata"),
            wait=_bool_arg(args, "wait", True),
            timeout=_float_arg(args, "timeout", None),
            allow_partial=_bool_arg(args, "allow_partial", False),
        )
        lines = [
            f"Parallel create: {len(result['created'])}/{result.get('requested', '?')} "
            f"created, {len(result['errors'])} failed"
        ]
        for item in result["created"]:
            machine = item["machine"]
            lines.append(
                f"- {item['account']}: {machine['name']} ({machine['id']}) "
                f"state={machine['state']}"
            )
        for item in result["errors"]:
            error = item["error"]
            lines.append(
                f"- {item['account']}: ERROR {error.get('code')}: {error.get('message')}"
            )
        return ToolResult(text="\n".join(lines), structured=result, is_error=bool(result["errors"]) and not result["created"])

    tools.append(
        Tool(
            name="instabox_create_parallel",
            title="Create several InstaBox machines in parallel",
            description=(
                "Create N machines concurrently across the pool, one per free-tier "
                "workspace. Auto-selects empty accounts or accepts an explicit account "
                "list; preflights capacity and creates nothing if the pool is too small "
                "(set allow_partial=true to create the available subset). This is the "
                "fastest way to stand up a parallel fleet."
            ),
            input_schema=_obj(
                {
                    "count": {"type": "integer", "minimum": 1, "maximum": 64, "default": 1, "description": "How many machines to create."},
                    "accounts": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Explicit accounts (one machine each). Omit to auto-select empty accounts.",
                    },
                    "names": {"type": "array", "items": {"type": "string"}, "description": "Optional explicit names, one per selected account."},
                    "name_prefix": {"type": "string", "description": "Prefix for generated names (default 'box')."},
                    "template": {"type": "string", "description": "Template for every new machine."},
                    "snapshot_id": {"type": "string", "description": "Snapshot for every new machine."},
                    "metadata": _METADATA,
                    "wait": _WAIT,
                    "timeout": _TIMEOUT,
                    "allow_partial": {"type": "boolean", "default": False, "description": "Create fewer machines instead of failing when the pool has fewer free slots."},
                }
            ),
            handler=create_parallel,
            annotations=_mutating(),
        )
    )

    def add_lifecycle_tool(
        operation: str,
        *,
        description: str,
        destructive: bool = False,
        needs_confirm: bool = False,
    ) -> None:
        async def handler(args: Dict[str, Any]) -> ToolResult:
            ref = _require_str(args, "machine")
            account = _optional_str(args, "account")
            if needs_confirm and args.get("confirm") is not True:
                raise ToolError(
                    "Deleting a machine is destructive. Pass confirm=true to proceed.",
                    code="confirmation_required",
                )
            resolved = await pool.resolve(ref, account)
            result = await pool.lifecycle_one(
                resolved,
                operation,
                wait=_bool_arg(args, "wait", True),
                timeout=_float_arg(args, "timeout", None),
                now=_bool_arg(args, "now", False),
            )
            return ToolResult(text=_lifecycle_text(result), structured=result)

        props: Dict[str, Any] = {"machine": _MACHINE, "account": _ACCOUNT}
        if operation != "ensure_running":
            props["wait"] = _WAIT
            props["timeout"] = _TIMEOUT
        else:
            props["timeout"] = _TIMEOUT
        required = ["machine"]
        if needs_confirm:
            props["confirm"] = {
                "type": "boolean",
                "description": "Must be true. Guards destructive deletion.",
            }
            props["now"] = {
                "type": "boolean",
                "default": False,
                "description": "On a macOS sandbox, delete immediately instead of at the end of the lease minimum.",
            }
            required.append("confirm")

        tools.append(
            Tool(
                name=f"instabox_{operation}",
                title=f"InstaBox {operation.replace('_', ' ')}",
                description=description,
                input_schema=_obj(props, required=required),
                handler=handler,
                annotations=_mutating(destructive=destructive),
            )
        )

    add_lifecycle_tool(
        "start",
        description=(
            "Start a stopped machine or resume a paused one; waits until ready by default. "
            "Free-plan machines pause after 30 idle minutes, so start/ensure_running before exec."
        ),
    )
    add_lifecycle_tool(
        "stop",
        description=(
            "Stop a machine, keeping its /data disk. If the machine is paused, it is "
            "resumed first and then stopped because InstaBox refuses stop on a paused box."
        ),
    )
    add_lifecycle_tool(
        "reboot",
        description=(
            "Power-cycle a machine: ensure it is running, stop it, then start it again. "
            "Disks are kept; running processes are lost. Waits until running again by default."
        ),
        destructive=True,
    )
    add_lifecycle_tool(
        "suspend",
        description=(
            "Pause a machine (InstaBox 'suspend'): memory and running programs are kept. "
            "A paused free-tier machine does not consume a run, but still counts toward the "
            "workspace's one-machine limit."
        ),
    )
    add_lifecycle_tool(
        "resume",
        description=(
            "Resume a suspended machine with its memory and programs. For a stopped machine, "
            "use instabox_start instead."
        ),
    )
    add_lifecycle_tool(
        "ensure_running",
        description=(
            "Ensure a machine is running and ready, whatever state it is in (start or resume "
            "as needed). This is idempotent and handles the free plan's 30-minute idle pause."
        ),
    )
    add_lifecycle_tool(
        "delete",
        description=(
            "Permanently delete a machine and its disk. Requires confirm=true. This cannot be "
            "undone; snapshots are separate."
        ),
        destructive=True,
        needs_confirm=True,
    )

    async def batch_lifecycle(args: Dict[str, Any]) -> ToolResult:
        operation = _require_str(args, "operation")
        allowed = {"start", "stop", "reboot", "suspend", "resume", "ensure_running", "delete"}
        if operation not in allowed:
            raise ToolError(
                f"'operation' must be one of {', '.join(sorted(allowed))}.",
                code="bad_arguments",
            )
        targets = _string_list(args, "targets")
        accounts = _string_list(args, "accounts")
        exclude = _string_list(args, "exclude")
        if operation == "delete":
            if args.get("confirm") is not True:
                raise ToolError(
                    "Batch delete is destructive. Pass confirm=true and an explicit "
                    "'targets' list.",
                    code="confirmation_required",
                )
            if not targets:
                raise ToolError(
                    "Batch delete requires an explicit 'targets' list; deleting every "
                    "machine is not allowed.",
                    code="bad_arguments",
                )
        resolved, resolve_errors = await pool.resolve_targets(
            targets=targets, accounts=accounts, exclude=exclude
        )
        if not resolved:
            raise ToolError(
                "No machines matched the batch operation.",
                code="no_targets",
                details={"target_errors": resolve_errors},
            )
        results = await pool.lifecycle_many(
            resolved,
            operation,
            wait=_bool_arg(args, "wait", True),
            timeout=_float_arg(args, "timeout", None),
            concurrency=_int_arg(args, "concurrency", None, minimum=1, maximum=64),
            now=_bool_arg(args, "now", False),
        )
        succeeded = sum(1 for item in results if item.get("ok"))
        failed = len(results) - succeeded
        data = {
            "ok": failed == 0 and not resolve_errors,
            "operation": operation,
            "total": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
            "target_errors": resolve_errors,
        }
        lines = [f"{operation}: {succeeded}/{len(results)} succeeded"]
        for item in results:
            if item.get("ok"):
                machine = item.get("machine") or {}
                lines.append(
                    f"- {item.get('account')}:{item.get('machine_name')} -> "
                    f"state={machine.get('state', '?')}"
                )
            else:
                error = item.get("error") or {}
                lines.append(
                    f"- {item.get('account')}:{item.get('machine_name')} -> ERROR "
                    f"{error.get('code')}: {error.get('message')}"
                )
        for problem in resolve_errors:
            error = problem.get("error") or {}
            lines.append(
                f"- {problem.get('machine')}: ERROR {error.get('code')}: {error.get('message')}"
            )
        return ToolResult(
            text="\n".join(lines),
            structured=data,
            is_error=failed > 0 or bool(resolve_errors),
        )

    tools.append(
        Tool(
            name="instabox_batch_lifecycle",
            title="Control many InstaBox machines in parallel",
            description=(
                "Run one lifecycle operation (start, stop, reboot, suspend, resume, "
                "ensure_running, delete) against many machines concurrently. Target explicit "
                "machine refs, all machines in selected accounts, or the whole pool; use "
                "'exclude' to leave some out. Delete requires confirm=true plus explicit targets."
            ),
            input_schema=_obj(
                {
                    "operation": {
                        "type": "string",
                        "enum": ["start", "stop", "reboot", "suspend", "resume", "ensure_running", "delete"],
                    },
                    "targets": _TARGETS,
                    "accounts": _ACCOUNTS,
                    "exclude": _EXCLUDE,
                    "wait": _WAIT,
                    "timeout": _TIMEOUT,
                    "concurrency": _CONCURRENCY,
                    "confirm": {"type": "boolean", "description": "Required true for batch delete."},
                    "now": {"type": "boolean", "default": False, "description": "macOS immediate stop/delete."},
                },
                required=["operation"],
            ),
            handler=batch_lifecycle,
            annotations=_mutating(destructive=True),
        )
    )

    async def exec_command(args: Dict[str, Any]) -> ToolResult:
        command = _command_from_args(args)
        resolved = await pool.resolve(_require_str(args, "machine"), _optional_str(args, "account"))
        result = await pool.exec_one(
            resolved,
            command,
            cwd=_optional_str(args, "cwd"),
            env=_string_map(args, "env"),
            stdin=_optional_text(args, "stdin"),
            timeout=_float_arg(args, "timeout", None, minimum=1, maximum=600),
            ensure_running=_bool_arg(args, "ensure_running", True),
            max_output_chars=_max_output_chars(args),
        )
        data = {"ok": result.get("ok", False), **result}
        return ToolResult(text=_exec_text(result), structured=data)

    tools.append(
        Tool(
            name="instabox_exec",
            title="Run a command in one InstaBox machine",
            description=(
                "Run a shell string (bash -lc) or argv array in one machine and return "
                "stdout, stderr and exit code. By default first ensures the machine is "
                "running, which transparently handles the free plan's idle pause. Non-zero "
                "exit codes are results, not transport errors. Exec output is capped at 1 MiB "
                "per stream by InstaBox; use max_output_chars to cap what the agent sees."
            ),
            input_schema=_obj(
                {
                    "machine": _MACHINE,
                    "account": _ACCOUNT,
                    "command": {"type": "string", "description": "Shell command, run with bash -lc."},
                    "argv": {"type": "array", "items": {"type": "string"}, "description": "Program and arguments, run without a shell."},
                    "cwd": {"type": "string", "description": "Working directory in the machine."},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Extra environment variables for this command."},
                    "stdin": {"type": "string", "description": "Text piped verbatim to the command's stdin."},
                    "timeout": {"type": "number", "minimum": 1, "maximum": 600, "default": 60, "description": "Command timeout in seconds."},
                    "ensure_running": {"type": "boolean", "default": True, "description": "Start/resume the machine first if needed."},
                    "max_output_chars": {"type": "integer", "minimum": 1000, "maximum": 1000000, "default": 50000, "description": "Cap on stdout/stderr characters returned."},
                },
                required=["machine"],
                oneOf=[{"required": ["command"]}, {"required": ["argv"]}],
            ),
            handler=exec_command,
            annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
        )
    )

    async def exec_parallel(args: Dict[str, Any]) -> ToolResult:
        command = _command_from_args(args)
        targets = _string_list(args, "targets")
        accounts = _string_list(args, "accounts")
        exclude = _string_list(args, "exclude")
        resolved, resolve_errors = await pool.resolve_targets(
            targets=targets, accounts=accounts, exclude=exclude
        )
        if not resolved:
            raise ToolError(
                "No machines matched the parallel exec.",
                code="no_targets",
                details={"target_errors": resolve_errors},
            )
        results = await pool.exec_many(
            resolved,
            command,
            cwd=_optional_str(args, "cwd"),
            env=_string_map(args, "env"),
            stdin=_optional_text(args, "stdin"),
            timeout=_float_arg(args, "timeout", None, minimum=1, maximum=600),
            ensure_running=_bool_arg(args, "ensure_running", True),
            concurrency=_int_arg(args, "concurrency", None, minimum=1, maximum=64),
            max_output_chars=_max_output_chars(args),
        )
        succeeded = sum(
            1
            for item in results
            if not item.get("error") and item.get("exit_code") == 0 and not item.get("timed_out")
        )
        failed = len(results) - succeeded
        data = {
            "ok": failed == 0 and not resolve_errors,
            "total": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
            "target_errors": resolve_errors,
        }
        lines = [f"parallel exec: {succeeded}/{len(results)} succeeded"]
        for item in results:
            lines.append("")
            lines.append(_exec_text(item))
        for problem in resolve_errors:
            error = problem.get("error") or {}
            lines.append(
                f"- {problem.get('machine')}: ERROR {error.get('code')}: {error.get('message')}"
            )
        return ToolResult(
            text="\n".join(lines),
            structured=data,
            is_error=failed > 0 or bool(resolve_errors),
        )

    tools.append(
        Tool(
            name="instabox_exec_parallel",
            title="Run a command on many InstaBox machines",
            description=(
                "Run the same shell command or argv on many machines concurrently, with "
                "per-machine stdout/stderr/exit code. Targets explicit refs, accounts, or the "
                "whole pool. This is the fleet-workhorse tool: run builds/tests/collect data "
                "across every parallel box at once."
            ),
            input_schema=_obj(
                {
                    "targets": _TARGETS,
                    "accounts": _ACCOUNTS,
                    "exclude": _EXCLUDE,
                    "command": {"type": "string", "description": "Shell command, run with bash -lc."},
                    "argv": {"type": "array", "items": {"type": "string"}, "description": "Program and arguments, run without a shell."},
                    "cwd": {"type": "string"},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}},
                    "stdin": {"type": "string"},
                    "timeout": {"type": "number", "minimum": 1, "maximum": 600, "default": 60},
                    "ensure_running": {"type": "boolean", "default": True},
                    "concurrency": _CONCURRENCY,
                    "max_output_chars": {"type": "integer", "minimum": 1000, "maximum": 1000000, "default": 50000},
                },
                oneOf=[{"required": ["command"]}, {"required": ["argv"]}],
            ),
            handler=exec_parallel,
            annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
        )
    )

    async def wait_ready(args: Dict[str, Any]) -> ToolResult:
        resolved = await pool.wait_ready(
            _require_str(args, "machine"),
            _optional_str(args, "account"),
            timeout=_float_arg(args, "timeout", None),
        )
        data = {"ok": True, "account": resolved.account, "machine": machine_summary(resolved.machine, account=resolved.account)}
        return ToolResult(
            text=f"{resolved.account}:{resolved.machine.name} is {resolved.machine.state} "
            f"(ready={resolved.machine.ready})",
            structured=data,
        )

    tools.append(
        Tool(
            name="instabox_wait_ready",
            title="Wait for an InstaBox machine to be ready",
            description="Wait until a machine is running and ready for exec/files, or throw a wait_timeout.",
            input_schema=_obj(
                {"machine": _MACHINE, "account": _ACCOUNT, "timeout": _TIMEOUT},
                required=["machine"],
            ),
            handler=wait_ready,
            annotations=_read_only(),
        )
    )

    async def update_machine(args: Dict[str, Any]) -> ToolResult:
        metadata = _string_map(args, "metadata")
        name = _optional_str(args, "name")
        auto_suspend = _int_arg(args, "auto_suspend_seconds", None, minimum=0)
        resolved = await pool.update_machine(
            _require_str(args, "machine"),
            _optional_str(args, "account"),
            name=name,
            metadata=metadata,
            auto_suspend_seconds=auto_suspend,
        )
        data = {"ok": True, "account": resolved.account, "machine": machine_summary(resolved.machine, account=resolved.account)}
        return ToolResult(text=json_text(data), structured=data)

    tools.append(
        Tool(
            name="instabox_update_machine",
            title="Update an InstaBox machine",
            description=(
                "Rename a machine, replace its metadata labels, or set idle auto-suspend. "
                "The free plan refuses any auto_suspend_seconds other than 1800. Metadata "
                "replaces the existing label map."
            ),
            input_schema=_obj(
                {
                    "machine": _MACHINE,
                    "account": _ACCOUNT,
                    "name": {"type": "string"},
                    "metadata": _METADATA,
                    "auto_suspend_seconds": {"type": "integer", "minimum": 0, "description": "0 disables idle pause on paid plans; free is fixed at 1800."},
                },
                required=["machine"],
            ),
            handler=update_machine,
            annotations=_mutating(),
        )
    )

    async def list_templates(args: Dict[str, Any]) -> ToolResult:
        data = await pool.list_templates(
            _optional_str(args, "account"),
            latest_only=_bool_arg(args, "latest_only", True),
        )
        data["ok"] = True
        lines = [f"Templates for {data['account']}:"]
        for item in data["templates"]:
            free = " free" if item.get("free_plan_template") else ""
            lines.append(
                f"- {item['id']}@{item['version']} vcpus={item['default_spec']['vcpus']} "
                f"mem_mib={item['default_spec']['mem_mib']}{free}"
            )
        return ToolResult(text="\n".join(lines), structured=data)

    tools.append(
        Tool(
            name="instabox_list_templates",
            title="List InstaBox templates",
            description=(
                "List templates available to an account's plan, with sizes, capabilities "
                "and whether each is creatable on the free plan (agent-browser, android, "
                "omarchy, ci)."
            ),
            input_schema=_obj(
                {
                    "account": _ACCOUNT,
                    "latest_only": {"type": "boolean", "default": True},
                }
            ),
            handler=list_templates,
            annotations=_read_only(),
        )
    )

    async def list_files(args: Dict[str, Any]) -> ToolResult:
        resolved = await pool.resolve(_require_str(args, "machine"), _optional_str(args, "account"))
        data = await pool.list_files(
            resolved.machine.id,
            resolved.account,
            _optional_str(args, "path") or ".",
        )
        data["ok"] = True
        lines = [f"{data['account']}:{data['machine']}:{data['path']}"]
        for entry in data["entries"]:
            suffix = f" -> {entry['target']}" if entry.get("target") else ""
            lines.append(f"- {entry['type']} {entry['name']} {entry['size']}B{suffix}")
        return ToolResult(text="\n".join(lines), structured=data)

    tools.append(
        Tool(
            name="instabox_list_files",
            title="List files in an InstaBox machine",
            description="List a directory in a machine. Paths are absolute or relative to /data/home.",
            input_schema=_obj(
                {"machine": _MACHINE, "account": _ACCOUNT, "path": {"type": "string", "default": "."}},
                required=["machine"],
            ),
            handler=list_files,
            annotations=_read_only(),
        )
    )

    async def read_file(args: Dict[str, Any]) -> ToolResult:
        path = _require_str(args, "path")
        resolved = await pool.resolve(_require_str(args, "machine"), _optional_str(args, "account"))
        raw = await pool.read_file(
            resolved.machine.id,
            path,
            resolved.account,
            max_bytes=_int_arg(args, "max_bytes", 262144, minimum=1, maximum=5242880) or 262144,
        )
        requested = (_optional_str(args, "encoding") or "auto").lower()
        if requested not in {"auto", "text", "base64"}:
            raise ToolError("'encoding' must be auto, text or base64.", code="bad_arguments")
        if requested == "base64":
            encoding = "base64"
            content = base64.b64encode(raw["data"]).decode("ascii")
        else:
            try:
                content = raw["data"].decode("utf-8")
                encoding = "utf-8"
            except UnicodeDecodeError:
                if requested == "text":
                    raise ToolError(
                        "File is not valid UTF-8. Retry with encoding='base64'.",
                        code="not_utf8",
                        details={"path": path, "bytes": len(raw["data"])},
                    )
                encoding = "base64"
                content = base64.b64encode(raw["data"]).decode("ascii")
        data = {
            "ok": True,
            "account": raw["account"],
            "machine": raw["machine"],
            "path": path,
            "bytes": len(raw["data"]),
            "encoding": encoding,
            "content": content,
        }
        return ToolResult(
            text=f"{raw['account']}:{raw['machine']}:{path} ({len(raw['data'])} bytes, {encoding})\n{content}",
            structured=data,
        )

    tools.append(
        Tool(
            name="instabox_read_file",
            title="Read a file from an InstaBox machine",
            description=(
                "Read a file (absolute or relative to /data/home). Returns UTF-8 text or "
                "base64 for binary content. max_bytes defaults to 256 KiB and is capped at 5 MiB."
            ),
            input_schema=_obj(
                {
                    "machine": _MACHINE,
                    "account": _ACCOUNT,
                    "path": {"type": "string"},
                    "max_bytes": {"type": "integer", "minimum": 1, "maximum": 5242880, "default": 262144},
                    "encoding": {"type": "string", "enum": ["auto", "text", "base64"], "default": "auto"},
                },
                required=["machine", "path"],
            ),
            handler=read_file,
            annotations=_read_only(),
        )
    )

    async def write_file(args: Dict[str, Any]) -> ToolResult:
        path = _require_str(args, "path")
        content = _require_text(args, "content")
        encoding = (_optional_str(args, "encoding") or "text").lower()
        if encoding not in {"text", "base64"}:
            raise ToolError("'encoding' must be text or base64.", code="bad_arguments")
        if encoding == "base64":
            try:
                payload = base64.b64decode(content, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ToolError(f"Invalid base64 content: {exc}", code="bad_arguments") from exc
        else:
            payload = content.encode("utf-8")
        resolved = await pool.resolve(_require_str(args, "machine"), _optional_str(args, "account"))
        data = await pool.write_file(
            resolved.machine.id,
            path,
            payload,
            resolved.account,
            mode=_optional_str(args, "mode"),
            parents=_bool_arg(args, "parents", True),
        )
        data["ok"] = True
        return ToolResult(
            text=f"Wrote {len(payload)} bytes to {data['account']}:{data['machine']}:{path}",
            structured=data,
        )

    tools.append(
        Tool(
            name="instabox_write_file",
            title="Write a file to an InstaBox machine",
            description=(
                "Write UTF-8 text or base64-decoded bytes to a machine (atomic replace). "
                "Paths are absolute or relative to /data/home; parents are created by default."
            ),
            input_schema=_obj(
                {
                    "machine": _MACHINE,
                    "account": _ACCOUNT,
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"},
                    "mode": {"type": "string", "description": "Optional chmod-style mode, e.g. '0755'."},
                    "parents": {"type": "boolean", "default": True},
                },
                required=["machine", "path", "content"],
            ),
            handler=write_file,
            annotations=_mutating(destructive=True),
        )
    )

    async def list_snapshots(args: Dict[str, Any]) -> ToolResult:
        data = await pool.list_snapshots(_optional_str(args, "account"))
        lines = [f"{len(data['snapshots'])} snapshot(s)"]
        for item in data["snapshots"]:
            lines.append(
                f"- {item['account']}: {item['name']} ({item['id']}) "
                f"status={item['status']} source={item.get('source_machine_id')}"
            )
        for problem in data["errors"]:
            error = problem["error"]
            lines.append(
                f"- {problem['account']}: ERROR {error.get('code')}: {error.get('message')}"
            )
        return ToolResult(text="\n".join(lines), structured=data)

    tools.append(
        Tool(
            name="instabox_list_snapshots",
            title="List InstaBox snapshots",
            description="List snapshots across the pool (or one account), with status and source machine.",
            input_schema=_obj({"account": _ACCOUNT}),
            handler=list_snapshots,
            annotations=_read_only(),
        )
    )

    async def create_snapshot(args: Dict[str, Any]) -> ToolResult:
        data = await pool.create_snapshot(
            _require_str(args, "machine"),
            _require_str(args, "name"),
            _optional_str(args, "account"),
            description=_optional_str(args, "description"),
            root_only=_bool_arg(args, "root_only", False),
            wait=_bool_arg(args, "wait", True),
            timeout=_float_arg(args, "timeout", 300.0, minimum=1.0, maximum=3600.0) or 300.0,
        )
        snapshot = data["snapshot"]
        return ToolResult(
            text=f"Snapshot {snapshot['name']} ({snapshot['id']}) is {snapshot['status']} "
            f"in {snapshot['account']}",
            structured=data,
            is_error=snapshot["status"] == "failed",
        )

    tools.append(
        Tool(
            name="instabox_create_snapshot",
            title="Snapshot an InstaBox machine",
            description=(
                "Save a machine's system files and /data to a snapshot, then create new "
                "machines from it. By default polls until the snapshot is ready. Free plans "
                "allow 5 snapshots per workspace."
            ),
            input_schema=_obj(
                {
                    "machine": _MACHINE,
                    "account": _ACCOUNT,
                    "name": {"type": "string"},
                    "description": {"type": "string"},
                    "root_only": {"type": "boolean", "default": False, "description": "Save only system files, with empty storage."},
                    "wait": _WAIT,
                    "timeout": _TIMEOUT,
                },
                required=["machine", "name"],
            ),
            handler=create_snapshot,
            annotations=_mutating(),
        )
    )

    async def delete_snapshot(args: Dict[str, Any]) -> ToolResult:
        if args.get("confirm") is not True:
            raise ToolError(
                "Deleting a snapshot is destructive. Pass confirm=true to proceed.",
                code="confirmation_required",
            )
        data = await pool.delete_snapshot(
            _require_str(args, "snapshot_id"), _optional_str(args, "account")
        )
        return ToolResult(text=f"Deleted snapshot {data['deleted']} in {data['account']}", structured=data)

    tools.append(
        Tool(
            name="instabox_delete_snapshot",
            title="Delete an InstaBox snapshot",
            description="Permanently delete a snapshot. Requires confirm=true.",
            input_schema=_obj(
                {
                    "snapshot_id": {"type": "string"},
                    "account": _ACCOUNT,
                    "confirm": {"type": "boolean"},
                },
                required=["snapshot_id", "confirm"],
            ),
            handler=delete_snapshot,
            annotations=_mutating(destructive=True),
        )
    )

    async def restore_machine(args: Dict[str, Any]) -> ToolResult:
        data = await pool.restore_machine(
            _require_str(args, "machine"),
            _optional_str(args, "account"),
            snapshot_id=_optional_str(args, "snapshot_id"),
            stopped=_bool_arg(args, "stopped", False),
            wait=_bool_arg(args, "wait", True),
            timeout=_float_arg(args, "timeout", None),
        )
        machine = data.get("machine") or {}
        return ToolResult(
            text=f"Restored {data['account']}:{data['machine_name']} -> state={machine.get('state')}",
            structured=data,
        )

    tools.append(
        Tool(
            name="instabox_restore_machine",
            title="Restore an InstaBox machine from a snapshot",
            description=(
                "Put a machine's disks back to a snapshot's, in place (same ID and URLs). "
                "This overwrites current /data; use confirm-worthy care."
            ),
            input_schema=_obj(
                {
                    "machine": _MACHINE,
                    "account": _ACCOUNT,
                    "snapshot_id": {"type": "string", "description": "Snapshot ID; omit to use the machine's create-time snapshot."},
                    "stopped": {"type": "boolean", "default": False, "description": "Leave the machine stopped after restoring."},
                    "wait": _WAIT,
                    "timeout": _TIMEOUT,
                },
                required=["machine"],
            ),
            handler=restore_machine,
            annotations=_mutating(destructive=True),
        )
    )

    return ToolRegistry(tools)
