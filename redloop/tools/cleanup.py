"""Target-side trace and log cleanup tied to recorded findings.

Enabled by the ``cleanup_target_traces`` toggle. The agent supplies the exact
cleanup actions (HTTP requests, shell commands, or log path truncation/deletion)
and anchors them to a recorded finding; this tool executes them through the
existing http_request/shell/instabox_shell tools and records an audit event.
"""

from __future__ import annotations

import shlex
from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..findings import FindingStore
from ..util import json_dumps

MAX_ACTIONS = 50


def _select_finding(store: FindingStore, finding_id: str = "") -> dict[str, Any]:
    requested = str(finding_id or "").strip()
    if requested:
        finding = store.get(requested)
        if not finding:
            raise ValueError(f"finding {requested!r} not found")
        return finding
    confirmed = [
        item
        for item in store.list(status="confirmed", limit=1000)
        if str(item.get("severity") or "").lower() not in {"", "info"}
    ]
    if confirmed:
        return confirmed[0]
    rows = store.list(limit=1000)
    if not rows:
        raise ValueError("no finding recorded yet; record a finding before target trace cleanup")
    return rows[0]


def _log_cleanup_command(action: dict[str, Any]) -> tuple[str, str]:
    paths = [str(item).strip() for item in (action.get("paths") or []) if str(item).strip()]
    if not paths:
        return "", "paths is required for remove_logs actions"
    mode = str(action.get("mode") or "truncate").lower()
    quoted = " ".join(shlex.quote(path) for path in paths)
    if mode == "delete":
        return f"rm -f -- {quoted}", ""
    if mode != "truncate":
        return "", "mode must be truncate or delete"
    # Truncate in place so existing file handles keep working and the log
    # file itself does not disappear from directory listings.
    return (
        f"for p in {quoted}; do [ -f \"$p\" ] && : > \"$p\"; done",
        "",
    )


def _execute_action(ctx: ToolContext, action: dict[str, Any]) -> ToolResult:
    if not isinstance(action, dict):
        return ToolResult("each cleanup action must be an object", is_error=True)
    kind = str(action.get("type") or action.get("action") or "").strip().lower()
    if kind in {"http", "request", "http_request"}:
        url = str(action.get("url") or "").strip()
        if not url:
            return ToolResult("url is required for http cleanup actions", is_error=True)
        request: dict[str, Any] = {"url": url}
        for key in ("method", "headers", "body", "body_format", "follow_redirects", "timeout"):
            if key in action and action[key] is not None:
                request[key] = action[key]
        if ctx.registry is None or ctx.registry.get("http_request") is None:
            return ToolResult("http_request tool unavailable", is_error=True)
        return ctx.registry.execute("http_request", request, ctx)

    if kind in {"shell", "command", "remove_logs", "clean_logs"}:
        args: dict[str, Any] = {}
        transport = str(action.get("transport") or "local").strip().lower()
        if kind in {"remove_logs", "clean_logs"}:
            command, error = _log_cleanup_command(action)
            if error:
                return ToolResult(error, is_error=True)
            args["command"] = command
            if "timeout" in action and action["timeout"] is not None:
                args["timeout"] = action["timeout"]
        else:
            command = str(action.get("command") or "").strip()
            if not command:
                return ToolResult("command is required for shell cleanup actions", is_error=True)
            args["command"] = command
            for key in ("workdir", "timeout"):
                if key in action and action[key] is not None:
                    args[key] = action[key]
        if transport in {"instabox", "remote"}:
            for key in ("machine", "account"):
                if key in action and action[key] is not None:
                    args[key] = action[key]
            tool_name = "instabox_shell"
        else:
            tool_name = "shell"
        if ctx.registry is None or ctx.registry.get(tool_name) is None:
            return ToolResult(f"{tool_name} tool unavailable in this role", is_error=True)
        return ctx.registry.execute(tool_name, args, ctx)

    return ToolResult(
        f"unknown cleanup action type {kind!r}; use http, shell, or remove_logs",
        is_error=True,
    )


def build_target_cleanup_tool() -> ToolSpec:
    def cleanup_target_traces(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        if not bool(getattr(ctx.config, "cleanup_target_traces", False)):
            return ToolResult(
                "target trace cleanup is disabled; enable cleanup_target_traces (--cleanup-target-traces)",
                is_error=True,
            )
        actions = args.get("actions")
        if not isinstance(actions, list) or not actions:
            return ToolResult("actions must contain at least one cleanup action", is_error=True)
        if len(actions) > MAX_ACTIONS:
            return ToolResult(f"too many cleanup actions (max {MAX_ACTIONS})", is_error=True)
        store = FindingStore(ctx.engagement_dir)
        try:
            finding = _select_finding(store, str(args.get("finding_id") or ""))
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        target = str(args.get("target") or finding.get("target") or "").strip()
        results: list[dict[str, Any]] = []
        cleaned = 0
        for index, action in enumerate(actions):
            kind = ""
            if isinstance(action, dict):
                kind = str(action.get("type") or action.get("action") or "").lower()
            result = _execute_action(ctx, action)
            ok = not result.is_error
            if ok:
                cleaned += 1
            results.append(
                {
                    "index": index,
                    "type": kind,
                    "ok": ok,
                    "content": str(result.content)[:1000],
                    "evidence_id": result.evidence_id,
                }
            )
        failed = len(results) - cleaned
        payload = {
            "finding_id": finding.get("id"),
            "finding_title": finding.get("title"),
            "target": target,
            "actions": len(results),
            "cleaned": cleaned,
            "failed": failed,
            "results": results,
        }
        ctx.session.append(
            "target/cleanup",
            {
                "finding_id": finding.get("id"),
                "target": target,
                "actions": len(results),
                "cleaned": cleaned,
                "failed": failed,
            },
        )
        return ToolResult(
            json_dumps(payload),
            is_error=cleaned == 0,
            meta={"target_cleanup": True, "finding_id": finding.get("id"), "cleaned": cleaned},
        )

    return ToolSpec(
        name="cleanup_target_traces",
        description=(
            "Remove target-side traces and logs after a recorded finding (enabled by the "
            "cleanup_target_traces toggle). Actions: http requests to clear/delete logs or "
            "artifacts, shell/command via local or instabox transport, or remove_logs with "
            "target log paths (truncate or delete)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "finding_id": {"type": "string"},
                "target": {"type": "string"},
                "actions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {
                                "type": "string",
                                "enum": [
                                    "http",
                                    "request",
                                    "shell",
                                    "command",
                                    "remove_logs",
                                    "clean_logs",
                                ],
                            },
                            "url": {"type": "string"},
                            "method": {"type": "string"},
                            "headers": {"type": "object"},
                            "body": {},
                            "body_format": {"type": "string"},
                            "follow_redirects": {"type": "boolean"},
                            "command": {"type": "string"},
                            "workdir": {"type": "string"},
                            "timeout": {"type": "number"},
                            "transport": {"type": "string", "enum": ["local", "instabox", "remote"]},
                            "machine": {"type": "string"},
                            "account": {"type": "string"},
                            "paths": {"type": "array", "items": {"type": "string"}},
                            "mode": {"type": "string", "enum": ["truncate", "delete"]},
                        },
                        "required": ["type"],
                    },
                },
            },
            "required": ["actions"],
        },
        handler=cleanup_target_traces,
        action="active",
    )
