"""Browser and intercepting-proxy wrappers for local MCP servers."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from ..evidence import EvidenceStore
from ..mcp_client import ensure_mcp_servers
from ..mcp_scope import check_url
from ..redact import redact_headers, redact_url
from ..tools.base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps


def _mcp(
    ctx: ToolContext,
    manager: Any,
    server: str,
    tool: str,
    arguments: dict[str, Any],
) -> ToolResult:
    if not ctx.config.allow_mcp:
        return ToolResult("MCP is disabled (use --allow-mcp / auto mode)", is_error=True)
    if server not in (ctx.config.mcp_servers or {}):
        return ToolResult(f"MCP server {server!r} is not configured", is_error=True)
    allowed = (ctx.config.mcp_allowed or {}).get(server)
    if allowed is None:
        return ToolResult(f"MCP server {server!r} has no allowlist entry", is_error=True)
    if "*" not in allowed and tool not in allowed:
        return ToolResult(f"MCP tool {server}/{tool} is not allowlisted", is_error=True)
    if ctx.registry is not None:
        result = ctx.registry.execute(
            "mcp_call",
            {"server": server, "tool": tool, "arguments": arguments},
            ctx,
        )
        if not (result.is_error and str(result.content).startswith("Unknown tool: mcp_call")):
            return result
    # Child agent registries omit mcp_call; use the manager directly with the
    # same config/allowlist checks. Server wrappers still scope-check targets.
    if manager is None or not hasattr(manager, "call"):
        return ToolResult("MCP call bridge is unavailable", is_error=True)
    from ..mcp_client import MCPError
    from ..tools.mcp import _content_text

    try:
        raw = manager.call(server, tool, arguments)
    except MCPError as exc:
        return ToolResult(str(exc), is_error=True)
    return ToolResult(
        _content_text(raw),
        is_error=bool(raw.get("isError")),
        meta={"server": server, "tool": tool},
    )


def _parse(content: str) -> dict[str, Any]:
    try:
        value = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def _browser_server(ctx: ToolContext, engine: str, mode: str) -> str:
    specific = f"{engine}-{mode}"
    if specific in (ctx.config.mcp_servers or {}):
        return specific
    if engine in (ctx.config.mcp_servers or {}):
        return engine
    return specific


def _ensure_studio(ctx: ToolContext) -> dict[str, Any]:
    server = (ctx.config.mcp_servers or {}).get("mitm-studio")
    if not isinstance(server, dict):
        return {"ok": False, "error": "mitm-studio is not configured"}
    return ensure_mcp_servers(
        {"mitm-studio": server},
        log_dir=ctx.config.home / "logs",
    ).get("mitm-studio", {"ok": False, "error": "ensure failed"})


def _flow_url(ctx: ToolContext, manager: Any, flow_id: str) -> str:
    if not flow_id:
        return ""
    result = _mcp(ctx, manager, "mitm-studio", "mitm_studio", {"action": "flow", "payload": {"flow_id": flow_id}})
    if result.is_error:
        return ""
    data = _parse(result.content)
    flow = data.get("flow") if isinstance(data.get("flow"), dict) else data
    request = flow.get("request") if isinstance(flow.get("request"), dict) else {}
    return str(flow.get("url") or request.get("url") or "")


def _header_value(headers: Any, name: str) -> str:
    wanted = name.lower()
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == wanted:
                return str(value)
        return ""
    if isinstance(headers, list):
        for item in headers:
            if isinstance(item, (list, tuple)) and len(item) == 2 and str(item[0]).lower() == wanted:
                return str(item[1])
    return ""


def _normalize_http(
    ctx: ToolContext,
    action: str,
    payload: dict[str, Any],
    data: dict[str, Any],
) -> ToolResult:
    method = str(payload.get("method") or "GET").upper()
    url = str(data.get("url") or payload.get("url") or "")
    body = str(data.get("body") or "")
    headers = data.get("headers") or []
    status = data.get("status")
    body_bytes = data.get("body_bytes")
    if not isinstance(body_bytes, int):
        body_bytes = len(body.encode("utf-8", "replace"))
    preview = body[:40000]
    transcript = "\n".join(
        [
            f"{method} {redact_url(url)} HTTP/1.1 (via mitm-studio:{action})",
            "",
            "--- response headers ---",
            *[f"{key}: {value}" for key, value in (headers if isinstance(headers, list) else [])],
            "",
            "--- response body (bounded) ---",
            preview,
        ]
    )
    evidence = EvidenceStore(
        ctx.engagement_dir,
        redact=ctx.config.redact_evidence,
        max_bytes=ctx.config.max_evidence_bytes,
    ).save(
        "http",
        transcript,
        f"{method} {redact_url(url)} -> {status} (mitm-studio)",
        metadata={"status": status, "url": redact_url(url), "method": method, "via": "mitm-studio"},
    )
    payload_out = {
        "status": status,
        "url": redact_url(url),
        "method": method,
        "via": "mitm-studio",
        "content_type": _header_value(headers, "content-type"),
        "headers": redact_headers(headers),
        "body_preview": preview,
        "body_bytes": body_bytes,
        "truncated": bool(data.get("body_truncated")) or len(body) > len(preview),
        "evidence_id": evidence["id"],
        "evidence_sha256": evidence["sha256"],
    }
    return ToolResult(json_dumps(payload_out), meta={"status": status, "evidence_id": evidence["id"]})


def build_browser_tools(manager: Any = None) -> list[ToolSpec]:
    def browser_open(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        decision = ctx.scope.check_url(url)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        engine = str(args.get("engine") or "playwright")
        mode = str(args.get("mode") or "headless")
        server = _browser_server(ctx, engine, mode)
        if server not in (ctx.config.mcp_servers or {}):
            return ToolResult(
                f"MCP browser server {server!r} is not configured. "
                "Enable it in mcp.local.json (playwright-headless or chrome-devtools-headless) "
                "or install it with tool_ensure, then retry.",
                is_error=True,
            )
        if engine == "chrome-devtools":
            return _mcp(ctx, manager, server, "new_page", {"url": url, "background": False})
        return _mcp(ctx, manager, server, "browser_navigate", {"url": url})

    def browser_action(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        engine = str(args.get("engine") or "playwright")
        mode = str(args.get("mode") or "headless")
        server = _browser_server(ctx, engine, mode)
        tool = str(args.get("tool") or "")
        payload = args.get("arguments") or {}
        if not tool:
            return ToolResult("tool is required", is_error=True)
        if not isinstance(payload, dict):
            return ToolResult("arguments must be an object", is_error=True)
        for key in ("url", "href"):
            reason = check_url(ctx, str(payload.get(key) or ""))
            if reason:
                return ToolResult(reason, is_error=True, meta={"scope_denied": True})
        for key in ("urls", "hrefs"):
            values = payload.get(key)
            if isinstance(values, list):
                for value in values:
                    reason = check_url(ctx, str(value or ""))
                    if reason:
                        return ToolResult(reason, is_error=True, meta={"scope_denied": True})
        return _mcp(ctx, manager, server, tool, payload)

    def proxy_control(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        action = str(args.get("action") or "").strip().lower()
        if not action:
            return ToolResult("action is required", is_error=True)
        payload = args.get("payload")
        if payload is not None and not isinstance(payload, dict):
            return ToolResult("payload must be an object", is_error=True)
        payload = dict(payload or {})

        if action == "ensure":
            info = _ensure_studio(ctx)
            return ToolResult(json_dumps(info), is_error=not bool(info.get("ok")))

        if action in {"send", "replay", "replay_flow", "fuzz"}:
            url = str(payload.get("url") or "")
            if not url and action in {"replay", "replay_flow", "fuzz"}:
                flow_id = str(payload.get("flow_id") or payload.get("id") or "")
                url = _flow_url(ctx, manager, flow_id)
                if url:
                    payload["url"] = url
            if not url:
                return ToolResult(
                    f"{action} requires an explicit in-scope url or a known flow_id",
                    is_error=True,
                )
            denial = check_url(ctx, url)
            if denial:
                return ToolResult(denial, is_error=True, meta={"scope_denied": True})
            stealth = getattr(ctx, "stealth", None)
            if (
                stealth is not None
                and getattr(stealth, "enabled", False)
                and action in {"send", "replay"}
            ):
                existing = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
                payload["headers"] = stealth.headers(url, existing)

        result = _mcp(ctx, manager, "mitm-studio", "mitm_studio", {"action": action, "payload": payload})
        if result.is_error:
            return result
        data = _parse(result.content)

        if action in {"send", "replay", "replay_flow"}:
            error = str(data.get("error") or "")
            if data.get("ok") is False and error in {"ConnectError", "studio_proxy_not_running"}:
                if error == "ConnectError":
                    _ensure_studio(ctx)
                start = _mcp(ctx, manager, "mitm-studio", "mitm_studio", {"action": "start", "payload": {}})
                if start.is_error:
                    return start
                result = _mcp(ctx, manager, "mitm-studio", "mitm_studio", {"action": action, "payload": payload})
                if result.is_error:
                    return result
                data = _parse(result.content)
            if data.get("ok") is True:
                return _normalize_http(ctx, action, payload, data)
            if data:
                return ToolResult(json_dumps(data), is_error=True)
        return result

    return [
        ToolSpec(
            name="browser_open",
            description="Open an in-scope URL in Playwright or Chrome DevTools, choosing a headless or headed server profile.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "engine": {"type": "string", "enum": ["playwright", "chrome-devtools"]},
                    "mode": {"type": "string", "enum": ["headless", "headed"]},
                },
                "required": ["url"],
            },
            handler=browser_open,
            action="recon",
        ),
        ToolSpec(
            name="browser_action",
            description="Call a browser MCP tool (snapshot, click, network requests, evaluate) with an explicit engine and mode. URL arguments are scope-checked.",
            parameters={
                "type": "object",
                "properties": {
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                    "engine": {"type": "string", "enum": ["playwright", "chrome-devtools"]},
                    "mode": {"type": "string", "enum": ["headless", "headed"]},
                },
                "required": ["tool"],
            },
            handler=browser_action,
            action="recon",
        ),
        ToolSpec(
            name="proxy_control",
            description=(
                "Preferred HTTP/traffic engine: control MITM Studio. Actions: "
                "ensure; send {method,url,headers?,body?}; replay/replay_flow {flow_id,...}; "
                "flows/search/inspect_flow; api_patterns/openapi {domain}; fuzz {flow_id,target_param,...}; "
                "rules/rule_add/set_request_body/set_response_body/set_header. "
                "send/replay/fuzz are scope-checked and saved as evidence. "
                "If the Studio backend is down, action=ensure starts it."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "payload": {"type": "object"},
                },
                "required": ["action"],
            },
            handler=proxy_control,
            action="recon",
        ),
    ]
