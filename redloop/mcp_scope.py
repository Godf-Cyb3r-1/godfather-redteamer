"""Scope enforcement for MCP-backed traffic tools.

MCP servers are trusted code, but that trust must not become a scope bypass.
Every MCP call that can send or navigate to a target URL is checked here before
the request reaches the server.
"""

from __future__ import annotations

import socket
from typing import Any
from urllib.parse import urlsplit


def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in infos})


def check_url(ctx: Any, url: str) -> str | None:
    """Return a denial reason, or None when the URL is in scope."""
    if not url:
        return None
    try:
        parts = urlsplit(str(url).strip())
    except ValueError:
        return f"SCOPE DENIED: invalid URL {url!r}"
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return f"SCOPE DENIED: unsupported URL {url!r} (http/https only)"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    decision = ctx.scope.check_url(str(url), resolved_ips=_resolve(parts.hostname, port))
    if not decision.allowed:
        return f"SCOPE DENIED: {decision.reason}"
    return None


def _check_payload(ctx: Any, payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    for key in ("url", "href", "target"):
        reason = check_url(ctx, str(payload.get(key) or ""))
        if reason:
            return reason
    for key in ("urls", "hrefs"):
        values = payload.get(key)
        if isinstance(values, list):
            for value in values:
                reason = check_url(ctx, str(value or ""))
                if reason:
                    return reason
    return None


def check_mcp_call(ctx: Any, server: str, tool: str, arguments: dict[str, Any] | None) -> str | None:
    """Check a raw MCP call before dispatch."""
    args = arguments or {}
    server_name = str(server or "").lower()

    if server_name == "mitm-studio":
        action = str(args.get("action") or "").lower()
        payload = args.get("payload") if isinstance(args.get("payload"), dict) else {}
        if action in {"send", "replay", "replay_flow", "fuzz"}:
            url = str(payload.get("url") or "")
            if not url:
                return (
                    "SCOPE DENIED: proxy replay/fuzz without an explicit URL cannot be "
                    "scope-checked. Use proxy_control, which resolves flow_id first."
                )
            return check_url(ctx, url)
        return None

    if server_name.startswith(("playwright", "chrome-devtools")):
        return _check_payload(ctx, args)

    return None
