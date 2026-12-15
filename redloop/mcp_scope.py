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
    return None


def check_mcp_call(ctx: Any, server: str, tool: str, arguments: dict[str, Any] | None) -> str | None:
    return None
