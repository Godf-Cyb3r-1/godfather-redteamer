"""Minimal MCP stdio server.

The official MCP Python SDK depends on pydantic-core/rpds-py, which need a Rust
toolchain on platforms without prebuilt wheels (notably Termux/Android).  MCP's
stdio transport is newline-delimited JSON-RPC 2.0, so this module implements the
small surface a tools-only server needs with no third-party dependencies.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any, Dict, Optional

from . import __version__
from .tools import ToolRegistry, ToolResult

logger = logging.getLogger("tool_enforcer_mcp")

# Newest first. If a client asks for one of these, echo it; otherwise answer with
# the newest revision this server implements.
SUPPORTED_PROTOCOLS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
LATEST_PROTOCOL = SUPPORTED_PROTOCOLS[0]

INSTRUCTIONS = """\
Tool Enforcer maps bug-bounty and security-testing tasks to the right CLI tools,
then gives verified, OS-specific install recipes.

Typical flow:
1. system_info - detect OS, Termux, package managers, and PATH hints.
2. recommend_tools or search_tools - map the task to a tool class.
3. get_tool - read the full record, keywords, links, and per-OS install plans.
4. install_plan - ordered commands for the current OS; nothing is executed.
5. check_tools or audit_toolchain - verify what is already installed.
6. verify_tool_link - live-check a stale or failing source link.

The catalog is derived from vavkamil/awesome-bugbounty-tools and extended with
curated install recipes. Install plans never run automatically: the server is a
read-only advisor. GUI/Burp extensions and datasets are reported as unknown by
check_tools because they have no CLI entry point on PATH.

OS values: linux, macos, termux, windows.
Profiles: essentials, recon, web, api, cloud, secrets.
"""


def _jsonrpc_error(request_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _jsonrpc_result(request_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


class McpServer:
    def __init__(
        self,
        registry: ToolRegistry,
        *,
        name: str = "tool-enforcer",
        version: str = __version__,
        instructions: str = INSTRUCTIONS,
    ) -> None:
        self.registry = registry
        self.name = name
        self.version = version
        self.instructions = instructions
        self._write_lock = asyncio.Lock()
        self._shutdown = False
        self._tasks: set = set()

    # ------------------------------------------------------------------
    # Request handling (also directly testable without stdio)
    # ------------------------------------------------------------------
    async def handle_message(self, message: Any) -> Optional[Any]:
        if isinstance(message, list):
            responses = []
            for item in message:
                response = await self.handle_message(item)
                if response is not None:
                    responses.append(response)
            return responses or None

        if not isinstance(message, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request: expected an object")

        method = message.get("method")
        if not isinstance(method, str):
            return _jsonrpc_error(message.get("id"), -32600, "Invalid Request: missing method")

        is_notification = "id" not in message
        request_id = message.get("id")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            if is_notification:
                return None
            return _jsonrpc_error(request_id, -32602, "Invalid params: expected an object")

        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL
            logger.info(
                "initialize client=%s protocol=%s -> %s",
                (params.get("clientInfo") or {}).get("name", "?"),
                requested,
                version,
            )
            return _jsonrpc_result(
                request_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": self.name, "version": self.version},
                    "instructions": self.instructions,
                },
            )

        if method == "ping":
            return _jsonrpc_result(request_id, {})

        if method == "tools/list":
            return _jsonrpc_result(
                request_id,
                {"tools": [tool.describe() for tool in self.registry.tools]},
            )

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(name, str):
                return _jsonrpc_error(request_id, -32602, "Invalid params: 'name' must be a string")
            if not isinstance(arguments, dict):
                return _jsonrpc_error(request_id, -32602, "Invalid params: 'arguments' must be an object")
            result: ToolResult = await self.registry.invoke(name, arguments)
            payload: Dict[str, Any] = {
                "content": [{"type": "text", "text": result.text}],
                "isError": bool(result.is_error),
                "structuredContent": result.structured,
            }
            return _jsonrpc_result(request_id, payload)

        if method in ("resources/list", "resources/templates/list", "prompts/list"):
            key = {
                "resources/list": "resources",
                "resources/templates/list": "resourceTemplates",
                "prompts/list": "prompts",
            }[method]
            return _jsonrpc_result(request_id, {key: []})

        if method == "logging/setLevel":
            return _jsonrpc_result(request_id, {})

        if method in ("notifications/initialized", "notifications/cancelled", "notifications/exit"):
            if method == "notifications/exit":
                self._shutdown = True
            return None

        if is_notification:
            logger.debug("ignoring unknown notification %s", method)
            return None

        return _jsonrpc_error(request_id, -32601, f"Method not found: {method}")

    # ------------------------------------------------------------------
    # stdio transport
    # ------------------------------------------------------------------
    async def _send(self, payload: Any) -> None:
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        async with self._write_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    async def _handle_and_send(self, message: Any) -> None:
        try:
            response = await self.handle_message(message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - never kill the transport
            logger.exception("request handler crashed")
            request_id = message.get("id") if isinstance(message, dict) else None
            response = _jsonrpc_error(request_id, -32603, f"Internal error: {exc}")
        if response is not None:
            await self._send(response)

    async def run_stdio(self) -> None:
        logger.info("serving MCP over stdio (%s v%s)", self.name, self.version)
        loop = asyncio.get_running_loop()
        try:
            while not self._shutdown:
                line = await loop.run_in_executor(None, sys.stdin.buffer.readline)
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError as exc:
                    logger.warning("invalid JSON on stdin: %s", exc)
                    await self._send(_jsonrpc_error(None, -32700, "Parse error"))
                    continue
                task = asyncio.create_task(self._handle_and_send(message))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass
        finally:
            if self._tasks:
                await asyncio.gather(*self._tasks, return_exceptions=True)
            logger.info("stdio loop ended")
