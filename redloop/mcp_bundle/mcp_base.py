"""Tiny dependency-free MCP stdio server helper used by bundled fallbacks."""

from __future__ import annotations

import json
import sys
import traceback
from typing import Any, Callable

SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL = SUPPORTED_PROTOCOLS[0]


def json_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


def ok(value: Any = "") -> tuple[str, bool]:
    return json_text(value), False


def fail(value: Any = "") -> tuple[str, bool]:
    return json_text(value), True


def tool(name: str, description: str, properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _call_result(value: Any) -> dict[str, Any]:
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[1], bool):
        text, is_error = value
    else:
        text, is_error = json_text(value), False
    result: dict[str, Any] = {
        "content": [{"type": "text", "text": text if isinstance(text, str) else json_text(text)}],
    }
    if is_error:
        result["isError"] = True
    return result


class StdioServer:
    def __init__(
        self,
        name: str,
        version: str,
        tools: list[dict[str, Any]],
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        instructions: str = "",
    ) -> None:
        self.name = name
        self.version = version
        self.tools = tools
        self.handlers = handlers
        self.instructions = instructions

    def dispatch(self, message: Any) -> Any:
        if isinstance(message, list):
            replies = [self.dispatch(item) for item in message]
            return [reply for reply in replies if reply is not None] or None
        if not isinstance(message, dict):
            return _error(None, -32600, "Invalid Request")
        method = message.get("method")
        request_id = message.get("id")
        is_notification = "id" not in message
        if not isinstance(method, str):
            return None if is_notification else _error(request_id, -32600, "Invalid Request: missing method")
        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return None if is_notification else _error(request_id, -32602, "Invalid params")

        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in SUPPORTED_PROTOCOLS else LATEST_PROTOCOL
            info: dict[str, Any] = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": self.name, "version": self.version},
            }
            if self.instructions:
                info["instructions"] = self.instructions
            return _result(
                request_id,
                info,
            )
        if method in ("notifications/initialized", "notifications/cancelled", "notifications/exit"):
            return None
        if is_notification:
            return None
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": self.tools})
        if method in ("resources/list",):
            return _result(request_id, {"resources": []})
        if method in ("prompts/list",):
            return _result(request_id, {"prompts": []})
        if method == "tools/call":
            name = str(params.get("name") or "")
            arguments = params.get("arguments")
            if not isinstance(arguments, dict):
                arguments = {}
            handler = self.handlers.get(name)
            if handler is None:
                return _result(
                    request_id,
                    _call_result(("Unknown tool: " + name, True)),
                )
            try:
                value = handler(arguments)
            except Exception as exc:  # noqa: BLE001 - keep the transport alive
                traceback.print_exc(file=sys.stderr)
                return _result(
                    request_id,
                    _call_result((f"{type(exc).__name__}: {exc}", True)),
                )
            return _result(request_id, _call_result(value))
        return _error(request_id, -32601, f"Method not found: {method}")

    def serve(self) -> None:
        for stream_name in ("stdin", "stdout", "stderr"):
            stream = getattr(sys, stream_name, None)
            if hasattr(stream, "reconfigure"):
                try:
                    stream.reconfigure(encoding="utf-8", errors="replace")
                except Exception:
                    pass
        try:
            for raw in sys.stdin.buffer:
                line = raw.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    sys.stdout.write(json.dumps(_error(None, -32700, "Parse error")) + "\n")
                    sys.stdout.flush()
                    continue
                reply = self.dispatch(message)
                if reply is not None:
                    sys.stdout.write(json.dumps(reply, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
                    sys.stdout.flush()
        except (BrokenPipeError, KeyboardInterrupt):
            pass
