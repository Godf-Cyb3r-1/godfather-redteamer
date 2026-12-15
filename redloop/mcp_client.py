"""Minimal stdio MCP client (JSON-RPC 2.0) with no third-party dependencies."""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from concurrent.futures import Future, TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any

from .mcp_bundle import expand_server_config
from .util import ensure_dir, json_dumps

PROTOCOL_VERSION = "2025-06-18"
FALLBACK_PROTOCOL = "2024-11-05"


class MCPError(RuntimeError):
    pass


def _endpoint_ready(url: str, timeout: float = 2.0) -> bool:
    """Return True when a local HTTP control endpoint answers."""
    if not url:
        return False
    try:
        import urllib.request

        with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - local control URL
            return 200 <= int(response.status) < 500
    except Exception:
        return False


def ensure_mcp_servers(
    servers: dict[str, Any] | None,
    log_dir: Path | None = None,
    default_timeout: float = 10.0,
) -> dict[str, dict[str, Any]]:
    """Start optional MCP backends declared with an ``ensure`` block.

    A server config may contain::

        "ensure": {"url": "http://127.0.0.1:8082/api/status",
                    "command": ["proot-distro", "login", "ubuntu", "--", "..."],
                    "timeout": 15}

    The command is detached (its own session) and is only started when the URL
    is not already answering. This is used for local consoles such as MITM
    Studio that the MCP server itself does not launch.
    """
    results: dict[str, dict[str, Any]] = {}
    for name, config in (servers or {}).items():
        if not isinstance(config, dict):
            continue
        config = expand_server_config(config)
        ensure = config.get("ensure")
        if not isinstance(ensure, dict):
            continue
        url = str(ensure.get("url") or "")
        if url and _endpoint_ready(url):
            results[name] = {"ok": True, "already": True, "url": url}
            continue
        command = ensure.get("command")
        if not command:
            results[name] = {"ok": False, "error": "ensure command is missing", "url": url}
            continue
        log = ensure_dir(log_dir or Path.home() / ".redloop" / "logs") / f"ensure-{name}.log"
        try:
            with open(log, "ab") as handle:
                proc = subprocess.Popen(
                    [str(part) for part in command],
                    stdout=handle,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
        except OSError as exc:
            results[name] = {"ok": False, "error": str(exc), "log": str(log)}
            continue
        deadline = time.time() + float(ensure.get("timeout") or default_timeout)
        ready = False
        while time.time() < deadline:
            if url and _endpoint_ready(url):
                ready = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.4)
        if not url:
            ready = proc.poll() is None
        results[name] = {
            "ok": ready,
            "pid": proc.pid,
            "url": url,
            "log": str(log),
            **({} if ready else {"error": "ensure target did not become ready"}),
        }
    return results


class MCPClient:
    def __init__(self, name: str, config: dict[str, Any], log_dir: Path | None = None):
        self.name = name
        config = expand_server_config(config if isinstance(config, dict) else {})
        if config.get("type") not in {None, "local", "stdio"}:
            raise MCPError(f"{name}: only local/stdio MCP servers are supported")
        raw_command = config.get("command")
        if isinstance(raw_command, list):
            parts = [str(part) for part in raw_command]
            self.command = parts[0] if parts else ""
            self.args = parts[1:] + [str(a) for a in (config.get("args") or [])]
        else:
            self.command = str(raw_command or "")
            self.args = [str(a) for a in (config.get("args") or [])]
        self.env_extra = {str(k): str(v) for k, v in (config.get("env") or {}).items()}
        self.cwd = config.get("cwd")
        self.log_dir = ensure_dir(log_dir or Path.home() / ".redloop" / "logs")
        self.proc: subprocess.Popen[str] | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._start_lock = threading.Lock()
        self._next_id = 0
        self._pending: dict[int, Future] = {}
        self._stderr_lines: list[str] = []
        self._closed = False
        self._calls = 0
        self._errors = 0
        self._started_at: float | None = None
        self._last_call_ms: float = 0.0

    def start(self) -> None:
        # One client/session per server, shared by every worker. Serialize the
        # first start so concurrent workers never spawn duplicate sessions.
        with self._start_lock:
            if self.proc is not None and self.proc.poll() is None:
                return
            if self._closed:
                raise MCPError(f"MCP server {self.name!r} is closed")
            self._start()

    def _start(self) -> None:
        if not self.command:
            raise MCPError(f"MCP server {self.name!r} has no command")
        env = os.environ.copy()
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.update(self.env_extra)
        try:
            self.proc = subprocess.Popen(
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=env,
                cwd=self.cwd,
            )
        except OSError as exc:
            raise MCPError(f"failed to start {self.name}: {exc}") from exc
        self._stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        try:
            self.request(
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "redloop", "version": "0.1.0"},
                },
                timeout=15,
            )
        except MCPError:
            self.request(
                "initialize",
                {
                    "protocolVersion": FALLBACK_PROTOCOL,
                    "capabilities": {},
                    "clientInfo": {"name": "redloop", "version": "0.1.0"},
                },
                timeout=15,
            )
        self.notify("notifications/initialized", {})
        self._started_at = time.time()

    def _read_stdout(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                msg_id = message.get("id")
                if msg_id is None:
                    continue
                with self._lock:
                    future = self._pending.pop(int(msg_id), None)
                if future is None:
                    continue
                if "error" in message:
                    future.set_exception(MCPError(json_dumps(message["error"])))
                else:
                    future.set_result(message.get("result"))
        except (ValueError, OSError):
            pass

    def _read_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        log_path = self.log_dir / f"mcp-{self.name}.log"
        with open(log_path, "a", encoding="utf-8") as log:
            try:
                for line in self.proc.stderr:
                    self._stderr_lines.append(line.rstrip())
                    self._stderr_lines = self._stderr_lines[-200:]
                    log.write(line)
                    log.flush()
            except (ValueError, OSError):
                pass

    def _send(self, payload: dict[str, Any]) -> None:
        if not self.proc or not self.proc.stdin or self.proc.poll() is not None:
            raise MCPError(f"MCP server {self.name!r} is not running")
        data = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._write_lock:
            assert self.proc.stdin
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict[str, Any], timeout: float = 30) -> Any:
        with self._lock:
            self._next_id += 1
            req_id = self._next_id
            future: Future = Future()
            self._pending[req_id] = future
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        try:
            return future.result(timeout=timeout)
        except FutureTimeout as exc:
            with self._lock:
                self._pending.pop(req_id, None)
            raise MCPError(f"MCP request {method} timed out after {timeout}s") from exc

    def list_tools(self) -> list[dict[str, Any]]:
        self.start()
        tools: list[dict[str, Any]] = []
        cursor = None
        for _ in range(20):
            params = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params, timeout=20) or {}
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any], timeout: float = 120) -> dict[str, Any]:
        self.start()
        started = time.monotonic()
        try:
            result = self.request(
                "tools/call",
                {"name": name, "arguments": arguments or {}},
                timeout=timeout,
            )
        except Exception:
            with self._lock:
                self._errors += 1
            raise
        finally:
            with self._lock:
                self._calls += 1
                self._last_call_ms = (time.monotonic() - started) * 1000.0
        return result or {}

    def stats(self) -> dict[str, Any]:
        with self._lock:
            calls, errors, last_ms, started_at = (
                self._calls,
                self._errors,
                self._last_call_ms,
                self._started_at,
            )
        return {
            "name": self.name,
            "pid": self.proc.pid if self.proc is not None and self.proc.poll() is None else None,
            "running": bool(self.proc is not None and self.proc.poll() is None),
            "started_at": started_at,
            "calls": calls,
            "errors": errors,
            "last_call_ms": round(last_ms, 1),
        }

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=2)
                except Exception:
                    pass
            for thread in (self._stdout_thread, self._stderr_thread):
                if thread is not None:
                    try:
                        thread.join(timeout=2)
                    except Exception:
                        pass
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if stream:
                        stream.close()
                except Exception:
                    pass


class MCPManager:
    def __init__(
        self,
        servers: dict[str, Any],
        log_dir: Path | None = None,
        extra_env: dict[str, Any] | None = None,
    ):
        self.servers = servers
        self.log_dir = log_dir
        self.extra_env = {
            str(key): str(value)
            for key, value in (extra_env or {}).items()
            if value not in (None, "")
        }
        self._clients: dict[str, MCPClient] = {}
        self._lock = threading.Lock()

    def enabled(self) -> list[str]:
        return [name for name, cfg in self.servers.items() if (cfg or {}).get("enabled", True)]

    def client(self, name: str) -> MCPClient:
        if name not in self.servers:
            raise MCPError(f"MCP server {name!r} is not configured")
        cfg = self.servers[name] or {}
        if not cfg.get("enabled", True):
            raise MCPError(f"MCP server {name!r} is disabled")
        with self._lock:
            if name not in self._clients:
                client_cfg = dict(cfg)
                if self.extra_env:
                    merged_env = dict(client_cfg.get("env") or {})
                    merged_env = {**self.extra_env, **merged_env}
                    client_cfg["env"] = merged_env
                self._clients[name] = MCPClient(name, client_cfg, log_dir=self.log_dir)
            return self._clients[name]

    def list_tools(self, name: str) -> list[dict[str, Any]]:
        return self.client(name).list_tools()

    def call(self, name: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.client(name).call_tool(tool, arguments)

    def summaries(self) -> list[str]:
        rows = []
        for name in self.enabled():
            cfg = self.servers[name]
            rows.append(f"{name} ({cfg.get('command', '?')})")
        return rows

    def stats(self) -> dict[str, Any]:
        with self._lock:
            clients = list(self._clients.values())
        rows = {client.name: client.stats() for client in clients}
        return {
            "running": sum(1 for row in rows.values() if row.get("running")),
            "sessions": len(rows),
            "servers": rows,
        }

    def close_all(self) -> None:
        with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for client in clients:
            client.close()
