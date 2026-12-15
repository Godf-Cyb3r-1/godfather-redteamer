"""Local shell tool. Powerful, so policy defaults to asking."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..certs import runtime_bundle_for_config, sanitize_runtime
from ..util import json_dumps, truncate


def build_shell_tool() -> ToolSpec:
    def shell(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        command = str(args.get("command") or "").strip()
        if not command:
            return ToolResult("command is required", is_error=True)
        if len(command) > 20_000:
            return ToolResult("command is too long", is_error=True)

        workdir = Path(str(args.get("workdir") or ctx.config.workspace)).expanduser()
        if not workdir.is_absolute():
            workdir = (Path(ctx.config.workspace) / workdir).resolve()
        if not workdir.is_dir():
            return ToolResult(f"workdir is not a directory: {workdir}", is_error=True)

        timeout = float(args.get("timeout") or 30)
        timeout = min(max(timeout, 1), 300)

        env = {k: os.environ[k] for k in ctx.config.env_allow if k in os.environ}
        env.setdefault("PATH", os.environ.get("PATH", ""))
        env["PYTHONUNBUFFERED"] = "1"
        # Never hand provider credentials to a child process.
        for key in list(env):
            if key.startswith(("REDLOOP_", "OPENAI_", "ANTHROPIC_", "DEEPSEEK_")):
                env.pop(key, None)
        cert_runtime = runtime_bundle_for_config(ctx.config)
        if cert_runtime.get("active"):
            for key, value in (cert_runtime.get("local_env") or {}).items():
                if value:
                    env[str(key)] = str(value)

        if os.name == "nt":
            shell_argv = [os.environ.get("COMSPEC", "cmd.exe"), "/c", command]
        else:
            shell_argv = ["/bin/sh", "-c", command]

        started = time.monotonic()
        try:
            proc = subprocess.run(
                shell_argv,
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            elapsed = int((time.monotonic() - started) * 1000)
            stdout = truncate(proc.stdout or "", 60_000)
            stderr = truncate(proc.stderr or "", 30_000)
            payload = {
                "exit_code": proc.returncode,
                "cwd": str(workdir),
                "duration_ms": elapsed,
                "stdout": stdout,
                "stderr": stderr,
            }
            if cert_runtime.get("active"):
                payload["cert_auth"] = sanitize_runtime(cert_runtime)
            return ToolResult(json_dumps(payload), is_error=proc.returncode != 0, meta={"exit_code": proc.returncode})
        except subprocess.TimeoutExpired as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            out = exc.stdout or ""
            err = exc.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            return ToolResult(
                json_dumps(
                    {
                        "exit_code": None,
                        "cwd": str(workdir),
                        "duration_ms": elapsed,
                        "timeout": timeout,
                        "stdout": truncate(out, 30_000),
                        "stderr": truncate(err, 10_000),
                    }
                ),
                is_error=True,
                meta={"timeout": True},
            )

    return ToolSpec(
        name="shell",
        description="Run a shell command on the operator host (cwd defaults to the workspace). Requires approval unless configured otherwise.",
        parameters={
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "workdir": {"type": "string"},
                "timeout": {"type": "number"},
            },
            "required": ["command"],
        },
        handler=shell,
        action="shell",
        active=False,
    )
