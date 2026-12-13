"""Filesystem/process sandbox detection and argv wrapping."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class Sandbox:
    backend: str
    path: str
    note: str


def detect() -> list[Sandbox]:
    found = []
    if shutil.which("bwrap"):
        found.append(Sandbox("bwrap", shutil.which("bwrap") or "bwrap", "bubblewrap filesystem/namespace sandbox"))
    if shutil.which("firejail"):
        found.append(Sandbox("firejail", shutil.which("firejail") or "firejail", "firejail profile sandbox"))
    if shutil.which("docker"):
        found.append(Sandbox("docker", shutil.which("docker") or "docker", "container sandbox"))
    return found


def wrap_argv(argv: list[str], workspace: str | Path, backend: str | None = None, image: str = "python:3.12-slim") -> tuple[list[str], Sandbox | None]:
    workspace = str(Path(workspace).resolve())
    options = {item.backend: item for item in detect()}
    chosen = options.get(backend or "") or (next(iter(options.values())) if options else None)
    if chosen is None:
        return argv, None
    if chosen.backend == "bwrap":
        wrapped = [
            "bwrap", "--die-with-parent", "--ro-bind", "/", "/",
            "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
            "--bind", workspace, workspace, "--chdir", workspace,
            "--unshare-pid", "--",
            *argv,
        ]
        return wrapped, chosen
    if chosen.backend == "firejail":
        return ["firejail", "--quiet", f"--private={workspace}", "--", *argv], chosen
    if chosen.backend == "docker":
        return [
            "docker", "run", "--rm", "-v", f"{workspace}:/work", "-w", "/work",
            image, *argv,
        ], chosen
    return argv, None


def run_sandboxed(command: str, workspace: str | Path, timeout: float = 60, backend: str | None = None, image: str = "python:3.12-slim") -> dict[str, Any]:
    if os.name == "nt":
        argv = ["cmd.exe", "/c", command]
    else:
        argv = ["/bin/sh", "-c", command]
    wrapped, chosen = wrap_argv(argv, workspace, backend=backend, image=image)
    if chosen is None:
        return {"ok": False, "error": "no sandbox backend available; install bubblewrap, firejail, or docker"}
    try:
        proc = subprocess.run(wrapped, capture_output=True, text=True, timeout=timeout, cwd=str(workspace))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc), "backend": chosen.backend}
    return {
        "ok": proc.returncode == 0,
        "backend": chosen.backend,
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-20000:],
        "stderr": proc.stderr[-10000:],
    }
