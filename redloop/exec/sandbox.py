"""Filesystem/process sandbox detection and argv wrapping."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..certs import sanitize_runtime


@dataclass
class Sandbox:
    backend: str
    path: str
    note: str


def detect() -> list[Sandbox]:
    found = []
    if shutil.which("docker"):
        found.append(Sandbox("docker", shutil.which("docker") or "docker", "container sandbox"))
    if shutil.which("bwrap"):
        found.append(Sandbox("bwrap", shutil.which("bwrap") or "bwrap", "bubblewrap filesystem/namespace sandbox"))
    if shutil.which("firejail"):
        found.append(Sandbox("firejail", shutil.which("firejail") or "firejail", "firejail profile sandbox"))
    return found


def wrap_argv(
    argv: list[str],
    workspace: str | Path,
    backend: str | None = None,
    image: str = "python:3.12-slim",
    cert_runtime: dict[str, Any] | None = None,
) -> tuple[list[str], Sandbox | None]:
    workspace = str(Path(workspace).resolve())
    options = {item.backend: item for item in detect()}
    chosen = options.get(backend or "") or (next(iter(options.values())) if options else None)
    if chosen is None:
        return argv, None
    active_cert = bool(cert_runtime and cert_runtime.get("active"))
    cert_dir = str(((cert_runtime or {}).get("local") or {}).get("dir") or "") if active_cert else ""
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
        extra = [f"--read-only={cert_dir}"] if active_cert and cert_dir else []
        return ["firejail", "--quiet", f"--private={workspace}", *extra, "--", *argv], chosen
    if chosen.backend == "docker":
        wrapped = [
            "docker", "run", "--rm", "-v", f"{workspace}:/work", "-w", "/work",
        ]
        if active_cert and cert_dir:
            wrapped.extend(["-v", f"{cert_dir}:/redloop-certs:ro"])
            for key, value in sorted((cert_runtime.get("container_env") or {}).items()):
                if value not in (None, ""):
                    wrapped.extend(["-e", f"{key}={value}"])
        wrapped.extend([image, *argv])
        return wrapped, chosen
    return argv, None


def run_sandboxed(
    command: str,
    workspace: str | Path,
    timeout: float = 60,
    backend: str | None = None,
    image: str = "python:3.12-slim",
    cert_runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if os.name == "nt":
        argv = ["cmd.exe", "/c", command]
    else:
        argv = ["/bin/sh", "-c", command]
    wrapped, chosen = wrap_argv(argv, workspace, backend=backend, image=image, cert_runtime=cert_runtime)
    if chosen is None:
        return {"ok": False, "error": "no sandbox backend available; install bubblewrap, firejail, or docker"}
    env = os.environ.copy()
    active_cert = bool(cert_runtime and cert_runtime.get("active"))
    if active_cert and chosen.backend != "docker":
        for key, value in (cert_runtime.get("local_env") or {}).items():
            if value not in (None, ""):
                env[str(key)] = str(value)
    try:
        proc = subprocess.run(
            wrapped,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(workspace),
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc), "backend": chosen.backend}
    result: dict[str, Any] = {
        "ok": proc.returncode == 0,
        "backend": chosen.backend,
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-20000:],
        "stderr": proc.stderr[-10000:],
    }
    if active_cert:
        result["cert_auth"] = sanitize_runtime(cert_runtime)
        if chosen.backend == "docker":
            result["cert_auth"]["mounted_at"] = "/redloop-certs"
    return result
