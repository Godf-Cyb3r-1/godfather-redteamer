#!/usr/bin/env python3
"""Single entry point for every RedLoop bundled MCP server.

Usage: ``{python} {bundle}/launcher.py <server> [server args...]``.

Each server prefers its real/bundled runtime and transparently falls back to a
built-in Python implementation when an optional external binary (Node,
Chromium, proot MITM Studio, graphicle, SurrealDB) is not present.
"""

from __future__ import annotations

import json
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve()
_PACKAGE_PARENT = _HERE.parents[2] if len(_HERE.parents) >= 3 else _HERE.parent
if str(_PACKAGE_PARENT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_PARENT))

from redloop.mcp_bundle import (  # noqa: E402
    JS_SERVERS_DIR,
    availability_report,
    ensure_browser_runtime,
    ensure_node_runtime,
    find_chromium,
    find_graphicle_binary,
    find_mitm_backend,
    find_node,
    find_surreal_binary,
    install_python_path,
)


def _warn(message: str) -> None:
    print(f"[redloop-mcp] {message}", file=sys.stderr)


sys.dont_write_bytecode = True
for _stream_name in ("stdin", "stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _force_fallback() -> bool:
    return os.environ.get("REDLOOP_MCP_FORCE_FALLBACK", "").strip().lower() in {"1", "true", "yes", "on"}


def _run_python_module(module: str, rest: list[str], env_defaults: dict[str, str] | None = None) -> None:
    install_python_path()
    for key, value in (env_defaults or {}).items():
        os.environ.setdefault(key, value)
    sys.argv = [module, *rest]
    runpy.run_module(module, run_name="__main__", alter_sys=True)


def _exec(argv: list[str], env: dict[str, str] | None = None) -> None:
    os.execvpe(argv[0], argv, env or os.environ.copy())


def _merge_extra_args(base: list[str], extra: list[str], value_flags: set[str], drop_flags: set[str] | None = None) -> list[str]:
    drop = drop_flags or set()
    present = {token for token in base if token.startswith("--") and "=" not in token and token not in value_flags}
    out = list(base)
    index = 0
    while index < len(extra):
        token = extra[index]
        if token in drop:
            index += 1
            continue
        if token in value_flags and index + 1 < len(extra):
            index += 2
            continue
        if token.startswith("--") and "=" in token:
            key = token.split("=", 1)[0]
            if key in {"--executablePath", "--userDataDir"} or token in out:
                index += 1
                continue
            out.append(token)
            index += 1
            continue
        if token in present or token in out:
            index += 1
            continue
        out.append(token)
        index += 1
    return out


def _launch_node_server(server: str, rest: list[str]) -> bool:
    node = find_node()
    if _force_fallback() or not node:
        return False
    try:
        runtime = ensure_node_runtime()
    except Exception as exc:  # noqa: BLE001
        _warn(f"could not prepare bundled Node runtime for {server}: {exc}; using builtin fallback")
        return False
    if server == "aegis-scope":
        entry = runtime / "scope-broker" / "server.mjs"
    else:
        entry = runtime / "aegis-report" / "dist" / "server.js"
    if not entry.exists():
        _warn(f"bundled entry missing for {server}: {entry}; using builtin fallback")
        return False
    try:
        _exec([node, str(entry), *rest])
    except OSError as exc:
        _warn(f"could not start Node for {server}: {exc}; using builtin fallback")
        return False
    return True


def _launch_graphicle(rest: list[str]) -> None:
    if not _force_fallback() and os.environ.get("REDLOOP_GRAPHICLE_FALLBACK", "").lower() not in {"1", "true", "yes"}:
        binary = find_graphicle_binary()
        if binary:
            try:
                _exec([binary, *rest])
            except OSError as exc:
                _warn(f"graphicle binary failed to start ({exc}); using builtin local index")
    from redloop.mcp_bundle.fallbacks import graphicle as fallback

    fallback.main(rest)


def _launch_mitm_studio(rest: list[str]) -> None:
    backend = None if _force_fallback() else find_mitm_backend()
    if backend:
        command = list(backend["command"]) + rest
        env = os.environ.copy()
        if backend.get("kind") == "proot":
            env.setdefault("PROOT_NO_SECCOMP", "0")
        try:
            _exec(command, env)
        except OSError as exc:
            _warn(f"native mitm backend failed to start ({exc}); using builtin HTTP fallback")
    from redloop.mcp_bundle.fallbacks import mitm_studio as fallback

    fallback.main()


def _launch_mitm_ensure(rest: list[str]) -> None:
    backend = None if _force_fallback() else find_mitm_backend()
    if backend and backend.get("ensure_command"):
        env = os.environ.copy()
        env.setdefault("PROOT_NO_SECCOMP", "0")
        try:
            _exec(list(backend["ensure_command"]) + rest, env)
        except OSError as exc:
            _warn(f"native mitm ensure failed ({exc}); starting builtin status endpoint")
    from redloop.mcp_bundle.fallbacks.mitm_studio import run_status_server

    raise SystemExit(run_status_server(rest))


def _surreal_usable(binary: str) -> bool:
    if os.environ.get("REDLOOP_SURREAL_REAL", "").lower() in {"0", "false", "no"}:
        return False
    try:
        result = subprocess.run(
            [binary, "version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return result.returncode == 0
    except Exception:
        return False


def _launch_surrealdb(rest: list[str]) -> None:
    if not rest or rest[0] != "mcp":
        # Non-MCP CLI invocations (version/import/etc.) should try the real binary only.
        binary = find_surreal_binary()
        if binary:
            try:
                _exec([binary, *rest])
            except OSError:
                pass
        _warn("native surreal binary is unavailable; only the built-in MCP fallback is supported")
        raise SystemExit(2)
    binary = None if _force_fallback() else find_surreal_binary()
    if binary and _surreal_usable(binary):
        try:
            _exec([binary, *rest])
        except OSError as exc:
            _warn(f"surreal binary failed to start ({exc}); using builtin JSON fallback")
    from redloop.mcp_bundle.fallbacks import surrealdb as fallback

    fallback.main(rest[1:])


def _launch_browser(engine: str, rest: list[str]) -> None:
    headed = "--redloop-headed" in rest
    rest = [token for token in rest if token != "--redloop-headed"]
    node = None if _force_fallback() else find_node()
    chromium = None if _force_fallback() else find_chromium()
    if node and chromium:
        try:
            runtime = ensure_browser_runtime()
            if engine == "playwright":
                entry = runtime / "@playwright" / "mcp" / "cli.js"
            else:
                entry = runtime / "chrome-devtools-mcp" / "out" / "Default" / "gen" / "src" / "bin" / "chrome-devtools-mcp.js"
            if entry.exists():
                env = os.environ.copy()
                prefix = env.get("PREFIX", "/data/data/com.termux/files/usr")
                home = env.get("HOME") or str(Path.home())
                env["HOME"] = home
                env.setdefault("TMPDIR", str(Path(prefix) / "tmp"))
                env["PATH"] = f"{prefix}/bin:/system/bin:" + env.get("PATH", "")
                redloop_home = env.get("REDLOOP_HOME") or str(Path.home() / ".redloop")
                env.setdefault(
                    "PLAYWRIGHT_MCP_OUTPUT_DIR",
                    str(Path(redloop_home) / "mcp-output" / "playwright"),
                )
                persist = env.get("MCP_BROWSER_PERSIST") == "1"
                if engine == "playwright":
                    shim = runtime / "android-platform-shim.cjs"
                    option = f"--require {shim}"
                    existing = env.get("NODE_OPTIONS", "")
                    if option not in existing:
                        env["NODE_OPTIONS"] = (existing + " " + option).strip()
                    base = [] if headed else ["--headless"]
                    base.append("--no-sandbox")
                    if persist:
                        base += [
                            "--user-data-dir",
                            str(Path(home) / ".cache" / "mcp-browsers" / "playwright-profile"),
                        ]
                    else:
                        base.append("--isolated")
                    base += ["--executable-path", chromium]
                    args = _merge_extra_args(
                        base,
                        rest,
                        {"--executable-path", "--user-data-dir"},
                        drop_flags={"--headless"} if headed else None,
                    )
                else:
                    base = [] if headed else ["--headless"]
                    if persist:
                        base += ["--userDataDir", str(Path(home) / ".cache" / "mcp-browsers" / "chrome-devtools-profile")]
                    else:
                        base.append("--isolated")
                    base += [
                        "--executablePath",
                        chromium,
                        "--chromeArg=--no-sandbox",
                        "--chromeArg=--disable-dev-shm-usage",
                        "--chromeArg=--disable-gpu",
                        "--usageStatistics=false",
                        "--performanceCrux=false",
                    ]
                    drop = set()
                    if persist:
                        drop.add("--isolated")
                    if headed:
                        drop.add("--headless")
                    args = _merge_extra_args(
                        base,
                        rest,
                        {"--executablePath", "--userDataDir"},
                        drop_flags=drop or None,
                    )
                _exec([node, str(entry), *args], env)
        except OSError as exc:
            _warn(f"{engine} MCP runtime failed to start ({exc}); using builtin browser fallback")
        except Exception as exc:  # noqa: BLE001
            _warn(f"{engine} browser runtime unavailable ({exc}); using builtin browser fallback")
    else:
        missing = []
        if not node:
            missing.append("node")
        if not chromium:
            missing.append("chromium")
        _warn(f"{engine}: {', '.join(missing)} not found; using builtin browser fallback")
    from redloop.mcp_bundle.fallbacks import browser as fallback

    fallback.main(engine, rest)


def _doctor() -> int:
    print(json.dumps(availability_report(), indent=2, default=str))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if not args:
        print("usage: launcher.py <server> [args...]", file=sys.stderr)
        return 2
    server = args[0].strip().lower().replace("_", "-")
    rest = args[1:]
    if server in {"doctor", "info", "selftest"}:
        return _doctor()
    if server == "payload-gen-helper":
        _run_python_module(
            "payload_gen_helper.mcp_server",
            rest,
            {"PAYLOAD_HELPER_LOG": "WARNING"},
        )
        return 0
    if server == "skills-picker":
        index = Path(__file__).resolve().parent / "servers" / "python" / "skills_picker" / "data" / "skills_index.json"
        _run_python_module(
            "skills_picker.mcp_server",
            rest,
            {"SKILLS_PICKER_INDEX": str(index), "SKILLS_PICKER_LOG": "WARNING"},
        )
        return 0
    if server == "tool-enforcer":
        _run_python_module("tool_enforcer_mcp", rest, {"TOOL_ENFORCER_LOG": "WARNING"})
        return 0
    if server == "instabox-pool":
        _run_python_module("instabox_pool_mcp", rest)
        return 0
    if server == "aegis-scope":
        if _launch_node_server("aegis-scope", rest):
            return 0
        from redloop.mcp_bundle.fallbacks import aegis_scope as fallback

        fallback.main()
        return 0
    if server == "aegis-report":
        if _launch_node_server("aegis-report", rest):
            return 0
        from redloop.mcp_bundle.fallbacks import aegis_report as fallback

        fallback.main()
        return 0
    if server == "graphicle":
        _launch_graphicle(rest)
        return 0
    if server == "mitm-studio":
        _launch_mitm_studio(rest)
        return 0
    if server == "mitm-ensure":
        _launch_mitm_ensure(rest)
        return 0
    if server == "surrealdb":
        _launch_surrealdb(rest)
        return 0
    if server == "playwright":
        _launch_browser("playwright", rest)
        return 0
    if server == "chrome-devtools":
        _launch_browser("chrome-devtools", rest)
        return 0
    print(f"unknown bundled MCP server: {args[0]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
