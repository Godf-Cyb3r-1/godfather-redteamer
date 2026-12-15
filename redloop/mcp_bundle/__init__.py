"""Self-contained MCP server bundle shipped inside the RedLoop repository.

Every configured MCP server is launchable from this package.  Pure-Python
servers and fallbacks live in source form; the few JavaScript runtimes are
stored as compressed archives and extracted lazily into
``$REDLOOP_HOME/mcp-runtime``.  No machine-specific absolute paths are needed
in ``mcp.local.json``.

Supported command tokens:

``{bundle}``         directory containing this package
``{python}``         Python interpreter running RedLoop
``{redloop_home}``   RedLoop data home (``$REDLOOP_HOME`` or ``~/.redloop``)
``{home}``           the user's home directory
``{cwd}``            current working directory
"""

from __future__ import annotations

import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

BUNDLE_DIR = Path(__file__).resolve().parent
ARCHIVES_DIR = BUNDLE_DIR / "archives"
PY_SERVERS_DIR = BUNDLE_DIR / "servers" / "python"
PY_VENDOR_DIR = PY_SERVERS_DIR / "_vendor"
JS_SERVERS_DIR = BUNDLE_DIR / "servers" / "js"
BROWSER_SERVERS_DIR = BUNDLE_DIR / "servers" / "browsers"
FALLBACKS_DIR = BUNDLE_DIR / "fallbacks"


def default_redloop_home() -> Path:
    value = os.environ.get("REDLOOP_HOME")
    if value:
        return Path(value).expanduser()
    return Path.home() / ".redloop"


def bundle_tokens(home: Path | str | None = None) -> dict[str, str]:
    python = os.environ.get("REDLOOP_PYTHON") or sys.executable or shutil.which("python3") or "python3"
    target_home = Path(home).expanduser() if home else default_redloop_home()
    return {
        "{bundle}": str(BUNDLE_DIR),
        "{python}": str(python),
        "{redloop_home}": str(target_home),
        "{home}": str(Path.home()),
        "{cwd}": str(Path.cwd()),
    }


def _expand(value: Any, tokens: dict[str, str]) -> Any:
    if isinstance(value, str):
        for token, replacement in tokens.items():
            if token in value:
                value = value.replace(token, replacement)
        return value
    if isinstance(value, list):
        return [_expand(item, tokens) for item in value]
    if isinstance(value, tuple):
        return [_expand(item, tokens) for item in value]
    if isinstance(value, dict):
        return {str(key): _expand(item, tokens) for key, item in value.items()}
    return value


def expand_server_config(server: dict[str, Any], home: Path | str | None = None) -> dict[str, Any]:
    """Return a copy of one MCP server config with bundle tokens resolved."""
    if not isinstance(server, dict):
        return server
    tokens = bundle_tokens(home)
    expanded = dict(server)
    for key in ("command", "args", "env", "cwd", "ensure"):
        if key in expanded:
            expanded[key] = _expand(expanded[key], tokens)
    return expanded


def expand_servers(servers: dict[str, Any] | None, home: Path | str | None = None) -> dict[str, Any]:
    if not isinstance(servers, dict):
        return {}
    return {
        str(name): expand_server_config(cfg, home) if isinstance(cfg, dict) else cfg
        for name, cfg in servers.items()
    }


def mcp_runtime_root(home: Path | str | None = None) -> Path:
    root = Path(home).expanduser() if home else default_redloop_home()
    return root / "mcp-runtime"


def python_path_entries() -> list[str]:
    return [str(PY_SERVERS_DIR), str(PY_VENDOR_DIR)]


def install_python_path() -> None:
    for entry in reversed(python_path_entries()):
        if entry not in sys.path:
            sys.path.insert(0, entry)


def _safe_members(archive: tarfile.TarFile) -> list[tarfile.TarInfo]:
    members = []
    for member in archive.getmembers():
        name = member.name.lstrip("./")
        if not name or name.startswith("/") or ".." in Path(name).parts:
            continue
        if member.issym() or member.islnk():
            link = member.linkname
            if link.startswith("/"):
                continue
            resolved = os.path.normpath(os.path.join(os.path.dirname(name), link))
            if resolved.startswith(".."):
                continue
        members.append(member)
    return members


def ensure_archive(archive: Path, target: Path, marker_name: str = ".ready", home: Path | str | None = None) -> Path:
    """Extract ``archive`` into ``target`` once, guarded by a file lock."""
    root = mcp_runtime_root(home)
    target = Path(target)
    if not target.is_absolute():
        target = root / target
    marker = target / marker_name
    if marker.exists():
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.parent / f".{target.name}.lock"
    with open(lock_path, "w", encoding="utf-8") as lock_handle:
        if fcntl is not None:
            try:
                fcntl.flock(lock_handle, fcntl.LOCK_EX)
            except OSError:
                pass
        if marker.exists():
            return target
        tmp = Path(tempfile.mkdtemp(prefix=f".{target.name}-extract-", dir=str(target.parent)))
        try:
            with tarfile.open(archive, "r:gz") as tar:
                members = _safe_members(tar)
                if hasattr(tarfile, "data_filter"):
                    tar.extractall(tmp, members=members, filter="data")
                else:  # pragma: no cover - Python < 3.12 fallback
                    tar.extractall(tmp, members=members)
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)
            os.replace(tmp, target)
            marker.write_text("ok\n", encoding="utf-8")
        finally:
            if tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)
    return target


def ensure_node_runtime(home: Path | str | None = None) -> Path:
    """Extract shared node_modules and sync the small JS server sources."""
    runtime = ensure_archive(ARCHIVES_DIR / "node-modules.tar.gz", Path("js"), home=home)
    scope_src = JS_SERVERS_DIR / "scope-broker"
    scope_dst = runtime / "scope-broker"
    scope_dst.mkdir(parents=True, exist_ok=True)
    for name in ("server.mjs", "package.json", "package-lock.json"):
        source = scope_src / name
        if source.exists():
            shutil.copy2(source, scope_dst / name)
    report_src = JS_SERVERS_DIR / "aegis-report"
    report_dst = runtime / "aegis-report"
    report_dst.mkdir(parents=True, exist_ok=True)
    if (report_src / "package.json").exists():
        shutil.copy2(report_src / "package.json", report_dst / "package.json")
    dist_src = report_src / "dist"
    dist_dst = report_dst / "dist"
    if dist_src.exists():
        if dist_dst.exists():
            shutil.rmtree(dist_dst)
        shutil.copytree(dist_src, dist_dst)
    return runtime


def ensure_browser_runtime(home: Path | str | None = None) -> Path:
    runtime = ensure_archive(ARCHIVES_DIR / "browser-mcp.tar.gz", Path("browsers"), home=home)
    shim_src = BROWSER_SERVERS_DIR / "android-platform-shim.cjs"
    shim_dst = runtime / "android-platform-shim.cjs"
    if shim_src.exists():
        shutil.copy2(shim_src, shim_dst)
    return runtime


def find_on_path(names: list[str]) -> str | None:
    for name in names:
        if not name:
            continue
        if os.path.sep in name:
            path = Path(name).expanduser()
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
            continue
        found = shutil.which(name)
        if found:
            return found
    return None


def find_node() -> str | None:
    return find_on_path([os.environ.get("REDLOOP_NODE", ""), "node"])


def find_chromium() -> str | None:
    prefix = os.environ.get("PREFIX", "")
    candidates = [
        os.environ.get("REDLOOP_CHROMIUM", ""),
        os.environ.get("CHROME_PATH", ""),
        "chromium-browser",
        "chromium",
        "google-chrome",
        "google-chrome-stable",
    ]
    if prefix:
        candidates.extend(
            [
                str(Path(prefix) / "bin" / "chromium-browser"),
                str(Path(prefix) / "bin" / "chromium"),
            ]
        )
    candidates.extend(
        [
            "/usr/bin/chromium-browser",
            "/usr/bin/chromium",
            "/usr/bin/google-chrome",
        ]
    )
    # Playwright's own downloaded browser cache is also accepted.
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.exists():
        for pattern in ("chromium-*/chrome-linux/chrome", "chromium-*/chrome-linux64/chrome"):
            for path in sorted(cache.glob(pattern), reverse=True):
                if path.is_file() and os.access(path, os.X_OK):
                    candidates.append(str(path))
    return find_on_path(candidates)


def find_graphicle_binary() -> str | None:
    candidates = [
        os.environ.get("REDLOOP_GRAPHICLE_BIN", ""),
        str(BUNDLE_DIR / "servers" / "graphicle" / "graphicle"),
        str(BUNDLE_DIR / "servers" / "graphicle" / "bin" / "graphicle"),
        str(Path.home() / ".local" / "bin" / "graphicle"),
        str(Path.home() / ".local" / "opt" / "graphicle" / "graphicle"),
        "graphicle",
    ]
    return find_on_path(candidates)


def find_surreal_binary() -> str | None:
    candidates = [
        os.environ.get("REDLOOP_SURREAL_BIN", ""),
        str(BUNDLE_DIR / "servers" / "surrealdb" / "surreal"),
        str(Path.home() / ".local" / "bin" / "surreal"),
        str(Path.home() / ".local" / "opt" / "surrealdb" / "surreal"),
        "surreal",
    ]
    return find_on_path(candidates)


def _proot_rootfs_candidates() -> list[Path]:
    prefix = Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr"))
    return [
        prefix / "var" / "lib" / "proot-distro" / "containers" / "ubuntu" / "rootfs",
        prefix / "var" / "lib" / "proot-distro" / "installed-rootfs" / "ubuntu" / "rootfs",
    ]


def find_mitm_backend() -> dict[str, Any] | None:
    """Detect a native mitmproxy-mcp or the Termux proot MITM Studio backend."""
    if os.environ.get("REDLOOP_MITM_BACKEND", "").lower() in {"fallback", "builtin", "python", "0"}:
        return None
    direct = os.environ.get("REDLOOP_MITM_BIN") or shutil.which("mitmproxy-mcp")
    if direct:
        return {"kind": "direct", "command": [direct]}
    proot = shutil.which("proot-distro")
    if not proot:
        return None
    for rootfs in _proot_rootfs_candidates():
        mcp_bin = rootfs / "opt" / "mitm" / "bin" / "mitmproxy-mcp"
        if not mcp_bin.exists():
            continue
        web_server = rootfs / "opt" / "mitm-web" / "server.py"
        python_bin = rootfs / "opt" / "mitm" / "bin" / "python3"
        result: dict[str, Any] = {
            "kind": "proot",
            "command": [proot, "login", "ubuntu", "--", "/opt/mitm/bin/mitmproxy-mcp"],
            "rootfs": str(rootfs),
        }
        if web_server.exists() and python_bin.exists():
            result["ensure_command"] = [
                proot,
                "login",
                "ubuntu",
                "--",
                "/opt/mitm/bin/python3",
                "/opt/mitm-web/server.py",
            ]
        return result
    return None


def availability_report(home: Path | str | None = None) -> dict[str, Any]:
    """Describe how each bundled server will launch on this machine."""
    report: dict[str, Any] = {
        "bundle": str(BUNDLE_DIR),
        "python": sys.executable,
        "node": find_node(),
        "chromium": find_chromium(),
        "graphicle_binary": find_graphicle_binary(),
        "surreal_binary": find_surreal_binary(),
        "mitm_backend": find_mitm_backend(),
        "servers": {},
    }
    py_ok = True
    node_ok = report["node"] is not None
    browser_ok = node_ok and report["chromium"] is not None
    for name, kind in {
        "payload-gen-helper": "bundled-python",
        "skills-picker": "bundled-python",
        "tool-enforcer": "bundled-python",
        "instabox-pool": "bundled-python",
    }.items():
        report["servers"][name] = {"mode": kind, "ready": py_ok}
    report["servers"]["aegis-scope"] = {
        "mode": "bundled-node" if node_ok else "builtin-python-fallback",
        "ready": True,
    }
    report["servers"]["aegis-report"] = {
        "mode": "bundled-node" if node_ok else "builtin-python-fallback",
        "ready": True,
    }
    report["servers"]["graphicle"] = {
        "mode": "external-binary" if report["graphicle_binary"] else "builtin-python-fallback",
        "ready": True,
    }
    report["servers"]["mitm-studio"] = {
        "mode": "native-proot" if report["mitm_backend"] else "builtin-python-fallback",
        "ready": True,
    }
    report["servers"]["surrealdb"] = {
        "mode": "external-binary" if report["surreal_binary"] else "builtin-python-fallback",
        "ready": True,
    }
    for name in ("playwright", "playwright-headless", "playwright-headed"):
        report["servers"][name] = {
            "mode": "bundled-node" if browser_ok else "builtin-python-fallback",
            "ready": True,
        }
    for name in ("chrome-devtools", "chrome-devtools-headless", "chrome-devtools-headed"):
        report["servers"][name] = {
            "mode": "bundled-node" if browser_ok else "builtin-python-fallback",
            "ready": True,
        }
    return report
