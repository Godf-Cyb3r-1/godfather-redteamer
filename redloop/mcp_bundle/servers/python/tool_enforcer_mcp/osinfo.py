"""Platform detection and local toolchain discovery.

The server is expected to run on the same machine as the agent, so detection is
done locally instead of asking the client.  Termux is treated as its own OS
because its package manager and install paths differ from ordinary Linux.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
from typing import Dict, List, Optional

OSES = ("linux", "macos", "termux", "windows")

_MANAGER_BINARIES = {
    "pkg": "pkg",
    "apt": "apt-get",
    "dnf": "dnf",
    "yum": "yum",
    "pacman": "pacman",
    "apk": "apk",
    "brew": "brew",
    "winget": "winget",
    "scoop": "scoop",
    "choco": "choco",
    "go": "go",
    "cargo": "cargo",
    "rustc": "rustc",
    "pipx": "pipx",
    "uv": "uv",
    "npm": "npm",
    "gem": "gem",
    "git": "git",
    "java": "java",
    "docker": "docker",
}

_PATH_HINTS = {
    "termux": [
        "$PREFIX/bin (pkg packages)",
        "$HOME/go/bin (go install)",
        "$HOME/.local/bin (uv tool / pipx)",
    ],
    "linux": [
        "~/.local/bin (pipx / uv tool)",
        "~/go/bin (go install)",
    ],
    "macos": [
        "/opt/homebrew/bin or /usr/local/bin (brew)",
        "~/.local/bin (pipx / uv tool)",
        "~/go/bin (go install)",
    ],
    "windows": [
        "%USERPROFILE%\\go\\bin (go install)",
        "%USERPROFILE%\\.local\\bin (pipx)",
        "%USERPROFILE%\\.cargo\\bin (cargo)",
    ],
}


def detect_os() -> str:
    """Return one of linux, macos, termux, windows."""
    if os.environ.get("TERMUX_VERSION") or "com.termux" in os.environ.get("PREFIX", ""):
        return "termux"
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def normalize_os(value: Optional[str]) -> str:
    """Accept aliases such as 'mac', 'osx', 'android' and return a canonical OS."""
    if not value:
        return detect_os()
    key = str(value).strip().lower()
    aliases = {
        "mac": "macos",
        "macosx": "macos",
        "osx": "macos",
        "darwin": "macos",
        "android": "termux",
        "termux": "termux",
        "win": "windows",
        "win32": "windows",
        "windows": "windows",
        "linux": "linux",
        "debian": "linux",
        "ubuntu": "linux",
        "kali": "linux",
    }
    return aliases.get(key, key if key in OSES else detect_os())


def available_managers() -> Dict[str, str]:
    """Map manager name to resolved executable path for managers present locally."""
    found: Dict[str, str] = {}
    for name, binary in _MANAGER_BINARIES.items():
        path = shutil.which(binary)
        if path:
            found[name] = path
    return found


def path_hint(os_name: Optional[str] = None) -> List[str]:
    return list(_PATH_HINTS.get(normalize_os(os_name), []))


def system_info() -> Dict[str, object]:
    os_name = detect_os()
    managers = available_managers()
    return {
        "os": os_name,
        "os_name": platform.platform(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "termux": os_name == "termux",
        "termux_prefix": os.environ.get("PREFIX") if os_name == "termux" else None,
        "available_managers": managers,
        "missing_managers": [
            name for name in _MANAGER_BINARIES if name not in managers
        ],
        "path_hints": path_hint(os_name),
        "notes": _notes(os_name, managers),
    }


def _notes(os_name: str, managers: Dict[str, str]) -> List[str]:
    notes: List[str] = []
    if os_name == "termux":
        notes.append(
            "Termux: use `pkg install -y golang rust python nodejs ruby uv git` "
            "for toolchains. Go binaries land in $HOME/go/bin; uv tools in "
            "$HOME/.local/bin."
        )
        if "pkg" not in managers:
            notes.append("`pkg` was not found; Termux package installs may need a mirror setup.")
    if os_name == "linux" and "apt" in managers:
        notes.append("apt is present. Some recipes are Debian/Kali-specific; alternatives are listed.")
    if os_name == "windows":
        notes.append(
            "Windows: language-manager recipes (go/pipx/cargo/npm/gem) are preferred. "
            "GUI/Burp extensions cannot be checked from the command line."
        )
    if os_name == "macos" and "brew" not in managers:
        notes.append("Homebrew is not installed; use the listed language-manager alternatives.")
    return notes
