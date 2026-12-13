"""Dynamic local toolchain: detect, plan, and install external CLI tools."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Any


def os_name() -> str:
    if os.environ.get("PREFIX", "").find("com.termux") >= 0:
        return "termux"
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


@dataclass(frozen=True)
class ToolRecipe:
    name: str
    purpose: str
    category: str
    install: dict[str, list[list[str]]]


def _pkg(name: str) -> list[list[str]]:
    return {
        "termux": [["pkg", "install", "-y", name]],
        "linux": [["apt-get", "install", "-y", name]],
        "macos": [["brew", "install", name]],
        "windows": [["winget", "install", "--silent", name]],
    }


def _pip(name: str) -> list[list[str]]:
    return {
        "termux": [[sys.executable, "-m", "pip", "install", "--upgrade", name]],
        "linux": [[sys.executable, "-m", "pip", "install", "--user", "--upgrade", name]],
        "macos": [[sys.executable, "-m", "pip", "install", "--user", "--upgrade", name]],
        "windows": [[sys.executable, "-m", "pip", "install", "--user", "--upgrade", name]],
    }


TOOLS: dict[str, ToolRecipe] = {
    "curl": ToolRecipe("curl", "HTTP requests", "common", _pkg("curl")),
    "git": ToolRecipe("git", "source control", "common", _pkg("git")),
    "jq": ToolRecipe("jq", "JSON processing", "common", _pkg("jq")),
    "rg": ToolRecipe("rg", "fast content search", "common", _pkg("ripgrep")),
    "nmap": ToolRecipe("nmap", "port and service scanning", "recon", _pkg("nmap")),
    "ffuf": ToolRecipe("ffuf", "content and parameter fuzzing", "web", _pkg("ffuf")),
    "nuclei": ToolRecipe(
        "nuclei", "template-based vulnerability checks", "web",
        {"linux": [["go", "install", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"]],
         "macos": [["brew", "install", "nuclei"]],
         "termux": [["pkg", "install", "-y", "nuclei"]],
         "windows": [["winget", "install", "ProjectDiscovery.Nuclei"]]},
    ),
    "subfinder": ToolRecipe(
        "subfinder", "passive subdomain enumeration", "recon",
        {"linux": [["go", "install", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"]],
         "macos": [["brew", "install", "subfinder"]],
         "termux": [["pkg", "install", "-y", "subfinder"]],
         "windows": [["winget", "install", "ProjectDiscovery.Subfinder"]]},
    ),
    "httpx": ToolRecipe(
        "httpx", "HTTP probing and tech fingerprinting", "recon",
        {"linux": [["go", "install", "github.com/projectdiscovery/httpx/cmd/httpx@latest"]],
         "macos": [["brew", "install", "httpx"]],
         "termux": [["pkg", "install", "-y", "httpx"]],
         "windows": [["winget", "install", "ProjectDiscovery.Httpx"]]},
    ),
    "mitmproxy": ToolRecipe("mitmproxy", "intercepting proxy", "web", _pip("mitmproxy")),
    "playwright": ToolRecipe(
        "playwright", "browser automation", "web",
        {
            "termux": [[sys.executable, "-m", "pip", "install", "--upgrade", "playwright"],
                       [sys.executable, "-m", "playwright", "install", "chromium"]],
            "linux": [[sys.executable, "-m", "pip", "install", "--user", "--upgrade", "playwright"],
                      [sys.executable, "-m", "playwright", "install", "chromium"]],
            "macos": [[sys.executable, "-m", "pip", "install", "--user", "--upgrade", "playwright"],
                      [sys.executable, "-m", "playwright", "install", "chromium"]],
            "windows": [[sys.executable, "-m", "pip", "install", "--user", "--upgrade", "playwright"],
                        [sys.executable, "-m", "playwright", "install", "chromium"]],
        },
    ),
    "bwrap": ToolRecipe("bwrap", "bubblewrap filesystem sandbox", "sandbox", _pkg("bubblewrap")),
    "firejail": ToolRecipe("firejail", "Linux application sandbox", "sandbox", _pkg("firejail")),
    "docker": ToolRecipe("docker", "container sandbox", "sandbox", _pkg("docker.io")),
}

COMMON_TOOLS = ["curl", "git", "jq", "rg", "nmap"]


class Toolchain:
    def __init__(self, catalog: dict[str, ToolRecipe] | None = None, os_target: str | None = None):
        self.catalog = catalog or TOOLS
        self.os_target = os_target or os_name()

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def status(self, names: list[str] | None = None) -> dict[str, Any]:
        selected = names or list(self.catalog)
        return {
            "os": self.os_target,
            "tools": {
                name: {
                    "installed": bool(self.which(name)),
                    "path": self.which(name),
                    "purpose": self.catalog.get(name).purpose if name in self.catalog else "",
                }
                for name in selected
            },
            "common": [name for name in COMMON_TOOLS if self.which(name)],
        }

    def plan(self, name: str) -> dict[str, Any]:
        recipe = self.catalog.get(name)
        if not recipe:
            return {"name": name, "ok": False, "error": "not in catalog", "known": sorted(self.catalog)}
        commands = recipe.install.get(self.os_target) or recipe.install.get("linux") or []
        return {
            "name": name,
            "ok": True,
            "installed": bool(self.which(name)),
            "purpose": recipe.purpose,
            "os": self.os_target,
            "commands": commands,
            "note": "Commands are not executed until tool_ensure(install=true) is approved.",
        }

    def ensure(self, name: str, install: bool = False, timeout: int = 300) -> dict[str, Any]:
        if self.which(name):
            return {"name": name, "ok": True, "installed": True, "path": self.which(name)}
        plan = self.plan(name)
        if not plan.get("ok"):
            return plan
        if not install:
            return {**plan, "installed": False, "executed": False}
        if self.os_target == "windows" and not shutil.which("winget"):
            return {**plan, "ok": False, "error": "winget is not available"}
        logs = []
        for command in plan["commands"]:
            argv = list(command)
            if self.os_target == "linux" and hasattr(os, "geteuid") and os.geteuid() != 0 and argv and argv[0] in {"apt-get", "apt"}:
                if shutil.which("sudo"):
                    argv = ["sudo", "-n", *argv]
            try:
                proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            except (OSError, subprocess.TimeoutExpired) as exc:
                logs.append({"command": argv, "error": str(exc)})
                return {**plan, "ok": False, "executed": True, "logs": logs}
            logs.append({"command": argv, "exit_code": proc.returncode, "stdout": proc.stdout[-2000:], "stderr": proc.stderr[-2000:]})
            if proc.returncode != 0:
                return {**plan, "ok": False, "executed": True, "logs": logs}
        return {
            "name": name,
            "ok": bool(self.which(name)),
            "installed": bool(self.which(name)),
            "path": self.which(name),
            "executed": True,
            "logs": logs,
        }
