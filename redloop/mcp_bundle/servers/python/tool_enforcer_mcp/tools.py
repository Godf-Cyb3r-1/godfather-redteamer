"""MCP tool definitions and handlers for tool-enforcer."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import __version__
from .catalog import Catalog, CatalogError, load_catalog
from .osinfo import normalize_os, system_info

CATALOG_ENV = "TOOL_ENFORCER_CATALOG"

_catalog_cache: Dict[str, Any] = {"mtime": None, "path": None, "catalog": None}


def get_catalog() -> Catalog:
    """Load the catalog, reloading only when the file changes on disk."""
    override = os.environ.get(CATALOG_ENV)
    if override:
        path = Path(override).expanduser()
    else:
        package_path = Path(__file__).resolve().parent / "data" / "catalog.json"
        repo_path = Path(__file__).resolve().parent.parent / "data" / "catalog.json"
        path = package_path if package_path.exists() else repo_path
    if not path.exists():
        raise CatalogError(
            "Catalog not found. Run scripts/build_catalog.py or set "
            f"{CATALOG_ENV}. Looked at: {path}"
        )
    mtime = path.stat().st_mtime
    if (
        _catalog_cache["catalog"] is not None
        and _catalog_cache["path"] == str(path)
        and _catalog_cache["mtime"] == mtime
    ):
        return _catalog_cache["catalog"]
    catalog = load_catalog(str(path))
    _catalog_cache.update({"mtime": mtime, "path": str(path), "catalog": catalog})
    return catalog


# ----------------------------------------------------------------------
# Registry
# ----------------------------------------------------------------------
@dataclass
class ToolResult:
    text: str
    structured: Dict[str, Any] = field(default_factory=dict)
    is_error: bool = False


@dataclass
class Tool:
    name: str
    description: str
    input_schema: Dict[str, Any]
    handler: Callable[[Dict[str, Any]], Any]

    def describe(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


class ToolRegistry:
    def __init__(self, tools: Sequence[Tool]) -> None:
        self.tools = list(tools)
        self._by_name = {tool.name: tool for tool in self.tools}

    async def invoke(self, name: str, arguments: Dict[str, Any]) -> ToolResult:
        tool = self._by_name.get(name)
        if not tool:
            return ToolResult(
                text=f"Unknown tool: {name}",
                structured={"error": f"Unknown tool: {name}"},
                is_error=True,
            )
        if not isinstance(arguments, dict):
            return ToolResult(
                text="arguments must be an object",
                structured={"error": "arguments must be an object"},
                is_error=True,
            )
        try:
            _validate_arguments(tool.input_schema, arguments)
            result = tool.handler(arguments)
            if inspect.isawaitable(result):
                result = await result
            if not isinstance(result, dict):
                raise CatalogError("handler returned a non-object result")
            text = json.dumps(result, ensure_ascii=False, indent=2)
            return ToolResult(text=text, structured=result)
        except CatalogError as exc:
            return ToolResult(
                text=str(exc),
                structured={"error": str(exc)},
                is_error=True,
            )
        except Exception as exc:  # noqa: BLE001 - surface the error to the client
            return ToolResult(
                text=f"{type(exc).__name__}: {exc}",
                structured={"error": f"{type(exc).__name__}: {exc}"},
                is_error=True,
            )


def _validate_arguments(schema: Dict[str, Any], arguments: Dict[str, Any]) -> None:
    props = schema.get("properties") or {}
    for required in schema.get("required") or []:
        if required not in arguments or arguments[required] is None:
            raise CatalogError(f"Missing required argument: {required}")
    type_map = {
        "string": str,
        "integer": int,
        "boolean": bool,
        "array": list,
        "object": dict,
    }
    for key, value in arguments.items():
        prop = props.get(key)
        if not prop:
            continue
        expected = prop.get("type")
        if value is None:
            continue
        python_type = type_map.get(expected)
        if python_type and not isinstance(value, python_type):
            raise CatalogError(f"Argument '{key}' must be of type {expected}")
        if expected == "integer" and isinstance(value, bool):
            raise CatalogError(f"Argument '{key}' must be an integer")
        if expected == "array":
            item_type = (prop.get("items") or {}).get("type")
            item_python = type_map.get(item_type)
            if item_python:
                for item in value:
                    if not isinstance(item, item_python):
                        raise CatalogError(
                            f"Argument '{key}' must contain only {item_type} values"
                        )


# ----------------------------------------------------------------------
# Shared schemas
# ----------------------------------------------------------------------
OS_PROP = {
    "type": "string",
    "description": "Target OS: linux, macos, termux, or windows. Defaults to this machine's OS.",
    "enum": ["linux", "macos", "termux", "windows"],
}

LIMIT_PROP = {
    "type": "integer",
    "description": "Maximum number of results (1-50, default 10).",
    "minimum": 1,
    "maximum": 50,
}


# ----------------------------------------------------------------------
# Handlers
# ----------------------------------------------------------------------
def search_tools(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    return catalog.search(
        args["query"],
        category=args.get("category"),
        os_name=args.get("os"),
        limit=int(args.get("limit") or 10),
        installed_only=bool(args.get("installed_only") or False),
    )


def get_tool(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    return catalog.get(args["name"], os_name=args.get("os"))


def recommend_tools(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    return catalog.recommend(
        args["task"],
        os_name=args.get("os"),
        limit=int(args.get("limit") or 8),
        installed_only=bool(args.get("installed_only") or False),
    )


def install_plan(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    os_name = normalize_os(args.get("os"))
    tool, candidates, reason = catalog.resolve(args["name"])
    if not tool:
        raise CatalogError(
            json.dumps(
                {
                    "error": f"Unknown tool: {args['name']}",
                    "reason": reason,
                    "candidates": candidates,
                },
                ensure_ascii=False,
            )
        )
    plan = catalog.install_plan(tool, os_name)
    return {
        "tool": {
            "id": tool["id"],
            "name": tool["name"],
            "purpose": tool.get("purpose", ""),
            "type": tool.get("type", "cli"),
            "repo": tool.get("repo"),
        },
        "plan": plan,
        "safety": "This tool only returns commands. Nothing is installed or executed.",
    }


def check_tools(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    names = args.get("names") or []
    if not names:
        raise CatalogError("names must contain at least one tool")
    if len(names) > 50:
        raise CatalogError("At most 50 tool names can be checked at once")
    os_name = normalize_os(args.get("os"))
    result = catalog.check_tools(names, run_version=bool(args.get("run_version") or False))
    result["os"] = os_name
    return result


def audit_toolchain(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    profile = args.get("profile")
    names = args.get("names")
    if not profile and not names:
        raise CatalogError("Provide a profile or a list of names")
    return catalog.audit(
        profile=profile,
        names=names,
        os_name=args.get("os"),
    )


def list_categories(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    return catalog.list_categories(args.get("group"))


def catalog_stats(_args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    return catalog.stats()


def system_information(_args: Dict[str, Any]) -> Dict[str, Any]:
    info = system_info()
    try:
        catalog = get_catalog()
        info["catalog"] = {
            "tool_count": len(catalog.tools),
            "profiles": sorted(catalog.profiles),
            "generated_at": catalog.meta.get("generated_at"),
        }
    except Exception as exc:  # noqa: BLE001
        info["catalog"] = {"error": str(exc)}
    return info


def verify_tool_link(args: Dict[str, Any]) -> Dict[str, Any]:
    catalog = get_catalog()
    tool, candidates, reason = catalog.resolve(args["name"])
    if not tool:
        raise CatalogError(
            json.dumps(
                {
                    "error": f"Unknown tool: {args['name']}",
                    "reason": reason,
                    "candidates": candidates,
                },
                ensure_ascii=False,
            )
        )
    timeout = int(args.get("timeout") or 10)
    timeout = max(1, min(timeout, 20))
    checks = []
    urls: List[tuple] = [("repo", tool.get("repo"))]
    plan = catalog.install_plan(tool, args.get("os"))
    if plan.get("source"):
        urls.append(("install_source", plan["source"]))
    docs = tool.get("install_docs")
    if docs and docs not in [url for _, url in urls]:
        urls.append(("install_docs", docs))

    for label, url in urls:
        if not url:
            continue
        checks.append({"label": label, **_check_url(url, timeout)})
    return {
        "tool": {"id": tool["id"], "name": tool["name"], "repo": tool.get("repo")},
        "os": plan.get("os"),
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "checks": checks,
        "ok": all(item.get("ok") for item in checks) if checks else False,
    }


def _check_url(url: str, timeout: int) -> Dict[str, Any]:
    if not str(url).lower().startswith(("http://", "https://")):
        return {"url": url, "ok": False, "error": "not an http(s) URL"}
    headers = {"User-Agent": "Mozilla/5.0 (compatible; tool-enforcer-mcp/1.0)"}
    for method in ("HEAD", "GET"):
        try:
            request = urllib.request.Request(
                url, method=method, headers=headers
            )
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return {
                    "url": url,
                    "ok": 200 <= response.status < 400,
                    "status": response.status,
                    "final_url": response.geturl(),
                    "method": method,
                }
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (403, 405, 501):
                continue
            return {
                "url": url,
                "ok": False,
                "status": exc.code,
                "final_url": exc.geturl() if hasattr(exc, "geturl") else url,
                "error": str(exc.reason) if exc.reason else "HTTP error",
                "method": method,
            }
        except Exception as exc:  # noqa: BLE001
            if method == "GET":
                return {
                    "url": url,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "method": method,
                }
    return {"url": url, "ok": False, "error": "HEAD and GET both failed"}


# ----------------------------------------------------------------------
# Tool catalog
# ----------------------------------------------------------------------
def build_registry() -> ToolRegistry:
    tools = [
        Tool(
            name="search_tools",
            description=(
                "Keyword search across the bug-bounty tool catalog. Returns purpose, "
                "category, matched keywords, install confidence, and a quick install "
                "preview for the current OS. Use when you know roughly what a tool does "
                "but not its name, or need alternatives to a tool."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "What the tool should do, e.g. 'subdomain enumeration', 'blind XSS', 'S3 bucket'.",
                    },
                    "category": {
                        "type": "string",
                        "description": "Optional category filter, e.g. 'recon', 'subdomain', 'sql-injection', 'secrets'.",
                    },
                    "os": OS_PROP,
                    "limit": LIMIT_PROP,
                    "installed_only": {
                        "type": "boolean",
                        "description": "Only return tools already installed on this machine.",
                    },
                },
                "required": ["query"],
            },
            handler=search_tools,
        ),
        Tool(
            name="get_tool",
            description=(
                "Get the full catalog record for one tool: purpose, categories, keywords, "
                "verified repo/docs links, install plans for every supported OS, and the "
                "current machine's install plan. Accepts exact names, aliases, or unique "
                "partial names."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Tool name, id, or alias."},
                    "os": OS_PROP,
                },
                "required": ["name"],
            },
            handler=get_tool,
        ),
        Tool(
            name="recommend_tools",
            description=(
                "Map a natural-language task or testing phase to the best matching tools. "
                "Use this before starting recon or exploitation so the right tool class is "
                "chosen (e.g. 'find subdomains', 'test for blind SQL injection', 'check JWT "
                "algorithm confusion'). Returns ranked recommendations with matched keywords."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "task": {
                        "type": "string",
                        "description": "Task description, e.g. 'enumerate subdomains and probe live hosts'.",
                    },
                    "os": OS_PROP,
                    "limit": LIMIT_PROP,
                    "installed_only": {
                        "type": "boolean",
                        "description": "Only recommend tools already installed.",
                    },
                },
                "required": ["task"],
            },
            handler=recommend_tools,
        ),
        Tool(
            name="install_plan",
            description=(
                "Return a verified, OS-specific install plan for one tool. Includes ordered "
                "commands, required toolchains, source links, alternative install methods, "
                "and a verification command. This never executes anything."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Tool name or id."},
                    "os": OS_PROP,
                },
                "required": ["name"],
            },
            handler=install_plan,
        ),
        Tool(
            name="check_tools",
            description=(
                "Check whether tools are installed on this machine and on PATH. Optionally "
                "runs their version command. Returns path, version, and an install preview "
                "for missing tools."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "names": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Tool names to check (max 50).",
                        "maxItems": 50,
                    },
                    "run_version": {
                        "type": "boolean",
                        "description": "Also run each tool's version command (5s timeout).",
                    },
                    "os": OS_PROP,
                },
                "required": ["names"],
            },
            handler=check_tools,
        ),
        Tool(
            name="audit_toolchain",
            description=(
                "Audit a curated toolchain profile (recon, web, api, cloud, secrets, "
                "essentials) or an explicit list of tools. Reports installed/missing tools, "
                "coverage percentage, and a deduplicated install command list for everything "
                "missing. This is the enforcement check before a hunt."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Profile name: essentials, recon, web, api, cloud, secrets.",
                    },
                    "names": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Explicit tool names instead of a profile (max 50).",
                        "maxItems": 50,
                    },
                    "os": OS_PROP,
                },
                "required": [],
            },
            handler=audit_toolchain,
        ),
        Tool(
            name="list_categories",
            description=(
                "List catalog categories with tool counts and examples. Useful to understand "
                "the taxonomy before searching."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "group": {
                        "type": "string",
                        "description": "Optional group filter: Recon, Exploitation, Miscellaneous, Uncategorized.",
                    }
                },
                "required": [],
            },
            handler=list_categories,
        ),
        Tool(
            name="catalog_stats",
            description=(
                "Show catalog metadata: tool count, category count, curated install coverage "
                "per OS, link verification status, and available profiles."
            ),
            input_schema={"type": "object", "properties": {}, "required": []},
            handler=catalog_stats,
        ),
        Tool(
            name="verify_tool_link",
            description=(
                "Live-check a tool's repository, install source, and install docs URLs. "
                "Returns HTTP status and final URL. Use before trusting a link that looks "
                "stale or when a tool install fails."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Tool name or id."},
                    "os": OS_PROP,
                    "timeout": {
                        "type": "integer",
                        "description": "Per-request timeout in seconds (1-20, default 10).",
                        "minimum": 1,
                        "maximum": 20,
                    },
                },
                "required": ["name"],
            },
            handler=verify_tool_link,
        ),
        Tool(
            name="system_info",
            description=(
                "Detect the local OS, architecture, Termux status, available package "
                "managers/toolchains, and PATH hints. Use before install planning when the "
                "target OS is unknown."
            ),
            input_schema={"type": "object", "properties": {}, "required": []},
            handler=system_information,
        ),
    ]
    return ToolRegistry(tools)
