"""MCP tool definitions and handlers for payload-gen-helper."""

from __future__ import annotations

import inspect
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

from .indexer import build_index as build_payload_index
from .search import PayloadIndex, PayloadIndexError
from .search import render_payload as render_record

INDEX_ENV = "PAYLOAD_HELPER_INDEX"
SOURCE_ENV = "PAYLOAD_HELPER_SOURCE"

SAFETY = (
    "Read-only helper: payloads are returned as text and are never executed, "
    "sent, or used against a target by this server."
)

_index_cache: Dict[str, Any] = {"mtime": None, "path": None, "index": None}


def default_index_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "payload_index.json"


def default_source_path() -> Path:
    override = os.environ.get(SOURCE_ENV)
    if override:
        return Path(override).expanduser()
    return Path.home() / "wordlists" / "PayloadsAllTheThings"


def get_index() -> PayloadIndex:
    """Load the index, reloading only when the file changes on disk."""
    override = os.environ.get(INDEX_ENV)
    path = Path(override).expanduser() if override else default_index_path()
    if not path.exists():
        raise PayloadIndexError(
            f"Payload index not found at {path}. Run `payload-gen-helper build` "
            f"or set {INDEX_ENV}."
        )
    mtime = path.stat().st_mtime
    if (
        _index_cache["index"] is not None
        and _index_cache["path"] == str(path)
        and _index_cache["mtime"] == mtime
    ):
        return _index_cache["index"]
    index = PayloadIndex.load(str(path))
    _index_cache.update({"mtime": mtime, "path": str(path), "index": index})
    return index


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
                raise PayloadIndexError("handler returned a non-object result")
            text = json.dumps(result, ensure_ascii=False, indent=2)
            return ToolResult(text=text, structured=result)
        except PayloadIndexError as exc:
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
            raise PayloadIndexError(f"Missing required argument: {required}")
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
            raise PayloadIndexError(f"Argument '{key}' must be of type {expected}")
        if expected == "integer" and isinstance(value, bool):
            raise PayloadIndexError(f"Argument '{key}' must be an integer")
        if expected == "array":
            item_type = (prop.get("items") or {}).get("type")
            item_python = type_map.get(item_type)
            if item_python:
                for item in value:
                    if not isinstance(item, item_python):
                        raise PayloadIndexError(
                            f"Argument '{key}' must contain only {item_type} values"
                        )


# ----------------------------------------------------------------------
# Shared schemas
# ----------------------------------------------------------------------
LIMIT_PROP = {
    "type": "integer",
    "description": "Maximum number of results (1-50, default 10).",
    "minimum": 1,
    "maximum": 50,
}

CATEGORY_PROP = {
    "type": "string",
    "description": "Optional category filter, e.g. 'XSS Injection', 'SQL Injection', 'Server Side Request Forgery'.",
}

CONTEXT_PROP = {
    "type": "string",
    "description": (
        "Optional context filter: html, attribute, javascript, url, header, json, "
        "xml, sql, command, template, ssrf, lfi, xxe, upload, auth, blind, waf, "
        "deserialization, oob. Hyphenated forms such as html-attribute and "
        "space-bypass are also accepted."
    ),
}

ENCODING_PROP = {
    "type": "string",
    "description": "Output encoding applied after variable substitution.",
    "enum": ["none", "url", "double-url", "html", "base64"],
    "default": "none",
}


# ----------------------------------------------------------------------
# Handlers
# ----------------------------------------------------------------------
def payload_stats(_args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    payload = index.stats()
    payload["safety"] = SAFETY
    return payload


def payload_categories(_args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    payload = index.categories()
    payload["safety"] = SAFETY
    return payload


def search_payloads(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    payload = index.search(
        args["query"],
        category=args.get("category"),
        context=args.get("context"),
        language=args.get("language"),
        kind=args.get("kind"),
        limit=int(args.get("limit") or 10),
    )
    payload["safety"] = SAFETY
    return payload


def suggest_payloads(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    payload = index.suggest(
        args["vulnerability"],
        context=args.get("context"),
        limit=int(args.get("limit") or 8),
    )
    payload["safety"] = SAFETY
    return payload


def get_payload(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    payload = index.get(args["id"])
    payload["safety"] = SAFETY
    return payload


def render_payload(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    payload = render_record(
        index,
        args["id"],
        variables=args.get("variables") or {},
        encoding=args.get("encoding") or "none",
    )
    payload["safety"] = SAFETY
    return payload


def refresh_index(args: Dict[str, Any]) -> Dict[str, Any]:
    source = Path(args.get("source") or default_source_path()).expanduser()
    if not source.is_dir():
        raise PayloadIndexError(f"Payload source not found: {source}")
    out = Path(args.get("out") or default_index_path()).expanduser()
    document = build_payload_index(
        source,
        out,
        commit=args.get("commit") or None,
    )
    _index_cache.update({"mtime": None, "path": None, "index": None})
    return {
        "status": "rebuilt",
        "source": str(source.resolve()),
        "index_path": str(out),
        "meta": document["meta"],
        "safety": SAFETY,
    }


def index_status(_args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    meta = index.meta
    path = index.path
    mtime = path.stat().st_mtime if path and path.exists() else None
    generated_at = meta.get("generated_at")
    age_seconds: Optional[float] = None
    if mtime:
        age_seconds = round(datetime.now(timezone.utc).timestamp() - mtime, 1)
    source_path = Path(meta.get("source_path", "")).expanduser() if meta.get("source_path") else None
    source_exists = bool(source_path and source_path.is_dir())
    stale = False
    if source_exists and mtime:
        try:
            newest_source = max(
                file.stat().st_mtime
                for file in source_path.rglob("*")
                if file.is_file() and ".git" not in file.parts
            )
            stale = newest_source > mtime
        except (OSError, ValueError):
            stale = False
    return {
        "index_path": str(path) if path else None,
        "index_age_seconds": age_seconds,
        "source": meta.get("source"),
        "source_url": meta.get("source_url"),
        "source_license": meta.get("source_license"),
        "source_path": meta.get("source_path"),
        "source_exists": source_exists,
        "commit": meta.get("commit"),
        "generated_at": generated_at,
        "counts": meta.get("counts", {}),
        "stale": stale,
        "safety": SAFETY,
    }


# ----------------------------------------------------------------------
# Tool catalog
# ----------------------------------------------------------------------
def build_registry() -> ToolRegistry:
    tools = [
        Tool(
            name="payload_stats",
            description=(
                "Show index statistics: record and category counts, kind breakdown, "
                "source repository, pinned commit, and the index location."
            ),
            input_schema={"type": "object", "properties": {}},
            handler=payload_stats,
        ),
        Tool(
            name="payload_categories",
            description=(
                "List indexed vulnerability categories with record counts, example "
                "sections, and supported context tags."
            ),
            input_schema={"type": "object", "properties": {}},
            handler=payload_categories,
        ),
        Tool(
            name="search_payloads",
            description=(
                "Search the offline PayloadsAllTheThings index. Returns ranked payload "
                "snippets with category, section, contexts, tags, and a pinned GitHub "
                "source line. Supports category, context, language, and kind filters."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search text, e.g. 'xss attribute', 'sql auth bypass', 'ssrf localhost'.",
                    },
                    "category": CATEGORY_PROP,
                    "context": CONTEXT_PROP,
                    "language": {
                        "type": "string",
                        "description": "Optional language filter, e.g. 'html', 'php', 'python', 'sql', 'text'.",
                    },
                    "kind": {
                        "type": "string",
                        "description": "Optional record kind: block, inline, file, file-line, or wordlist.",
                    },
                    "limit": LIMIT_PROP,
                },
                "required": ["query"],
            },
            handler=search_payloads,
        ),
        Tool(
            name="suggest_payloads",
            description=(
                "Map a vulnerability class and optional context to ranked payload "
                "recommendations. Resolves aliases such as xss, sqli, ssrf, lfi, rce, "
                "ssti, and path traversal. Each recommendation explains why it matched."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "vulnerability": {
                        "type": "string",
                        "description": "Vulnerability class or alias, e.g. 'xss', 'sqli', 'ssrf', 'rce', 'path traversal'.",
                    },
                    "context": CONTEXT_PROP,
                    "limit": LIMIT_PROP,
                },
                "required": ["vulnerability"],
            },
            handler=suggest_payloads,
        ),
        Tool(
            name="get_payload",
            description=(
                "Get one payload by id with its full text, provenance, contexts, tags, "
                "and related payloads from the same category."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Payload id from search_payloads or suggest_payloads.",
                    },
                },
                "required": ["id"],
            },
            handler=get_payload,
        ),
        Tool(
            name="render_payload",
            description=(
                "Render a stored payload locally: substitute {{PLACEHOLDER}} variables "
                "and optionally URL, double-URL, HTML, or Base64 encode the result. "
                "Nothing is sent or executed."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Payload id to render.",
                    },
                    "variables": {
                        "type": "object",
                        "description": "Placeholder values, e.g. {\"CALLBACK\": \"https://oob.example\", \"TARGET\": \"https://target.example\"}.",
                    },
                    "encoding": ENCODING_PROP,
                },
                "required": ["id"],
            },
            handler=render_payload,
        ),
        Tool(
            name="refresh_index",
            description=(
                "Rebuild the payload index from a local PayloadsAllTheThings checkout. "
                "Optionally accepts a different source directory or output path. The "
                "corpus itself is not downloaded and no payloads are executed."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "description": "Path to a local PayloadsAllTheThings checkout. Defaults to PAYLOAD_HELPER_SOURCE or ~/wordlists/PayloadsAllTheThings.",
                    },
                    "out": {
                        "type": "string",
                        "description": "Index output path. Defaults to PAYLOAD_HELPER_INDEX or the packaged index.",
                    },
                    "commit": {
                        "type": "string",
                        "description": "Optional commit SHA to pin in provenance links.",
                    },
                },
            },
            handler=refresh_index,
        ),
        Tool(
            name="index_status",
            description=(
                "Report index health: path, age, source checkout path, pinned commit, "
                "counts, and whether the source is newer than the index."
            ),
            input_schema={"type": "object", "properties": {}},
            handler=index_status,
        ),
    ]
    return ToolRegistry(tools)


__all__ = [
    "SAFETY",
    "Tool",
    "ToolRegistry",
    "ToolResult",
    "build_registry",
    "default_index_path",
    "default_source_path",
    "get_index",
]
