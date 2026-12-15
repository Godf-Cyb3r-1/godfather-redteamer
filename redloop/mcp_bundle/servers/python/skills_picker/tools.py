"""MCP tool definitions and handlers for skills-picker."""

from __future__ import annotations

import inspect
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .config import INDEX_ENV
from .indexer import build_index, default_index_path
from .planner import PHASES, build_plan
from .search import SkillsIndex, SkillsIndexError

SAFETY = (
    "Read-only planner: it recommends skill IDs for the native skill tool. It "
    "does not load skills, execute payloads, or contact a target."
)

_index_cache: Dict[str, Any] = {"mtime": None, "path": None, "index": None}


def get_index() -> SkillsIndex:
    """Load the index, reloading only when the file changes on disk."""
    override = os.environ.get(INDEX_ENV)
    path = Path(override).expanduser() if override else default_index_path()
    if not path.exists():
        raise SkillsIndexError(
            f"skills index not found at {path}. Run `python -m skills_picker build` "
            f"or set {INDEX_ENV}."
        )
    mtime = path.stat().st_mtime
    if (
        _index_cache["index"] is not None
        and _index_cache["path"] == str(path)
        and _index_cache["mtime"] == mtime
    ):
        return _index_cache["index"]
    index = SkillsIndex.load(path)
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
                raise SkillsIndexError("handler returned a non-object result")
            text = json.dumps(result, ensure_ascii=False, indent=2)
            return ToolResult(text=text, structured=result)
        except SkillsIndexError as exc:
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
            raise SkillsIndexError(f"Missing required argument: {required}")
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
            raise SkillsIndexError(f"Argument '{key}' must be of type {expected}")
        if expected == "integer":
            if isinstance(value, bool):
                raise SkillsIndexError(f"Argument '{key}' must be an integer")
            minimum = prop.get("minimum")
            maximum = prop.get("maximum")
            if minimum is not None and value < minimum:
                raise SkillsIndexError(f"Argument '{key}' must be >= {minimum}")
            if maximum is not None and value > maximum:
                raise SkillsIndexError(f"Argument '{key}' must be <= {maximum}")
        if expected == "array":
            item_type = (prop.get("items") or {}).get("type")
            item_python = type_map.get(item_type)
            if item_python:
                for item in value:
                    if not isinstance(item, item_python):
                        raise SkillsIndexError(
                            f"Argument '{key}' must contain only {item_type} values"
                        )
        choices = prop.get("enum")
        if choices and value not in choices:
            raise SkillsIndexError(
                f"Argument '{key}' must be one of: {', '.join(map(str, choices))}"
            )


# ----------------------------------------------------------------------
# Shared schemas
# ----------------------------------------------------------------------
TASK_PROP = {
    "type": "string",
    "description": (
        "What the agent is trying to do, in plain language. Include the target tech, "
        "observed behavior, and the current blocker when known."
    ),
}

HINTS_PROP = {
    "type": "array",
    "items": {"type": "string"},
    "description": (
        "Optional context tags, e.g. 'fintech', 'graphql', 'nextjs', 'authorized', "
        "'cloud', 'bugcrowd'. They add signal without replacing the task text."
    ),
}

CONFIRMED_PROP = {
    "type": "array",
    "items": {"type": "string"},
    "description": (
        "Primitives already reproduced, e.g. ['idor', 'ssrf'] or exact skill IDs. "
        "A confirmed primitive unlocks its escalation chains."
    ),
}

PHASE_PROP = {
    "type": "string",
    "enum": list(PHASES),
    "description": (
        "Current phase. Omit to let the planner infer it. Use 'escalate' after a "
        "primitive reproduces, 'validate' before writing, and 'report' for submission."
    ),
}

PLATFORM_PROP = {
    "type": "string",
    "description": "Optional platform, e.g. 'hackerone', 'bugcrowd', 'intigriti', 'immunefi'.",
}

LOAD_PROP = {
    "type": "integer",
    "description": "Maximum operational cards to load now (1-5, default 3). The 208-byte scope gate is extra.",
    "minimum": 1,
    "maximum": 5,
    "default": 3,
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
def plan_skills(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    plan = build_plan(
        index,
        args["task"],
        hints=args.get("hints") or (),
        phase=args.get("phase"),
        confirmed=args.get("confirmed") or (),
        platform=args.get("platform") or "",
        max_load=args.get("max_load") or 3,
        authorized=bool(args.get("authorized", False)),
        include=args.get("include") or (),
    )
    plan["safety"] = SAFETY
    return plan


def next_skills(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    plan = build_plan(
        index,
        args["task"],
        hints=args.get("hints") or (),
        phase=args.get("phase"),
        confirmed=args.get("confirmed") or (),
        platform=args.get("platform") or "",
        max_load=2,
        authorized=bool(args.get("authorized", False)),
        include=args.get("include") or (),
    )
    return {
        "task": args["task"],
        "phase": plan["profile"]["phase"],
        "intents": [
            {"key": item["key"], "label": item["label"], "confidence": item["confidence"]}
            for item in plan["profile"]["intents"][:4]
        ],
        "load_now": [
            {
                "id": item["id"],
                "name": item["name"],
                "size": item["size"],
                "why": item["why"],
            }
            for item in plan["load_now"]
        ],
        "next_skills": plan["next_skills"],
        "deferred": [
            {
                "id": item["id"],
                "eligible": item["eligible"],
                "when": item["when"],
            }
            for item in plan["chains"]
        ],
        "note": "Load load_now first; load next_skills only at the stated milestone.",
        "safety": SAFETY,
    }


def search_skills(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    result = index.search(
        args["query"],
        domain=args.get("domain"),
        tag=args.get("tag"),
        phase=args.get("phase"),
        limit=args.get("limit") or 10,
    )
    result["safety"] = SAFETY
    return result


def skill_details(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    entry = index.get(args["id"])
    byte_size = entry.get("byte_size")
    result: Dict[str, Any] = {
        "id": entry["id"],
        "name": entry.get("name", entry["id"]),
        "description": entry.get("description", ""),
        "summary": entry.get("summary", ""),
        "domain": entry.get("domain", ""),
        "tags": entry.get("tags") or [],
        "phase": entry.get("phase", ""),
        "size": _size_hint(byte_size if isinstance(byte_size, int) else None),
        "bytes": byte_size,
        "line_count": entry.get("line_count"),
        "when_to_use": entry.get("when_to_use", ""),
        "prerequisites": entry.get("prerequisites", ""),
        "headings": (entry.get("headings") or [])[:30],
        "related": [
            {
                "id": item.get("id"),
                "reason": item.get("reason", ""),
            }
            for item in entry.get("related") or []
        ],
        "mentions": entry.get("mentions") or [],
        "path": entry.get("path"),
        "safety": SAFETY,
    }
    section = args.get("section")
    if section:
        result["section"] = index.read_section(
            entry["id"], section, max_chars=int(args.get("max_chars") or 1800)
        )
    return result


def related_skills(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    result = index.related(args["id"], limit=args.get("limit") or 8)
    result["safety"] = SAFETY
    return result


def skills_stats(_args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    result = index.stats()
    result["safety"] = SAFETY
    return result


def list_categories(_args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    result = index.categories()
    result["safety"] = SAFETY
    return result


def validate_skills(args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    found: List[Dict[str, Any]] = []
    missing: List[str] = []
    for value in args["ids"]:
        resolved = index.resolve(value)
        if not resolved:
            missing.append(value)
            continue
        entry = index.skills[resolved]
        path = Path(entry.get("path", ""))
        found.append(
            {
                "id": resolved,
                "name": entry.get("name", resolved),
                "phase": entry.get("phase", ""),
                "bytes": entry.get("byte_size"),
                "file_exists": path.is_file(),
                "path": str(path),
            }
        )
    return {
        "found": found,
        "missing": missing,
        "all_loadable": bool(found) and not missing and all(item["file_exists"] for item in found),
        "safety": SAFETY,
    }


def index_status(_args: Dict[str, Any]) -> Dict[str, Any]:
    index = get_index()
    meta = index.meta
    path = index.path
    mtime = path.stat().st_mtime if path and path.exists() else None
    age_seconds: Optional[float] = None
    if mtime:
        age_seconds = round(datetime.now(timezone.utc).timestamp() - mtime, 1)
    newest_skill: Optional[float] = None
    missing_files: List[str] = []
    for entry in index.skills.values():
        skill_path = Path(entry.get("path", ""))
        if not skill_path.is_file():
            missing_files.append(entry["id"])
            continue
        try:
            stamp = skill_path.stat().st_mtime
        except OSError:
            continue
        if newest_skill is None or stamp > newest_skill:
            newest_skill = stamp
    stale = bool(mtime and newest_skill and newest_skill > mtime)
    return {
        "index_path": str(path) if path else None,
        "index_age_seconds": age_seconds,
        "generated_at": meta.get("generated_at"),
        "source": meta.get("source"),
        "roots": meta.get("roots", []),
        "counts": meta.get("counts", {}),
        "warnings": meta.get("warnings", []),
        "duplicates": meta.get("duplicates", []),
        "stale": stale,
        "missing_skill_files": missing_files[:20],
        "safety": SAFETY,
    }


def rebuild_index(args: Dict[str, Any]) -> Dict[str, Any]:
    out = Path(args.get("out") or default_index_path()).expanduser()
    document = build_index(
        roots=None,
        out_path=out,
        config_path=Path(args["config"]).expanduser() if args.get("config") else None,
    )
    _index_cache.update({"mtime": None, "path": None, "index": None})
    return {
        "status": "rebuilt",
        "index_path": str(out),
        "meta": document["meta"],
        "safety": SAFETY,
    }


def _size_hint(byte_size: Optional[int]) -> str:
    if not isinstance(byte_size, int) or byte_size <= 0:
        return "unknown"
    if byte_size < 6_000:
        return "small"
    if byte_size < 30_000:
        return "medium"
    return "large"


# ----------------------------------------------------------------------
# Tool catalog
# ----------------------------------------------------------------------
def build_registry() -> ToolRegistry:
    tools = [
        Tool(
            name="plan_skills",
            description=(
                "Classify a security task and return a phased skill plan. Includes the "
                "2-3 cards to load now, the full scope→map→hunt→support→escalate→"
                "validate→report route, deferred chain skills, and an explicit list of "
                "cards to ignore for now. Every ID resolves in the configured skill roots."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "task": TASK_PROP,
                    "hints": HINTS_PROP,
                    "phase": PHASE_PROP,
                    "confirmed": CONFIRMED_PROP,
                    "platform": PLATFORM_PROP,
                    "max_load": LOAD_PROP,
                    "authorized": {
                        "type": "boolean",
                        "description": "True only when scope and permission are already documented; skips the scope gate.",
                    },
                    "include": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Exact skill IDs to include whether or not the classifier matched them.",
                    },
                },
                "required": ["task"],
            },
            handler=plan_skills,
        ),
        Tool(
            name="next_skills",
            description=(
                "Return the current phase, what to load now, and the exact handoff for "
                "the next milestone. Use after a primitive is confirmed or when the agent "
                "asks 'what next'."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "task": TASK_PROP,
                    "hints": HINTS_PROP,
                    "phase": PHASE_PROP,
                    "confirmed": CONFIRMED_PROP,
                    "platform": PLATFORM_PROP,
                    "authorized": {
                        "type": "boolean",
                        "description": "True only when scope and permission are already documented.",
                    },
                    "include": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Exact skill IDs to include.",
                    },
                },
                "required": ["task"],
            },
            handler=next_skills,
        ),
        Tool(
            name="search_skills",
            description=(
                "Lexical search across indexed skill descriptions, tags, IDs, and "
                "headings. Use for keyword lookup when the planner's curated map does "
                "not cover the task."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search text, e.g. 'jwt key confusion', 'cache deception'.",
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional domain filter, e.g. 'cybersecurity' or 'ai-security'.",
                    },
                    "tag": {
                        "type": "string",
                        "description": "Optional tag filter, e.g. 'web', 'api', 'cloud'.",
                    },
                    "phase": {
                        "type": "string",
                        "description": "Optional phase filter: scope, map, hunt, support, escalate, validate, report.",
                    },
                    "limit": LIMIT_PROP,
                },
                "required": ["query"],
            },
            handler=search_skills,
        ),
        Tool(
            name="skill_details",
            description=(
                "Read one skill's metadata, summary, prerequisites, routing graph, and "
                "optionally one named markdown section. Use before loading a large skill."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "id": {
                        "type": "string",
                        "description": "Skill ID, name, or alias from the index.",
                    },
                    "section": {
                        "type": "string",
                        "description": "Optional section heading to read, e.g. 'When to Use', 'Prerequisites'.",
                    },
                    "max_chars": {
                        "type": "integer",
                        "description": "Maximum section characters (100-8000, default 1800).",
                        "minimum": 100,
                        "maximum": 8000,
                    },
                },
                "required": ["id"],
            },
            handler=skill_details,
        ),
        Tool(
            name="related_skills",
            description=(
                "Return graph neighbors for one skill: its own routing links, skills that "
                "link back to it, and co-mentioned cards. Useful for pivoting when a hunt "
                "stalls."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "Skill ID, name, or alias."},
                    "limit": {
                        "type": "integer",
                        "description": "Maximum related skills (1-20, default 8).",
                        "minimum": 1,
                        "maximum": 20,
                    },
                },
                "required": ["id"],
            },
            handler=related_skills,
        ),
        Tool(
            name="skills_stats",
            description=(
                "Show index statistics: skill count, phases, domains, tags, graph size, "
                "stale check, roots, and index location."
            ),
            input_schema={"type": "object", "properties": {}},
            handler=skills_stats,
        ),
        Tool(
            name="list_categories",
            description="List indexed domains, phases, and tag counts with example skill IDs.",
            input_schema={"type": "object", "properties": {}},
            handler=list_categories,
        ),
        Tool(
            name="validate_skills",
            description=(
                "Resolve a list of skill IDs against the live index and verify each "
                "SKILL.md still exists. Use before loading a hand-written plan."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Skill IDs, names, or aliases to verify.",
                    },
                },
                "required": ["ids"],
            },
            handler=validate_skills,
        ),
        Tool(
            name="index_status",
            description=(
                "Report index health: path, age, roots, counts, stale flag, missing skill "
                "files, and build warnings."
            ),
            input_schema={"type": "object", "properties": {}},
            handler=index_status,
        ),
        Tool(
            name="rebuild_index",
            description=(
                "Rebuild the skills index from the roots registered in opencode.json. "
                "Accepts an alternate output path or config file."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "out": {
                        "type": "string",
                        "description": "Index output path. Defaults to the packaged index or SKILLS_PICKER_INDEX.",
                    },
                    "config": {
                        "type": "string",
                        "description": "Alternate opencode.json path. Defaults to ~/.config/opencode/opencode.json.",
                    },
                },
            },
            handler=rebuild_index,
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
    "get_index",
]
