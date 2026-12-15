"""Command-line interface for skills-picker."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .indexer import build_index, default_index_path
from .planner import PHASES
from .tools import (
    index_status,
    next_skills,
    plan_skills,
    rebuild_index,
    related_skills,
    search_skills,
    skill_details,
    skills_stats,
    validate_skills,
)


# ----------------------------------------------------------------------
# Output helpers
# ----------------------------------------------------------------------
def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _rule(char: str = "-", width: int = 92) -> str:
    return char * width


def _format_plan(plan: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append(f"Task: {plan['task']}")
    lines.append(f"Profile: {plan['profile']['summary']}")
    lines.append("")
    lines.append("LOAD NOW")
    if not plan["load_now"]:
        lines.append("  (nothing — add more task detail)")
    for item in plan["load_now"]:
        lines.append(
            f"  {item['id']:<36} {item['size']:<7} {item['why']}"
        )
    lines.append("")
    lines.append("PHASE PLAN")
    for phase in plan["phase_plan"]:
        ids = ", ".join(skill["id"] for skill in phase["skills"]) or "-"
        lines.append(f"  {phase['phase']:<9} [{phase['status']:<10}] {ids}")
    lines.append("")

    if plan["chains"]:
        lines.append("DEFERRED CHAINS")
        for item in plan["chains"]:
            flag = "READY" if item["eligible"] else "hold"
            lines.append(
                f"  {item['id']:<36} [{flag}] from {', '.join(item['from'])}"
            )
        lines.append("")

    if plan["avoid_for_now"]:
        lines.append("AVOID FOR NOW")
        for item in plan["avoid_for_now"]:
            lines.append(f"  {item['id']:<36} {item['why']}")
        lines.append("")

    nxt = plan["next_skills"]
    lines.append(f"NEXT: {nxt['when']}")
    lines.append(f"  load: {', '.join(nxt['ids']) or '(none yet)'}")
    if nxt.get("reason"):
        lines.append(f"  why:  {nxt['reason']}")
    if nxt.get("later"):
        lines.append(f"  later: {', '.join(nxt['later'])}")
    lines.append("")

    if plan.get("notes"):
        lines.append("NOTES")
        for note in plan["notes"]:
            lines.append(f"  - {note}")
    if plan.get("warnings"):
        lines.append("WARNINGS")
        for warning in plan["warnings"]:
            lines.append(f"  - {warning}")
    return "\n".join(lines).rstrip()


def _format_next(result: Dict[str, Any]) -> str:
    lines = [
        f"Phase: {result['phase']}",
        "Load now: " + (", ".join(item["id"] for item in result["load_now"]) or "-"),
        "",
        f"Next: {result['next_skills']['when']}",
        "  " + (", ".join(result["next_skills"]["ids"]) or "(none yet)"),
        f"  {result['next_skills'].get('reason', '')}",
    ]
    if result.get("deferred"):
        lines.append("")
        lines.append("Deferred chains:")
        for item in result["deferred"]:
            lines.append(
                f"  {item['id']:<36} {'READY' if item['eligible'] else 'hold'}"
            )
    return "\n".join(lines).rstrip()


def _format_plan_brief(plan: Dict[str, Any]) -> str:
    return plan["profile"]["summary"]


# ----------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------
def cmd_build(args: argparse.Namespace) -> int:
    out = Path(args.out).expanduser() if args.out else None
    config = Path(args.config).expanduser() if args.config else None
    document = build_index(out_path=out, config_path=config)
    meta = document["meta"]
    if args.json:
        _emit_json(meta)
        return 0
    print(f"Index: {out or default_index_path()}")
    print(f"Skills: {meta['counts']['skills']}")
    print(f"Edges: {meta['counts']['edges']}  Mentions: {meta['counts']['mentions']}")
    print(f"Source: {meta['source']}  Config: {meta['config_path']}")
    for root in meta["roots"]:
        state = "ok" if root["exists"] else "MISSING"
        print(f"  [{state}] {root['path']} ({root['skills']} skills)")
    for warning in meta.get("warnings") or []:
        print(f"  warning: {warning}")
    if meta.get("duplicates"):
        print(f"  duplicates skipped: {len(meta['duplicates'])}")
    return 0


def _plan_args(args: argparse.Namespace) -> Dict[str, Any]:
    return {
        "task": " ".join(args.task).strip(),
        "hints": args.hints or [],
        "phase": args.phase,
        "confirmed": args.confirmed or [],
        "platform": args.platform or "",
        "max_load": getattr(args, "max_load", 3),
        "authorized": bool(args.authorized),
        "include": args.include or [],
    }


def cmd_plan(args: argparse.Namespace) -> int:
    result = plan_skills(_plan_args(args))
    if args.json:
        _emit_json(result)
    else:
        print(_format_plan(result))
    return 0


def cmd_next(args: argparse.Namespace) -> int:
    params = _plan_args(args)
    params.pop("max_load", None)
    result = next_skills(params)
    if args.json:
        _emit_json(result)
    else:
        print(_format_next(result))
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {
        "query": " ".join(args.query).strip(),
        "limit": args.limit,
    }
    if args.domain:
        params["domain"] = args.domain
    if args.tag:
        params["tag"] = args.tag
    if args.phase:
        params["phase"] = args.phase
    result = search_skills(params)
    if args.json:
        _emit_json(result)
        return 0
    print(f"Search: {result['query']}  ({result['count']} of {result['total_matches']})")
    for item in result["results"]:
        print(f"  {item['id']:<40} {item['score']:>5}  {item['description'][:80]}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {"id": args.id}
    if args.section:
        params["section"] = args.section
        params["max_chars"] = args.max_chars
    result = skill_details(params)
    if args.json:
        _emit_json(result)
        return 0
    print(f"{result['id']}  ({result['size']}, {result['bytes']} bytes)")
    print(f"Description: {result['description']}")
    if result.get("when_to_use"):
        print(f"When: {result['when_to_use']}")
    if result.get("prerequisites"):
        print(f"Prerequisites: {result['prerequisites']}")
    if result.get("related"):
        print("Related:")
        for item in result["related"]:
            print(f"  {item['id']:<40} {item['reason'][:90]}")
    if result.get("section"):
        print("")
        print(result["section"].get("content", "(section not found)"))
    return 0


def cmd_related(args: argparse.Namespace) -> int:
    result = related_skills({"id": args.id, "limit": args.limit})
    if args.json:
        _emit_json(result)
        return 0
    print(f"Related to {result['skill']}:")
    for item in result["related"]:
        print(f"  {item['id']:<40} {item['score']:>3}  {item['reason'][:90]}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    result = skills_stats({})
    if args.json:
        _emit_json(result)
        return 0
    print(f"Skills: {result['skills']}")
    print("Phases: " + ", ".join(f"{item['name']}={item['count']}" for item in result["phases"]))
    print("Domains: " + ", ".join(f"{item['name']}={item['count']}" for item in result["domains"]))
    graph = result["graph"]
    print(f"Graph: {graph['edges']} edges, {graph['isolated_skills']} isolated")
    print("Top connected:")
    for item in graph["top_connected"][:8]:
        print(f"  {item['id']:<40} {item['related']}")
    print(f"Index age: {result['index_age_seconds']}s")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    result = index_status({})
    if args.json:
        _emit_json(result)
        return 0
    print(f"Index: {result['index_path']}")
    print(f"Generated: {result['generated_at']}  Age: {result['index_age_seconds']}s")
    print(f"Counts: {result['counts']}")
    print(f"Stale: {result['stale']}")
    print(f"Roots: {', '.join(root['path'] for root in result['roots'])}")
    if result["missing_skill_files"]:
        print(f"Missing files: {', '.join(result['missing_skill_files'])}")
    for warning in result["warnings"]:
        print(f"  warning: {warning}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    result = validate_skills({"ids": args.ids})
    if args.json:
        _emit_json(result)
        return 0
    for item in result["found"]:
        state = "ok" if item["file_exists"] else "MISSING FILE"
        print(f"  {item['id']:<40} {state}")
    for missing in result["missing"]:
        print(f"  {missing:<40} NOT IN INDEX")
    print(f"All loadable: {result['all_loadable']}")
    return 0 if result["all_loadable"] else 1


def cmd_rebuild(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {}
    if args.out:
        params["out"] = args.out
    if args.config:
        params["config"] = args.config
    result = rebuild_index(params)
    if args.json:
        _emit_json(result)
    else:
        meta = result["meta"]
        print(f"Rebuilt {result['index_path']}: {meta['counts']['skills']} skills")
    return 0


def cmd_print_config(args: argparse.Namespace) -> int:
    root = Path(__file__).resolve().parent.parent
    launcher = root / "bin" / "skills-picker-mcp"
    entry: Dict[str, Any] = {
        "type": "local",
        "command": [],
        "timeout": {
            "startup": 15000,
            "catalog": 15000,
            "execution": 60000,
        },
    }
    if args.python:
        entry["command"] = [args.python, "-m", "skills_picker.mcp_server"]
        entry["environment"] = {"PYTHONPATH": str(root)}
    elif launcher.is_file():
        entry["command"] = [str(launcher)]
    else:
        entry["command"] = [sys.executable or "python3", "-m", "skills_picker.mcp_server"]
        entry["environment"] = {"PYTHONPATH": str(root)}
    snippet = {"mcp": {"servers": {"skills-picker": entry}}}
    _emit_json(snippet)
    return 0


def cmd_serve(_args: argparse.Namespace) -> int:
    from .mcp_server import main as serve

    serve()
    return 0


# ----------------------------------------------------------------------
# Parser
# ----------------------------------------------------------------------
def _add_plan_flags(parser: argparse.ArgumentParser, *, with_load: bool = True) -> None:
    parser.add_argument("task", nargs="+", help="Task description in plain language.")
    parser.add_argument(
        "--hint",
        "--hints",
        dest="hints",
        action="append",
        default=[],
        metavar="TAG",
        help="Context tag (repeatable), e.g. fintech, graphql, nextjs.",
    )
    parser.add_argument("--phase", choices=list(PHASES), help="Current phase.")
    parser.add_argument(
        "--confirmed",
        action="append",
        default=[],
        metavar="PRIMITIVE",
        help="Reproduced primitive or exact skill ID (repeatable).",
    )
    parser.add_argument("--platform", default="", help="hackerone, bugcrowd, intigriti, ...")
    if with_load:
        parser.add_argument(
            "--max-load",
            type=int,
            default=3,
            help="Operational cards to load now (1-5, default 3).",
        )
    parser.add_argument("--authorized", action="store_true", help="Scope is already documented.")
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="SKILL",
        help="Force-include a skill ID (repeatable).",
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable output.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skills-picker",
        description="Plan which locally installed skills to load for a security task.",
    )
    parser.add_argument("--version", action="version", version=f"skills-picker {__version__}")
    sub = parser.add_subparsers(dest="command")

    build_p = sub.add_parser("build", help="Build the index from configured skill roots.")
    build_p.add_argument("--config", help="Alternate opencode.json path.")
    build_p.add_argument("--out", help="Output index path.")
    build_p.add_argument("--json", action="store_true")
    build_p.set_defaults(func=cmd_build)

    plan_p = sub.add_parser("plan", help="Classify a task and print a phased plan.")
    _add_plan_flags(plan_p)
    plan_p.set_defaults(func=cmd_plan)

    next_p = sub.add_parser("next", help="Show the current load-now set and next handoff.")
    _add_plan_flags(next_p, with_load=False)
    next_p.set_defaults(func=cmd_next)

    search_p = sub.add_parser("search", help="Lexically search the indexed skills.")
    search_p.add_argument("query", nargs="+")
    search_p.add_argument("--domain")
    search_p.add_argument("--tag")
    search_p.add_argument("--phase")
    search_p.add_argument("--limit", type=int, default=10)
    search_p.add_argument("--json", action="store_true")
    search_p.set_defaults(func=cmd_search)

    show_p = sub.add_parser("show", help="Show one skill's metadata and routing graph.")
    show_p.add_argument("id")
    show_p.add_argument("--section", help="Read one named markdown section.")
    show_p.add_argument("--max-chars", type=int, default=1800)
    show_p.add_argument("--json", action="store_true")
    show_p.set_defaults(func=cmd_show)

    related_p = sub.add_parser("related", help="Show graph neighbors for one skill.")
    related_p.add_argument("id")
    related_p.add_argument("--limit", type=int, default=8)
    related_p.add_argument("--json", action="store_true")
    related_p.set_defaults(func=cmd_related)

    stats_p = sub.add_parser("stats", help="Show index statistics.")
    stats_p.add_argument("--json", action="store_true")
    stats_p.set_defaults(func=cmd_stats)

    status_p = sub.add_parser("status", help="Show index health and staleness.")
    status_p.add_argument("--json", action="store_true")
    status_p.set_defaults(func=cmd_status)

    validate_p = sub.add_parser("validate", help="Verify skill IDs against the index.")
    validate_p.add_argument("ids", nargs="+")
    validate_p.add_argument("--json", action="store_true")
    validate_p.set_defaults(func=cmd_validate)

    rebuild_p = sub.add_parser("rebuild", help="Rebuild the index in place.")
    rebuild_p.add_argument("--out")
    rebuild_p.add_argument("--config")
    rebuild_p.add_argument("--json", action="store_true")
    rebuild_p.set_defaults(func=cmd_rebuild)

    config_p = sub.add_parser("print-config", help="Print the opencode.json MCP snippet.")
    config_p.add_argument("--python", help="Python interpreter path for the server command.")
    config_p.set_defaults(func=cmd_print_config)

    serve_p = sub.add_parser("serve", help="Run the MCP stdio server.")
    serve_p.set_defaults(func=cmd_serve)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI should print, not traceback
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
