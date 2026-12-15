"""Command-line interface for payload-gen-helper."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .indexer import build_index
from .search import ENCODINGS, PayloadIndexError
from .tools import (
    INDEX_ENV,
    SAFETY,
    default_index_path,
    default_source_path,
    get_index,
)


# ----------------------------------------------------------------------
# Output helpers
# ----------------------------------------------------------------------
def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _wrap(text: str, width: int = 100, indent: str = "    ") -> str:
    words = str(text).replace("\r", " ").replace("\n", " ").split()
    lines: List[str] = []
    current = ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = word
        else:
            current = word if not current else current + " " + word
    if current:
        lines.append(current)
    return ("\n" + indent).join(lines)


def _print_search(payload: Dict[str, Any]) -> None:
    print(f"query: {payload['query']!r}  showing {payload['count']} of {payload['total_matches']} matches")
    filters = {k: v for k, v in (payload.get("filters") or {}).items() if v}
    if filters:
        print("filters: " + ", ".join(f"{k}={v}" for k, v in filters.items()))
    for index, item in enumerate(payload.get("results") or [], start=1):
        section = " > ".join(item.get("section") or []) or item.get("title", "")
        print(f"\n{index}. [{item['score']}] {item['category']}")
        print(f"   {section}")
        print(f"   {_wrap(item.get('preview', ''))}")
        print(f"   id: {item['id']}  kind: {item.get('kind')}  lang: {item.get('language')}")
        source = item.get("source") or {}
        if source.get("url"):
            print(f"   source: {source['url']}")
    print(f"\n{SAFETY}")


def _print_suggest(payload: Dict[str, Any]) -> None:
    print(f"vulnerability: {payload['vulnerability']!r}")
    if payload.get("context"):
        print(f"context: {payload['context']}")
    if payload.get("categories"):
        print("categories: " + ", ".join(payload["categories"]))
    print(f"recommendations: {payload['count']}")
    for index, item in enumerate(payload.get("recommendations") or [], start=1):
        section = " > ".join(item.get("section") or []) or item.get("title", "")
        print(f"\n{index}. [{item['score']}] {item['category']}  ({item.get('kind')})")
        print(f"   {section}")
        print(f"   {_wrap(item.get('preview', ''))}")
        print(f"   why: {item.get('why')}")
        print(f"   id: {item['id']}")
        source = item.get("source") or {}
        if source.get("url"):
            print(f"   source: {source['url']}")
    print(f"\n{SAFETY}")


def _print_payload(payload: Dict[str, Any]) -> None:
    record = payload["payload"]
    print(f"{record['title']}  [{record['category']}]")
    print(f"id: {record['id']}  kind: {record.get('kind')}  language: {record.get('language')}")
    if record.get("section"):
        print("section: " + " > ".join(record["section"]))
    print("--- payload ---")
    print(record.get("text", ""))
    print("--- source ---")
    source = record.get("source") or {}
    print(f"{source.get('path')}:{source.get('line')}")
    print(source.get("url", ""))
    if record.get("contexts"):
        print("contexts: " + ", ".join(record["contexts"]))
    if record.get("tags"):
        print("tags: " + ", ".join(record["tags"][:20]))
    related = payload.get("related") or []
    if related:
        print("--- related ---")
        for item in related:
            print(f"  [{item['score']}] {item['id']}  {_wrap(item.get('preview', ''), width=80, indent='      ')}")
    print(f"\n{SAFETY}")


def _print_render(payload: Dict[str, Any]) -> None:
    print(f"{payload['title']}  [{payload['category']}]  (encoding: {payload['encoding']})")
    print("--- rendered ---")
    print(payload["rendered"])
    print("--- details ---")
    if payload.get("applied"):
        print("applied variables: " + ", ".join(payload["applied"]))
    if payload.get("unresolved"):
        print("unresolved placeholders: " + ", ".join(payload["unresolved"]))
    source = payload.get("source") or {}
    if source.get("url"):
        print(f"source: {source['url']}")
    print(f"\n{payload.get('warning', '')}\n{SAFETY}")


def _print_stats(payload: Dict[str, Any]) -> None:
    meta = payload.get("meta") or {}
    print(f"index: {payload.get('index_path')}")
    print(f"source: {meta.get('source')} @ {meta.get('commit')}")
    print(f"generated: {meta.get('generated_at')}")
    print(f"payloads: {payload.get('payload_count')}  categories: {payload.get('category_count')}")
    print("kinds: " + ", ".join(f"{k}={v}" for k, v in (payload.get("kinds") or {}).items()))
    if payload.get("top_categories"):
        print("top categories:")
        for item in payload["top_categories"]:
            print(f"  {item['count']:5}  {item['name']}")
    print(f"source checkout present: {payload.get('source_exists')}")
    print(f"\n{SAFETY}")


def _print_categories(payload: Dict[str, Any]) -> None:
    print(f"categories: {payload['count']}  source: {payload.get('source')} @ {payload.get('commit')}")
    for item in payload.get("categories") or []:
        contexts = ", ".join((item.get("contexts") or [])[:6])
        print(f"  {item['count']:5}  {item['name']}  ({contexts})")
    print(f"\n{SAFETY}")


# ----------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------
def _set_index_override(args: argparse.Namespace) -> None:
    if getattr(args, "index", None):
        os.environ[INDEX_ENV] = str(Path(args.index).expanduser())


def cmd_build(args: argparse.Namespace) -> int:
    source = Path(args.source or default_source_path()).expanduser()
    out = Path(args.out or default_index_path()).expanduser()
    if not source.is_dir():
        raise PayloadIndexError(
            f"Payload source not found: {source}. Clone "
            "https://github.com/swisskyrepo/PayloadsAllTheThings there first."
        )
    document = build_index(source, out, commit=args.commit or None)
    meta = document["meta"]
    print(f"built {out}")
    print(f"source: {meta['source']} @ {meta['commit']}")
    print("counts: " + ", ".join(f"{k}={v}" for k, v in meta["counts"].items()))
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    source = Path(args.source or default_source_path()).expanduser()
    if not source.is_dir():
        raise PayloadIndexError(f"Payload source not found: {source}")
    if args.pull:
        git = shutil.which("git")
        if not git:
            raise PayloadIndexError(
                "git is not installed, so --pull cannot run. Install git or update "
                "the corpus manually, then run `payload-gen-helper update`."
            )
        proc = subprocess.run(
            [git, "-C", str(source), "pull", "--ff-only"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        if proc.returncode != 0:
            raise PayloadIndexError(f"git pull failed with exit code {proc.returncode}")
    return cmd_build(
        argparse.Namespace(
            source=str(source),
            out=args.out,
            commit=args.commit,
        )
    )


def cmd_search(args: argparse.Namespace) -> int:
    _set_index_override(args)
    payload = get_index().search(
        args.query,
        category=args.category,
        context=args.context,
        language=args.language,
        kind=args.kind,
        limit=args.limit,
    )
    _emit_json(payload) if args.json else _print_search(payload)
    return 0


def cmd_suggest(args: argparse.Namespace) -> int:
    _set_index_override(args)
    payload = get_index().suggest(
        args.vulnerability,
        context=args.context,
        limit=args.limit,
    )
    _emit_json(payload) if args.json else _print_suggest(payload)
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    _set_index_override(args)
    payload = get_index().get(args.id)
    _emit_json(payload) if args.json else _print_payload(payload)
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    _set_index_override(args)
    variables: Dict[str, str] = {}
    for entry in args.var or []:
        if "=" not in entry:
            raise PayloadIndexError(f"--var expects KEY=VALUE, got: {entry}")
        key, value = entry.split("=", 1)
        key = key.strip()
        if not key:
            raise PayloadIndexError(f"--var has an empty key: {entry}")
        variables[key] = value
    index = get_index()
    from .search import render_payload

    payload = render_payload(
        index,
        args.id,
        variables=variables,
        encoding=args.encoding,
    )
    _emit_json(payload) if args.json else _print_render(payload)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    _set_index_override(args)
    payload = get_index().stats()
    _emit_json(payload) if args.json else _print_stats(payload)
    return 0


def cmd_categories(args: argparse.Namespace) -> int:
    _set_index_override(args)
    payload = get_index().categories()
    _emit_json(payload) if args.json else _print_categories(payload)
    return 0


# ----------------------------------------------------------------------
# Parser
# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="payload-gen-helper",
        description=(
            "Offline payload index and renderer built from "
            "swisskyrepo/PayloadsAllTheThings."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="Build the index from a local checkout.")
    build.add_argument("--source", help="PayloadsAllTheThings checkout path.")
    build.add_argument("--out", help="Index output path.")
    build.add_argument("--commit", help="Commit SHA for provenance links.")
    build.set_defaults(func=cmd_build)

    update = sub.add_parser("update", help="Rebuild the index from the local checkout.")
    update.add_argument("--source", help="PayloadsAllTheThings checkout path.")
    update.add_argument("--out", help="Index output path.")
    update.add_argument("--commit", help="Commit SHA for provenance links.")
    update.add_argument(
        "--pull",
        action="store_true",
        help="Run `git pull --ff-only` before rebuilding (requires git).",
    )
    update.set_defaults(func=cmd_update)

    search = sub.add_parser("search", help="Search the payload index.")
    search.add_argument("query", help="Search text.")
    search.add_argument("--category", help="Category filter.")
    search.add_argument("--context", help="Context filter, e.g. html-attribute.")
    search.add_argument("--language", help="Language filter, e.g. html, php, sql.")
    search.add_argument("--kind", help="Kind filter: block, inline, file, file-line, wordlist.")
    search.add_argument("--limit", type=int, default=10, help="Maximum results (1-50).")
    search.add_argument("--index", help="Index path override.")
    search.add_argument("--json", action="store_true", help="Emit JSON.")
    search.set_defaults(func=cmd_search)

    suggest = sub.add_parser("suggest", help="Recommend payloads for a vulnerability class.")
    suggest.add_argument("vulnerability", help="Vulnerability class or alias, e.g. xss, sqli, rce.")
    suggest.add_argument("--context", help="Context filter, e.g. html-attribute.")
    suggest.add_argument("--limit", type=int, default=8, help="Maximum recommendations (1-30).")
    suggest.add_argument("--index", help="Index path override.")
    suggest.add_argument("--json", action="store_true", help="Emit JSON.")
    suggest.set_defaults(func=cmd_suggest)

    show = sub.add_parser("show", help="Show one payload by id.")
    show.add_argument("id", help="Payload id.")
    show.add_argument("--index", help="Index path override.")
    show.add_argument("--json", action="store_true", help="Emit JSON.")
    show.set_defaults(func=cmd_show)

    render = sub.add_parser("render", help="Render a stored payload with variables/encoding.")
    render.add_argument("id", help="Payload id.")
    render.add_argument(
        "--var",
        action="append",
        metavar="KEY=VALUE",
        help="Placeholder value; repeat for multiple variables.",
    )
    render.add_argument(
        "--encoding",
        choices=list(ENCODINGS),
        default="none",
        help="Output encoding (default: none).",
    )
    render.add_argument("--index", help="Index path override.")
    render.add_argument("--json", action="store_true", help="Emit JSON.")
    render.set_defaults(func=cmd_render)

    stats = sub.add_parser("stats", help="Show index statistics.")
    stats.add_argument("--index", help="Index path override.")
    stats.add_argument("--json", action="store_true", help="Emit JSON.")
    stats.set_defaults(func=cmd_stats)

    categories = sub.add_parser("categories", help="List categories and counts.")
    categories.add_argument("--index", help="Index path override.")
    categories.add_argument("--json", action="store_true", help="Emit JSON.")
    categories.set_defaults(func=cmd_categories)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except (PayloadIndexError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
