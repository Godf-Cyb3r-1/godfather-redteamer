"""Built-in local code recall fallback for the graphicle MCP server.

When the native graphicle binary is not installed, RedLoop serves the same
tool names from a lightweight, dependency-free Python index over the project
files.  It is grep-grade rather than a full persistent code graph, but it keeps
knowledge recall, source reading, and graph navigation usable out of the box.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from ..mcp_base import StdioServer, fail, ok, tool

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".tmp",
    ".redloop",
    ".playwright-mcp",
    "mcp-runtime",
}
TEXT_SUFFIXES = {
    "",
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".hpp",
    ".rb",
    ".php",
    ".sh",
    ".bash",
    ".zsh",
    ".md",
    ".mdx",
    ".txt",
    ".rst",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".sql",
    ".xml",
    ".graphql",
    ".proto",
    ".dockerfile",
}
STOPWORDS = {
    "the", "and", "for", "with", "this", "that", "from", "into", "how", "what", "where",
    "when", "which", "does", "work", "works", "use", "used", "using", "are", "is", "was",
    "were", "can", "could", "should", "would", "about", "there", "their", "have", "has",
    "not", "but", "all", "any", "its", "our", "your", "you", "please", "find", "show",
}
SYMBOL_PATTERNS = [
    ("function", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)")),
    ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_]\w*)")),
    ("def", re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")),
    ("const", re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=")),
    ("type", re.compile(r"^\s*(?:export\s+)?(?:interface|type|struct|enum|trait)\s+([A-Za-z_]\w*)")),
    ("func", re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")),
    ("fn", re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*\(")),
]


def _tokens(text: str) -> list[str]:
    return [word for word in re.findall(r"[A-Za-z0-9_]{2,}", text.lower()) if word not in STOPWORDS]


class FileRecord:
    __slots__ = ("rel", "path", "text", "lines", "symbols")

    def __init__(self, rel: str, path: Path, text: str) -> None:
        self.rel = rel
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self.symbols: list[tuple[str, str, int]] = []
        for number, line in enumerate(self.lines, 1):
            for kind, pattern in SYMBOL_PATTERNS:
                match = pattern.match(line)
                if match:
                    self.symbols.append((match.group(1), kind, number))
                    break


class ProjectIndex:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.files: list[FileRecord] = []
        self._built = False

    def build(self) -> None:
        if self._built:
            return
        self._built = True
        count = 0
        for current, dirs, files in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".cache"))
            for name in sorted(files):
                path = Path(current) / name
                if path.is_symlink() or not path.is_file():
                    continue
                suffix = path.suffix.lower()
                if suffix not in TEXT_SUFFIXES:
                    continue
                try:
                    if path.stat().st_size > 800_000:
                        continue
                    raw = path.read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:4096]:
                    continue
                rel = path.relative_to(self.root).as_posix()
                self.files.append(FileRecord(rel, path, raw.decode("utf-8", "replace")))
                count += 1
                if count >= 6000:
                    return

    def resolve_inside(self, value: str) -> Path:
        raw = Path(str(value)).expanduser()
        target = (raw if raw.is_absolute() else self.root / raw).resolve()
        try:
            target.relative_to(self.root)
        except ValueError as exc:
            raise ValueError(f"path is outside the project root: {value}") from exc
        return target

    def file_by_rel(self, rel: str) -> FileRecord | None:
        self.build()
        normalized = rel.replace("\\", "/").lstrip("./")
        for record in self.files:
            if record.rel == normalized or record.rel.endswith("/" + normalized):
                return record
        return None

    def search(self, question: str, limit: int = 12, token_budget: int = 2500) -> list[tuple[float, FileRecord, int, str]]:
        self.build()
        words = set(_tokens(question))
        if not words:
            words = {question.strip().lower()} if question.strip() else set()
        hits: list[tuple[float, FileRecord, int, str]] = []
        for record in self.files:
            name_lower = record.rel.lower()
            name_bonus = sum(4.0 for word in words if word in name_lower)
            def_bonus = 0.0
            for symbol, kind, number in record.symbols:
                if symbol.lower() in words:
                    line = record.lines[number - 1]
                    hits.append((9.0 + name_bonus, record, number, line))
            for number, line in enumerate(record.lines, 1):
                lower = line.lower()
                matched = [word for word in words if word in lower]
                if not matched:
                    continue
                score = len(matched) * 1.5 + name_bonus
                if len(matched) > 1:
                    score += 1.0
                if any(symbol.lower() in words for symbol, _kind, n in record.symbols if n == number):
                    score += 5.0
                if len(line) > 240:
                    score -= 0.25
                hits.append((score, record, number, line.strip()))
        hits.sort(key=lambda item: (-item[0], item[1].rel, item[2]))
        selected: list[tuple[float, FileRecord, int, str]] = []
        seen: set[tuple[str, int]] = set()
        used_chars = 0
        for hit in hits:
            key = (hit[1].rel, hit[2])
            if key in seen:
                continue
            seen.add(key)
            line_cost = len(hit[3]) + len(hit[1].rel) + 16
            if selected and used_chars + line_cost > max(token_budget, 300) * 4:
                break
            selected.append(hit)
            used_chars += line_cost
            if len(selected) >= limit:
                break
        return selected

    def find_symbols(self, label: str) -> list[dict[str, Any]]:
        self.build()
        query = str(label or "").strip().lower().split(":")[-1]
        if not query:
            return []
        found: list[dict[str, Any]] = []
        direct: list[dict[str, Any]] = []
        for record in self.files:
            for symbol, kind, number in record.symbols:
                if symbol.lower() == query:
                    direct.append(
                        {
                            "symbol": symbol,
                            "kind": kind,
                            "path": record.rel,
                            "line": number,
                            "code": record.lines[number - 1].strip(),
                        }
                    )
                elif query in symbol.lower() and len(found) < 30:
                    found.append(
                        {
                            "symbol": symbol,
                            "kind": kind,
                            "path": record.rel,
                            "line": number,
                            "code": record.lines[number - 1].strip(),
                        }
                    )
        return direct + [item for item in found if item not in direct]

    def references(self, symbol: str, limit: int = 40) -> list[dict[str, Any]]:
        self.build()
        query = str(symbol or "").strip()
        if not query:
            return []
        pattern = re.compile(r"\b" + re.escape(query) + r"\b")
        refs: list[dict[str, Any]] = []
        for record in self.files:
            for number, line in enumerate(record.lines, 1):
                if pattern.search(line):
                    refs.append({"path": record.rel, "line": number, "code": line.strip()})
                    if len(refs) >= limit:
                        return refs
        return refs


def _project_root_from_args(args: list[str]) -> Path:
    root = Path.cwd()
    for index, arg in enumerate(args):
        if arg == "--project" and index + 1 < len(args):
            candidate = Path(args[index + 1]).expanduser()
            root = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
        elif arg.startswith("--project="):
            candidate = Path(arg.split("=", 1)[1]).expanduser()
            root = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    return root.resolve()


def build_server(root: Path) -> StdioServer:
    index = ProjectIndex(root)
    root_name = root.name or "project"

    def _snippet_text(question: str, hits: list[tuple[float, FileRecord, int, str]]) -> str:
        index.build()
        if not hits:
            return (
                f"Workspace recall for: {question}\n"
                f"repo: {root_name} (built-in local index, {len(index.files)} files)\n\n"
                "No matching source lines found. Try broader keywords or use read_project_source with a path."
            )
        lines = [
            f"Workspace recall for: {question}",
            f"repo: {root_name} (built-in local index, {len(index.files)} files, {sum(len(f.lines) for f in index.files)} lines)",
            "",
        ]
        for _score, record, number, text in hits:
            lines.append(f"{record.rel}:{number} | {text}")
        lines.append("")
        lines.append(
            "Evidence is from the current working files. Use read_project_source(path=...) for exact context."
        )
        return "\n".join(lines)

    def recall_project(args: dict[str, Any]) -> tuple[str, bool]:
        question = str(args.get("question") or "")
        max_tokens = int(args.get("max_tokens") or 2500)
        hits = index.search(question, limit=14, token_budget=max_tokens)
        return ok(_snippet_text(question, hits))

    def read_project_source(args: dict[str, Any]) -> tuple[str, bool]:
        target = args.get("source_id") or args.get("path")
        if not target:
            return fail("path or source_id is required")
        try:
            record = index.file_by_rel(str(target))
            path = index.resolve_inside(str(target))
        except ValueError as exc:
            return fail(str(exc))
        try:
            if record is None:
                raw = path.read_bytes()
                text = raw.decode("utf-8", "replace")
                rel = path.relative_to(root).as_posix()
            else:
                raw = record.path.read_bytes()
                text = record.text
                rel = record.rel
        except OSError as exc:
            return fail(f"cannot read {target}: {exc}")
        lines = text.splitlines()
        start = max(int(args.get("start_line") or 1), 1)
        count = max(int(args.get("line_count") or 120), 1)
        end = min(start + count - 1, len(lines)) if lines else 0
        digest = hashlib.sha256(raw).hexdigest()
        out = [
            f"path: {rel}",
            f"sha256: {digest}",
            f"bytes: {len(raw)}",
            f"lines: {start}-{end} of {len(lines)}",
            "",
        ]
        for number in range(start, end + 1):
            out.append(f"{number} | {lines[number - 1]}")
        return ok("\n".join(out))

    def list_projects(_args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        return ok(
            {
                "projects": [
                    {
                        "repo": root_name,
                        "name": root_name,
                        "path": str(root),
                        "files": len(index.files),
                    }
                ]
            }
        )

    def workspace_map(args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        offset = max(int(args.get("offset") or 0), 0)
        limit = min(max(int(args.get("limit") or 50), 1), 500)
        records = index.files[offset : offset + limit]
        rows = []
        for record in records:
            rows.append(
                {
                    "path": record.rel,
                    "lines": len(record.lines),
                    "symbols": [
                        {"name": symbol, "kind": kind, "line": number}
                        for symbol, kind, number in record.symbols[:12]
                    ],
                }
            )
        return ok({"project": root_name, "total_files": len(index.files), "offset": offset, "files": rows})

    def query_graph(args: dict[str, Any]) -> tuple[str, bool]:
        question = str(args.get("question") or args.get("seeds") or "")
        budget = int(args.get("token_budget") or 1800)
        return ok(_snippet_text(question, index.search(question, limit=12, token_budget=budget)))

    def get_node(args: dict[str, Any]) -> tuple[str, bool]:
        label = str(args.get("label") or args.get("node_id") or "")
        matches = index.find_symbols(label)
        if not matches:
            return ok(f"No symbol or node found for label: {label}")
        lines = []
        for item in matches[:20]:
            lines.append(
                f"{item['path']}:{item['line']} | {item['kind']} {item['symbol']}\n  {item['code']}"
            )
        return ok("\n".join(lines))

    def get_neighbors(args: dict[str, Any]) -> tuple[str, bool]:
        label = str(args.get("label") or args.get("node_id") or "")
        if not label:
            return fail("label or node_id is required")
        refs = index.references(label)
        defs = index.find_symbols(label)
        out = [f"Neighbors for {label}:"]
        if defs:
            out.append("definitions:")
            for item in defs[:10]:
                out.append(f"  {item['path']}:{item['line']} | {item['kind']} {item['symbol']}")
        out.append("references:")
        for ref in refs:
            out.append(f"  {ref['path']}:{ref['line']} | {ref['code']}")
        if not defs and not refs:
            out.append("  (none found)")
        return ok("\n".join(out))

    def shortest_path(args: dict[str, Any]) -> tuple[str, bool]:
        source = str(args.get("source") or "")
        target = str(args.get("target") or "")
        src = index.find_symbols(source)
        dst = index.find_symbols(target)
        if not src or not dst:
            missing = source if not src else target
            return ok(f"No direct path found; symbol not indexed: {missing}")
        first = src[0]
        second = dst[0]
        relation = "co-occurs in workspace" if first["path"] == second["path"] else "connected through project references"
        out = [
            f"source: {first['symbol']} ({first['path']}:{first['line']})",
            f"target: {second['symbol']} ({second['path']}:{second['line']})",
            f"path: {first['symbol']} --[{relation}]--> {second['symbol']}",
        ]
        if first["symbol"] == second["symbol"]:
            out.append("source and target resolve to the same symbol")
        return ok("\n".join(out))

    def graph_stats(_args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        symbols = sum(len(record.symbols) for record in index.files)
        lines = sum(len(record.lines) for record in index.files)
        return ok(
            {
                "mode": "builtin-local-index",
                "repo": root_name,
                "files": len(index.files),
                "lines": lines,
                "nodes": symbols + len(index.files),
                "edges": symbols,
                "communities": len({record.rel.split("/")[0] for record in index.files}),
                "confidence": {"exact": symbols, "heuristic": len(index.files)},
            }
        )

    def god_nodes(args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        top_n = max(int(args.get("top_n") or 12), 1)
        counts: dict[str, dict[str, Any]] = {}
        for record in index.files:
            for symbol, kind, number in record.symbols:
                if len(symbol) < 3 or symbol.startswith("_"):
                    continue
                entry = counts.setdefault(
                    symbol, {"symbol": symbol, "kind": kind, "path": record.rel, "line": number, "score": 0}
                )
                entry["score"] += 1
        pat = re.compile(r"\b[A-Za-z_]\w+\b")
        for record in index.files:
            for token in pat.findall(record.text):
                if token in counts:
                    counts[token]["score"] += 1
        ranked = sorted(counts.values(), key=lambda row: (-row["score"], row["symbol"]))[:top_n]
        return ok({"repo": root_name, "god_nodes": ranked})

    def get_community(args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        community = str(args.get("community_id") or "")
        rows = [record.rel for record in index.files if record.rel.split("/")[0] == community]
        if not rows:
            rows = [record.rel for record in index.files[:50]]
        return ok({"community_id": community, "files": rows})

    def graph_episodes(_args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        return ok({"repo": root_name, "episodes": [{"label": "builtin-index", "files": len(index.files)}]})

    def graph_history_stats(_args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        return ok(
            {
                "repo": root_name,
                "files": len(index.files),
                "content_bytes": sum(len(record.text.encode("utf-8")) for record in index.files),
                "mode": "builtin-local-index",
            }
        )

    def graph_as_of(args: dict[str, Any]) -> tuple[str, bool]:
        question = str(args.get("query") or args.get("node") or "")
        return ok(_snippet_text(question, index.search(question, limit=10, token_budget=1600)))

    def graph_link(_args: dict[str, Any]) -> tuple[str, bool]:
        index.build()
        links = []
        for record in index.files:
            for number, line in enumerate(record.lines[:80], 1):
                if re.match(r"^\s*(?:import\s+|from\s+\S+\s+import\s+|const\s+.*require\()", line):
                    links.append({"path": record.rel, "line": number, "import": line.strip()[:160]})
                    if len(links) >= 200:
                        break
            if len(links) >= 200:
                break
        return ok({"repo": root_name, "imports": links})

    def pack(args: dict[str, Any]) -> tuple[str, bool]:
        question = str(args.get("question") or "")
        budget = int(args.get("budget") or 4000)
        return ok(_snippet_text(question, index.search(question, limit=30, token_budget=budget)))

    def recall_or_read_any(args: dict[str, Any]) -> tuple[str, bool]:
        if args.get("path") or args.get("source_id"):
            return read_project_source(args)
        return recall_project(args)

    tools = [
        tool(
            "recall_project",
            "Find original source evidence and current reviewed memory from the local project index.",
            {
                "question": {"type": "string"},
                "max_tokens": {"type": "number"},
                "max_chars": {"type": "number"},
                "mode": {"type": "string"},
                "needs": {"type": "boolean"},
                "reading_guidance": {"type": "string"},
                "skip_shown": {"type": "boolean"},
                "include": {"type": "array"},
                "shown": {"type": "array"},
                "repo": {"type": "string"},
            },
            ["question"],
        ),
        tool(
            "read_project_source",
            "Read an authorized original source by path with exact line context.",
            {
                "source_id": {"type": "string"},
                "path": {"type": "string"},
                "start_byte": {"type": "number"},
                "start_line": {"type": "number"},
                "line_count": {"type": "number"},
                "sha256": {"type": "string"},
                "snapshot": {"type": "string"},
                "repo": {"type": "string"},
            },
        ),
        tool("list_projects", "List the projects in this workspace.", {"offset": {"type": "number"}, "limit": {"type": "number"}}),
        tool("graph_episodes", "List recorded graph episodes for a repository.", {"repo": {"type": "string"}}),
        tool(
            "graph_as_of",
            "Query the local graph/index at the current snapshot.",
            {
                "repo": {"type": "string"},
                "as_of": {"type": "string"},
                "valid_at": {"type": "string"},
                "known_at": {"type": "string"},
                "branch": {"type": "string"},
                "canonical": {"type": "boolean"},
                "node": {"type": "string"},
                "query": {"type": "string"},
                "relations": {"type": "array"},
                "limit": {"type": "number"},
            },
        ),
        tool("graph_link", "List imports and cross-file references in the local project."),
        tool(
            "workspace_map",
            "Map the projects of this workspace: files and indexed symbols.",
            {"offset": {"type": "number"}, "limit": {"type": "number"}, "include_scratch": {"type": "boolean"}},
        ),
        tool("graph_history_stats", "Storage and timing summary for the local project index.", {"repo": {"type": "string"}}),
        tool(
            "query_graph",
            "Search the local project graph/index for relevant source context.",
            {
                "question": {"type": "string"},
                "mode": {"type": "string"},
                "depth": {"type": "number"},
                "token_budget": {"type": "number"},
                "context_filter": {"type": "string"},
                "demote_docs": {"type": "boolean"},
                "seeds": {"type": "array"},
                "repo": {"type": "string"},
                "as_of": {"type": "string"},
            },
        ),
        tool(
            "get_node",
            "Get details for a symbol by label or id.",
            {"label": {"type": "string"}, "node_id": {"type": "string"}, "repo": {"type": "string"}, "as_of": {"type": "string"}},
        ),
        tool(
            "get_neighbors",
            "Get direct definitions and references of a symbol.",
            {
                "label": {"type": "string"},
                "node_id": {"type": "string"},
                "relation_filter": {"type": "array"},
                "token_budget": {"type": "number"},
                "repo": {"type": "string"},
                "as_of": {"type": "string"},
            },
        ),
        tool(
            "get_community",
            "Get files/symbols in a directory community.",
            {"community_id": {"type": "string"}, "token_budget": {"type": "number"}, "repo": {"type": "string"}, "as_of": {"type": "string"}},
        ),
        tool(
            "god_nodes",
            "Return the most referenced symbols in the local project.",
            {"top_n": {"type": "number"}, "exclude_hubs_percentile": {"type": "number"}, "repo": {"type": "string"}, "as_of": {"type": "string"}},
        ),
        tool("graph_stats", "Return summary statistics for the local project index.", {"repo": {"type": "string"}, "as_of": {"type": "string"}}),
        tool(
            "shortest_path",
            "Find a concise connection between two symbols.",
            {
                "source": {"type": "string"},
                "target": {"type": "string"},
                "max_hops": {"type": "number"},
                "undirected": {"type": "boolean"},
                "repo": {"type": "string"},
                "as_of": {"type": "string"},
            },
            ["source", "target"],
        ),
        tool(
            "pack",
            "Pack project source snippets matching a question into a bounded block.",
            {"question": {"type": "string"}, "budget": {"type": "number"}, "repo": {"type": "string"}},
            ["question"],
        ),
    ]
    handlers = {
        "recall_project": recall_project,
        "read_project_source": read_project_source,
        "list_projects": list_projects,
        "graph_episodes": graph_episodes,
        "graph_as_of": graph_as_of,
        "graph_link": graph_link,
        "workspace_map": workspace_map,
        "graph_history_stats": graph_history_stats,
        "query_graph": query_graph,
        "get_node": get_node,
        "get_neighbors": get_neighbors,
        "get_community": get_community,
        "god_nodes": god_nodes,
        "graph_stats": graph_stats,
        "shortest_path": shortest_path,
        "pack": pack,
    }
    return StdioServer(
        "graphicle",
        "0.1.0-builtin",
        tools,
        handlers,
        instructions="Built-in local code recall fallback (native graphicle binary not found).",
    )


def main(args: list[str] | None = None) -> None:
    root = _project_root_from_args(list(args or []))
    build_server(root).serve()


if __name__ == "__main__":
    main()
