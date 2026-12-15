"""Unrestricted harness-editing tools for Self-Evolve mode.

Unlike the engagement tools, these are intentionally not limited to a target
scope: Self-Evolve is meant to change any part of the RedLoop harness (code,
prompts, roles, UI, MCP config, skills, docs, tests, or host environment).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps, truncate

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    ".venv",
    "venv",
}
SKIP_FILES = {".DS_Store"}


def resolve_evolve_path(root: Path, raw: str) -> Path:
    path = Path(str(raw or "")).expanduser()
    if not str(path):
        raise ValueError("path is required")
    if not path.is_absolute():
        path = root / path
    return path.resolve(strict=False)


def _iter_files(base: Path, root: Path):
    if base.is_file():
        yield base
        return
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            if filename in SKIP_FILES or filename.endswith((".pyc", ".pyo")):
                continue
            yield Path(dirpath) / filename


def build_evolve_tools(root: Path, recorder: Any = None) -> list[ToolSpec]:
    root = Path(root).resolve()

    def _backup(path: Path) -> str:
        if recorder is None:
            return ""
        try:
            return str(recorder.backup(path) or "")
        except Exception:
            return ""

    def list_files(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            base = resolve_evolve_path(root, args.get("path") or str(root))
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        if not base.exists():
            return ToolResult(f"path not found: {base}", is_error=True)
        pattern = str(args.get("pattern") or "*").strip() or "*"
        limit = min(max(int(args.get("limit") or 300), 1), 2000)
        rows: list[dict[str, Any]] = []
        for file_path in _iter_files(base, root):
            rel = str(file_path.relative_to(base)) if base.is_dir() else file_path.name
            if not (fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(file_path.name, pattern)):
                continue
            try:
                stat = file_path.stat()
                size = stat.st_size
            except OSError:
                size = None
            rows.append(
                {
                    "path": rel if not base.is_file() else str(file_path),
                    "absolute": str(file_path),
                    "size": size,
                }
            )
            if len(rows) >= limit:
                break
        return ToolResult(json_dumps({"base": str(base), "count": len(rows), "files": rows}))

    def search(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        pattern = str(args.get("pattern") or "")
        if not pattern:
            return ToolResult("pattern is required", is_error=True)
        try:
            base = resolve_evolve_path(root, args.get("path") or str(root))
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        if not base.exists():
            return ToolResult(f"path not found: {base}", is_error=True)
        glob = str(args.get("glob") or "*")
        ignore_case = bool(args.get("ignore_case"))
        explicit_regex = bool(args.get("regex"))
        limit = min(max(int(args.get("limit") or 100), 1), 1000)
        max_files = min(max(int(args.get("max_files") or 4000), 1), 20000)
        flags = re.I if ignore_case else 0

        def run_search(regex_obj: re.Pattern[str]) -> tuple[list[dict[str, Any]], bool]:
            matches: list[dict[str, Any]] = []
            scanned = 0
            for file_path in _iter_files(base, root):
                scanned += 1
                if scanned > max_files:
                    break
                rel = str(file_path.relative_to(base)) if base.is_dir() else file_path.name
                if not (fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(file_path.name, glob)):
                    continue
                try:
                    if file_path.stat().st_size > 2_000_000:
                        continue
                    text = file_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for lineno, line in enumerate(text.splitlines(), 1):
                    if regex_obj.search(line):
                        matches.append({"path": str(file_path), "line": lineno, "text": line[:500]})
                        if len(matches) >= limit:
                            return matches, True
            return matches, False

        mode = "regex" if explicit_regex else "literal"
        if explicit_regex:
            try:
                regex = re.compile(pattern, flags)
            except re.error as exc:
                return ToolResult(f"invalid regex: {exc}", is_error=True)
            matches, truncated = run_search(regex)
        else:
            literal = re.compile(re.escape(pattern), flags)
            matches, truncated = run_search(literal)
            # Grep-style queries with | / brackets are common; if a literal search
            # finds nothing, retry as a regex automatically when pattern has meta.
            meta = set(".^$*+?{}[]\\|()")
            if not matches and any(ch in meta for ch in pattern):
                try:
                    regex = re.compile(pattern, flags)
                except re.error:
                    regex = None
                if regex is not None:
                    regex_matches, regex_truncated = run_search(regex)
                    if regex_matches:
                        matches, truncated = regex_matches, regex_truncated
                        mode = "regex-fallback"
        return ToolResult(
            json_dumps(
                {
                    "count": len(matches),
                    "mode": mode,
                    "matches": matches,
                    "truncated": truncated,
                }
            )
        )

    def read_file(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            path = resolve_evolve_path(root, args.get("path") or "")
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        if not path.exists():
            return ToolResult(f"file not found: {path}", is_error=True)
        if path.is_dir():
            return ToolResult(f"path is a directory: {path}", is_error=True)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return ToolResult(f"read failed: {exc}", is_error=True)
        lines = text.splitlines()
        total = len(lines)
        start = max(1, int(args.get("start_line") or 1))
        end = args.get("end_line")
        if end in (None, ""):
            end = min(total, start + 799)
        else:
            end = min(total, max(start, int(end)))
        selected = lines[start - 1 : end] if total else []
        content = "\n".join(selected)
        if text.endswith("\n") and end >= total and selected:
            content += "\n"
        return ToolResult(
            json_dumps(
                {
                    "path": str(path),
                    "total_lines": total,
                    "start_line": start,
                    "end_line": end,
                    "truncated": end < total,
                    "content": content,
                }
            )
        )

    def write_file(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            path = resolve_evolve_path(root, args.get("path") or "")
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        content = str(args.get("content") if args.get("content") is not None else "")
        existed = path.exists()
        if path.exists() and path.is_dir():
            return ToolResult(f"path is a directory: {path}", is_error=True)
        backup = _backup(path)
        try:
            if bool(args.get("create_parents", True)):
                path.parent.mkdir(parents=True, exist_ok=True)
            elif not path.parent.exists():
                return ToolResult(f"parent directory does not exist: {path.parent}", is_error=True)
            path.write_text(content, encoding="utf-8")
        except OSError as exc:
            return ToolResult(f"write failed: {exc}", is_error=True)
        return ToolResult(
            json_dumps(
                {
                    "path": str(path),
                    "bytes": len(content.encode("utf-8")),
                    "created": not existed,
                    "backup": backup,
                }
            ),
            meta={"path": str(path), "created": not existed},
        )

    def patch_file(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            path = resolve_evolve_path(root, args.get("path") or "")
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        if not path.is_file():
            return ToolResult(f"file not found: {path}", is_error=True)
        old = str(args.get("old_string") or "")
        new = str(args.get("new_string") if args.get("new_string") is not None else "")
        if not old:
            return ToolResult("old_string is required", is_error=True)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            return ToolResult(f"read failed: {exc}", is_error=True)
        count = text.count(old)
        if count == 0:
            return ToolResult(
                "old_string was not found exactly; read the file again and copy the exact text",
                is_error=True,
            )
        replace_all = bool(args.get("replace_all"))
        if count > 1 and not replace_all:
            return ToolResult(
                f"old_string occurs {count} times; include more context or set replace_all=true",
                is_error=True,
            )
        backup = _backup(path)
        updated = text.replace(old, new) if replace_all else text.replace(old, new, 1)
        try:
            path.write_text(updated, encoding="utf-8")
        except OSError as exc:
            return ToolResult(f"write failed: {exc}", is_error=True)
        return ToolResult(
            json_dumps(
                {
                    "path": str(path),
                    "replacements": count if replace_all else 1,
                    "bytes": len(updated.encode("utf-8")),
                    "backup": backup,
                }
            ),
            meta={"path": str(path), "replacements": count if replace_all else 1},
        )

    def delete_path(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        try:
            path = resolve_evolve_path(root, args.get("path") or "")
        except ValueError as exc:
            return ToolResult(str(exc), is_error=True)
        if not path.exists():
            return ToolResult(f"path not found: {path}", is_error=True)
        recursive = bool(args.get("recursive"))
        if path.is_dir() and any(path.iterdir()) and not recursive:
            return ToolResult("directory is not empty; set recursive=true to delete it", is_error=True)
        backup = ""
        if recorder is not None:
            try:
                backup = str(recorder.backup_tree(path) or "")
            except Exception:
                backup = _backup(path)
        try:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
        except OSError as exc:
            return ToolResult(f"delete failed: {exc}", is_error=True)
        return ToolResult(json_dumps({"path": str(path), "deleted": True, "backup": backup}))

    def run_command(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        command = str(args.get("command") or "").strip()
        if not command:
            return ToolResult("command is required", is_error=True)
        if len(command) > 60_000:
            return ToolResult("command is too long", is_error=True)
        workdir_raw = args.get("workdir")
        try:
            workdir = resolve_evolve_path(root, str(workdir_raw)) if workdir_raw else root
        except ValueError:
            workdir = root
        if not workdir.is_dir():
            return ToolResult(f"workdir is not a directory: {workdir}", is_error=True)
        timeout = min(max(float(args.get("timeout") or 120), 1), 1800)
        if os.name == "nt":
            argv = [os.environ.get("COMSPEC", "cmd.exe"), "/c", command]
        else:
            argv = ["/bin/sh", "-c", command]
        started = time.monotonic()
        try:
            proc = subprocess.run(
                argv,
                cwd=str(workdir),
                env=dict(os.environ),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            elapsed = round(time.monotonic() - started, 3)
            payload = {
                "command": command,
                "cwd": str(workdir),
                "exit_code": proc.returncode,
                "duration_s": elapsed,
                "stdout": truncate(proc.stdout or "", 60000),
                "stderr": truncate(proc.stderr or "", 20000),
            }
            return ToolResult(json_dumps(payload), is_error=proc.returncode != 0, meta={"exit_code": proc.returncode})
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            err = exc.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            return ToolResult(
                json_dumps(
                    {
                        "command": command,
                        "cwd": str(workdir),
                        "exit_code": None,
                        "timeout": timeout,
                        "stdout": truncate(out, 30000),
                        "stderr": truncate(err, 10000),
                    }
                ),
                is_error=True,
                meta={"timeout": True},
            )
        except OSError as exc:
            return ToolResult(f"command failed to start: {exc}", is_error=True)

    def diagnostics(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        from ..evolve import collect_diagnostics

        return ToolResult(json_dumps(collect_diagnostics(root, run_tests=bool(args.get("run_tests")))))

    return [
        ToolSpec(
            name="evolve_list_files",
            description="List harness files under a path (root-relative or absolute). Unrestricted Self-Evolve tool.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "pattern": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=list_files,
            action="local",
        ),
        ToolSpec(
            name="evolve_search",
            description="Search file contents across the harness with a literal string or regex. Unrestricted Self-Evolve tool.",
            parameters={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "path": {"type": "string"},
                    "glob": {"type": "string"},
                    "regex": {"type": "boolean"},
                    "ignore_case": {"type": "boolean"},
                    "limit": {"type": "integer"},
                    "max_files": {"type": "integer"},
                },
                "required": ["pattern"],
            },
            handler=search,
            action="local",
        ),
        ToolSpec(
            name="evolve_read_file",
            description="Read any harness or host file with line bounds. Unrestricted Self-Evolve tool.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["path"],
            },
            handler=read_file,
            action="local",
        ),
        ToolSpec(
            name="evolve_write_file",
            description="Create or overwrite any file (code, prompts, UI, config, skills, docs, tests). Backs up originals for rollback.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "create_parents": {"type": "boolean"},
                },
                "required": ["path", "content"],
            },
            handler=write_file,
            action="local",
        ),
        ToolSpec(
            name="evolve_patch_file",
            description="Exact-string file patch with unique-match protection. Use replace_all for repeated text.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "old_string": {"type": "string"},
                    "new_string": {"type": "string"},
                    "replace_all": {"type": "boolean"},
                },
                "required": ["path", "old_string", "new_string"],
            },
            handler=patch_file,
            action="local",
        ),
        ToolSpec(
            name="evolve_delete_path",
            description="Delete a file or directory in the harness. Set recursive=true for non-empty directories.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "recursive": {"type": "boolean"},
                },
                "required": ["path"],
            },
            handler=delete_path,
            action="local",
        ),
        ToolSpec(
            name="evolve_run_command",
            description=(
                "Run any host shell command in the harness (tests, git, package installs, scripts, build, restart). "
                "Unrestricted Self-Evolve tool; prefer working inside the harness root by default."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "workdir": {"type": "string"},
                    "timeout": {"type": "number"},
                },
                "required": ["command"],
            },
            handler=run_command,
            action="local",
        ),
        ToolSpec(
            name="evolve_diagnostics",
            description="Inspect harness health: git status, compile check, optional unit tests, runtime/config summary.",
            parameters={
                "type": "object",
                "properties": {"run_tests": {"type": "boolean"}},
            },
            handler=diagnostics,
            action="local",
        ),
    ]
