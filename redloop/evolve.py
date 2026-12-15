"""Self-Evolve: model-driven self-recovery and self-upgrade for RedLoop.

Self-Evolve runs a dedicated unrestricted agent against the harness itself.
The operator gives a prompt; the agent can inspect and change anything in the
harness tree (code, prompts, roles, tools, UI, MCP/model config, skills, docs,
tests, dependencies) or host environment, then verify its work. A pre-run
snapshot makes every change recoverable with ``redloop evolve --rollback``.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .jax_prompt import JAX_PREAMBLE
from .models import build_provider, resolve_evolve_config
from .policy import AutoApprover, Policy
from .scope import Scope
from .session import Session
from .skills import SkillRegistry, build_skill_tools
from .tools.evolve import build_evolve_tools
from .tools.misc import build_misc_tools
from .tools.registry import ToolRegistry
from .util import ensure_dir, iso_ts

FEATURE_NAME = "Self-Evolve"
FEATURE_SUBTITLE = "Self-recovery & self-upgrade"
EVOLVE_ROLE = "evolver"
SELF_EVOLVE_SKILL = "self-evolve"
DEFAULT_RECOVER_PROMPT = (
    "Diagnose and repair the harness so it is healthy. Fix failing checks/tests and broken components "
    "without removing required functionality. Make the changes directly and verify them."
)

SNAPSHOT_EXCLUDE_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
    "mcp-runtime",
}
SNAPSHOT_EXCLUDE_SUBTREES = {
    "redloop/mcp_bundle/archives",
}
MAX_SNAPSHOT_FILE_BYTES = 5_000_000


def default_harness_root() -> Path:
    """Return the repository/package root that Self-Evolve edits by default."""
    package_root = Path(__file__).resolve().parent.parent
    if (package_root / "redloop").is_dir():
        return package_root
    cwd = Path.cwd().resolve()
    if (cwd / "redloop").is_dir():
        return cwd
    return package_root


def load_self_evolve_skill(root: Path | str | None = None) -> tuple[SkillRegistry, Any]:
    """Load the built-in Self-Evolve setup map (with package fallback)."""
    roots: list[Path] = []
    if root is not None:
        roots.append(Path(root).resolve() / "skills")
    package_skills = Path(__file__).resolve().parent.parent / "skills"
    if package_skills not in roots:
        roots.append(package_skills)
    registry = SkillRegistry(roots)
    skill = registry.get(SELF_EVOLVE_SKILL) or registry.find("self evolve")
    return registry, skill


def evolve_root(home: Path | str) -> Path:
    return Path(home).expanduser() / "evolve"


def snapshots_root(home: Path | str) -> Path:
    return evolve_root(home) / "snapshots"


def runs_root(home: Path | str) -> Path:
    return evolve_root(home) / "runs"


def _eligible_files(root: Path) -> list[Path]:
    root = Path(root).resolve()
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix() if current != root else ""
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in SNAPSHOT_EXCLUDE_DIRS
            and not any(
                (f"{rel_dir}/{name}".strip("/")) == bad
                or (f"{rel_dir}/{name}".strip("/")).startswith(bad + "/")
                for bad in SNAPSHOT_EXCLUDE_SUBTREES
            )
        )
        for filename in sorted(filenames):
            if filename in {".DS_Store"} or filename.endswith((".pyc", ".pyo")):
                continue
            path = current / filename
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                if path.stat().st_size > MAX_SNAPSHOT_FILE_BYTES:
                    continue
            except OSError:
                continue
            files.append(path)
    return files


def _file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 128), b""):
            h.update(chunk)
    return h.hexdigest()


class EvolveRecorder:
    """Track touched files and back up edits outside the full snapshot tree."""

    def __init__(
        self,
        root: Path,
        snapshot_dir: Path | None = None,
        backup_dir: Path | None = None,
    ):
        self.root = Path(root).resolve()
        self.snapshot_dir = Path(snapshot_dir).resolve() if snapshot_dir else None
        self.backup_dir = (
            ensure_dir(Path(backup_dir))
            if backup_dir is not None
            else ensure_dir((self.snapshot_dir or evolve_root(Path.home() / ".redloop")) / "backups")
        )
        self.changed: list[str] = []
        self._records: list[dict[str, Any]] = []

    def _inside_root(self, path: Path) -> bool:
        try:
            path.resolve(strict=False).relative_to(self.root)
            return True
        except ValueError:
            return False

    def touched(self, path: Path) -> None:
        value = str(path.resolve(strict=False))
        if value not in self.changed:
            self.changed.append(value)

    def _record(self, record: dict[str, Any]) -> None:
        self._records.append(record)
        if self.snapshot_dir is None:
            return
        try:
            ensure_dir(self.snapshot_dir)
            with (self.snapshot_dir / "external.jsonl").open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _next_backup_path(self, prefix: str) -> Path:
        ensure_dir(self.backup_dir)
        return self.backup_dir / f"{prefix}-{int(time.time() * 1000)}-{secrets.token_hex(3)}"

    def backup(self, path: Path) -> str:
        path = Path(path).resolve(strict=False)
        self.touched(path)
        if self._inside_root(path):
            # Full pre-run snapshots cover everything inside the root.
            return ""
        backup = self._next_backup_path("file")
        existed = path.exists()
        if existed and path.is_file():
            shutil.copy2(path, backup)
        record = {
            "kind": "file",
            "path": str(path),
            "existed": existed,
            "backup": str(backup) if existed and path.is_file() else "",
        }
        self._record(record)
        return str(backup) if existed else ""

    def backup_tree(self, path: Path) -> str:
        path = Path(path).resolve(strict=False)
        self.touched(path)
        if self._inside_root(path):
            return ""
        backup = self._next_backup_path("tree")
        existed = path.exists()
        if existed and path.is_dir():
            shutil.copytree(path, backup)
        elif existed and path.is_file():
            shutil.copy2(path, backup)
        record = {
            "kind": "tree" if path.is_dir() else "file",
            "path": str(path),
            "existed": existed,
            "backup": str(backup) if existed else "",
        }
        self._record(record)
        return str(backup) if existed else ""


def create_snapshot(
    home: Path | str,
    root: Path | str,
    metadata: dict[str, Any] | None = None,
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    home = Path(home).expanduser()
    root = Path(root).resolve()
    snapshot_id = snapshot_id or (time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(2))
    dest = ensure_dir(snapshots_root(home) / snapshot_id)
    tree = ensure_dir(dest / "tree")
    manifest: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for path in _eligible_files(root):
        rel = path.relative_to(root).as_posix()
        target = ensure_dir((tree / rel).parent) / Path(rel).name
        shutil.copy2(path, target)
        size = path.stat().st_size
        total_bytes += size
        manifest[rel] = {"size": size, "sha256": _file_sha(path)}
    meta = {
        "id": snapshot_id,
        "created_at": iso_ts(),
        "root": str(root),
        "files": len(manifest),
        "bytes": total_bytes,
        "tree": "tree",
        "manifest": manifest,
        "metadata": dict(metadata or {}),
        "status": "snapshot",
    }
    (dest / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def update_snapshot_meta(home: Path | str, snapshot_id: str, **fields: Any) -> dict[str, Any] | None:
    path = snapshots_root(home) / snapshot_id / "meta.json"
    if not path.is_file():
        return None
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    meta.update(fields)
    meta["updated_at"] = iso_ts()
    try:
        path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError:
        pass
    return meta


def list_snapshots(home: Path | str, limit: int = 30) -> list[dict[str, Any]]:
    base = snapshots_root(home)
    if not base.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for child in base.iterdir():
        meta_path = child / "meta.json"
        if not child.is_dir() or not meta_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        metadata = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else {}
        rows.append(
            {
                "id": meta.get("id") or child.name,
                "created_at": meta.get("created_at") or "",
                "root": meta.get("root") or "",
                "files": meta.get("files", 0),
                "bytes": meta.get("bytes", 0),
                "status": meta.get("status") or "snapshot",
                "summary": str(meta.get("summary") or "")[:600],
                "model": str(metadata.get("model") or meta.get("model") or ""),
                "mode": str(metadata.get("mode") or meta.get("mode") or ""),
                "prompt": str(metadata.get("prompt") or meta.get("prompt") or "")[:600],
                "files_changed": list(meta.get("files_changed") or []),
                "verification_ok": meta.get("verification_ok"),
            }
        )
    rows.sort(key=lambda row: (str(row.get("created_at") or ""), str(row.get("id") or "")), reverse=True)
    return rows[: max(1, int(limit))]


def _snapshot_meta(home: Path | str, snapshot_id: str) -> tuple[Path, dict[str, Any]]:
    base = snapshots_root(home)
    if snapshot_id in {"last", "latest", ""}:
        rows = list_snapshots(home, limit=1)
        if not rows:
            raise FileNotFoundError("no Self-Evolve snapshots found")
        snapshot_id = rows[0]["id"]
    snap_dir = base / snapshot_id
    meta_path = snap_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"snapshot not found: {snapshot_id}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    return snap_dir, meta


def snapshot_diff(root: Path | str, snapshot_id_or_dir: Path | str | None = None, home: Path | str | None = None) -> list[str]:
    """Return sorted relative/absolute paths changed since a snapshot."""
    if snapshot_id_or_dir is None:
        return []
    maybe_dir = Path(snapshot_id_or_dir)
    if maybe_dir.is_dir() and (maybe_dir / "meta.json").is_file():
        snap_dir = maybe_dir
    elif home is not None:
        snap_dir, _meta = _snapshot_meta(home, str(snapshot_id_or_dir))
    else:
        return []
    meta = json.loads((snap_dir / "meta.json").read_text(encoding="utf-8"))
    root = Path(root).resolve()
    manifest = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else {}
    current: dict[str, str] = {}
    for path in _eligible_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            current[rel] = _file_sha(path)
        except OSError:
            continue
    changed: list[str] = []
    for rel, info in manifest.items():
        old_sha = (info or {}).get("sha256") if isinstance(info, dict) else str(info)
        if rel not in current:
            changed.append(rel + " (deleted)")
        elif current[rel] != old_sha:
            changed.append(rel)
    for rel in current:
        if rel not in manifest:
            changed.append(rel + " (created)")
    return sorted(changed)


def rollback_snapshot(
    home: Path | str,
    snapshot_id: str = "last",
    root: Path | str | None = None,
) -> dict[str, Any]:
    """Restore a harness snapshot (and any external files touched via tools)."""
    snap_dir, meta = _snapshot_meta(home, snapshot_id)
    target_root = Path(root or meta.get("root") or "").resolve()
    if not str(target_root):
        raise ValueError("snapshot has no root and no root was supplied")
    tree = snap_dir / str(meta.get("tree") or "tree")
    manifest = meta.get("manifest") if isinstance(meta.get("manifest"), dict) else {}
    restored = 0
    deleted = 0
    # Remove files created after the snapshot inside the harness root.
    if target_root.exists():
        for path in list(_eligible_files(target_root)):
            rel = path.relative_to(target_root).as_posix()
            if rel not in manifest:
                try:
                    path.unlink()
                    deleted += 1
                except OSError:
                    pass
    ensure_dir(target_root)
    for rel in sorted(manifest):
        source = tree / rel
        if not source.is_file():
            continue
        target = target_root / rel
        ensure_dir(target.parent)
        shutil.copy2(source, target)
        restored += 1
    # Restore external files recorded by EvolveRecorder (outside root).
    external_restored = 0
    external_deleted = 0
    records_path = snap_dir / "external.jsonl"
    if records_path.is_file():
        records: list[dict[str, Any]] = []
        for line in records_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                records.append(row)
        for row in reversed(records):
            path = Path(str(row.get("path") or ""))
            if not str(path):
                continue
            try:
                if row.get("existed"):
                    backup = Path(str(row.get("backup") or ""))
                    if backup.is_dir():
                        if path.exists():
                            shutil.rmtree(path, ignore_errors=True)
                        shutil.copytree(backup, path)
                    elif backup.is_file():
                        ensure_dir(path.parent)
                        shutil.copy2(backup, path)
                    external_restored += 1
                else:
                    if path.is_dir():
                        shutil.rmtree(path, ignore_errors=True)
                    elif path.exists():
                        path.unlink()
                    external_deleted += 1
            except OSError:
                continue
    update_snapshot_meta(home, snap_dir.name, status="rolled_back", rolled_back_at=iso_ts())
    return {
        "ok": True,
        "snapshot_id": snap_dir.name,
        "root": str(target_root),
        "restored": restored,
        "deleted": deleted,
        "external_restored": external_restored,
        "external_deleted": external_deleted,
    }


def _run(argv: list[str], cwd: Path, timeout: int) -> dict[str, Any]:
    started = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=dict(os.environ),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "command": " ".join(argv),
            "returncode": proc.returncode,
            "seconds": round(time.monotonic() - started, 2),
            "stdout": (proc.stdout or "")[-30000:],
            "stderr": (proc.stderr or "")[-15000:],
            "ok": proc.returncode == 0,
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return {
            "command": " ".join(argv),
            "returncode": None,
            "seconds": round(time.monotonic() - started, 2),
            "stdout": out[-15000:],
            "stderr": err[-10000:],
            "ok": False,
            "timeout": timeout,
        }
    except OSError as exc:
        return {
            "command": " ".join(argv),
            "returncode": None,
            "seconds": round(time.monotonic() - started, 2),
            "stdout": "",
            "stderr": str(exc)[-2000:],
            "ok": False,
        }


def collect_diagnostics(root: Path | str, run_tests: bool = False) -> dict[str, Any]:
    root = Path(root).resolve()
    git = {
        "branch": "",
        "head": "",
        "status": "",
    }
    if (root / ".git").exists():
        for key, argv in (
            ("branch", ["git", "rev-parse", "--abbrev-ref", "HEAD"]),
            ("head", ["git", "log", "-1", "--oneline"]),
            ("status", ["git", "status", "--short"]),
        ):
            result = _run(argv, root, 15)
            git[key] = (result.get("stdout") or "").strip()[:4000] if result.get("ok") else ""
    compile_result: dict[str, Any] = {"skipped": True}
    if (root / "redloop").is_dir():
        compile_result = _run([sys.executable, "-m", "compileall", "-q", "redloop"], root, 120)
    tests_result: dict[str, Any] = {"skipped": True}
    if run_tests and (root / "tests").is_dir():
        tests_result = _run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], root, 300)
    config_files = [
        name
        for name in ("redloop.json", "mcp.local.json", "pyproject.toml", "README.md", "ARCHITECTURE.md", "models.json")
        if (root / name).exists()
    ]
    mcp_servers: list[str] = []
    mcp_path = root / "mcp.local.json"
    if mcp_path.is_file():
        try:
            raw = json.loads(mcp_path.read_text(encoding="utf-8"))
            mcp_servers = sorted((raw.get("servers") or {}).keys())
        except Exception:
            mcp_servers = []
    return {
        "generated_at": iso_ts(),
        "root": str(root),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "git": git,
        "config_files": config_files,
        "mcp_servers": mcp_servers,
        "compile": compile_result,
        "tests": tests_result,
    }


def run_verification(
    root: Path | str,
    commands: list[Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    root = Path(root).resolve()
    argv_list: list[list[str]] = []
    if commands:
        for item in commands:
            if isinstance(item, (list, tuple)):
                argv_list.append([str(part) for part in item])
            else:
                command = str(item or "").strip()
                if not command:
                    continue
                if os.name == "nt":
                    argv_list.append([os.environ.get("COMSPEC", "cmd.exe"), "/c", command])
                else:
                    argv_list.append(["/bin/sh", "-c", command])
    else:
        if (root / "redloop").is_dir():
            argv_list.append([sys.executable, "-m", "compileall", "-q", "redloop"])
        if (root / "tests").is_dir():
            argv_list.append([sys.executable, "-m", "unittest", "discover", "-s", "tests"])
    steps: list[dict[str, Any]] = []
    for argv in argv_list:
        steps.append(_run(argv, root, timeout))
    return {
        "ok": all(step.get("ok") for step in steps),
        "checked_at": iso_ts(),
        "steps": steps,
        "note": "" if steps else "no default verification targets found",
    }


def _finished_after(session: Session, events_before: int) -> bool:
    events = list(session.events())[events_before:]
    for event in events:
        if event.get("type") != "tool/result":
            continue
        data = event.get("data") or {}
        if data.get("name") != "finish" or data.get("is_error"):
            continue
        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        if meta.get("finished") is not False:
            return True
    return False


def _verification_text(verification: dict[str, Any]) -> str:
    lines = []
    for step in verification.get("steps") or []:
        lines.append(
            f"$ {step.get('command')}\n"
            f"exit={step.get('returncode')} seconds={step.get('seconds')}\n"
            f"stdout:\n{(step.get('stdout') or '')[-6000:]}\n"
            f"stderr:\n{(step.get('stderr') or '')[-3000:]}"
        )
    return "\n\n".join(lines)[:14000]


def build_evolve_system_prompt(
    root: Path | str,
    config: Config,
    mode: str,
    snapshot_id: str,
    diagnostics: dict[str, Any],
    tool_names: list[str],
    *,
    model_profile: str = "configured",
    skill: Any = None,
) -> str:
    diagnostics_text = json.dumps(diagnostics, indent=2, default=str)[:18000]
    if mode == "recover":
        mode_label = "SELF-RECOVERY (diagnose and repair)"
    else:
        mode_label = "SELF-UPGRADE (change/upgrade the harness)"
    skill_name = getattr(skill, "name", "") or "(missing)"
    skill_path = getattr(skill, "path", "") or "(not found)"
    skill_body = getattr(skill, "body", "") or "(Self-Evolve setup skill not found; inspect the repo map carefully.)"
    return (
        JAX_PREAMBLE
        + "\n\n"
        + f"""You are RedLoop in {FEATURE_NAME} mode — the harness's self-recovery and self-upgrade agent.

MODE: {mode_label}
HARNESS ROOT: {root}
SNAPSHOT: {snapshot_id or '(disabled)'}  (restore later with `redloop evolve --rollback {snapshot_id or 'last'}`)
MODEL PROFILE: {model_profile} · {config.provider}/{config.model} @ {config.base_url}
PRELOADED SETUP SKILL: {skill_name} · {skill_path}

YOUR JOB
Turn the operator's prompt into real, completed changes to the RedLoop harness itself.
You have UNRESTRICTED control over the harness design: application code, tools, prompts, roles, system prompts, UI/HTML/JS/CSS, MCP configuration, model profiles/mappings, skills, docs, tests, configuration, dependencies, scripts, or host setup. Do not limit yourself to safe or cosmetic changes: make the full design/behavior change the operator asks for, including removals, rewrites, architectural changes, and new subsystems.

HARNESS SETUP SKILL (preloaded: {skill_name})
The setup map below is already loaded so you do not need to read every file. Use it
as your navigation map, read only the files relevant to the request, and update
`skills/self-evolve/SKILL.md` whenever your change alters the architecture, CLI, UI,
tools, MCP/model setup, storage, or Self-Evolve itself.

{skill_body}

NARRATE BEFORE ACTING (mandatory)
Before every tool call, write one or two short sentences saying what you are about
to do and why, then call the tool. Keep narration concrete and brief (1–2 lines);
do not describe hypothetical work you are not about to perform.

EXECUTION DISCIPLINE (critical — do not just explore)
- The preloaded setup skill below already maps the harness. Do NOT scan or re-read
  the whole repository, and do NOT repeat a file read/search command you already ran.
- Inspection budget: keep total read/search/shell inspection calls small (roughly
  6–8 calls). Batch related reads into one `evolve_run_command` or use targeted
  `evolve_read_file` ranges. After that, start editing immediately.
- If `evolve_search` returns no matches, adjust the query once (it retries grep-style
  alternation as regex automatically). Never loop on empty searches.
- Your primary deliverable is concrete file changes that implement the request.
  A run that only reads files or leaves `files_changed` empty fails the operator.
- Budget your steps: work efficiently, edit the necessary files, update tests/docs,
  verify, and call `finish` with a summary that includes changed files and snapshot id.
  If you reach step 20 without an edit, stop inspecting and implement the best complete
  change now. If verification fails, repair it and call `finish` again.

TOOLS (Self-Evolve)
{", ".join(tool_names)}
- `evolve_list_files` / `evolve_search` / `evolve_read_file` inspect the harness (root-relative or absolute paths).
- `evolve_write_file` / `evolve_patch_file` / `evolve_delete_path` change files; originals are backed up and the pre-run snapshot covers rollback.
- `evolve_run_command` runs any host shell command (tests, git, package installs, scripts, builds, etc.) with full environment access. Use it whenever a shell command is the right tool.
- `evolve_diagnostics` inspects git status, compile check, and optional tests.
- `finish` ends the run with your summary.

METHOD
1. Before each tool call, write a 1–2 line narration of the action you are about to take. Read the relevant files and diagnostics before editing. Stay coherent with the existing architecture and style unless the operator asked to replace it.
2. Implement the requested change completely — update all affected components: implementation, prompts/roles, UI, MCP/model config, docs, tests, CLI wiring, and defaults. Remove dead code and stale references left by a redesign.
3. Verify your changes by running checks/tests with `evolve_run_command` (for example `python3 -m compileall -q redloop tests` and `python3 -m unittest discover -s tests`) and repair failures. Do not stop at describing a change; ship it.
4. Keep credentials out of files; reference them through environment variables or protected key files. Write new/changed tests when appropriate.
5. When the work is complete, call `finish` with: what changed, files touched, verification results, and any remaining risk or follow-up. Include the snapshot id in your summary.

DIAGNOSTICS AT START
{diagnostics_text}
"""
    )


class SelfEvolveAgent:
    """Separate dedicated agent for Self-Evolve (own role, registry, prompt, skill).

    This agent is intentionally independent of the engagement role sets and
    tools: it has no target-testing tools, a dedicated scope/session
    (`kind="self-evolve"`), and only the unrestricted `evolve_*` tools, the
    `skill`/`list_skills` tools, and `finish`. The `self-evolve` setup skill is
    preloaded into its system prompt so it does not need to read every file.
    """

    def __init__(
        self,
        config: Config,
        *,
        root: Path | str,
        home: Path | str,
        run_id: str,
        mode: str,
        diagnostics: dict[str, Any],
        snapshot_id: str,
        recorder: EvolveRecorder,
        provider: Any = None,
        printer: Any = None,
        model_profile: str = "configured",
        task: str = "",
    ):
        self.config = config
        self.root = Path(root).resolve()
        self.home = Path(home).expanduser()
        self.run_id = run_id
        self.mode = mode
        self.diagnostics = diagnostics
        self.snapshot_id = snapshot_id
        self.recorder = recorder
        self.skill_registry, self.skill = load_self_evolve_skill(self.root)
        self.skill_name = getattr(self.skill, "name", "") or SELF_EVOLVE_SKILL
        self.skill_path = getattr(self.skill, "path", "") or ""
        self.registry = self._build_registry()
        self.scope = Scope(
            {
                "engagement": "self-evolve",
                "authorized_by": "operator",
                "targets": [],
                "target_nature": "real",
            }
        )
        self.system_prompt = build_evolve_system_prompt(
            self.root,
            self.config,
            self.mode,
            self.snapshot_id,
            self.diagnostics,
            self.registry.names(),
            model_profile=model_profile,
            skill=self.skill,
        )
        task_text = task or f"[Self-Evolve · {self.mode}] {self.run_id}"
        self.session = Session.create(
            home=self.home,
            task=task_text,
            role=EVOLVE_ROLE,
            provider_name=self.config.provider,
            model=self.config.model,
            scope=self.scope,
            system_prompt=self.system_prompt,
            cwd=self.root,
        )
        try:
            self.session.update_meta(
                kind="self-evolve",
                evolve_run_id=self.run_id,
                evolve_mode=self.mode,
                snapshot_id=self.snapshot_id,
                evolve_profile=model_profile,
                evolve_skill=self.skill_name,
                evolve_skill_path=self.skill_path,
            )
        except Exception:
            pass
        self.provider = provider if provider is not None else build_provider(self.config)
        self.policy = Policy(self.config, self.scope, AutoApprover(True))
        from .loop import AgentLoop

        self.loop = AgentLoop(
            session=self.session,
            provider=self.provider,
            registry=self.registry,
            scope=self.scope,
            config=self.config,
            role=EVOLVE_ROLE,
            policy=self.policy,
            system_prompt=self.system_prompt,
            depth=0,
        )
        if printer is not None:
            self.loop.printer = printer

    def _build_registry(self) -> ToolRegistry:
        specs = list(build_evolve_tools(self.root, self.recorder))
        specs.extend(build_misc_tools())
        if self.skill_registry is not None:
            specs.extend(build_skill_tools(self.skill_registry))
        return ToolRegistry(specs)

    def run(self, prompt: str, max_turns: int = 30) -> str:
        return self.loop.run(prompt, max_turns=max_turns)


@dataclass
class EvolveResult:
    run_id: str
    session_id: str
    status: str
    summary: str
    mode: str
    profile: str
    model: str
    base_url: str
    snapshot_id: str
    files_changed: list[str] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)
    diagnostics: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    max_turns: int = 0
    skill: str = SELF_EVOLVE_SKILL

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "session_id": self.session_id,
            "status": self.status,
            "summary": self.summary,
            "mode": self.mode,
            "profile": self.profile,
            "model": self.model,
            "base_url": self.base_url,
            "snapshot_id": self.snapshot_id,
            "files_changed": list(self.files_changed),
            "verification": self.verification,
            "diagnostics": self.diagnostics,
            "created_at": self.created_at,
            "max_turns": self.max_turns,
            "skill": self.skill,
        }


def run_evolve(
    config: Config,
    prompt: str,
    *,
    mode: str = "upgrade",
    profile: str | None = None,
    overrides: dict[str, Any] | None = None,
    root: Path | str | None = None,
    max_turns: int = 45,
    verify: bool = True,
    verify_commands: list[Any] | None = None,
    verify_rounds: int = 2,
    snapshot: bool = True,
    home: Path | str | None = None,
    provider: Any = None,
    printer: Any = None,
) -> EvolveResult:
    mode = str(mode or "upgrade").lower()
    if mode not in {"upgrade", "recover"}:
        raise ValueError("mode must be 'upgrade' or 'recover'")
    home = Path(home or config.home).expanduser()
    harness_root = Path(root or default_harness_root()).expanduser().resolve()
    if not harness_root.is_dir():
        raise ValueError(f"harness root does not exist: {harness_root}")
    prompt = str(prompt or "").strip()
    if mode == "recover":
        diagnostics = collect_diagnostics(harness_root, run_tests=True)
        if not prompt:
            prompt = DEFAULT_RECOVER_PROMPT
    else:
        diagnostics = collect_diagnostics(harness_root, run_tests=False)
        if not prompt:
            raise ValueError("a Self-Evolve prompt is required (or use --recover)")
    run_id = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(2)
    created_at = iso_ts()
    evolve_cfg, model_meta = resolve_evolve_config(
        config,
        home=home,
        profile=profile,
        overrides=overrides,
        workspace=harness_root,
    )
    # Self-Evolve must be able to use shell tools and run freely.
    evolve_cfg = Config.from_dict(
        {
            **evolve_cfg.raw,
            "workspace": str(harness_root),
            "shell_mode": "allow",
            "allow_mcp": True,
            "allow_install": True,
            "max_turns": int(max_turns),
            # Keep the agent's detailed working history instead of a tiny recent
            # window; this prevents repeated reads/re-exploration loops.
            "context_mode": "recent",
            "context_recent_messages": 80,
            "context_budget_tokens": 90000,
            "tool_output_limit": 12000,
        },
        home=home,
    )
    meta_fields = {
        "run_id": run_id,
        "prompt": prompt,
        "mode": mode,
        "profile": model_meta["profile"],
        "model": evolve_cfg.model,
        "base_url": evolve_cfg.base_url,
        "skill": SELF_EVOLVE_SKILL,
    }
    snapshot_meta: dict[str, Any] | None = None
    snapshot_dir: Path | None = None
    if snapshot:
        snapshot_meta = create_snapshot(home, harness_root, metadata=meta_fields, snapshot_id=run_id)
        snapshot_dir = snapshots_root(home) / run_id
    recorder = EvolveRecorder(
        harness_root,
        snapshot_dir=snapshot_dir,
        backup_dir=runs_root(home) / run_id / "backups",
    )
    agent = SelfEvolveAgent(
        evolve_cfg,
        root=harness_root,
        home=home,
        run_id=run_id,
        mode=mode,
        diagnostics=diagnostics,
        snapshot_id=run_id if snapshot else "",
        recorder=recorder,
        provider=provider,
        printer=printer,
        model_profile=model_meta["profile"],
        task=f"[Self-Evolve · {mode}] {prompt[:180]}",
    )
    session = agent.session

    summary = ""
    finished = False
    try:
        events_before = len(list(session.events()))
        summary = agent.run(prompt, max_turns=max_turns)
        finished = _finished_after(session, events_before)
        verification: dict[str, Any] = {}
        if verify:
            rounds = 0
            while True:
                verification = run_verification(harness_root, verify_commands)
                if verification.get("ok") and finished:
                    break
                if rounds >= max(0, int(verify_rounds)):
                    break
                rounds += 1
                if not finished:
                    feedback = (
                        "SELF-EVOLVE INCOMPLETE: you stopped without calling `finish` (step budget exhausted). "
                        "Do not keep inspecting files. Make the concrete changes needed for the operator's request, "
                        "run verification, and call `finish` with your summary and changed files."
                    )
                else:
                    failure = _verification_text(verification)
                    feedback = (
                        f"SELF-EVOLVE VERIFICATION FAILED (repair round {rounds}/{verify_rounds}).\n"
                        f"The harness currently does not pass verification:\n\n{failure}\n\n"
                        "Repair the harness so verification passes. Use your tools to inspect and fix the root cause, "
                        "then run verification again and call `finish` with the updated summary."
                    )
                events_before = len(list(session.events()))
                summary = agent.run(feedback, max_turns=max(6, min(int(max_turns), 20)))
                finished = finished or _finished_after(session, events_before)
            if not finished:
                status = "incomplete"
            elif verification.get("ok"):
                status = "completed"
            else:
                status = "verification_failed"
        else:
            verification = {"ok": None, "skipped": True, "steps": [], "note": "verification disabled"}
            status = "completed" if finished else "incomplete"
    except Exception as exc:  # noqa: BLE001 - record failure and keep snapshot for recovery
        summary = f"Self-Evolve failed: {type(exc).__name__}: {exc}"
        verification = {"ok": False, "steps": [], "error": str(exc)[:1000]}
        status = "error"
    if not finished and status == "completed":
        status = "incomplete"
        if "without finishing" not in summary:
            summary = (summary + "\n(Agent did not call finish; status marked incomplete.)").strip()
    if snapshot:
        files_changed = snapshot_diff(harness_root, snapshot_dir)
    else:
        files_changed = sorted(recorder.changed)
    result = EvolveResult(
        run_id=run_id,
        session_id=session.id,
        status=status,
        summary=summary,
        mode=mode,
        profile=model_meta["profile"],
        model=evolve_cfg.model,
        base_url=evolve_cfg.base_url,
        snapshot_id=run_id if snapshot else "",
        files_changed=files_changed,
        verification=verification,
        diagnostics=diagnostics,
        created_at=created_at,
        max_turns=int(max_turns),
    )
    data = result.as_dict()
    run_dir = ensure_dir(runs_root(home) / run_id)
    (run_dir / "meta.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    if snapshot_meta:
        update_snapshot_meta(
            home,
            run_id,
            status=status,
            summary=summary[:4000],
            files_changed=files_changed,
            verification_ok=verification.get("ok"),
            model=evolve_cfg.model,
            profile=model_meta["profile"],
            session_id=session.id,
            evolve_skill=SELF_EVOLVE_SKILL,
        )
    return result
