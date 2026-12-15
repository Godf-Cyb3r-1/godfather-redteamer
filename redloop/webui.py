"""Local web control panel for launching and watching RedLoop.

The UI is intentionally small: one task box, one target box, model settings,
permission toggles, and a live run log. Run metadata, scope/config, and logs are
stored in the local SQLite run store under the RedLoop home; only short-lived
launch files are written under ``REDLOOP_HOME/runtime`` and cleaned up after the
normal `redloop run` process exits. The scope gate and evidence pipeline are
unchanged.
"""

from __future__ import annotations

import ipaddress
import json
import os
import queue
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .certs import (
    delete_bundle,
    list_bundles,
    provision_bundle,
    runtime_bundle_for_config,
    sanitize_runtime,
)
from .config import Config, load_config
from .coverage.obligations import ObligationStore
from .findings import FindingStore
from .chat import answer_question
from .lessons import LessonStore
from .models import (
    add_profile,
    map_profile,
    registry_view,
    remove_profile,
    test_profile,
)
from .evolve import (
    FEATURE_NAME,
    FEATURE_SUBTITLE,
    SELF_EVOLVE_SKILL,
    default_harness_root,
    list_snapshots,
    rollback_snapshot,
)
from .llm import OpenAICompatProvider
from .nature import normalize_target_nature
from .localstore import LocalStore
from .scope import Scope
from .session import Session
from .ui_assets import UI_HTML
from .util import ensure_dir, iso_ts, json_dumps


def _build_scope(payload: dict[str, Any]) -> dict[str, Any]:
    raw_targets = [line.strip() for line in str(payload.get("targets") or "").splitlines() if line.strip()]
    try:
        target_nature = normalize_target_nature(payload.get("target_nature"), default=None)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    include_subdomains = bool(payload.get("include_subdomains", True))
    targets = []
    for value in raw_targets:
        if "://" in value:
            targets.append({"kind": "url", "value": value})
            continue
        try:
            ipaddress.ip_network(value, strict=False)
            if "/" in value:
                targets.append({"kind": "cidr", "value": value})
                continue
        except ValueError:
            pass
        host = value.split("/", 1)[0]
        try:
            ipaddress.ip_address(host)
            targets.append({"kind": "ip", "value": host})
        except ValueError:
            targets.append({"kind": "domain", "value": host, "include_subdomains": include_subdomains})
    expires = str(payload.get("expires") or "").strip()
    if not expires:
        expires = (datetime.now(timezone.utc) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    allowed = ["recon", "http_get", "validate"]
    if bool(payload.get("allow_active")) or bool(payload.get("redteam")):
        allowed.append("exploit")
    return {
        "engagement": str(payload.get("engagement") or "web-ui-engagement").strip()[:80],
        "target_nature": target_nature,
        "authorized_by": str(payload.get("authorized_by") or "operator").strip(),
        "expires": expires,
        "targets": targets,
        "allowed_actions": allowed,
        "allow_private_networks": bool(payload.get("allow_private_networks", False)),
        "rate_limit": {"per_host_rps": 5, "max_requests": 2000},
    }


def _build_config(payload: dict[str, Any], base: Config, run_dir: Path) -> dict[str, Any]:
    identities = payload.get("identities")
    if isinstance(identities, str) and identities.strip():
        try:
            identities = json.loads(identities)
        except json.JSONDecodeError as exc:
            raise ValueError(f"identities JSON is invalid: {exc}") from exc
    if not isinstance(identities, dict):
        identities = dict(base.identities or {})
    api_key = str(payload.get("api_key") or "").strip()
    api_key_file = str(payload.get("api_key_file") or "").strip()
    if api_key:
        key_path = run_dir / "provider.key"
        key_path.write_text(api_key)
        key_path.chmod(0o600)
        api_key_file = str(key_path)
    elif not api_key_file:
        api_key_file = base.api_key_file
    mode = str(payload.get("mode") or "engagement")
    read_only = bool(payload.get("read_only"))
    shell_mode = "deny" if read_only else str(payload.get("shell_mode") or ("allow" if mode in {"lab", "auto"} else "ask"))
    mcp_servers = dict(base.mcp_servers or {})
    mcp_allowed = dict(base.mcp_allowed or {})
    mcp_path = str(payload.get("mcp_config") or "").strip()
    if mcp_path:
        from .config import load_mcp_config

        loaded_mcp = load_mcp_config(mcp_path)
        mcp_servers.update(loaded_mcp["mcp_servers"])
        mcp_allowed.update(loaded_mcp["mcp_allowed"])
    try:
        target_nature = normalize_target_nature(
            payload.get("target_nature") or base.target_nature, default=base.target_nature
        )
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    raw = {
        "provider": "openai",
        "model": str(payload.get("model") or base.model),
        "base_url": str(payload.get("base_url") or base.base_url),
        "target_nature": target_nature,
        "client_cert": str(payload.get("client_cert") or base.client_cert or "").strip(),
        "client_key": str(payload.get("client_key") or base.client_key or "").strip(),
        "client_ca": str(payload.get("client_ca") or base.client_ca or "").strip(),
        "client_key_password": str(
            payload.get("client_key_password") or base.client_key_password or ""
        ),
        "api_key_env": base.api_key_env,
        "api_key_file": api_key_file,
        "temperature": float(payload.get("temperature") or base.temperature),
        "max_tokens": int(payload.get("max_tokens") or base.max_tokens),
        "max_turns": int(payload.get("max_turns") or base.max_turns),
        "shell_mode": shell_mode,
        "http_approval": "never" if mode in {"lab", "auto"} else str(payload.get("http_approval") or "writes"),
        "allow_active": bool(payload.get("allow_active")) and not read_only,
        "allow_shell_network": bool(payload.get("allow_shell_network")) and not read_only,
        "allow_mcp": bool(payload.get("allow_mcp", bool(base.mcp_servers))),
        "allow_install": bool(payload.get("allow_install")) and not read_only,
        "redteam": bool(payload.get("redteam")) and not read_only,
        "autonomy": str(payload.get("autonomy") or "hybrid"),
        "planner_batch": int(payload.get("planner_batch") or base.planner_batch),
        "parallel_workers": int(payload.get("parallel_workers") or base.parallel_workers),
        "max_parallel_workers": int(payload.get("max_parallel_workers") or base.max_parallel_workers),
        "stealth_mode": bool(payload.get("stealth_mode")),
        "stealth_min_delay": (
            float(payload["stealth_min_delay"])
            if payload.get("stealth_min_delay") not in (None, "")
            else base.stealth_min_delay
        ),
        "stealth_max_delay": (
            float(payload["stealth_max_delay"])
            if payload.get("stealth_max_delay") not in (None, "")
            else base.stealth_max_delay
        ),
        "cleanup_traces": bool(payload.get("cleanup_traces")),
        "cleanup_target_traces": bool(payload.get("cleanup_target_traces")),
        "max_subagent_depth": int(payload.get("max_subagent_depth") or base.max_subagent_depth),
        "context_mode": str(payload.get("context_mode") or base.context_mode),
        "context_budget_tokens": int(payload.get("context_budget") or base.context_budget_tokens),
        "continuous_max_cycles": int(payload.get("max_cycles") or base.continuous_max_cycles),
        "continuous_max_wall_minutes": float(payload.get("max_wall_minutes") or base.continuous_max_wall_minutes),
        "continuous_no_progress_limit": int(payload.get("no_progress_limit") or base.continuous_no_progress_limit),
        "knowledge_auto_ingest": bool(payload.get("auto_knowledge", True)),
        "identities": identities,
        "mcp_servers": mcp_servers,
        "mcp_allowed": mcp_allowed,
        "instabox": dict(base.instabox or {}),
        "skills_dirs": list(base.skills_dirs or []),
    }
    return raw


class RunManager:
    def __init__(self, home: Path, base_config: Config):
        self.home = home
        self.base_config = base_config
        self.chat_config = base_config
        self.store = LocalStore(home)
        self.lock = threading.Lock()
        self.process: subprocess.Popen[str] | None = None
        self.run_dir: Path | None = None
        self.run_id = ""
        self.started_at = ""
        self.session_id = ""

    def _run_dirs(self) -> Path:
        # Local-only, short-lived launch files (config/scope/key); the durable
        # run record and log live in REDLOOP_HOME/redloop.db.
        return ensure_dir(self.home / "runtime" / "ui-runs")

    def test_provider(self, payload: dict[str, Any]) -> dict[str, Any]:
        run_dir = ensure_dir(self._run_dirs() / "provider-test")
        raw = _build_config(payload, self.base_config, run_dir)
        cfg = Config.from_dict(raw, home=self.home)
        extra_headers = {}
        if "opencode.ai/zen/go" in (cfg.base_url or ""):
            extra_headers["x-opencode-session"] = secrets.token_hex(16)
        provider = OpenAICompatProvider(
            base_url=cfg.base_url,
            model=cfg.model,
            api_key=cfg.api_key,
            temperature=0,
            max_tokens=8,
            timeout=45,
            extra_headers=extra_headers,
        )
        try:
            response = provider.complete([{"role": "user", "content": "Reply with exactly: OK"}], [])
            return {"ok": True, "model": response.model, "content": (response.content or "")[:80]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "model": cfg.model, "base_url": cfg.base_url, "error": f"{type(exc).__name__}: {exc}"[:1200]}

    def active(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def start(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.active():
                raise RuntimeError("a run is already active; stop it first")
            task = str(payload.get("task") or "").strip()
            if not task:
                raise ValueError("task is required")
            resume_session = str(payload.get("resume_session") or "").strip()
            run_id = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(2)
            run_dir = ensure_dir(self._run_dirs() / run_id)
            if resume_session:
                try:
                    resume = Session.load(self.home, resume_session)
                except FileNotFoundError as exc:
                    raise ValueError(f"session not found: {resume_session}") from exc
                scope_raw = dict(resume.meta.get("scope") or {})
                if not scope_raw.get("targets"):
                    raise ValueError("session has no stored scope")
            else:
                resume = None
                scope_raw = _build_scope(payload)
            config_raw = _build_config(payload, self.base_config, run_dir)
            self.chat_config = Config.from_dict(config_raw, home=self.home)
            if config_raw.get("mcp_servers"):
                try:
                    from .mcp_client import ensure_mcp_servers

                    ensure_mcp_servers(config_raw["mcp_servers"], log_dir=self.home / "logs")
                except Exception:
                    pass
            if bool(payload.get("test_provider", True)):
                probe = self.test_provider(payload)
                if not probe.get("ok"):
                    raise ValueError(
                        "Provider check failed before launch. Update Model settings and the API key. "
                        + str(probe.get("error") or "")[:600]
                    )
            scope_path = run_dir / "scope.json"
            config_path = run_dir / "config.json"
            scope_path.write_text(json_dumps(scope_raw), encoding="utf-8")
            config_path.write_text(json_dumps(config_raw), encoding="utf-8")
            try:
                config_path.chmod(0o600)
            except OSError:
                pass
            mode = str(payload.get("mode") or "engagement")
            autonomy = str(payload.get("autonomy") or "hybrid")
            cmd = [
                sys.executable,
                "-m",
                "redloop",
                "--config",
                str(config_path),
                "run",
                "--task",
                task,
                "--role",
                str(payload.get("role") or "lead"),
                "--mode",
                mode,
                "--autonomy",
                autonomy,
                "--max-turns",
                str(int(payload.get("max_turns") or config_raw["max_turns"])),
            ]
            if resume_session:
                cmd.extend(["--resume", resume_session])
            else:
                cmd.extend(["--scope", str(scope_path)])
            if bool(payload.get("read_only")):
                cmd.append("--read-only")
            if bool(payload.get("allow_active")):
                cmd.append("--allow-active")
            if bool(payload.get("allow_mcp")):
                cmd.append("--allow-mcp")
            if bool(payload.get("allow_shell_network")):
                cmd.append("--allow-shell-network")
            if bool(payload.get("redteam")):
                cmd.append("--redteam")
            if bool(payload.get("until_coverage")):
                cmd.extend(
                    [
                        "--until-coverage",
                        "--max-cycles",
                        str(int(payload.get("max_cycles") or config_raw["continuous_max_cycles"])),
                        "--max-wall-minutes",
                        str(float(payload.get("max_wall_minutes") or config_raw["continuous_max_wall_minutes"])),
                        "--cycle-turns",
                        str(int(payload.get("cycle_turns") or config_raw["max_turns"])),
                    ]
                )
            if not bool(payload.get("auto_knowledge", True)):
                cmd.append("--no-auto-knowledge")
            if str(payload.get("mcp_config") or "").strip():
                cmd.extend(["--mcp-config", str(payload["mcp_config"]).strip()])
            env = dict(os.environ)
            env["REDLOOP_HOME"] = str(self.home)
            env["PYTHONUNBUFFERED"] = "1"
            env["REDLOOP_RUN_ID"] = run_id
            self.store.create_run(
                run_id,
                scope=scope_raw,
                config=config_raw,
                session_id=resume_session or "",
            )
            try:
                process = subprocess.Popen(
                    cmd,
                    cwd=str(self.base_config.workspace),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
            except Exception:
                self.store.update_run(run_id, status="failed")
                shutil.rmtree(run_dir, ignore_errors=True)
                raise
            self.process = process
            self.run_dir = run_dir
            self.run_id = run_id
            self.started_at = iso_ts()
            self.session_id = resume_session
            if getattr(process, "stdout", None) is not None:
                threading.Thread(
                    target=self._pump_run_output,
                    args=(run_id, process, run_dir),
                    daemon=True,
                ).start()
            return {
                "run_id": run_id,
                "pid": process.pid,
                "run_dir": str(run_dir),
                "scope": scope_raw,
            }

    def _pump_run_output(self, run_id: str, process: Any, runtime_dir: Path) -> None:
        try:
            stream = getattr(process, "stdout", None)
            if stream is not None:
                for line in stream:
                    self.store.append_run_log(run_id, line)
        except Exception:  # noqa: BLE001 - log pump must not crash the UI
            pass
        finally:
            try:
                returncode = process.poll()
                if returncode is None:
                    try:
                        returncode = process.wait(timeout=5)
                    except Exception:
                        returncode = process.poll()
                self.store.update_run(run_id, status="finished", returncode=returncode)
            except Exception:
                pass
            try:
                shutil.rmtree(runtime_dir, ignore_errors=True)
            except Exception:
                pass

    def _scope(self) -> Scope | None:
        if not self.run_id:
            return None
        scope_raw = self.store.get_run_scope(self.run_id)
        if scope_raw is not None:
            try:
                return Scope(scope_raw)
            except Exception:
                return None
        # Legacy fallback for pre-SQLite run directories.
        if self.run_dir is not None:
            scope_path = self.run_dir / "scope.json"
            if scope_path.exists():
                try:
                    return Scope(json.loads(scope_path.read_text(encoding="utf-8")))
                except Exception:
                    return None
        return None

    def _session(self) -> Session | None:
        """Session of the run this manager started (active or last), else None.

        Never falls back to the newest stored session: an idle workspace
        must not silently adopt an old scan as the current one.
        """
        if self.session_id:
            try:
                return Session.load(self.home, self.session_id)
            except Exception:
                pass
        if not self.started_at:
            return None
        rows = [
            row
            for row in Session.list(self.home, limit=200)
            if str(row.get("created_at") or "") >= self.started_at
        ]
        if not rows:
            return None
        # The run's top-level session is the lead (no parent). Child workers are
        # created after it with parent set; never let the newest child hijack
        # the UI's selected session.
        roots = [row for row in rows if not row.get("parent")]
        leads = [row for row in roots if str(row.get("role") or "") == "lead"]
        pool = leads or roots or rows
        pool.sort(key=lambda row: (str(row.get("created_at") or ""), str(row.get("id") or "")))
        for row in pool:
            try:
                return Session.load(self.home, str(row["id"]))
            except Exception:
                continue
        return None

    def _impact_findings(self, session: Session | None) -> list[dict[str, Any]]:
        if session is None:
            return []
        try:
            return FindingStore(Path(session.engagement_dir)).confirmed_impact(limit=200)
        except Exception:
            return []

    def _progress(self, session: Session | None = None) -> dict[str, Any]:
        sess = session if session is not None else self._session()
        if sess is None:
            return {
                "total": 0,
                "covered": 0,
                "gaps": 0,
                "blocked": 0,
                "ratio": 0.0,
                "findings": 0,
                "confirmed_findings": 0,
            }
        eng = Path(sess.engagement_dir)
        try:
            coverage = ObligationStore(eng)
            stats = coverage.stats()
            by_status = stats.get("by_status") or {}
            covered = int(by_status.get("covered", 0)) + int(by_status.get("na", 0))
            all_findings = FindingStore(eng).list(limit=1000)
            impact = [
                f
                for f in all_findings
                if str(f.get("status") or "").lower() == "confirmed"
                and str(f.get("severity") or "").lower() != "info"
            ]
            return {
                "total": int(stats.get("total", 0)),
                "covered": covered,
                "gaps": int(by_status.get("open", 0)) + int(by_status.get("inconclusive", 0)),
                "blocked": int(by_status.get("blocked", 0)),
                "ratio": float(stats.get("coverage_ratio", 0.0)),
                "findings": len(all_findings),
                "confirmed_findings": len(impact),
            }
        except Exception:
            return {
                "total": 0,
                "covered": 0,
                "gaps": 0,
                "blocked": 0,
                "ratio": 0.0,
                "findings": 0,
                "confirmed_findings": 0,
            }

    def status(self) -> dict[str, Any]:
        active = self.active()
        log = self.store.get_run_log(self.run_id) if self.run_id else ""
        if not log and self.run_dir is not None:
            legacy_log = self.run_dir / "run.log"
            if legacy_log.exists():
                log = legacy_log.read_text(encoding="utf-8", errors="replace")[-30000:]
        sessions = Session.list(self.home, limit=100)
        session = self._session()
        return {
            "active": active,
            "run_id": self.run_id,
            "started_at": self.started_at,
            "returncode": self.process.poll() if self.process is not None else None,
            "log": log,
            "sessions": sessions,
            "session_id": session.id if session else "",
            "progress": self._progress(session),
            "findings": self._impact_findings(session),
        }

    def chat(self, session_id: str | None = None) -> dict[str, Any]:
        status = self.status()
        session = None
        if session_id:
            try:
                session = Session.load(self.home, session_id)
            except Exception:
                session = None
        elif self.active():
            # Follow the live run; never attach the last finished run to an
            # idle workspace with no selected session.
            session = self._session()
        events = self._merged_events(session)
        status["events"] = events
        status["session_id"] = session.id if session is not None else ""
        status["progress"] = self._progress(session)
        status["findings"] = self._impact_findings(session)
        if session is not None:
            status["session_task"] = session.meta.get("task") or ""
            status["session_scope"] = session.meta.get("scope") or {}
            status["chat_log"] = self._chat_log(session)
        else:
            status["chat_log"] = []
        return status

    def _merged_events(
        self, session: Session | None, limit: int = 1200
    ) -> list[dict[str, Any]]:
        """Merge the selected session with every descendant worker session.

        Workers run in their own session logs; the UI should see their
        assistant deltas, messages, tool calls, and results live while the
        parent is waiting on a delegation tool.
        """
        if session is None:
            return []
        try:
            rows = Session.list(self.home, limit=1000)
        except Exception:  # noqa: BLE001
            rows = []
        meta_by_id = {str(row.get("id")): row for row in rows}
        children: dict[str, list[str]] = {}
        for row in rows:
            parent = row.get("parent")
            if parent:
                children.setdefault(str(parent), []).append(str(row.get("id")))
        ordered: list[str] = []
        seen: set[str] = set()
        queue = [session.id]
        while queue:
            sid = queue.pop(0)
            if sid in seen:
                continue
            seen.add(sid)
            ordered.append(sid)
            queue.extend(children.get(sid, []))
        merged: list[dict[str, Any]] = []
        for sid in ordered:
            try:
                target = session if sid == session.id else Session.load(self.home, sid)
            except Exception:  # noqa: BLE001
                continue
            meta = meta_by_id.get(sid) or {
                "role": target.meta.get("role"),
                "task": target.meta.get("task"),
                "parent": target.meta.get("parent"),
            }
            try:
                events = list(target.events())
            except Exception:  # noqa: BLE001
                continue
            if sid != session.id:
                events = events[-600:]
            for ev in events:
                item = dict(ev)
                item["session_id"] = sid
                item["session_role"] = meta.get("role") or ""
                item["session_task"] = str(meta.get("task") or "")[:160]
                item["session_parent"] = meta.get("parent")
                item["is_child"] = sid != session.id
                merged.append(item)
        merged.sort(
            key=lambda ev: (
                float(ev.get("time") or 0),
                int(ev.get("seq") or 0),
                str(ev.get("session_id") or ""),
            )
        )
        return merged[-limit:]

    def _session_for(self, session_id: str | None = None) -> Session | None:
        """Resolve the session a chat/btw/learn call targets.

        Explicit id wins; while a run is active its session is used.
        Otherwise there is no implicit target — memory/context are
        session-scoped and must never silently attach to the newest
        stored session.
        """
        if session_id:
            try:
                return Session.load(self.home, session_id)
            except Exception:
                return None
        if self.active():
            return self._session()
        return None

    def _chat_log(self, session: Session | None) -> list[dict[str, Any]]:
        if session is None:
            return []
        try:
            return session.chat_log(limit=200)
        except Exception:
            return []

    def _append_chat(
        self,
        session: Session | None,
        question: str,
        answer: str,
        kind: str = "answer",
        intent: str = "",
        topic: str = "",
    ) -> None:
        if session is None:
            return
        try:
            session.append_chat(question, answer, kind=kind, intent=intent, topic=topic)
        except Exception:
            pass

    def btw(self, text: str, session_id: str | None = None) -> dict[str, Any]:
        """Answer a side note in parallel through the read-only agent.

        No inbox queue: the request runs while the main agent continues.
        """
        text = str(text or "").strip()
        if not text:
            raise ValueError("text is required")
        session = self._session_for(session_id)
        answer = self._agent_answer(text, session)
        self._append_chat(session, "/btw " + text, answer, kind="answer", intent="btw")
        return {
            "handled": True,
            "intent": "btw",
            "answer": answer,
            "session_id": session.id if session else "",
            "queued": False,
        }

    def learn(self, text: str, session_id: str | None = None) -> dict[str, Any]:
        raw = str(text or "").strip()
        note = raw[6:].strip() if raw.lower().startswith("/learn") else raw
        if not note:
            return {"handled": True, "intent": "learn", "answer": "Use /learn <lesson>."}
        store = LessonStore(self.home / "lessons.db")
        row = store.record(note, tags=["operator"], applies_to=[], source="ui")
        answer = (
            f"Lesson recorded: {note[:400]}"
            if row
            else "Lesson was too short to record."
        )
        session = self._session_for(session_id)
        self._append_chat(session, raw, answer, kind="learn", intent="learn")
        return {
            "handled": True,
            "intent": "learn",
            "answer": answer,
            "lesson_id": row.get("id") if row else "",
            "session_id": session.id if session else "",
        }

    def ask(self, text: str, session_id: str | None = None) -> dict[str, Any]:
        """Route a message to the agent or an explicit slash command.

        There is no intent classifier and no canned answer layer: the raw
        message is passed to the model with the engagement dossier. Only
        explicit slash commands are handled directly.
        """
        text = str(text or "").strip()
        if not text:
            return {"handled": True, "intent": "empty", "answer": "", "session_id": ""}
        lowered = text.lower()
        if lowered == "/stop" or lowered.startswith("/stop "):
            result = self.stop()
            answer = "Stopped the active run." if result.get("stopped") else "No active run."
            session = self._session_for(session_id)
            self._append_chat(session, text, answer, kind="control", intent="stop")
            return {
                "handled": True,
                "intent": "stop",
                "answer": answer,
                "session_id": session.id if session else "",
                "stopped": bool(result.get("stopped")),
            }
        if lowered == "/learn" or lowered.startswith("/learn "):
            return self.learn(text, session_id)
        intent = "agent"
        prompt = text
        if lowered == "/btw" or lowered.startswith("/btw "):
            note = text[4:].strip()
            if not note:
                return {"handled": True, "intent": "btw", "answer": "Use /btw <note>."}
            intent = "btw"
            prompt = note
        session = self._session_for(session_id)
        answer = self._agent_answer(prompt, session)
        self._append_chat(session, text, answer, kind="answer", intent=intent)
        return {
            "handled": True,
            "intent": intent,
            "answer": answer,
            "session_id": session.id if session else "",
        }

    def _is_active_session(self, session: Session | None) -> bool:
        if session is None or not self.active():
            return False
        if self.session_id and self.session_id == session.id:
            return True
        current = self._session()
        return bool(current and current.id == session.id)

    def _agent_answer(self, text: str, session: Session | None, on_delta: Any = None) -> str:
        """Pass the whole message to the model with the engagement dossier."""
        active = self._is_active_session(session)
        return answer_question(
            self.home,
            session.id if session else None,
            text,
            self.chat_config,
            active=active,
            on_delta=on_delta,
        )

    def ask_stream(self, text: str, session_id: str | None = None):
        """Yield SSE-ready events for a message, streaming model deltas.

        Side notes (/btw) and messages sent while a run is active are answered
        by a parallel read-only model call; they are never queued behind the
        running agent.
        """
        text = str(text or "").strip()
        if not text:
            yield {"type": "final", "handled": True, "intent": "empty", "answer": "", "session_id": ""}
            return
        lowered = text.lower()
        if lowered == "/stop" or lowered.startswith("/stop ") or lowered == "/learn" or lowered.startswith("/learn "):
            result = self.ask(text, session_id)
            yield {"type": "final", **result}
            return
        intent = "agent"
        prompt = text
        if lowered == "/btw" or lowered.startswith("/btw "):
            note = text[4:].strip()
            if not note:
                yield {"type": "final", "handled": True, "intent": "btw", "answer": "Use /btw <note>."}
                return
            intent = "btw"
            prompt = note
        session = self._session_for(session_id)
        events: queue.Queue[dict[str, Any]] = queue.Queue()

        def on_delta(delta: str) -> None:
            if delta:
                events.put({"type": "delta", "text": delta})

        def work() -> None:
            try:
                answer = self._agent_answer(prompt, session, on_delta=on_delta)
                if session is not None:
                    self._append_chat(session, text, answer, kind="answer", intent=intent)
                events.put(
                    {
                        "type": "final",
                        "handled": True,
                        "intent": intent,
                        "answer": answer,
                        "session_id": session.id if session else "",
                    }
                )
            except Exception as exc:  # noqa: BLE001 - stream errors become a final event
                events.put(
                    {
                        "type": "final",
                        "handled": True,
                        "intent": intent,
                        "answer": f"Agent failed: {type(exc).__name__}: {exc}",
                        "session_id": session.id if session else "",
                        "error": True,
                    }
                )

        threading.Thread(target=work, daemon=True).start()
        while True:
            event = events.get()
            yield event
            if event.get("type") == "final":
                break

    def stop(self) -> dict[str, Any]:
        with self.lock:
            if self.process is None or self.process.poll() is not None:
                return {"stopped": False, "reason": "no active process"}
            try:
                self.process.terminate()
                self.process.wait(timeout=10)
            except Exception:
                try:
                    self.process.kill()
                except Exception:
                    pass
            if self.run_id:
                try:
                    self.store.update_run(
                        self.run_id,
                        status="stopped",
                        returncode=self.process.returncode,
                    )
                except Exception:
                    pass
            return {"stopped": True, "returncode": self.process.returncode}


class EvolveManager:
    """Run Self-Evolve as a managed child process for the web UI."""

    def __init__(self, home: Path, base_config: Config):
        self.home = Path(home)
        self.base_config = base_config
        self.root = default_harness_root()
        self.lock = threading.Lock()
        self.process: subprocess.Popen[str] | None = None
        self.run_id = ""
        self.started_at = ""
        self.returncode: int | None = None
        self.state = "idle"
        self.log_lines: list[str] = []

    def active(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def _pump(self, process: subprocess.Popen[str]) -> None:
        try:
            stream = getattr(process, "stdout", None)
            if stream is not None:
                for line in stream:
                    self.log_lines.append(line)
                    if len(self.log_lines) > 4000:
                        self.log_lines = self.log_lines[-3000:]
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                self.returncode = process.poll()
                if self.returncode is None:
                    try:
                        self.returncode = process.wait(timeout=5)
                    except Exception:
                        self.returncode = process.poll()
                self.state = "complete" if self.returncode == 0 else "failed"
            except Exception:
                self.state = "failed"

    def start(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.active():
                raise RuntimeError("Self-Evolve is already active; stop it first")
            mode = str(payload.get("mode") or "upgrade").lower()
            if mode not in {"upgrade", "recover"}:
                raise ValueError("mode must be upgrade or recover")
            prompt = str(payload.get("prompt") or "").strip()
            if mode == "upgrade" and not prompt:
                raise ValueError("prompt is required for Self-Evolve upgrade")
            profile = str(payload.get("profile") or "").strip()
            if bool(payload.get("remember_profile")):
                map_profile(self.home, "evolve", profile or "configured")
            run_id = "evolve-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(2)
            cmd = [sys.executable, "-m", "redloop"]
            cfg_path = str((self.base_config.raw or {}).get("_config_path") or "")
            if cfg_path and Path(cfg_path).is_file():
                cmd.extend(["--config", cfg_path])
            cmd.extend([
                "evolve",
                "--root",
                str(self.root),
                "--max-turns",
                str(int(payload.get("max_turns") or 45)),
            ])
            if mode == "recover":
                cmd.append("--recover")
            if prompt:
                cmd.extend(["--prompt", prompt])
            if profile:
                cmd.extend(["--profile", profile])
            if payload.get("verify") is False:
                cmd.append("--no-verify")
            for key, flag in (
                ("model", "--model"),
                ("base_url", "--base-url"),
                ("api_key_env", "--api-key-env"),
                ("api_key_file", "--api-key-file"),
            ):
                value = str(payload.get(key) or "").strip()
                if value:
                    cmd.extend([flag, value])
            env = dict(os.environ)
            env["REDLOOP_HOME"] = str(self.home)
            env["PYTHONUNBUFFERED"] = "1"
            self.log_lines = [f"[Self-Evolve] starting {mode} on {self.root}\n"]
            try:
                process = subprocess.Popen(
                    cmd,
                    cwd=str(self.root),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
            except Exception as exc:  # noqa: BLE001
                self.state = "failed"
                raise RuntimeError(f"could not start Self-Evolve: {exc}") from exc
            self.process = process
            self.run_id = run_id
            self.started_at = iso_ts()
            self.returncode = None
            self.state = "running"
            threading.Thread(target=self._pump, args=(process,), daemon=True).start()
            return {"run_id": run_id, "pid": process.pid, "root": str(self.root), "mode": mode}

    def stop(self) -> dict[str, Any]:
        with self.lock:
            if self.process is None or self.process.poll() is not None:
                return {"stopped": False, "reason": "no active Self-Evolve process"}
            try:
                self.process.terminate()
                self.process.wait(timeout=10)
            except Exception:
                try:
                    self.process.kill()
                except Exception:
                    pass
            self.state = "stopped"
            self.returncode = self.process.returncode
            return {"stopped": True, "returncode": self.returncode}

    def rollback(self, snapshot_id: str = "last") -> dict[str, Any]:
        with self.lock:
            if self.active():
                raise RuntimeError("stop the active Self-Evolve run before rolling back")
        result = rollback_snapshot(self.home, snapshot_id or "last", root=self.root)
        self.log_lines.append(f"[Self-Evolve] rolled back snapshot {result.get('snapshot_id')}\n")
        return result

    def models(self) -> dict[str, Any]:
        return registry_view(self.home, self.base_config)

    def models_action(self, payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action") or "list").lower()
        if action == "list":
            return self.models()
        if action == "add":
            name = str(payload.get("name") or "").strip()
            if not name:
                raise ValueError("profile name is required")
            model = str(payload.get("model") or "").strip()
            if not model:
                raise ValueError("model is required")
            base_url = str(payload.get("base_url") or self.base_config.base_url or "").strip()
            profile: dict[str, Any] = {
                "provider": str(payload.get("provider") or "openai"),
                "model": model,
                "base_url": base_url,
            }
            for key in ("api_key_env", "api_key_file"):
                value = str(payload.get(key) or "").strip()
                if value:
                    profile[key] = value
            if payload.get("temperature") not in (None, ""):
                profile["temperature"] = float(payload["temperature"])
            if payload.get("max_tokens") not in (None, ""):
                profile["max_tokens"] = int(payload["max_tokens"])
            add_profile(self.home, name, profile, raw_api_key=str(payload.get("api_key") or ""))
            if bool(payload.get("map_evolve")):
                map_profile(self.home, "evolve", name)
            return {"ok": True, "added": name, "registry": self.models()}
        if action == "remove":
            name = str(payload.get("name") or "").strip()
            if not name:
                raise ValueError("profile name is required")
            removed = remove_profile(self.home, name)
            return {"ok": True, "removed": name, "existed": removed, "registry": self.models()}
        if action == "map":
            name = str(payload.get("name") or payload.get("profile") or "configured").strip() or "configured"
            purpose = str(payload.get("purpose") or "evolve")
            mappings = map_profile(self.home, purpose, name)
            return {"ok": True, "mappings": mappings, "registry": self.models()}
        if action == "test":
            name = str(payload.get("name") or payload.get("profile") or "configured").strip() or "configured"
            result = test_profile(self.base_config, home=self.home, profile=name)
            return result
        raise ValueError(f"unknown models action: {action}")

    def status(self) -> dict[str, Any]:
        snapshots = list_snapshots(self.home, limit=20)
        return {
            "feature": FEATURE_NAME,
            "subtitle": FEATURE_SUBTITLE,
            "active": self.active(),
            "run_id": self.run_id,
            "skill": SELF_EVOLVE_SKILL,
            "state": self.state if self.active() or self.state != "idle" else ("running" if self.active() else self.state),
            "started_at": self.started_at,
            "returncode": self.process.poll() if self.process is not None else self.returncode,
            "log": "".join(self.log_lines[-500:]),
            "root": str(self.root),
            "snapshots": snapshots,
            "models": self.models(),
        }


def _ui_html() -> str:
    return UI_HTML


def make_handler(home: Path, base_config: Config):
    manager = RunManager(home, base_config)
    evolve_manager = EvolveManager(home, base_config)

    class Handler(BaseHTTPRequestHandler):
        server_version = "RedLoopUI/0.1"

        def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                # The browser tab was closed or reloaded while the response was
                # being written. Stop this request without emitting a second
                # error response or a socketserver traceback.
                self.close_connection = True

        def _json(self, status: int, payload: Any) -> None:
            self._send(status, json_dumps(payload).encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            path = unquote(urlsplit(self.path).path)
            try:
                if path in {"/", "/index.html"}:
                    self._send(200, _ui_html().encode("utf-8"), "text/html; charset=utf-8")
                    return
                if path == "/api/defaults":
                    local_key = Path.home() / ".config/redloop/provider_key"
                    key_file = base_config.api_key_file or (str(local_key) if local_key.exists() else "")
                    opencode = "opencode.ai/zen/go" in str(base_config.base_url) or (
                        base_config.model == "deepseek-chat"
                        and key_file
                        and Path(key_file).exists()
                        and "provider_key" in key_file
                    )
                    self._json(
                        200,
                        {
                            "model": "deepseek-v4.1-flash" if opencode else base_config.model,
                            "base_url": "https://opencode.ai/zen/go/v1" if opencode else base_config.base_url,
                            "target_nature": base_config.target_nature,
                            "client_cert": base_config.client_cert,
                            "client_key": base_config.client_key,
                            "client_ca": base_config.client_ca,
                            "api_key_file": key_file,
                            "max_tokens": base_config.max_tokens,
                            "max_turns": base_config.max_turns,
                            "parallel_workers": base_config.parallel_workers,
                            "max_parallel_workers": base_config.max_parallel_workers,
                            "stealth_mode": bool(base_config.stealth_mode),
                            "stealth_min_delay": base_config.stealth_min_delay,
                            "stealth_max_delay": base_config.stealth_max_delay,
                            "cleanup_traces": bool(base_config.cleanup_traces),
                            "cleanup_target_traces": bool(base_config.cleanup_target_traces),
                            "planner_batch": base_config.planner_batch,
                            "has_key": bool(base_config.api_key) or bool(key_file),
                            "instabox": bool(base_config.instabox),
                            "mcp_servers": sorted((base_config.mcp_servers or {}).keys()),
                            "mcp_configured": bool(base_config.mcp_servers),
                        },
                    )
                    return
                if path == "/api/status":
                    self._json(200, manager.status())
                    return
                if path == "/api/models":
                    self._json(200, evolve_manager.models())
                    return
                if path == "/api/evolve":
                    self._json(200, evolve_manager.status())
                    return
                if path == "/api/certs":
                    runtime = runtime_bundle_for_config(base_config)
                    self._json(
                        200,
                        {
                            "bundles": list_bundles(home),
                            "active": sanitize_runtime(runtime),
                        },
                    )
                    return
                if path == "/api/chat":
                    query = urlsplit(self.path).query
                    selected = ""
                    for part in query.split("&"):
                        if part.startswith("session="):
                            selected = unquote(part.split("=", 1)[1])
                    self._json(200, manager.chat(selected or None))
                    return
                if path == "/api/sessions":
                    self._json(200, {"sessions": Session.list(home, limit=100)})
                    return
                if path.startswith("/api/sessions/") and path.endswith("/events"):
                    session_id = path[len("/api/sessions/") : -len("/events")].strip("/")
                    session = Session.load(home, session_id)
                    self._json(200, {"meta": session.meta, "events": list(session.events())})
                    return
                if path.startswith("/session/"):
                    session_id = path[len("/session/") :].strip("/")
                    session = Session.load(home, session_id)
                    self._send(200, _session_html(session).encode("utf-8"), "text/html; charset=utf-8")
                    return
                self._json(404, {"error": "not found"})
            except FileNotFoundError:
                self._json(404, {"error": "not found"})
            except OSError:
                self.close_connection = True
            except Exception as exc:  # noqa: BLE001
                self._json(500, {"error": str(exc)})

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path == "/api/stop":
                try:
                    self._json(200, manager.stop())
                except OSError:
                    self.close_connection = True
                except Exception as exc:  # noqa: BLE001
                    self._json(500, {"error": str(exc)})
                return
            if path == "/api/provider/test":
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    self._json(200, manager.test_provider(payload))
                except OSError:
                    self.close_connection = True
                except Exception as exc:  # noqa: BLE001
                    self._json(400, {"error": str(exc)})
                return
            if path == "/api/ask/stream":
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    text = str(payload.get("text") or "")
                    session_id = str(payload.get("session_id") or "")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for event in manager.ask_stream(text, session_id):
                        frame = "data: " + json_dumps(event) + "\n\n"
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                except OSError:
                    pass
                except Exception as exc:  # noqa: BLE001
                    try:
                        frame = "data: " + json_dumps(
                            {"type": "final", "handled": True, "answer": f"Chat failed: {exc}"}
                        ) + "\n\n"
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                    except Exception:
                        pass
                finally:
                    self.close_connection = True
                return
            if path == "/api/ask":
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    self._json(
                        200,
                        manager.ask(
                            str(payload.get("text") or ""),
                            str(payload.get("session_id") or ""),
                        ),
                    )
                except OSError:
                    self.close_connection = True
                except Exception as exc:  # noqa: BLE001
                    self._json(400, {"error": str(exc)})
                return
            if path == "/api/btw":
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    payload = json.loads(self.rfile.read(length).decode("utf-8"))
                    self._json(
                        200,
                        manager.btw(
                            str(payload.get("text") or ""),
                            str(payload.get("session_id") or ""),
                        ),
                    )
                except OSError:
                    self.close_connection = True
                except Exception as exc:  # noqa: BLE001
                    self._json(400, {"error": str(exc)})
                return
            if path in {
                "/api/models",
                "/api/evolve/start",
                "/api/evolve/stop",
                "/api/evolve/rollback",
                "/api/certs/provision",
                "/api/certs/delete",
            }:
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                    if length > 5_000_000:
                        raise ValueError("body too large")
                    raw_body = self.rfile.read(length).decode("utf-8") if length else "{}"
                    payload = json.loads(raw_body or "{}")
                    if not isinstance(payload, dict):
                        raise ValueError("JSON object required")
                    if path == "/api/models":
                        result = evolve_manager.models_action(payload)
                    elif path == "/api/evolve/start":
                        result = evolve_manager.start(payload)
                    elif path == "/api/evolve/stop":
                        result = evolve_manager.stop()
                    elif path == "/api/evolve/rollback":
                        result = evolve_manager.rollback(str(payload.get("snapshot_id") or "last"))
                    elif path == "/api/certs/provision":
                        cert_pem = str(payload.get("cert_pem") or "")
                        key_pem = str(payload.get("key_pem") or "")
                        ca_pem = str(payload.get("ca_pem") or "")
                        if not cert_pem and payload.get("cert_path"):
                            cert_pem = Path(str(payload["cert_path"])).expanduser().read_text(encoding="utf-8", errors="replace")
                        if not key_pem and payload.get("key_path"):
                            key_pem = Path(str(payload["key_path"])).expanduser().read_text(encoding="utf-8", errors="replace")
                        if not ca_pem and payload.get("ca_path"):
                            ca_pem = Path(str(payload["ca_path"])).expanduser().read_text(encoding="utf-8", errors="replace")
                        info = provision_bundle(
                            home,
                            str(payload.get("name") or "default"),
                            cert_pem=cert_pem,
                            key_pem=key_pem,
                            ca_pem=ca_pem,
                            key_password=str(payload.get("key_password") or ""),
                            source="web-ui",
                        )
                        result = {"ok": True, "bundle": info, "bundles": list_bundles(home)}
                    else:
                        name = str(payload.get("name") or "").strip()
                        if not name:
                            raise ValueError("bundle name is required")
                        removed = delete_bundle(home, name)
                        result = {"ok": True, "removed": name, "existed": removed, "bundles": list_bundles(home)}
                    self._json(200, result)
                except OSError:
                    self.close_connection = True
                except Exception as exc:  # noqa: BLE001
                    self._json(400, {"error": str(exc)})
                return
            if path != "/api/run":
                self._json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 1_000_000:
                    raise ValueError("body too large")
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("JSON object required")
                result = manager.start(payload)
                self._json(200, result)
            except OSError:
                self.close_connection = True
            except Exception as exc:  # noqa: BLE001
                self._json(400, {"error": str(exc)})

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return Handler


def _session_html(session: Session) -> str:
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>RedLoop session {session.id}</title>
<style>body{{background:#0b0f14;color:#e6edf3;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;padding:20px}}a{{color:#79c0ff}}pre{{white-space:pre-wrap;background:#080d12;border:1px solid #24303d;border-radius:8px;padding:12px}}</style>
</head><body><p><a href="/">← back</a></p><h2>{session.id}</h2><pre id="events">loading…</pre>
<script>
fetch('/api/sessions/{session.id}/events').then(r=>r.json()).then(d=>{{
  const lines = d.events.map(ev => {{
    const x = ev.data || {{}};
    if (ev.type === 'user/message') return '[user]\\n' + (x.content || '');
    if (ev.type === 'assistant/message') return '[assistant]\\n' + (x.content || '');
    if (ev.type === 'tool/result') return '[tool ' + (x.is_error ? 'ERROR' : 'OK') + '] ' + x.name + '\\n' + String(x.content || '').slice(0,4000);
    if (ev.type === 'turn/end') return '[turn end] ' + (x.reason || '');
    return '';
  }}).filter(Boolean);
  document.getElementById('events').textContent = lines.join('\\n\\n');
}}).catch(e => document.getElementById('events').textContent = String(e));
</script></body></html>"""


def serve_ui(home: Path, config: Config, host: str = "127.0.0.1", port: int = 8787) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(f"[warning] binding UI to {host}; there is no authentication")
    server = ThreadingHTTPServer((host, port), make_handler(home, config))
    print(f"RedLoop UI: http://{host}:{port}/")
    print("Local control panel. Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
