"""Campaign orchestration: phases, tasks, gates, delegation, and status.

The campaign is the control plane the plain agent loop was missing. It persists
an explicit order of work (recon -> surface -> test -> validate -> report),
seeds tasks from the scope, turns coverage gaps into test tasks, creates
validation tasks for findings, gates tools by phase, and tracks delegated
subagent work.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .plan.capabilities import PlannedAction, endpoint_url
from .tools.base import ToolContext, ToolResult, ToolSpec
from .util import ensure_dir, iso_ts, json_dumps

PHASES = ("recon", "surface", "test", "validate", "report")
TASK_STATUSES = ("pending", "running", "done", "blocked", "skipped")
FINAL_STATUSES = ("done", "blocked", "skipped")
IDENTITY_PROPERTIES = {"authz.object", "authz.field", "authz.function", "tenant.isolation"}
EXPLOIT_PROPERTIES = {
    "authz.object",
    "authz.field",
    "authz.function",
    "tenant.isolation",
    "input.injection",
    "input.mass_assignment",
    "input.ssrf",
    "input.xxe",
    "upload.insecure",
    "deserialization",
    "state.idempotency",
    "state.transition",
    "race.condition",
    "business.invariant",
    "auth.csrf",
    "auth.session",
    "auth.mfa",
    "auth.sso",
    "oauth.redirect",
}
TEST_TOOLS = {
    "auth_compare",
    "auth_matrix",
    "input_probe",
    "mass_assignment_probe",
    "id_enumerate",
    "state_probe",
    "ssrf_probe",
    "xxe_probe",
    "upload_probe",
    "deserialization_probe",
    "fsm_probe",
    "csrf_probe",
    "session_fixation_probe",
    "oauth_redirect_probe",
    "mfa_probe",
    "sso_probe",
    "chain_execute",
}
TARGET_TOOLS = {
    "http_request",
    "proxy_control",
    "browser_open",
    "browser_action",
    "crawl",
    "js_analyze",
    "subdomain_enum",
    "passive_dns",
    "dns_lookup",
    "port_check",
    "tls_info",
    "host_triage",
    "cloud_bucket_probe",
} | TEST_TOOLS
ALWAYS_ALLOWED = {
    "campaign_status",
    "campaign_next",
    "campaign_delegate",
    "master_plan",
    "health_check",
    "campaign_update",
    "campaign_plan",
    "workflow_plan",
    "skills_plan",
    "skill",
    "record_lesson",
    "list_lessons",
    "spawn_subagent",
    "spawn_workers",
    "finish",
    "scope_status",
    "session_info",
    "list_tools",
    "list_skills",
    "skill",
    "skills_plan",
    "list_obligations",
    "next_obligations",
    "update_obligation",
    "coverage_stats",
    "coverage_audit",
    "plan_stats",
    "next_actions",
    "list_findings",
    "get_finding",
    "update_finding",
    "record_finding",
    "write_report",
    "capture_evidence",
    "read_evidence",
    "list_evidence",
    "proof_frame",
    "knowledge_recall",
    "knowledge_ingest",
    "knowledge_chain",
    "knowledge_neighbors",
    "tool_status",
    "tool_plan",
    "tool_ensure",
    "tools_recommend",
    "tools_check",
}


class CampaignStore:
    """SQLite persistence for campaign tasks."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS campaign_tasks (
      id TEXT PRIMARY KEY,
      fingerprint TEXT NOT NULL UNIQUE,
      phase TEXT NOT NULL,
      role TEXT NOT NULL,
      objective TEXT NOT NULL,
      target TEXT NOT NULL DEFAULT '',
      acceptance TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      priority REAL NOT NULL DEFAULT 5,
      parent TEXT,
      evidence TEXT NOT NULL DEFAULT '[]',
      result TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_campaign_phase ON campaign_tasks(phase);
    CREATE INDEX IF NOT EXISTS idx_campaign_status ON campaign_tasks(status);
    CREATE INDEX IF NOT EXISTS idx_campaign_parent ON campaign_tasks(parent);
    """

    def __init__(self, path: str | Path):
        base = Path(path)
        self.db_path = base if base.suffix == ".db" else base / "campaign.db"
        if self.db_path.parent and not self.db_path.parent.exists():
            ensure_dir(self.db_path.parent)
        with self._conn() as conn:
            conn.executescript(self.SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            data["evidence"] = json.loads(data.get("evidence") or "[]")
        except json.JSONDecodeError:
            data["evidence"] = []
        return data

    @staticmethod
    def _fingerprint(phase: str, target: str, objective: str) -> str:
        return hashlib.sha256(f"{phase}|{target}|{objective}".encode()).hexdigest()[:24]

    def add(
        self,
        phase: str,
        role: str,
        objective: str,
        target: str = "",
        acceptance: str = "",
        priority: float = 5,
        parent: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        if phase not in PHASES:
            raise ValueError(f"unknown phase {phase!r}")
        fingerprint = self._fingerprint(phase, target, objective)
        task_id = f"camp_{int(time.time())}_{secrets.token_hex(3)}"
        now = iso_ts()
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT * FROM campaign_tasks WHERE fingerprint=?", (fingerprint,)
            ).fetchone()
            if existing:
                return self._row(existing), False
            conn.execute(
                "INSERT INTO campaign_tasks(id, fingerprint, phase, role, objective, target, acceptance, "
                "status, priority, parent, evidence, result, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    task_id,
                    fingerprint,
                    phase,
                    role,
                    objective,
                    target,
                    acceptance,
                    "pending",
                    float(priority),
                    parent,
                    "[]",
                    "",
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM campaign_tasks WHERE id=?", (task_id,)).fetchone()
            return self._row(row), True

    def get(self, task_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM campaign_tasks WHERE id=?", (task_id,)).fetchone()
            return self._row(row) if row else None

    def list(
        self,
        phase: str | None = None,
        status: str | None = None,
        parent: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        values: list[Any] = []
        if phase:
            clauses.append("phase=?")
            values.append(phase)
        if status:
            clauses.append("status=?")
            values.append(status)
        if parent:
            clauses.append("parent=?")
            values.append(parent)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM campaign_tasks {where} "
                "ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, "
                "priority DESC, created_at ASC LIMIT ?",
                (*values, int(limit)),
            ).fetchall()
            return [self._row(row) for row in rows]

    def update(
        self,
        task_id: str,
        status: str | None = None,
        result: str | None = None,
        evidence: list[str] | None = None,
    ) -> dict[str, Any] | None:
        sets: list[str] = ["updated_at=?"]
        values: list[Any] = [iso_ts()]
        if status is not None:
            if status not in TASK_STATUSES:
                raise ValueError(f"unknown task status {status!r}")
            sets.append("status=?")
            values.append(status)
        if result is not None:
            sets.append("result=?")
            values.append(result[:8000])
        if evidence is not None:
            sets.append("evidence=?")
            values.append(json.dumps(list(dict.fromkeys(str(item) for item in evidence))))
        values.append(task_id)
        with self._conn() as conn:
            conn.execute(f"UPDATE campaign_tasks SET {', '.join(sets)} WHERE id=?", values)
            row = conn.execute("SELECT * FROM campaign_tasks WHERE id=?", (task_id,)).fetchone()
            return self._row(row) if row else None

    def count(self) -> int:
        with self._conn() as conn:
            return int(conn.execute("SELECT COUNT(*) n FROM campaign_tasks").fetchone()["n"])

    def counts(self) -> dict[str, Any]:
        with self._conn() as conn:
            by_status = conn.execute(
                "SELECT status, COUNT(*) n FROM campaign_tasks GROUP BY status"
            ).fetchall()
            by_phase = conn.execute(
                "SELECT phase, status, COUNT(*) n FROM campaign_tasks GROUP BY phase, status"
            ).fetchall()
        return {
            "total": sum(int(row["n"]) for row in by_status),
            "by_status": {row["status"]: int(row["n"]) for row in by_status},
            "by_phase": {
                f"{row['phase']}.{row['status']}": int(row["n"]) for row in by_phase
            },
        }


class CampaignOrchestrator:
    """Phase-aware task planner and delegation controller."""

    def __init__(
        self,
        home: str | Path,
        graph: Any,
        coverage: Any,
        findings: Any,
        scope: Any,
        config: Any,
        max_test_tasks: int = 12,
    ):
        self.store = CampaignStore(home)
        self.graph = graph
        self.coverage = coverage
        self.findings = findings
        self.scope = scope
        self.config = config
        self.max_test_tasks = max(1, int(max_test_tasks))
        self._bootstrapped = self.store.count() > 0
        if not self._bootstrapped:
            self.bootstrap()
        self._recover_running()

    def _recover_running(self) -> None:
        """A fresh orchestrator means no child is active; retry stale running tasks."""
        try:
            running = self.store.list(status="running", limit=100)
        except Exception:
            return
        for task in running:
            note = str(task.get("result") or "").strip()
            note = (note + "\n" if note else "") + "Recovered after process restart; re-delegate."
            self.store.update(task["id"], status="pending", result=note)

    # ---------------------------------------------------------------- seeding
    def bootstrap(self) -> None:
        if self.store.count() > 0:
            self._bootstrapped = True
            return
        targets = list(getattr(self.scope, "targets", []) or [])[:12]
        for target in targets:
            root = self._root_url(target)
            if not root:
                value = str(getattr(target, "value", "") or "")
                if value:
                    self.store.add(
                        "recon",
                        "recon",
                        f"Enumerate in-scope target {value}",
                        value,
                        "Reachable hosts/services inventory with evidence IDs.",
                        5,
                    )
                    self.store.add(
                        "surface",
                        "recon",
                        f"Map reachable services and endpoints for {value}",
                        value,
                        "Endpoint/parameter inventory or a documented blocker.",
                        5,
                    )
                continue
            host = urlsplit(root).hostname or str(getattr(target, "value", "") or "")
            if not host:
                continue
            self.store.add(
                "recon",
                "recon",
                f"Passive DNS, subdomain inventory, and host resolution for {host}",
                host,
                "Host/IP inventory recorded with evidence IDs.",
                9,
            )
            self.store.add(
                "recon",
                "recon",
                f"Crawl {root} and record reachable pages, redirects, cookies, headers, and robots/sitemap",
                root,
                "Page inventory plus evidence IDs.",
                8,
            )
            self.store.add(
                "recon",
                "recon",
                f"TLS certificate and open-port fingerprint for {host}",
                host,
                "TLS/certificate/port evidence, or a documented blocker.",
                7,
            )
            self.store.add(
                "surface",
                "recon",
                f"Render {root} in a headless browser and capture network/XHR calls",
                root,
                "Network/API inventory plus evidence IDs.",
                9,
            )
            self.store.add(
                "surface",
                "recon",
                f"Derive API endpoints and parameters for {root} from captured traffic, OpenAPI, and in-scope JS",
                root,
                "Endpoint/parameter inventory, or a documented out-of-scope/blocked reason.",
                8,
            )
        self._bootstrapped = True
        self.refresh()

    def _root_url(self, target: Any) -> str:
        kind = str(getattr(target, "kind", "") or "")
        value = str(getattr(target, "value", "") or "")
        if kind == "url":
            return value
        if kind == "domain":
            return f"https://{value}/"
        if kind == "ip":
            ports = tuple(getattr(target, "ports", None) or ())
            port = ports[0] if ports else None
            return f"https://{value}:{port}/" if port else f"https://{value}/"
        return ""

    # ------------------------------------------------------------------ gates
    def phase(self) -> str:
        for phase in PHASES:
            tasks = self.store.list(phase=phase)
            if not tasks:
                continue
            pending = [task for task in tasks if task["status"] in {"pending", "running"}]
            if pending:
                return phase
        return "done"

    def gate(self, phase: str) -> dict[str, Any]:
        if phase == "recon":
            return {"open": True, "reason": "recon is always open"}
        if phase == "surface":
            recon = self.store.list(phase="recon")
            pending = [task for task in recon if task["status"] in {"pending", "running"}]
            return {
                "open": not pending,
                "reason": (
                    "recon tasks complete"
                    if not pending
                    else f"{len(pending)} recon task(s) still pending"
                ),
            }
        if phase == "test":
            surface = self.gate("surface")
            return {
                "open": surface["open"],
                "reason": surface["reason"] if not surface["open"] else "surface model complete",
            }
        if phase == "validate":
            return {"open": True, "reason": "validation tasks are created when findings exist"}
        if phase == "report":
            validate = self.store.list(phase="validate")
            pending_validate = [task for task in validate if task["status"] in {"pending", "running"}]
            test = self.store.list(phase="test")
            pending_test = [task for task in test if task["status"] in {"pending", "running"}]
            open_ = not pending_validate and not pending_test
            reason = "all tests and validations are closed"
            if pending_test:
                reason = f"{len(pending_test)} test task(s) still pending"
            elif pending_validate:
                reason = f"{len(pending_validate)} validation task(s) still pending"
            return {"open": open_, "reason": reason}
        return {"open": True, "reason": "unknown phase"}

    def gate_tool(self, name: str, args: dict[str, Any] | None = None) -> tuple[bool, str]:
        name = str(name or "")
        if name in ALWAYS_ALLOWED:
            return True, ""
        phase = self.phase()
        if phase == "recon" or phase == "surface":
            auth_mapping = (
                phase == "surface"
                and name in {"auth_compare", "auth_matrix"}
                and bool(getattr(self.config, "identities", None))
            )
            if name in TEST_TOOLS and not auth_mapping:
                return False, (
                    f"phase {phase}: {name} is a test tool. Complete recon/surface first, "
                    "or delegate the current campaign tasks."
                )
            if name == "proxy_control":
                payload = (args or {}).get("payload") or {}
                action = str((args or {}).get("action") or "").lower()
                method = str(payload.get("method") or "GET").upper()
                if action in {"replay", "replay_flow", "fuzz"} or method not in {"GET", "HEAD", "OPTIONS"}:
                    return False, (
                        f"phase {phase}: active proxy action {action or method} is blocked "
                        "until the surface gate opens."
                    )
            if name == "http_request":
                method = str((args or {}).get("method") or "GET").upper()
                form_login = bool(args.get("body_format") == "form" and method == "POST")
                if method not in {"GET", "HEAD", "OPTIONS"} and not form_login:
                    return False, f"phase {phase}: {method} is blocked until the surface gate opens."
        if phase == "report" and name in TARGET_TOOLS:
            return False, "phase report: target traffic is closed; write the report from recorded evidence."
        return True, ""

    # --------------------------------------------------------------- planning
    def next_tasks(self, limit: int = 5, phase: str | None = None) -> list[dict[str, Any]]:
        phase = phase or self.phase()
        if phase == "done":
            return []
        if not self.gate(phase)["open"]:
            return []
        tasks = self.store.list(phase=phase)
        return [
            task for task in tasks if task["status"] in {"pending", "running"}
        ][: max(1, int(limit))]

    def refresh(self) -> None:
        if not self._bootstrapped:
            self.bootstrap()
            return
        self._retire_untestable_identity_obligations()
        self._seed_test_tasks()
        self._seed_validation_tasks()
        self._seed_report_task()

    def _retire_untestable_identity_obligations(self) -> None:
        """Close legacy identity obligations that cannot be tested without identities."""
        if bool(getattr(self.config, "identities", None)) or self.coverage is None:
            return
        try:
            rows = self.coverage.list(limit=10000)
        except Exception:  # noqa: BLE001 - coverage store is optional
            return
        for row in rows:
            if str(row.get("property") or "") not in {"authz.field", "authz.function", "tenant.isolation"}:
                continue
            if str(row.get("status") or "") not in {"open", "inconclusive"}:
                continue
            self.coverage.update(
                str(row["id"]),
                status="na",
                note="No identities configured; identity-dependent test is not applicable.",
            )

    def _seed_test_tasks(self) -> None:
        if not self.gate("surface")["open"]:
            return
        active = [
            task for task in self.store.list(phase="test") if task["status"] in {"pending", "running"}
        ]
        if len(active) >= 4:
            return
        if self.coverage is None:
            return
        created = 0
        has_identities = bool(getattr(self.config, "identities", None))
        for gap in self.coverage.gaps(limit=80):
            prop = str(gap.get("property") or "")
            subject = str(gap.get("subject") or "")
            if prop in {"recon.coverage", "recon.passive_dns"}:
                host = self._host_from_subject(subject)
                if host:
                    _, is_new = self.store.add(
                        "surface",
                        "recon",
                        f"Normalize, resolve, and confirm discovered host {host}",
                        host,
                        "Alive or unresolved with reason; reject mailboxes and MX-only names.",
                        6,
                        parent=str(gap.get("id") or ""),
                    )
                    if is_new:
                        created += 1
                continue
            if prop in IDENTITY_PROPERTIES and not has_identities and prop != "authz.object":
                continue
            role = "exploit" if prop in EXPLOIT_PROPERTIES else "analyst"
            target = self._target_for_subject(subject)
            _, is_new = self.store.add(
                "test",
                role,
                f"Test {prop} on {subject}",
                target,
                "Evidence ID plus a confirmed finding or an explicit negative result; update the obligation.",
                float(gap.get("priority") or 5),
                parent=str(gap.get("id") or ""),
            )
            if is_new:
                created += 1
            if created >= self.max_test_tasks:
                break

    def _seed_validation_tasks(self) -> None:
        if self.findings is None:
            return
        try:
            findings = self.findings.list(limit=100)
        except Exception:
            return
        existing = {str(task.get("parent") or "") for task in self.store.list(phase="validate")}
        for finding in findings:
            fid = str(finding.get("id") or "")
            if not fid or fid in existing:
                continue
            if str(finding.get("severity") or "").lower() == "info":
                continue
            if str(finding.get("status") or "").lower() == "fixed":
                continue
            self.store.add(
                "validate",
                "validator",
                f"Independently reproduce finding {fid}: {finding.get('title') or 'finding'}",
                str(finding.get("target") or ""),
                "Fresh evidence, confirmed/downgraded status, CVSS, and OWASP mapping.",
                9,
                parent=fid,
            )

    def _seed_report_task(self) -> None:
        if self.store.list(phase="report"):
            return
        test_tasks = self.store.list(phase="test")
        pending_test = [task for task in test_tasks if task["status"] in {"pending", "running"}]
        pending_validate = [
            task for task in self.store.list(phase="validate") if task["status"] in {"pending", "running"}
        ]
        if pending_test or pending_validate:
            return
        # Do not create the report while recon/surface work is still open. Once
        # that work is closed, a report is required even when no test tasks were
        # generated (for example, a target with no reachable endpoints).
        earlier = self.store.list(phase="recon") + self.store.list(phase="surface")
        if any(task["status"] in {"pending", "running"} for task in earlier):
            return
        self.store.add(
            "report",
            "reporter",
            "Write the engagement report from validated findings, coverage, and documented blockers",
            str(getattr(self.scope, "engagement", "") or ""),
            "Report file plus a short executive summary and the remaining gaps.",
            5,
        )

    @staticmethod
    def _host_from_subject(subject: str) -> str:
        if subject.startswith("host:"):
            return subject.split(":", 1)[1]
        if "://" in subject:
            try:
                return urlsplit(subject).hostname or ""
            except ValueError:
                return ""
        return ""

    def _target_for_subject(self, subject: str) -> str:
        if self.graph is not None and subject.startswith("endpoint:"):
            try:
                url = endpoint_url(self.graph, subject)
                if url:
                    return url
            except Exception:
                pass
        return subject

    # -------------------------------------------------------------- reporting
    def status(self) -> dict[str, Any]:
        counts = self.store.counts()
        phase = self.phase()
        tasks = self.next_tasks(limit=8, phase=phase)
        return {
            "phase": phase,
            "gate": self.gate(phase) if phase != "done" else {"open": True, "reason": "campaign complete"},
            "counts": counts,
            "next": [
                {
                    "id": task["id"],
                    "phase": task["phase"],
                    "role": task["role"],
                    "objective": task["objective"],
                    "target": task["target"],
                    "acceptance": task["acceptance"],
                    "priority": task["priority"],
                }
                for task in tasks
            ],
            "findings": self._finding_summary(),
        }

    def _finding_summary(self) -> dict[str, Any]:
        if self.findings is None:
            return {}
        try:
            rows = self.findings.list(limit=200)
        except Exception:
            return {}
        return {
            "total": len(rows),
            "by_status": {
                status: sum(1 for row in rows if str(row.get("status")) == status)
                for status in sorted({str(row.get("status")) for row in rows})
            },
            "confirmed": [row.get("id") for row in rows if str(row.get("status")) == "confirmed"],
        }

    def control_note(self) -> str:
        status = self.status()
        counts = status["counts"]["by_status"]
        lines = [
            "[CAMPAIGN CONTROL]",
            f"Phase: {status['phase']} | gate: {'open' if status['gate']['open'] else 'closed'} "
            f"({status['gate']['reason']})",
            "Tasks: "
            + ", ".join(f"{key}={counts.get(key, 0)}" for key in ("pending", "running", "done", "blocked")),
        ]
        if status["next"]:
            lines.append("Next tasks:")
            for task in status["next"]:
                lines.append(
                    f"- {task['id']} | {task['phase']}/{task['role']} | {task['objective']} "
                    f"| target={task['target']} | acceptance={task['acceptance']}"
                )
        else:
            lines.append("Next tasks: none in this phase; refresh or close the phase.")
        lines.append(
            "You are the lead. Delegate each task with campaign_delegate(task_id, max_turns). "
            "Do not call test/probe tools before the current gate opens. If a task is untestable, "
            "mark it blocked with campaign_update and continue."
        )
        return "\n".join(lines)

    def continuation_prompt(self) -> str:
        return self.control_note() + "\nContinue the campaign from this task list. Do not skip phases."

    def complete(self) -> bool:
        if self.phase() != "done":
            return False
        reports = self.store.list(phase="report")
        return bool(reports) and all(task["status"] in FINAL_STATUSES for task in reports)

    # -------------------------------------------------------------- delegation
    def next_batch(self, limit: int = 4) -> list[PlannedAction]:
        actions: list[PlannedAction] = []
        for task in self.next_tasks(limit=limit):
            target = str(task.get("target") or "")
            host = ""
            if "://" in target:
                try:
                    host = urlsplit(target).hostname or ""
                except ValueError:
                    host = ""
            actions.append(
                PlannedAction(
                    capability=f"campaign.{task['phase']}",
                    tool="campaign_delegate",
                    args={"task_id": task["id"], "max_turns": 16},
                    obligation_ids=[],
                    property=f"campaign.{task['phase']}",
                    subject=task["target"] or task["objective"],
                    rationale=f"{task['role']}: {task['objective']}",
                    cost=2.0,
                    risk=0.1,
                    host=host,
                    metadata={"campaign_task": task["id"], "voi": 10.0},
                )
            )
        return actions

    def delegate(self, ctx: ToolContext, task_id: str, max_turns: int = 16) -> ToolResult:
        task = self.store.get(task_id)
        if not task:
            return ToolResult(f"campaign task {task_id!r} not found", is_error=True)
        if task["status"] in FINAL_STATUSES:
            return ToolResult(f"campaign task {task_id} is already {task['status']}", is_error=True)
        gate = self.gate(task["phase"])
        if not gate["open"]:
            return ToolResult(
                f"campaign gate closed for {task['phase']}: {gate['reason']}", is_error=True
            )
        self.store.update(task_id, status="running")
        prompt = self._delegation_prompt(task)
        result = ctx.registry.execute(
            "spawn_subagent",
            {"role": task["role"], "task": prompt, "max_turns": max(1, min(int(max_turns), 30))},
            ctx,
        )
        if result.is_error:
            self.store.update(task_id, status="blocked", result=result.content[:8000])
            self.refresh()
            return ToolResult(
                json_dumps(
                    {
                        "task_id": task_id,
                        "status": "blocked",
                        "error": result.content[:2000],
                        "phase": self.phase(),
                        "next": self.status()["next"],
                    }
                ),
                is_error=True,
            )
        try:
            data = json.loads(result.content)
        except (json.JSONDecodeError, TypeError):
            data = {}
        gaps = data.get("qa_gaps") or []
        findings = data.get("findings") or []
        child_status = str(data.get("status") or "complete").lower()
        status = "blocked" if gaps or child_status in {"blocked", "aborted"} else "done"
        self.store.update(
            task_id,
            status=status,
            result=str(data.get("summary") or result.content)[:8000],
            evidence=[str(f.get("id")) for f in findings if isinstance(f, dict) and f.get("id")],
        )
        for finding in findings:
            if isinstance(finding, dict):
                self.on_finding(finding)
        self.refresh()
        return ToolResult(
            json_dumps(
                {
                    "task_id": task_id,
                    "status": status,
                    "summary": str(data.get("summary") or "")[:4000],
                    "qa_gaps": gaps,
                    "findings": findings,
                    "phase": self.phase(),
                    "next": self.status()["next"],
                }
            ),
            meta={"campaign_task": task_id, "child_session": (data or {}).get("session_id")},
        )

    def delegate_many(
        self,
        ctx: ToolContext,
        task_ids: list[str] | None = None,
        limit: int = 4,
        max_turns: int = 16,
    ) -> ToolResult:
        """Delegate several campaign tasks as resource-aware parallel workers."""
        requested = [str(item) for item in (task_ids or []) if str(item).strip()]
        if requested:
            tasks = [self.store.get(task_id) for task_id in requested]
        else:
            tasks = self.next_tasks(limit=max(1, int(limit)))
        runnable: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for task in tasks:
            if not task:
                continue
            if task["status"] in FINAL_STATUSES:
                skipped.append({"task_id": task["id"], "reason": f"already {task['status']}"})
                continue
            gate = self.gate(task["phase"])
            if not gate["open"]:
                skipped.append(
                    {"task_id": task["id"], "reason": f"gate closed: {gate['reason']}"}
                )
                continue
            self.store.update(task["id"], status="running")
            runnable.append(task)
        if not runnable:
            return ToolResult(
                json_dumps(
                    {
                        "delegated": 0,
                        "skipped": skipped,
                        "phase": self.phase(),
                        "next": self.status()["next"],
                    }
                ),
                is_error=True,
            )
        prepared = [
            {
                "role": task["role"],
                "task": self._delegation_prompt(task),
                "max_turns": max(1, min(int(max_turns), 30)),
            }
            for task in runnable
        ]
        result = ctx.registry.execute("spawn_workers", {"tasks": prepared}, ctx)
        try:
            payload = json.loads(result.content)
        except (json.JSONDecodeError, TypeError):
            payload = {}
        workers = payload.get("workers") or []
        deferred = payload.get("deferred") or []
        deferred_indexes = {int(item.get("index") or 0) for item in deferred}
        by_index = {int(item.get("index") or 0): item for item in workers}
        outcomes: list[dict[str, Any]] = []
        for index, task in enumerate(runnable):
            if index in deferred_indexes:
                self.store.update(
                    task["id"],
                    status="pending",
                    result="deferred by resource health: " + str(deferred[0].get("reason") or "")[:1000],
                )
                outcomes.append(
                    {"task_id": task["id"], "status": "deferred", "reason": deferred[0].get("reason")}
                )
                continue
            data = by_index.get(index) or {}
            if data.get("error"):
                self.store.update(task["id"], status="blocked", result=str(data["error"])[:8000])
                outcomes.append(
                    {"task_id": task["id"], "status": "blocked", "error": data["error"]}
                )
                continue
            gaps = data.get("qa_gaps") or []
            findings = data.get("findings") or []
            child_status = str(data.get("status") or "complete").lower()
            status = "blocked" if gaps or child_status in {"blocked", "aborted"} else "done"
            self.store.update(
                task["id"],
                status=status,
                result=str(data.get("summary") or "")[:8000],
                evidence=[str(f.get("id")) for f in findings if isinstance(f, dict) and f.get("id")],
            )
            for finding in findings:
                if isinstance(finding, dict):
                    self.on_finding(finding)
            outcomes.append(
                {
                    "task_id": task["id"],
                    "status": status,
                    "summary": str(data.get("summary") or "")[:2000],
                    "qa_gaps": gaps,
                    "session_id": data.get("session_id"),
                }
            )
        if result.is_error and not workers and not deferred:
            for task in runnable:
                self.store.update(task["id"], status="blocked", result=result.content[:8000])
        self.refresh()
        return ToolResult(
            json_dumps(
                {
                    "delegated": len(runnable),
                    "outcomes": outcomes,
                    "skipped": skipped,
                    "capacity": payload.get("capacity"),
                    "waves": payload.get("waves"),
                    "deferred": deferred,
                    "phase": self.phase(),
                    "next": self.status()["next"],
                }
            ),
            meta={
                "delegated": len(runnable),
                "done": sum(1 for row in outcomes if row.get("status") == "done"),
                "deferred": len(deferred),
                "capacity": payload.get("capacity"),
            },
        )

    def _delegation_prompt(self, task: dict[str, Any]) -> str:
        return "\n".join(
            [
                f"CAMPAIGN TASK {task['id']}",
                f"PHASE: {task['phase']}",
                f"ROLE: {task['role']}",
                f"OBJECTIVE: {task['objective']}",
                f"TARGET: {task['target'] or '(none)'}",
                f"ACCEPTANCE: {task['acceptance']}",
                "Stay inside the written scope. Do not expand to another phase. "
                "If the task is untestable, say exactly what capability, credential, or scope is missing.",
                "End with WHAT/HOW/WHY/EVIDENCE/GAPS.",
            ]
        )

    def mark(
        self,
        task_id: str,
        status: str,
        result: str = "",
        evidence: list[str] | None = None,
    ) -> ToolResult:
        task = self.store.get(task_id)
        if not task:
            return ToolResult(f"campaign task {task_id!r} not found", is_error=True)
        if status not in TASK_STATUSES:
            return ToolResult(f"status must be one of {TASK_STATUSES}", is_error=True)
        updated = self.store.update(task_id, status=status, result=result, evidence=evidence)
        self.refresh()
        return ToolResult(
            json_dumps(
                {
                    "task": updated,
                    "phase": self.phase(),
                    "next": self.status()["next"],
                }
            )
        )

    def on_finding(self, finding: dict[str, Any]) -> None:
        if str(finding.get("severity") or "").lower() == "info":
            return
        fid = str(finding.get("id") or "")
        if not fid:
            return
        existing = {str(task.get("parent") or "") for task in self.store.list(phase="validate")}
        if fid in existing:
            return
        self.store.add(
            "validate",
            "validator",
            f"Independently reproduce finding {fid}: {finding.get('title') or 'finding'}",
            str(finding.get("target") or ""),
            "Fresh evidence, confirmed/downgraded status, CVSS, and OWASP mapping.",
            9,
            parent=fid,
        )


# --------------------------------------------------------------------- tools
def build_campaign_tools(campaign: CampaignOrchestrator) -> list[ToolSpec]:
    def campaign_status(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        return ToolResult(json_dumps(campaign.status()))

    def campaign_next(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        limit = int(args.get("limit") or 5)
        phase = campaign.phase()
        return ToolResult(
            json_dumps(
                {
                    "phase": phase,
                    "gate": campaign.gate(phase) if phase != "done" else {"open": True, "reason": "done"},
                    "tasks": campaign.next_tasks(limit=limit),
                }
            )
        )

    def campaign_delegate(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        task_ids = args.get("task_ids")
        if isinstance(task_ids, list) and task_ids:
            return campaign.delegate_many(
                ctx,
                [str(item) for item in task_ids],
                limit=int(args.get("limit") or len(task_ids)),
                max_turns=int(args.get("max_turns") or 16),
            )
        task_id = str(args.get("task_id") or "")
        if not task_id:
            return ToolResult("task_id or task_ids is required", is_error=True)
        return campaign.delegate(ctx, task_id, int(args.get("max_turns") or 16))

    def campaign_update(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        task_id = str(args.get("task_id") or "")
        status = str(args.get("status") or "")
        if not task_id or not status:
            return ToolResult("task_id and status are required", is_error=True)
        evidence = args.get("evidence")
        if evidence is not None and not isinstance(evidence, list):
            evidence = [str(evidence)]
        return campaign.mark(
            task_id,
            status,
            result=str(args.get("result") or ""),
            evidence=[str(item) for item in (evidence or [])] or None,
        )

    def campaign_plan(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        campaign.refresh()
        return ToolResult(json_dumps(campaign.status()))

    return [
        ToolSpec(
            name="campaign_status",
            description="Show the campaign phase, phase gate, task counts, next tasks, and finding summary.",
            parameters={"type": "object", "properties": {}},
            handler=campaign_status,
            action="local",
        ),
        ToolSpec(
            name="campaign_next",
            description="Return the next campaign tasks for the current phase, with role, target, and acceptance criteria.",
            parameters={"type": "object", "properties": {"limit": {"type": "integer"}}},
            handler=campaign_next,
            action="local",
        ),
        ToolSpec(
            name="campaign_delegate",
            description=(
                "Delegate one campaign task (task_id) or several tasks (task_ids) to their specialist "
                "roles. Multiple tasks run as resource-aware parallel workers in health-sized waves; "
                "tasks that exceed safe capacity are returned as deferred."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "task_ids": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer"},
                    "max_turns": {"type": "integer"},
                },
                "required": [],
            },
            handler=campaign_delegate,
            action="subagent",
        ),
        ToolSpec(
            name="campaign_update",
            description=(
                "Mark a campaign task done, blocked, or skipped; use pending to reopen a task "
                "when the coverage gap is still open."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "status": {"type": "string", "enum": list(TASK_STATUSES)},
                    "result": {"type": "string"},
                    "evidence": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["task_id", "status"],
            },
            handler=campaign_update,
            action="local",
        ),
        ToolSpec(
            name="campaign_plan",
            description="Refresh the campaign plan from the scope, graph, coverage gaps, and findings.",
            parameters={"type": "object", "properties": {}},
            handler=campaign_plan,
            action="local",
        ),
    ]
