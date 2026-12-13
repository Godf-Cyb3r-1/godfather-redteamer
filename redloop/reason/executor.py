"""Step-by-step chain execution with evidence and stop conditions.

A chain is a hypothesis. This executor turns each finding-backed step into a
concrete, policy-checked tool call, captures the evidence, and stops when the
scope gate, policy, or an error budget says to stop. It never invents a
weaponised payload: it uses the same tools an operator would call manually.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .chains import Chain, ChainStep


@dataclass
class StepExecution:
    index: int
    capability: str
    finding_id: str
    title: str
    target: str
    tool: str
    args: dict[str, Any]
    status: str = "pending"  # validated | inconclusive | skipped | denied | error
    http_status: int | None = None
    evidence_id: str | None = None
    note: str = ""
    content_preview: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "capability": self.capability,
            "finding_id": self.finding_id,
            "title": self.title,
            "target": self.target,
            "tool": self.tool,
            "args": self.args,
            "status": self.status,
            "http_status": self.http_status,
            "evidence_id": self.evidence_id,
            "note": self.note,
            "content_preview": self.content_preview,
        }


@dataclass
class ExecutionReport:
    chain: str
    impact: str
    steps: list[StepExecution] = field(default_factory=list)
    stopped: str = "complete"
    validated: bool = False
    evidence_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "impact": self.impact,
            "steps": [step.as_dict() for step in self.steps],
            "stopped": self.stopped,
            "validated": self.validated,
            "evidence_ids": self.evidence_ids,
            "notes": self.notes,
        }


def _looks_write(step: ChainStep) -> bool:
    text = f"{step.title} {step.capability}".lower()
    return any(token in text for token in ("write", "upload", "create", "update", "delete", "mutation", "state"))


def build_action(step: ChainStep, ctx: Any) -> tuple[str, dict[str, Any]] | None:
    """Map one chain step to the most defensible tool call."""
    target = str(step.target or "").strip()
    if not target:
        return None
    if step.capability == "rce":
        return None
    if step.capability in {"object_id", "auth_bypass", "admin", "tenant"}:
        identities = list((ctx.config.identities or {}).keys())
        if len(identities) >= 2:
            return "auth_matrix", {"url": target, "identities": identities[:6], "method": "GET"}
        return "http_request", {"url": target, "method": "GET"}
    if step.capability == "write" or _looks_write(step):
        return "state_probe", {"url": target, "method": "POST", "body": {}, "replays": 2, "concurrent": 2}
    if step.capability == "ssrf":
        query = parse_qs(urlsplit(target).query)
        parameter = next(iter(query), "")
        if parameter:
            return "ssrf_probe", {"url": target, "parameter": parameter, "location": "query"}
        return "http_request", {"url": target, "method": "GET"}
    return "http_request", {"url": target, "method": "GET"}


def _payload(content: str) -> dict[str, Any]:
    try:
        value = json.loads(content)
        return value if isinstance(value, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _validate(tool: str, result: Any, payload: dict[str, Any]) -> tuple[str, str]:
    if result.is_error:
        text = str(result.content or "")
        if "SCOPE DENIED" in text or "DENIED" in text:
            return "denied", text[:300]
        return "error", text[:300]
    status = payload.get("status")
    if tool in {"auth_matrix", "auth_compare"}:
        diff = payload.get("diff_count") or payload.get("status_diff") or payload.get("length_delta")
        return ("validated" if diff else "inconclusive"), f"differential={bool(diff)}"
    if tool == "state_probe":
        return ("validated" if payload.get("differential") else "inconclusive"), f"differential={bool(payload.get('differential'))}"
    if isinstance(status, int) and status >= 400:
        return "inconclusive", f"HTTP {status}"
    if isinstance(status, int) and 200 <= status < 400:
        return "validated", f"HTTP {status}"
    return "inconclusive", "no observable HTTP status"


class ChainExecutor:
    def __init__(
        self,
        ctx: Any,
        max_steps: int = 6,
        stop_on_denial: bool = True,
        max_consecutive_errors: int = 2,
    ):
        self.ctx = ctx
        self.max_steps = max(1, int(max_steps))
        self.stop_on_denial = bool(stop_on_denial)
        self.max_consecutive_errors = max(1, int(max_consecutive_errors))

    def execute(
        self,
        chain: Chain,
        step_actions: list[dict[str, Any]] | None = None,
        dry_run: bool = False,
    ) -> ExecutionReport:
        report = ExecutionReport(chain=chain.rationale, impact=chain.impact)
        errors = 0
        for index, step in enumerate(chain.steps[: self.max_steps]):
            action = None
            if step_actions and index < len(step_actions):
                override = step_actions[index] or {}
                tool = str(override.get("tool") or "")
                args = override.get("args") if isinstance(override.get("args"), dict) else {}
                if tool:
                    action = (tool, args)
            if action is None:
                action = build_action(step, self.ctx)
            execution = StepExecution(
                index=index,
                capability=step.capability,
                finding_id=step.finding_id,
                title=step.title,
                target=step.target,
                tool=action[0] if action else "",
                args=action[1] if action else {},
            )
            report.steps.append(execution)
            if action is None:
                execution.status = "skipped"
                execution.note = "no safe automatic action for this capability"
                continue
            tool, args = action
            spec = self.ctx.registry.get(tool)
            if spec is None:
                execution.status = "skipped"
                execution.note = f"tool {tool!r} is not registered"
                continue
            if dry_run:
                execution.status = "skipped"
                execution.note = "dry run"
                continue
            if self.ctx.policy is None:
                allowed, reason = True, "no policy in this context"
            else:
                allowed, reason = self.ctx.policy.require(spec, args)
            if not allowed:
                execution.status = "denied"
                execution.note = reason
                if self.stop_on_denial:
                    report.stopped = "policy_denied"
                    break
                continue
            result = self.ctx.registry.execute(tool, args, self.ctx)
            payload = _payload(result.content)
            execution.http_status = payload.get("status")
            execution.evidence_id = payload.get("evidence_id") or getattr(result, "evidence_id", None)
            execution.status, execution.note = _validate(tool, result, payload)
            execution.content_preview = str(result.content or "")[:1200]
            if execution.evidence_id:
                report.evidence_ids.append(execution.evidence_id)
            if execution.status in {"error", "denied"}:
                errors += 1
                if errors >= self.max_consecutive_errors:
                    report.stopped = "error_budget"
                    break
            else:
                errors = 0
        report.validated = bool(report.steps) and all(
            step.status == "validated" for step in report.steps if step.status != "skipped"
        ) and any(step.status == "validated" for step in report.steps)
        if report.stopped == "complete" and len(chain.steps) > self.max_steps:
            report.stopped = "step_limit"
        return report
