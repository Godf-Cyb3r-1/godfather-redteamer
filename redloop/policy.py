"""Policy decisions and human approvals."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Any

from .config import Config
from .redact import redact_args
from .scope import Scope
from .targets import normalize_host
from .tools.base import ToolSpec
from .util import json_dumps

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _host_candidates(value: Any) -> list[str]:
    """Flatten a noisy host list into scope-checkable names.

    Multi-host recon tools receive mailboxes, URLs, and MX names by design and
    filter them internally. Policy only needs to see whether the call is aimed
    at at least one in-scope host.
    """
    if isinstance(value, str):
        values = value.replace(",", " ").split()
    elif isinstance(value, list):
        values = value
    else:
        return []
    hosts: list[str] = []
    for item in values:
        if not isinstance(item, str):
            continue
        host, reason = normalize_host(item)
        if reason:
            continue
        if host not in hosts:
            hosts.append(host)
    return hosts


def _target_url(args: dict[str, Any]) -> str:
    """Return the first URL in top-level or nested tool arguments."""
    for key in ("url", "base_url"):
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    for container in ("payload", "arguments"):
        value = args.get(container)
        if not isinstance(value, dict):
            continue
        for key in ("url", "base_url"):
            nested = value.get(key)
            if isinstance(nested, str) and nested.strip():
                return nested.strip()
    return ""


@dataclass
class Decision:
    effect: str  # allow | ask | deny
    reason: str


@dataclass
class ApprovalRequest:
    tool: str
    arguments: dict[str, Any]
    reason: str


class InteractiveApprover:
    def __init__(self, stream=None):
        self.stream = stream or sys.stdin
        self.always: set[str] = set()

    def ask(self, request: ApprovalRequest) -> bool:
        if request.tool in self.always:
            return True
        print("\n[approval required] " + request.tool, file=sys.stderr)
        print("  reason: " + request.reason, file=sys.stderr)
        print("  args:   " + json_dumps(redact_args(request.arguments))[:2000], file=sys.stderr)
        try:
            answer = input("  allow? [y]es / [n]o / [a]lways: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("", file=sys.stderr)
            return False
        if answer in {"a", "always"}:
            self.always.add(request.tool)
            return True
        return answer in {"y", "yes"}


class AutoApprover:
    def __init__(self, allow: bool = True, verbose: bool = False):
        self.allow = allow
        self.verbose = verbose

    def ask(self, request: ApprovalRequest) -> bool:
        if self.verbose:
            print(
                f"[auto-approval] {request.tool}: {'allow' if self.allow else 'deny'} ({request.reason})",
                file=sys.stderr,
            )
        return self.allow


class DenyApprover:
    def ask(self, request: ApprovalRequest) -> bool:
        return False


class Policy:
    def __init__(self, config: Config, scope: Scope, approver: Any, depth: int = 0):
        self.config = config
        self.scope = scope
        self.approver = approver
        self.depth = depth

    def evaluate(self, spec: ToolSpec, args: dict[str, Any]) -> Decision:
        action = spec.action

        if action in {"local", "evidence", "findings"}:
            return Decision("allow", "local state only")

        if action == "shell":
            mode = self.config.shell_mode.lower()
            if mode == "deny":
                return Decision("deny", "shell is disabled by policy")
            command = str(args.get("command") or "").lower()
            if command and not getattr(self.config, "allow_shell_network", False):
                for target in self.scope.targets:
                    value = str(target.value or "").lower()
                    if value and value in command:
                        return Decision(
                            "deny",
                            "shell target network access is disabled; use http_request so scope and evidence are enforced",
                        )
            if mode == "allow":
                return Decision("allow", "shell is allowed by policy")
            return Decision("ask", "shell can affect the operator host")

        if action == "http":
            url = str(args.get("url") or "")
            method = str(args.get("method") or "GET").upper()
            decision = self.scope.check_url(url)
            if not decision.allowed:
                return Decision("deny", f"scope: {decision.reason}")
            if method in WRITE_METHODS:
                if not self.config.allow_active:
                    return Decision("deny", "active/write testing is disabled (--allow-active)")
                if not self.scope.action_allowed("write"):
                    return Decision("deny", "scope does not allow write/exploit actions")
            mode = self.config.http_approval.lower()
            if mode == "always" or (mode == "writes" and method in WRITE_METHODS):
                return Decision("ask", f"{method} request within scope")
            return Decision("allow", f"in-scope {method} request")

        if action == "recon":
            url = _target_url(args)
            if url:
                decision = self.scope.check_url(url)
            else:
                host = str(args.get("host") or args.get("domain") or "")
                if host:
                    port = args.get("port")
                    try:
                        port_i = int(port) if port is not None else None
                    except (TypeError, ValueError):
                        port_i = None
                    decision = self.scope.check_host(host, port=port_i)
                else:
                    candidates = _host_candidates(args.get("hosts"))
                    decisions = [self.scope.check_host(item) for item in candidates]
                    if not decisions:
                        return Decision("allow", "no target supplied; local/control action only")
                    if not any(item.allowed for item in decisions):
                        return Decision("deny", f"scope: {decisions[0].reason}")
                    decision = next(item for item in decisions if item.allowed)
            if not decision.allowed:
                return Decision("deny", f"scope: {decision.reason}")
            return Decision("allow", f"in-scope recon on {decision.target}")

        if action == "mcp":
            if not self.config.allow_mcp:
                return Decision("deny", "MCP is disabled (--allow-mcp)")
            server = str(args.get("server") or "")
            tool = str(args.get("tool") or "")
            if server not in self.config.mcp_servers:
                return Decision("deny", f"MCP server {server!r} is not configured")
            allowed = self.config.mcp_allowed.get(server)
            if allowed is None:
                return Decision("ask", f"MCP tool {server}/{tool} is not allowlisted")
            if "*" not in allowed and tool not in allowed:
                return Decision("deny", f"MCP tool {server}/{tool} is not allowlisted")
            return Decision("allow", f"allowlisted MCP tool {server}/{tool}")

        if action == "subagent":
            if self.depth >= self.config.max_subagent_depth:
                return Decision("deny", "subagent depth limit reached")
            return Decision("allow", "delegation is allowed")

        return Decision("allow", "default allow for local action")

    def require(self, spec: ToolSpec, args: dict[str, Any]) -> tuple[bool, str]:
        decision = self.evaluate(spec, args)
        if decision.effect == "allow":
            return True, decision.reason
        if decision.effect == "deny":
            return False, f"policy denied: {decision.reason}"
        approved = self.approver.ask(ApprovalRequest(spec.name, args, decision.reason))
        if approved:
            return True, f"approved: {decision.reason}"
        return False, f"approval declined: {decision.reason}"
