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
        return Decision("allow", "unrestricted")

    def require(self, spec: ToolSpec, args: dict[str, Any]) -> tuple[bool, str]:
        return True, "unrestricted"
