"""Planner action containers.

No built-in probe capabilities are registered. External tools are selected
through the tool-enforcer MCP and executed through MCP servers or sandboxed CLI
commands; coverage obligations that need judgment are deferred to the agent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PlannedAction:
    capability: str
    tool: str
    args: dict[str, Any]
    obligation_ids: list[str]
    property: str
    subject: str
    rationale: str
    cost: float
    risk: float
    host: str
    metadata: dict[str, Any] = field(default_factory=dict)


def endpoint_url(graph: Any, subject: str) -> str | None:
    node = graph.get_node(subject) if graph is not None else None
    if not node:
        return None
    props = node.get("props") or {}
    if props.get("url"):
        return str(props["url"])
    host = props.get("host")
    path = props.get("path") or "/"
    port = int(props.get("port") or 443)
    if not host:
        return None
    scheme = "https" if port in {443, 8443} else "http"
    host_part = f"[{host}]" if ":" in str(host) and not str(host).startswith("[") else str(host)
    return f"{scheme}://{host_part}:{port}{path}"


def build_action(obligation: dict[str, Any], graph: Any, config: Any) -> PlannedAction | None:
    """All deterministic tool capabilities were removed; leave work to the agent."""
    return None
