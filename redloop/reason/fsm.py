"""Object state-machine inference from schema intake and observed traffic.

The graph is the source of truth. OpenAPI ingestion writes ``TRANSITIONS_TO``
edges from an endpoint to a ``State`` node. For endpoints observed without a
schema, a state action in the final path segment (``/orders/{id}/approve``) is
enough to add a transition. The rest of the harness uses this model to execute
transitions out of order, which is where workflow guards usually fail.
"""

from __future__ import annotations

import re
from typing import Any

from ..intake.openapi import STATE_ACTIONS
from ..world import schema

CANONICAL_ORDER = [
    "create",
    "invite",
    "accept",
    "submit",
    "verify",
    "approve",
    "pay",
    "refund",
    "ship",
    "complete",
    "activate",
    "confirm",
    "transfer",
    "role",
    "cancel",
    "reject",
    "delete",
    "restore",
]

# Actions that are safe to replay first when testing reverse-order guards.
LATE_ACTIONS = {
    "approve",
    "ship",
    "complete",
    "pay",
    "refund",
    "transfer",
    "role",
    "activate",
    "confirm",
    "delete",
    "restore",
}


def _object_name(path: str) -> str:
    for segment in reversed(str(path or "").strip("/").split("/")):
        raw = segment
        segment = segment.strip("{}").strip()
        if raw != segment or not segment or segment in {"api", "v1", "v2", "v3", "v4", "rest"}:
            continue
        if segment.isdigit() or segment.lower() in STATE_ACTIONS or segment.lower() in {"id", "uuid", "slug", "key"}:
            continue
        if segment.endswith("s") and len(segment) > 3:
            segment = segment[:-1]
        return segment[:1].upper() + segment[1:]
    return "Object"


def _path_action(path: str) -> str | None:
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(path or ""))
    for token in reversed(re.split(r"[/_\-\s]", text.lower())):
        if token in STATE_ACTIONS:
            return token
    return None


def _action_order(action: str) -> int:
    return CANONICAL_ORDER.index(action) if action in CANONICAL_ORDER else 99


def infer_fsm(graph: Any) -> dict[str, Any]:
    """Return ``{"objects": {name: {states, transitions, out_of_order}}}``."""
    objects: dict[str, dict[str, Any]] = {}
    seen: set[tuple[str, str]] = set()

    for endpoint in graph.list_nodes(schema.ENDPOINT, limit=10000):
        props = endpoint.get("props") or {}
        path = str(props.get("path") or "")
        method = str(props.get("method") or "POST").upper()
        url = str(props.get("url") or "")
        object_name = ""
        explicit_actions: list[str] = []
        for edge in graph.list_edges(src=endpoint["id"], edge_type=schema.TRANSITIONS_TO, limit=50):
            state = graph.get_node(edge["dst"])
            if state:
                explicit_actions.append(str(state.get("key") or edge["dst"].split(":", 1)[-1]).lower())
        for edge in graph.list_edges(src=endpoint["id"], limit=100):
            if edge["type"] not in {schema.RETURNS_TYPE, schema.ACCEPTS}:
                continue
            linked = graph.get_node(edge["dst"])
            if linked and linked.get("type") == schema.OBJECT_TYPE:
                object_name = str(linked.get("key") or linked["id"].split(":", 1)[-1])
                break
        if not object_name:
            object_name = _object_name(path)
        observed_action = _path_action(path)
        actions = explicit_actions or ([observed_action] if observed_action else [])
        if not actions:
            continue
        entry = objects.setdefault(
            object_name,
            {"object": object_name, "states": [], "transitions": [], "out_of_order": []},
        )
        for action in actions:
            if not action:
                continue
            action = str(action).lower()
            key = (endpoint["id"], action)
            if key in seen:
                continue
            seen.add(key)
            if action not in entry["states"]:
                entry["states"].append(action)
            entry["transitions"].append(
                {
                    "action": action,
                    "endpoint": endpoint["id"],
                    "object": object_name,
                    "method": method,
                    "url": url,
                    "path": path,
                    "source": "schema" if explicit_actions else "path",
                    "order": _action_order(action),
                }
            )

    for entry in objects.values():
        entry["states"].sort(key=_action_order)
        entry["transitions"].sort(key=lambda item: (item.get("order", 99), item.get("endpoint", "")))
        entry["out_of_order"] = [
            {"from": later, "to": earlier}
            for later in entry["states"]
            for earlier in entry["states"]
            if _action_order(later) > _action_order(earlier)
        ]
        entry["late_actions"] = [name for name in entry["states"] if name in LATE_ACTIONS]
    return {"objects": objects}


def select_object(fsm: dict[str, Any], object_name: str | None = None) -> dict[str, Any] | None:
    objects = fsm.get("objects") or {}
    if not objects:
        return None
    if object_name:
        lowered = str(object_name).lower()
        for name, entry in objects.items():
            if name.lower() == lowered or name.lower().rstrip("s") == lowered.rstrip("s"):
                return entry
    return max(objects.values(), key=lambda item: len(item.get("transitions") or []))


def plan_sequence(fsm: dict[str, Any], object_name: str | None = None) -> list[dict[str, Any]]:
    entry = select_object(fsm, object_name)
    if not entry:
        return []
    return list(entry.get("transitions") or [])


def plan_out_of_order(fsm: dict[str, Any], object_name: str | None = None, limit: int = 6) -> list[dict[str, Any]]:
    """Return transitions in reverse canonical order, capped at ``limit``.

    Reverse order is the highest-signal test: if ``approve`` or ``ship`` is
    accepted before ``create``, the workflow has no ordering guard. The caller
    should treat every accepted late transition as a hypothesis, not a report.
    """
    transitions = plan_sequence(fsm, object_name)
    reverse = sorted(transitions, key=lambda item: (-int(item.get("order") or 0), str(item.get("action"))))
    return reverse[: max(1, int(limit))]


def fsm_summary(fsm: dict[str, Any]) -> dict[str, Any]:
    return {
        name: {
            "states": entry.get("states") or [],
            "transition_count": len(entry.get("transitions") or []),
            "out_of_order_pairs": len(entry.get("out_of_order") or []),
        }
        for name, entry in (fsm.get("objects") or {}).items()
    }
