"""Planner: turn open obligations into executable capability actions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from . import voi
from .capabilities import PlannedAction, build_action
from ..config import Config


def _action_key(action: PlannedAction) -> str:
    material = action.tool + "|" + json.dumps(action.args, sort_keys=True, default=str)
    return hashlib.sha256(material.encode()).hexdigest()[:16]


@dataclass
class Plan:
    actions: list[PlannedAction] = field(default_factory=list)
    deferred: list[dict[str, Any]] = field(default_factory=list)
    scored: list[dict[str, Any]] = field(default_factory=list)


class Planner:
    def plan(
        self,
        obligations: list[dict[str, Any]],
        graph: Any,
        config: Config,
        ledger: Any = None,
        limit: int = 30,
        signals: Any = None,
    ) -> Plan:
        ranked = voi.rank(obligations, graph, config, ledger, limit=limit, signals=signals)
        merged: dict[str, PlannedAction] = {}
        deferred: list[dict[str, Any]] = []
        for item in ranked:
            obligation = item["obligation"]
            action = item.get("action")
            if action is None:
                deferred.append(
                    {
                        "obligation": obligation,
                        "score": item["score"],
                        "reason": "no deterministic capability for this property; needs identity, payload, state, or LLM judgment",
                    }
                )
                continue
            action.metadata["voi"] = item["score"]
            key = _action_key(action)
            if key in merged:
                existing = merged[key]
                existing.obligation_ids = list(dict.fromkeys(existing.obligation_ids + action.obligation_ids))
                existing.metadata.setdefault("properties", set()).add(action.property)
                existing.metadata["voi"] = max(existing.metadata.get("voi", 0), action.metadata["voi"])
            else:
                action.metadata.setdefault("properties", {action.property})
                merged[key] = action
        actions = list(merged.values())
        actions.sort(key=lambda action: action.metadata.get("voi", 0), reverse=True)
        actions = _consolidate_auth(actions)
        return Plan(actions=actions, deferred=deferred, scored=ranked)


def _consolidate_auth(actions: list[PlannedAction]) -> list[PlannedAction]:
    groups: dict[str, list[PlannedAction]] = {}
    others: list[PlannedAction] = []
    for action in actions:
        if action.tool == "auth_compare" and action.args.get("url"):
            groups.setdefault(str(action.args["url"]), []).append(action)
        else:
            others.append(action)
    for url, group in groups.items():
        if len(group) == 1:
            others.append(group[0])
            continue
        identities = sorted(
            {
                str(item)
                for action in group
                for item in (action.args.get("identity_a"), action.args.get("identity_b"))
                if item
            }
        )
        obligation_ids = list(dict.fromkeys(oid for action in group for oid in action.obligation_ids))
        properties = {action.property for action in group}
        first = group[0]
        others.append(
            PlannedAction(
                capability="auth.matrix",
                tool="auth_matrix",
                args={"url": url, "identities": identities},
                obligation_ids=obligation_ids,
                property="authz.matrix",
                subject=first.subject,
                rationale=f"authorization matrix for {len(identities)} identities on {url}",
                cost=2.0 * len(group),
                risk=0.1,
                host=first.host,
                metadata={
                    "voi": max(action.metadata.get("voi", 0) for action in group),
                    "properties": properties,
                },
            )
        )
    others.sort(key=lambda action: action.metadata.get("voi", 0), reverse=True)
    return others
