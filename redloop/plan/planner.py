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
        return Plan(actions=actions, deferred=deferred, scored=ranked)
