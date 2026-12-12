"""Coverage lattice: principals, tenants, ownership, state, and encoding."""

from __future__ import annotations

from collections import Counter
from typing import Any


def identity_items(config: Any) -> list[tuple[str, dict[str, Any]]]:
    identities = getattr(config, "identities", {}) or {}
    return [(str(name), value if isinstance(value, dict) else {}) for name, value in identities.items()]


def identity_pairs(config: Any, max_pairs: int = 12) -> list[tuple[str, str]]:
    names = [name for name, _ in identity_items(config)]
    pairs = []
    for i, left in enumerate(names):
        for right in names[i + 1:]:
            pairs.append((left, right))
            if len(pairs) >= max_pairs:
                return pairs
    return pairs


def identity_meta(config: Any, name: str) -> dict[str, Any]:
    for item_name, value in identity_items(config):
        if item_name == name:
            return {
                "tenant": str(value.get("tenant") or "unknown"),
                "role": str(value.get("role") or "unknown"),
            }
    return {"tenant": "unknown", "role": "unknown"}


def identity_contexts(config: Any, property_key: str) -> list[dict[str, Any]]:
    """Concrete contexts for an authorization property, or one generic context."""
    if property_key not in {"authz.object", "authz.field", "authz.function", "tenant.isolation"}:
        return [{}]
    pairs = identity_pairs(config)
    if not pairs:
        base = {"principal": "unknown", "ownership": "unknown", "tenant": "unknown"}
        if property_key == "tenant.isolation":
            base["peer_tenant"] = "unknown"
        return [base]
    contexts = []
    for left, right in pairs:
        left_meta = identity_meta(config, left)
        right_meta = identity_meta(config, right)
        context = {
            "principal": left,
            "peer": right,
            "tenant": left_meta["tenant"],
            "peer_tenant": right_meta["tenant"],
            "role": left_meta["role"],
            "peer_role": right_meta["role"],
            "ownership": "other",
        }
        if property_key == "tenant.isolation" and left_meta["tenant"] == right_meta["tenant"]:
            continue
        contexts.append(context)
    return contexts or [{"principal": "unknown", "ownership": "unknown", "tenant": "unknown"}]


def dimension_summary(obligations: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    dimensions: dict[str, Counter] = {
        "principal": Counter(),
        "peer": Counter(),
        "tenant": Counter(),
        "peer_tenant": Counter(),
        "ownership": Counter(),
        "state": Counter(),
        "encoding": Counter(),
        "status": Counter(),
    }
    for obligation in obligations:
        context = obligation.get("context") or {}
        dimensions["status"][str(obligation.get("status") or "unknown")] += 1
        for key in ("principal", "peer", "tenant", "peer_tenant", "ownership", "state", "encoding"):
            value = context.get(key)
            if value:
                dimensions[key][str(value)] += 1
    return {name: dict(counter) for name, counter in dimensions.items()}


def coverage_ratio(obligations: list[dict[str, Any]]) -> float:
    if not obligations:
        return 0.0
    covered = sum(1 for item in obligations if item.get("status") in {"covered", "na"})
    return round(covered / len(obligations), 4)
