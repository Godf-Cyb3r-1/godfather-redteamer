"""Algorithmic coverage analysis over observed dimensions.

The property obligations answer "what security tests are owed". This module
answers a different question: "which combinations of principal, tenant,
ownership, method, and encoding have actually been exercised?" It builds a
pairwise (t=2 by default) requirement set from the graph and diffs it against
covered obligations. No hardcoded vulnerability list is involved.
"""

from __future__ import annotations

import itertools
from collections import Counter
from typing import Any

from . import lattice
from ..world import schema


def _identity_values(config: Any) -> list[str]:
    names = [name for name, _ in lattice.identity_items(config)]
    return names or ["anonymous"]


def _tenant_values(config: Any) -> list[str]:
    names = [name for name, _ in lattice.identity_items(config)]
    if not names:
        return ["unknown"]
    return sorted({lattice.identity_meta(config, name)["tenant"] for name in names})


def _content_types(method: str) -> list[str]:
    if method in {"POST", "PUT", "PATCH"}:
        return ["json", "form", "multipart"]
    return ["query", "header"]


def _endpoint_requirements(endpoint: dict[str, Any], config: Any, t: int = 2) -> list[dict[str, Any]]:
    props = endpoint.get("props") or {}
    method = str(props.get("method") or "GET").upper()
    dimensions = {
        "principal": _identity_values(config),
        "tenant": _tenant_values(config),
        "ownership": ["self", "other"],
        "method": [method],
        "content_type": _content_types(method),
    }
    names = list(dimensions)
    requirements = []
    seen = set()
    for combo in itertools.combinations(names, max(1, min(t, len(names)))):
        for values in itertools.product(*(dimensions[name] for name in combo)):
            assignment = dict(zip(combo, values))
            key = str(endpoint["id"]) + "|" + "|".join(f"{k}={v}" for k, v in sorted(assignment.items()))
            if key in seen:
                continue
            seen.add(key)
            requirements.append(
                {
                    "endpoint": endpoint["id"],
                    "method": method,
                    "path": props.get("path") or "/",
                    "host": props.get("host"),
                    "dimensions": assignment,
                    "key": key,
                }
            )
    return requirements


def _matches(obligation: dict[str, Any], requirement: dict[str, Any]) -> bool:
    context = obligation.get("context") or {}
    for key, value in requirement["dimensions"].items():
        if str(context.get(key)) != str(value):
            return False
    return True


def analyze(
    graph: Any,
    config: Any,
    obligations: list[dict[str, Any]],
    t: int = 2,
    max_requirements: int = 5000,
) -> dict[str, Any]:
    endpoints = graph.list_nodes(schema.ENDPOINT, limit=10000) if graph is not None else []
    requirements: list[dict[str, Any]] = []
    for endpoint in endpoints:
        requirements.extend(_endpoint_requirements(endpoint, config, t=t))
        if len(requirements) >= max_requirements:
            requirements = requirements[:max_requirements]
            break

    covered_obligations = [
        item for item in obligations if item.get("status") in {"covered", "na"}
    ]
    gaps = []
    covered_count = 0
    by_dimension: Counter = Counter()
    covered_by_dimension: Counter = Counter()
    for requirement in requirements:
        for key in requirement["dimensions"]:
            by_dimension[key] += 1
        matched = any(_matches(item, requirement) for item in covered_obligations)
        if matched:
            covered_count += 1
            for key in requirement["dimensions"]:
                covered_by_dimension[key] += 1
        else:
            gaps.append(requirement)

    # Surface gaps are set differences, not policy guesses.
    observed_endpoints = {
        edge["src"] for edge in graph.list_edges(edge_type=schema.RETURNS, limit=100000)
    } if graph is not None else set()
    surface_gaps = [
        {
            "endpoint": endpoint["id"],
            "method": (endpoint.get("props") or {}).get("method"),
            "path": (endpoint.get("props") or {}).get("path"),
        }
        for endpoint in endpoints
        if endpoint["id"] not in observed_endpoints
    ]

    return {
        "mode": f"pairwise(t={t})",
        "endpoints": len(endpoints),
        "requirements": len(requirements),
        "covered": covered_count,
        "gaps": len(gaps),
        "coverage_ratio": round(covered_count / len(requirements), 4) if requirements else 0.0,
        "by_dimension": {
            key: {
                "requirements": by_dimension[key],
                "covered": covered_by_dimension[key],
                "ratio": round(covered_by_dimension[key] / by_dimension[key], 4) if by_dimension[key] else 0.0,
            }
            for key in by_dimension
        },
        "gap_items": gaps[:200],
        "surface_gaps": surface_gaps[:200],
    }
