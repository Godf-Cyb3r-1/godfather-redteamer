"""Chain engine: compose evidence-backed findings into attack paths."""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any

from ..world import schema

CAPABILITY_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("ato", ("account takeover", "ato", "session hijack")),
    ("rce", ("rce", "command", "deserial", "template", "ssti")),
    ("data", ("pii", "customer data", "billing", "invoice data", "exfil")),
    ("admin", ("admin", "privilege", "role", "impersonat")),
    ("info_leak", ("disclosure", "leak", "debug", "source map", "version", "information")),
    ("object_id", ("idor", "object", "invoice", "uuid", "enumerable", "identifier")),
    ("auth_bypass", ("authorization", "access control", "tenant", "bola", "bopla", "auth bypass")),
    ("ssrf", ("ssrf", "server-side request")),
    ("file_read", ("file read", "lfi", "path traversal", "xxe", "arbitrary file")),
    ("token", ("token", "jwt", "session", "oauth", "reset")),
    ("write", ("write", "upload", "mass assignment", "mutation")),
]

GOALS = {"data", "admin", "ato", "rce"}
EDGES: dict[str, set[str]] = {
    "info_leak": {"object_id", "token", "auth_bypass"},
    "object_id": {"auth_bypass", "data", "write"},
    "auth_bypass": {"data", "admin", "ato"},
    "ssrf": {"token", "file_read", "data"},
    "file_read": {"token", "data"},
    "token": {"ato", "admin", "data"},
    "write": {"admin", "data"},
    "admin": {"data", "ato"},
    "rce": {"data", "admin"},
}
IMPACT = {
    "info_leak": 2,
    "object_id": 4,
    "auth_bypass": 7,
    "ssrf": 7,
    "file_read": 6,
    "token": 7,
    "write": 6,
    "admin": 9,
    "rce": 10,
    "ato": 10,
    "data": 10,
}


@dataclass
class ChainStep:
    capability: str
    finding_id: str
    title: str
    severity: str
    target: str
    confidence: float
    evidence_ids: list[str]


@dataclass
class Chain:
    steps: list[ChainStep]
    score: float
    impact: str
    targets: list[str] = field(default_factory=list)
    rationale: str = ""

    @property
    def capabilities(self) -> list[str]:
        return [step.capability for step in self.steps]


def _capability_for(finding: dict[str, Any]) -> str | None:
    blob = " ".join(
        str(finding.get(key) or "")
        for key in ("title", "description", "impact", "reproduction")
    ).lower()
    for capability, keywords in CAPABILITY_RULES:
        if any(keyword in blob for keyword in keywords):
            return capability
    return None


def _confidence(finding: dict[str, Any]) -> float:
    value = str(finding.get("confidence") or "medium").lower()
    return {"high": 0.95, "medium": 0.7, "low": 0.4}.get(value, 0.5)


def _host_of(target: str) -> str:
    value = str(target or "")
    if "://" in value:
        value = value.split("://", 1)[1]
    return value.split("/", 1)[0].split(":", 1)[0].lower()


def collect_findings(graph: Any) -> list[dict[str, Any]]:
    findings = []
    for node in graph.list_nodes(schema.FINDING, limit=10000):
        props = node.get("props") or {}
        evidence = [
            edge["dst"].split(":", 1)[1]
            for edge in graph.list_edges(src=node["id"], edge_type=schema.SUPPORTED_BY, limit=100)
            if edge["dst"].startswith("evidence:")
        ]
        findings.append(
            {
                "id": node["id"].split(":", 1)[1],
                "title": node.get("key") or "",
                "severity": props.get("severity") or "info",
                "status": props.get("status") or "hypothesis",
                "target": props.get("target") or "",
                "confidence": props.get("confidence") or "low",
                "evidence_ids": evidence,
                "capability": _capability_for({"title": node.get("key"), **props}),
            }
        )
    return findings


def find_chains(graph: Any, limit: int = 10, max_steps: int = 5) -> list[Chain]:
    findings = collect_findings(graph)
    usable = [finding for finding in findings if finding.get("capability") and finding.get("status") in {"confirmed", "reported", "hypothesis"}]
    if len(usable) < 2:
        return []

    by_capability: dict[str, list[dict[str, Any]]] = {}
    for finding in usable:
        by_capability.setdefault(finding["capability"], []).append(finding)

    chains: list[Chain] = []
    for start, start_findings in by_capability.items():
        if start in GOALS:
            continue
        for start_finding in start_findings:
            heap = [(0.0, 0, start, [start_finding])]
            best: dict[str, float] = {}
            while heap:
                cost, depth, capability, path = heapq.heappop(heap)
                if depth >= max_steps:
                    continue
                if capability in GOALS and len(path) >= 2:
                    steps = [
                        ChainStep(
                            capability=item["capability"],
                            finding_id=item["id"],
                            title=item["title"],
                            severity=item["severity"],
                            target=item["target"],
                            confidence=_confidence(item),
                            evidence_ids=item.get("evidence_ids") or [],
                        )
                        for item in path
                    ]
                    confidence = 1.0
                    for step in steps:
                        confidence *= step.confidence
                    impact = max(IMPACT.get(step.capability, 1) for step in steps)
                    targets = sorted({step.target for step in steps if step.target})
                    score = round(impact * confidence + len(steps) * 0.4, 4)
                    chains.append(
                        Chain(
                            steps=steps,
                            score=score,
                            impact=max(GOALS & set(step.capability for step in steps), key=lambda x: IMPACT.get(x, 0), default="data"),
                            targets=targets,
                            rationale=" -> ".join(step.capability for step in steps),
                        )
                    )
                    break
                for next_capability in EDGES.get(capability, set()):
                    candidates = by_capability.get(next_capability) or []
                    if not candidates:
                        continue
                    for next_finding in candidates[:3]:
                        if next_finding["id"] in {item["id"] for item in path}:
                            continue
                        if any(_host_of(item["target"]) and _host_of(next_finding["target"]) and _host_of(item["target"]) != _host_of(next_finding["target"]) for item in path[-1:]):
                            continue
                        edge_cost = 1.0 + (1.0 - _confidence(next_finding))
                        if best.get(next_capability, 999) <= cost + edge_cost:
                            continue
                        best[next_capability] = cost + edge_cost
                        heapq.heappush(heap, (cost + edge_cost, depth + 1, next_capability, path + [next_finding]))
    chains.sort(key=lambda chain: chain.score, reverse=True)
    unique = []
    seen = set()
    for chain in chains:
        key = tuple(step.finding_id for step in chain.steps)
        if key not in seen:
            seen.add(key)
            unique.append(chain)
    return unique[:limit]
