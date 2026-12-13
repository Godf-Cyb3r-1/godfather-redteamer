"""Capability contracts: what tool can satisfy which obligation, and why."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..config import Config
from ..coverage import properties
from ..coverage.lattice import identity_meta


@dataclass(frozen=True)
class Capability:
    name: str
    tool: str
    covers: tuple[str, ...]
    cost: float
    risk: float
    why: str


CAPABILITIES: dict[str, Capability] = {
    "auth.compare": Capability(
        "auth.compare", "auth_compare", ("authz.object", "authz.field", "authz.function", "tenant.isolation"), 2.0, 0.1,
        "same endpoint as two identities; diff status, length, and JSON keys",
    ),
    "auth.matrix": Capability(
        "auth.matrix", "auth_matrix", ("authz.object", "authz.field", "authz.function", "tenant.isolation"), 4.0, 0.15,
        "all configured identity pairs on one endpoint; return the authorization matrix",
    ),
    "http.read": Capability(
        "http.read", "http_request", ("data.exposure", "cache.deception"), 1.0, 0.1,
        "read the endpoint with the selected identity and capture the response",
    ),
    "http.method": Capability(
        "http.method", "http_request", ("http.method",), 1.0, 0.1,
        "probe method handling with a HEAD request",
    ),
    "tls.inspect": Capability(
        "tls.inspect", "tls_info", ("transport.tls",), 1.0, 0.0,
        "inspect certificate, issuer, SAN, and negotiated parameters",
    ),
    "dns.enumerate": Capability(
        "dns.enumerate", "subdomain_enum", ("recon.coverage",), 3.0, 0.2,
        "certificate transparency plus bounded DNS wordlist",
    ),
    "surface.probe": Capability(
        "surface.probe", "api_discover", ("recon.coverage",), 2.0, 0.1,
        "probe common API/docs surfaces",
    ),
    "ports.probe": Capability(
        "ports.probe", "port_check", ("recon.coverage",), 2.0, 0.2,
        "bounded TCP connect check",
    ),
    "js.extract": Capability(
        "js.extract", "js_analyze", ("recon.coverage",), 1.0, 0.0,
        "extract routes and parameters from JavaScript",
    ),
    "input.probe": Capability(
        "input.probe", "input_probe", ("input.injection",), 2.0, 0.35,
        "baseline vs marker payloads on one parameter; reflection/status/error differential",
    ),
    "mass.probe": Capability(
        "mass.probe", "mass_assignment_probe", ("input.mass_assignment",), 2.0, 0.4,
        "send privilege/billing fields to a write endpoint and inspect acceptance",
    ),
}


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


def _identity_headers(config: Config, name: str) -> dict[str, str] | None:
    item = (config.identities or {}).get(name)
    if not isinstance(item, dict):
        return None
    headers = item.get("headers") or {}
    if not isinstance(headers, dict):
        return None
    return {str(k): os.path.expandvars(str(v)) for k, v in headers.items()}


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _action(
    capability: Capability,
    args: dict[str, Any],
    obligation: dict[str, Any],
    rationale: str,
) -> PlannedAction:
    url = str(args.get("url") or args.get("base_url") or "")
    host = _host_of(url) or str(args.get("host") or "")
    return PlannedAction(
        capability=capability.name,
        tool=capability.tool,
        args=args,
        obligation_ids=[str(obligation["id"])],
        property=str(obligation.get("property") or ""),
        subject=str(obligation.get("subject") or ""),
        rationale=rationale,
        cost=capability.cost,
        risk=capability.risk,
        host=host,
        metadata={"test_hint": (obligation.get("context") or {}).get("reason", "")},
    )


def build_action(obligation: dict[str, Any], graph: Any, config: Config) -> PlannedAction | None:
    prop = str(obligation.get("property") or "")
    subject = str(obligation.get("subject") or "")
    context = obligation.get("context") or {}
    node = graph.get_node(subject) if graph is not None else None
    props = node.get("props") if node else {}
    props = props or {}

    if prop in {"authz.object", "authz.field", "authz.function", "tenant.isolation"}:
        url = endpoint_url(graph, subject)
        principal = str(context.get("principal") or "")
        peer = str(context.get("peer") or "")
        identities = list((config.identities or {}).keys())
        if not url or not identities:
            return None
        if not principal or principal == "unknown":
            principal = identities[0]
        if not peer or peer == "unknown":
            candidates = [name for name in identities if name != principal]
            if not candidates:
                return None
            peer = candidates[0]
        if principal not in identities or peer not in identities:
            return None
        return _action(
            CAPABILITIES["auth.compare"],
            {"url": url, "identity_a": principal, "identity_b": peer},
            obligation,
            f"compare {principal} vs {peer} on {url}",
        )

    if prop == "data.exposure":
        url = endpoint_url(graph, subject)
        if not url:
            return None
        principal = str(context.get("principal") or "")
        headers = _identity_headers(config, principal) if principal and principal != "unknown" else None
        if principal and principal != "unknown" and headers is None:
            return None
        args = {"url": url, "method": "GET"}
        if headers:
            args["headers"] = headers
        return _action(
            CAPABILITIES["http.read"],
            args,
            obligation,
            f"read {url}" + (f" as {principal}" if principal and principal != "unknown" else ""),
        )

    if prop == "http.method":
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(CAPABILITIES["http.method"], {"url": url, "method": "HEAD"}, obligation, f"HEAD {url}")

    if prop in {"input.injection", "input.mass_assignment"}:
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        if prop == "input.injection":
            parameter = str(context.get("parameter") or "")
            location = str(context.get("location") or "query")
            if not parameter:
                return None
            method = str(props.get("method") or "GET").upper()
            return _action(
                CAPABILITIES["input.probe"],
                {"url": url, "parameter": parameter, "location": location, "method": method if method in {"GET", "POST", "PUT", "PATCH"} else "GET"},
                obligation,
                f"probe {parameter} ({location}) on {url}",
            )
        method = str(props.get("method") or "POST").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            method = "PATCH"
        return _action(
            CAPABILITIES["mass.probe"],
            {"url": url, "method": method},
            obligation,
            f"mass-assignment fields on {method} {url}",
        )

    if prop == "transport.tls":
        host = ""
        if node:
            host = str(props.get("host") or node.get("key") or "")
        port = int(props.get("port") or 443)
        if not host:
            return None
        return _action(CAPABILITIES["tls.inspect"], {"host": host, "port": port}, obligation, f"inspect TLS {host}:{port}")

    if prop == "recon.coverage":
        host = str(props.get("host") or (node.get("key") if node else ""))
        if not host:
            return None
        try:
            is_ip = bool(ipaddress.ip_address(host))
        except ValueError:
            is_ip = False
        if not is_ip:
            return _action(CAPABILITIES["dns.enumerate"], {"domain": host}, obligation, f"enumerate subdomains of {host}")
        ports = []
        if graph is not None and node:
            for edge in graph.list_edges(src=node["id"], edge_type="HAS_SERVICE", limit=50):
                service = graph.get_node(edge["dst"])
                if service:
                    port = (service.get("props") or {}).get("port")
                    if port:
                        ports.append(int(port))
        ports = sorted(set(ports)) or [80, 443]
        return _action(
            CAPABILITIES["ports.probe"],
            {"host": host, "ports": ports},
            obligation,
            f"check known ports on {host}: {ports}",
        )

    return None
