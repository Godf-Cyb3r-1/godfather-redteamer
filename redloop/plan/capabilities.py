"""Capability contracts: what tool can satisfy which obligation, and why."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..config import Config
from ..coverage import properties
from ..coverage.lattice import identity_meta
from ..intake.openapi import STATE_ACTIONS
from ..world import schema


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
    "http.proxy_read": Capability(
        "http.proxy_read", "proxy_control", ("data.exposure", "cache.deception"), 1.0, 0.1,
        "send the read through MITM Studio; capture the flow, response, and evidence",
    ),
    "http.proxy_method": Capability(
        "http.proxy_method", "proxy_control", ("http.method",), 1.0, 0.1,
        "send a HEAD through MITM Studio; capture the flow and method handling",
    ),
    "tls.inspect": Capability(
        "tls.inspect", "tls_info", ("transport.tls",), 1.0, 0.0,
        "inspect certificate, issuer, SAN, and negotiated parameters",
    ),
    "recon.crawl": Capability(
        "recon.crawl", "crawl", ("recon.coverage",), 1.5, 0.1,
        "bounded crawl from the host root to seed endpoints and parameters",
    ),
    "dns.enumerate": Capability(
        "dns.enumerate", "subdomain_enum", ("recon.coverage",), 3.0, 0.2,
        "certificate transparency plus bounded DNS wordlist",
    ),
    "recon.host_triage": Capability(
        "recon.host_triage", "host_triage", ("recon.coverage",), 2.0, 0.1,
        "normalize discovered names, strip mailboxes/MX-only entries, resolve and classify hosts",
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
    "ssti.probe": Capability(
        "ssti.probe", "ssti_probe", ("input.ssti",), 2.0, 0.35,
        "template arithmetic/error polyglot probe on one parameter",
    ),
    "orm.probe": Capability(
        "orm.probe", "orm_probe", ("data.orm_leak",), 2.0, 0.3,
        "candidate ORM field names on one filter/search parameter",
    ),
    "mass.probe": Capability(
        "mass.probe", "mass_assignment_probe", ("input.mass_assignment",), 2.0, 0.4,
        "send privilege/billing fields to a write endpoint and inspect acceptance",
    ),
    "state.probe": Capability(
        "state.probe", "state_probe", ("state.idempotency", "race.condition"), 3.0, 0.45,
        "replay and race a state-changing request; compare outcomes and side effects",
    ),
    "ssrf.probe": Capability(
        "ssrf.probe", "ssrf_probe", ("input.ssrf",), 2.0, 0.45,
        "localhost/metadata/file URL candidates on one parameter",
    ),
    "xxe.probe": Capability(
        "xxe.probe", "xxe_probe", ("input.xxe",), 2.0, 0.4,
        "XML external-entity marker against an in-scope parser",
    ),
    "upload.probe": Capability(
        "upload.probe", "upload_probe", ("upload.insecure",), 2.0, 0.35,
        "benign SVG/HTML marker upload and stored-file inspection",
    ),
    "deser.probe": Capability(
        "deser.probe", "deserialization_probe", ("input.deserialization",), 2.0, 0.45,
        "language-specific serialized markers and parser-error inspection",
    ),
    "id.enumerate": Capability(
        "id.enumerate", "id_enumerate", ("authz.object", "tenant.isolation"), 3.0, 0.35,
        "sweep an object-ID URL template, compare responses, and surface objective hits",
    ),
    "state.transition": Capability(
        "state.transition", "fsm_probe", ("state.transition",), 4.0, 0.55,
        "execute inferred workflow transitions in reverse order and inspect guards",
    ),
    "auth.csrf": Capability(
        "auth.csrf", "csrf_probe", ("auth.csrf",), 2.0, 0.3,
        "compare a state-changing submit with and without the extracted CSRF token",
    ),
    "auth.session": Capability(
        "auth.session", "session_fixation_probe", ("auth.session",), 3.0, 0.5,
        "plant a session cookie, log in, and check whether authentication reuses it",
    ),
    "oauth.redirect": Capability(
        "oauth.redirect", "oauth_redirect_probe", ("oauth.redirect",), 2.0, 0.3,
        "test attacker-controlled redirect_uri variants on an authorize endpoint",
    ),
    "auth.mfa": Capability(
        "auth.mfa", "mfa_probe", ("auth.mfa",), 3.0, 0.5,
        "send empty/placeholder OTP codes and optionally replay a valid code",
    ),
    "auth.sso": Capability(
        "auth.sso", "sso_probe", ("auth.sso",), 3.0, 0.55,
        "read SAML metadata and test unsigned assertion acceptance at the ACS",
    ),
    "transport.http2": Capability(
        "transport.http2", "http2_probe", ("transport.http2",), 1.0, 0.1,
        "check TLS ALPN h2, SETTINGS, and h2c upgrade handling",
    ),
    "recon.sourcemap": Capability(
        "recon.sourcemap", "js_sourcemap", ("recon.sourcemap",), 1.0, 0.0,
        "fetch a JavaScript source map, extract routes/secrets, and save sources",
    ),
    "cloud.bucket": Capability(
        "cloud.bucket", "cloud_bucket_probe", ("cloud.bucket",), 2.0, 0.2,
        "check S3/GCS/Azure endpoints for anonymous bucket listing",
    ),
    "recon.passive_dns": Capability(
        "recon.passive_dns", "passive_dns", ("recon.passive_dns",), 2.0, 0.0,
        "certificate-transparency and DNS-over-HTTPS inventory for a domain",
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


def _mcp_http(config: Config) -> bool:
    """Use MITM Studio as the HTTP primitive when it is configured."""
    return bool((config.mcp_servers or {}).get("mitm-studio"))


def _first_login_identity(config: Config) -> str:
    for name, item in (config.identities or {}).items():
        if isinstance(item, dict) and isinstance(item.get("login"), dict) and item["login"].get("url"):
            return str(name)
    return ""


def _protected_url(graph: Any, host: str, fallback: str) -> str:
    if graph is None:
        return fallback
    for endpoint in graph.list_nodes(schema.ENDPOINT, limit=5000):
        props = endpoint.get("props") or {}
        if str(props.get("host") or "").lower() != host.lower():
            continue
        path = str(props.get("path") or "").lower()
        if any(token in path for token in ("/me", "/account", "/profile", "/dashboard", "/home", "/settings", "/admin", "/billing")):
            url = endpoint_url(graph, endpoint["id"])
            if url:
                return url
    return fallback


def _id_template(url: str) -> str | None:
    parts = urlsplit(url)
    path = parts.path or "/"
    if "{id}" in path:
        return urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))
    match = re.search(r"/\d+(?=/|$)", path)
    if not match:
        return None
    template = path[: match.start()] + "/{id}" + path[match.end():]
    return urlunsplit((parts.scheme, parts.netloc, template, parts.query, parts.fragment))


def _id_window(url: str) -> str:
    match = re.search(r"/(\d+)(?=/|$)", urlsplit(url).path or "")
    if not match:
        return "1-500"
    seed = int(match.group(1))
    start = max(0, seed - 100)
    return f"{start}-{start + 499}"


def _object_from_path(path: str) -> str:
    for segment in reversed(str(path or "").strip("/").split("/")):
        raw = segment
        segment = segment.strip("{}").strip()
        if raw != segment or not segment or segment.isdigit() or segment in {"api", "v1", "v2", "v3", "v4", "rest"}:
            continue
        if segment.lower() in STATE_ACTIONS or segment.lower() in {"id", "uuid", "slug", "key"}:
            continue
        if segment.endswith("s") and len(segment) > 3:
            segment = segment[:-1]
        return segment[:1].upper() + segment[1:]
    return "Object"


def _action(
    capability: Capability,
    args: dict[str, Any],
    obligation: dict[str, Any],
    rationale: str,
) -> PlannedAction:
    payload = args.get("payload") if isinstance(args.get("payload"), dict) else {}
    url = str(args.get("url") or args.get("base_url") or payload.get("url") or "")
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
        if not url:
            return None
        if not identities:
            template = _id_template(url)
            if template and prop in {"authz.object", "tenant.isolation"}:
                return _action(
                    CAPABILITIES["id.enumerate"],
                    {"url": template, "ids": _id_window(url), "max_ids": 500, **({"identity": identities[0]} if identities else {})},
                    obligation,
                    f"enumerate object IDs on {template} (no identities configured)",
                )
            return None
        if not principal or principal == "unknown":
            principal = identities[0]
        if not peer or peer == "unknown":
            candidates = [name for name in identities if name != principal]
            if not candidates:
                template = _id_template(url)
                if template and prop in {"authz.object", "tenant.isolation"}:
                    return _action(
                        CAPABILITIES["id.enumerate"],
                        {"url": template, "ids": _id_window(url), "max_ids": 500, **({"identity": identities[0]} if identities else {})},
                        obligation,
                        f"enumerate object IDs on {template} (only one identity configured)",
                    )
                return None
            peer = candidates[0]
        if principal not in identities or peer not in identities:
            return None
        if len(identities) >= 2:
            return _action(
                CAPABILITIES["auth.compare"],
                {"url": url, "identity_a": principal, "identity_b": peer},
                obligation,
                f"compare {principal} vs {peer} on {url}",
            )
        return None

    if prop == "data.exposure":
        url = endpoint_url(graph, subject)
        if not url:
            return None
        principal = str(context.get("principal") or "")
        headers = _identity_headers(config, principal) if principal and principal != "unknown" else None
        if principal and principal != "unknown" and headers is None:
            return None
        if _mcp_http(config):
            proxy_payload = {"method": "GET", "url": url}
            if headers:
                proxy_payload["headers"] = headers
            return _action(
                CAPABILITIES["http.proxy_read"],
                {"action": "send", "payload": proxy_payload},
                obligation,
                f"read {url} via MITM Studio"
                + (f" as {principal}" if principal and principal != "unknown" else ""),
            )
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
        if _mcp_http(config):
            return _action(
                CAPABILITIES["http.proxy_method"],
                {"action": "send", "payload": {"url": url, "method": "HEAD"}},
                obligation,
                f"HEAD {url} via MITM Studio",
            )
        return _action(CAPABILITIES["http.method"], {"url": url, "method": "HEAD"}, obligation, f"HEAD {url}")

    if prop == "state.transition":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        object_name = str(
            context.get("object")
            or _object_from_path(str(props.get("path") or ""))
        )
        return _action(
            CAPABILITIES["state.transition"],
            {"url": url, "object_name": object_name, "limit": 4},
            obligation,
            f"reverse-order workflow transitions for {object_name}",
        )

    if prop == "auth.csrf":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        method = str(props.get("method") or "POST").upper()
        if method not in {"POST", "PUT", "PATCH"}:
            method = "POST"
        return _action(
            CAPABILITIES["auth.csrf"],
            {"url": url, "page_url": url, "submit_url": url, "method": method, "fields": {}},
            obligation,
            f"CSRF token enforcement on {method} {url}",
        )

    if prop == "auth.session":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        identity = _first_login_identity(config)
        if not url or not identity:
            return None
        check_url = _protected_url(graph, _host_of(url), url)
        return _action(
            CAPABILITIES["auth.session"],
            {"url": url, "identity": identity, "check_url": check_url},
            obligation,
            f"session fixation replay for {identity} at {check_url}",
        )

    if prop == "oauth.redirect":
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(
            CAPABILITIES["oauth.redirect"],
            {"url": url, "authorize_url": url},
            obligation,
            f"redirect_uri validation on {url}",
        )

    if prop == "auth.mfa":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(
            CAPABILITIES["auth.mfa"],
            {"url": url, "code_field": "code"},
            obligation,
            f"placeholder/replayed OTP handling on {url}",
        )

    if prop == "auth.sso":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        if "metadata" in str(props.get("path") or "").lower():
            args = {"url": url, "metadata_url": url}
        else:
            args = {"url": url, "acs_url": url}
        return _action(CAPABILITIES["auth.sso"], args, obligation, f"SAML signature enforcement at {url}")

    if prop == "transport.http2":
        url = endpoint_url(graph, subject)
        host = str(props.get("host") or "")
        port = int(props.get("port") or 443)
        if url:
            return _action(CAPABILITIES["transport.http2"], {"url": url}, obligation, f"HTTP/2 capability on {url}")
        if not host:
            return None
        return _action(
            CAPABILITIES["transport.http2"],
            {"host": host, "port": port},
            obligation,
            f"HTTP/2 capability on {host}:{port}",
        )

    if prop == "recon.sourcemap":
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(CAPABILITIES["recon.sourcemap"], {"url": url}, obligation, f"source map for {url}")

    if prop == "cloud.bucket":
        host = str(props.get("host") or (node.get("key") if node else ""))
        if not host:
            return None
        return _action(
            CAPABILITIES["cloud.bucket"],
            {"bucket": host, "provider": "auto"},
            obligation,
            f"anonymous bucket listing on {host}",
        )

    if prop == "recon.passive_dns":
        host = str(props.get("host") or (node.get("key") if node else ""))
        if not host:
            return None
        return _action(
            CAPABILITIES["recon.passive_dns"],
            {"domain": host, "use_ct": True},
            obligation,
            f"passive DNS and CT inventory for {host}",
        )

    if prop in {"state.idempotency", "race.condition"}:
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        method = str(props.get("method") or "POST").upper()
        if not url or method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return None
        args = {"url": url, "method": method, "body": {}, "replays": 2}
        if prop == "race.condition":
            args["concurrent"] = 2
        return _action(CAPABILITIES["state.probe"], args, obligation, f"{prop} probe on {method} {url}")

    if prop in {"input.ssti", "data.orm_leak"}:
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        parameter = str(context.get("parameter") or "")
        if not url or not parameter:
            return None
        method = str(props.get("method") or "GET").upper()
        cap = "ssti.probe" if prop == "input.ssti" else "orm.probe"
        return _action(
            CAPABILITIES[cap],
            {
                "url": url,
                "parameter": parameter,
                "location": context.get("location") or "query",
                "method": method if method in {"GET", "POST", "PUT", "PATCH"} else "GET",
            },
            obligation,
            f"{prop} probe on {parameter} at {url}",
        )

    if prop == "input.ssrf":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        parameter = str(context.get("parameter") or "")
        if not url or not parameter:
            return None
        method = str(props.get("method") or "GET").upper()
        return _action(
            CAPABILITIES["ssrf.probe"],
            {"url": url, "parameter": parameter, "location": context.get("location") or "query", "method": method if method in {"GET", "POST", "PUT", "PATCH"} else "GET"},
            obligation,
            f"SSRF candidates on {parameter} at {url}",
        )

    if prop == "input.xxe":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(CAPABILITIES["xxe.probe"], {"url": url}, obligation, f"XXE marker on {url}")

    if prop == "upload.insecure":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(CAPABILITIES["upload.probe"], {"url": url}, obligation, f"upload marker on {url}")

    if prop == "input.deserialization":
        if not getattr(config, "redteam", False):
            return None
        url = endpoint_url(graph, subject)
        if not url:
            return None
        return _action(CAPABILITIES["deser.probe"], {"url": url}, obligation, f"serialized markers on {url}")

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
        ports = []
        if graph is not None and node:
            for edge in graph.list_edges(src=node["id"], edge_type="HAS_SERVICE", limit=50):
                service = graph.get_node(edge["dst"])
                if service:
                    port = (service.get("props") or {}).get("port")
                    if port:
                        ports.append(int(port))
        ports = sorted(set(ports)) or [443, 80]
        port = 443 if 443 in ports else ports[0]
        scheme = "https" if port in {443, 8443} else "http"
        host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
        crawl_url = f"{scheme}://{host_part}:{port}/"
        return _action(
            CAPABILITIES["recon.crawl"],
            {"url": crawl_url, "max_pages": 20, "max_depth": 2},
            obligation,
            f"crawl {crawl_url} to seed the surface",
        )

    return None
