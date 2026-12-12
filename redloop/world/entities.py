"""Canonical identifiers and URL/parameter normalization."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from . import schema


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


def normalize_path(path: str) -> str:
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return (value or "").strip().lower()


def host_id(host: str) -> str:
    return f"host:{normalize_host(host)}"


def ip_id(ip: str) -> str:
    return f"ip:{normalize_ip(ip)}"


def service_id(host: str, port: int, proto: str = "tcp") -> str:
    return f"service:{normalize_host(host)}:{int(port)}/{proto}"


def endpoint_id(host: str, method: str, path: str) -> str:
    return f"endpoint:{method.upper()}:{normalize_host(host)}:{normalize_path(path)}"


def parameter_id(endpoint: str, location: str, name: str) -> str:
    digest = hashlib.sha256(f"{endpoint}|{location}|{name}".encode()).hexdigest()[:12]
    return f"parameter:{digest}"


def certificate_id(cert: dict[str, Any]) -> str:
    material = "|".join(
        str(cert.get(key) or "")
        for key in ("serialNumber", "subject", "issuer", "notAfter", "subjectAltName")
    )
    return "cert:" + hashlib.sha256(material.encode()).hexdigest()[:16]


def evidence_id(value: str) -> str:
    return f"evidence:{value}"


def finding_id(value: str) -> str:
    return f"finding:{value}"


def observation_id(value: str) -> str:
    return f"observation:{value}"


def engagement_id(scope_hash: str) -> str:
    return f"engagement:{scope_hash[:16]}"


def scope_target_id(kind: str, value: str) -> str:
    return f"scope:{kind}:{value}"


def session_id(value: str) -> str:
    return f"session:{value}"


def url_parts(url: str) -> tuple[str, int, str, str]:
    parts = urlsplit(url)
    host = normalize_host(parts.hostname or "")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    path = normalize_path(parts.path or "/")
    return host, port, path, parts.query


def extract_parameters(url: str, body: Any = None) -> list[tuple[str, str]]:
    """Return (location, name) pairs for query and JSON body keys."""
    found: list[tuple[str, str]] = []
    _, _, _, query = url_parts(url)
    for key, _ in parse_qsl(query, keep_blank_values=True):
        if key and ("query", key) not in found:
            found.append(("query", key))
    if isinstance(body, dict):
        for key in body:
            if key and ("body", str(key)) not in found:
                found.append(("body", str(key)))
    elif isinstance(body, str):
        stripped = body.lstrip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    for key in parsed:
                        if key and ("body", str(key)) not in found:
                            found.append(("body", str(key)))
            except json.JSONDecodeError:
                pass
    return found


def target_kind(value: str) -> tuple[str, str]:
    """Best-effort classification of a finding target string."""
    value = (value or "").strip()
    if value.startswith(("http://", "https://")):
        return "url", value
    if "/" in value and ":" not in value:
        try:
            ipaddress.ip_network(value, strict=False)
            return "cidr", value
        except ValueError:
            return "host", value
    try:
        ipaddress.ip_address(value)
        return "ip", value
    except ValueError:
        return "host", value
