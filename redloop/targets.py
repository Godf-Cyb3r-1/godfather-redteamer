"""Normalize discovered hostnames and confirm DNS reachability.

Discovery feeds are noisy: CT logs can contain mailbox strings, DNS records can
contain MX targets that are not web hosts, and graphs from earlier runs can
hold both. Every host must be normalized, deduped, scope-checked, and resolved
before it becomes a probe target.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlsplit

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


def is_mailbox(value: str) -> bool:
    return "@" in str(value or "")


def normalize_host(value: Any) -> tuple[str, str]:
    """Return (host, reason_if_rejected)."""
    raw = str(value or "").strip()
    if not raw:
        return "", "empty"
    if raw.startswith(("http://", "https://")):
        try:
            raw = urlsplit(raw).hostname or ""
        except ValueError:
            return "", "invalid URL"
    raw = raw.strip().strip(".,;:\"'()[]<>")
    raw = raw.lower().rstrip(".")
    if raw.startswith("*."):
        raw = raw[2:]
    if not raw:
        return "", "empty"
    if "@" in raw:
        return "", "mailbox"
    if any(ch in raw for ch in " \t\r\n,;<>\"'"):
        return "", "invalid characters"
    try:
        ip = ipaddress.ip_address(raw)
        return str(ip), ""
    except ValueError:
        pass
    if not HOST_RE.fullmatch(raw):
        return "", "not a DNS hostname"
    return raw, ""


def looks_like_mx(host: str) -> bool:
    """Conservative filter for legacy MX-only names already in a graph."""
    host = str(host or "").lower()
    return (
        host.startswith("aspmx.")
        or (host.startswith("alt") and ".aspmx." in host)
        or "smtp-in" in host
    )


def normalize_hosts(
    values: list[Any],
    scope: Any = None,
    mx_only: set[str] | None = None,
    reject_mx_like: bool = False,
) -> dict[str, Any]:
    accepted: list[str] = []
    rejected: list[dict[str, str]] = []
    seen: set[str] = set()
    mx_only = {str(item).lower().rstrip(".") for item in (mx_only or set())}
    for value in values:
        host, reason = normalize_host(value)
        if reason:
            rejected.append({"value": str(value), "reason": reason})
            continue
        if host in mx_only:
            rejected.append({"value": str(value), "reason": "MX-only, not a web host"})
            continue
        if reject_mx_like and looks_like_mx(host):
            rejected.append({"value": str(value), "reason": "MX-like name, not a web host"})
            continue
        if host in seen:
            continue
        if scope is not None:
            decision = scope.check_host(host)
            if not decision.allowed:
                rejected.append({"value": str(value), "reason": f"out of scope: {decision.reason}"})
                continue
        seen.add(host)
        accepted.append(host)
    return {"accepted": accepted, "rejected": rejected}


def resolve_hosts(
    hosts: list[str],
    scope: Any = None,
    max_hosts: int = 300,
    workers: int = 16,
) -> dict[str, Any]:
    resolved: list[dict[str, Any]] = []
    unresolved: list[dict[str, str]] = []
    rejected: list[dict[str, str]] = []
    unique = list(dict.fromkeys(str(host).lower().rstrip(".") for host in hosts))
    selected = unique[: max(1, max_hosts)]
    deferred = unique[max(1, max_hosts):]

    def resolve(host: str) -> dict[str, Any]:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError as exc:
            return {"host": host, "error": type(exc).__name__}
        addresses = sorted({str(info[4][0]) for info in infos})
        private = any(
            ipaddress.ip_address(address).is_private
            for address in addresses
            if _is_ip(address)
        )
        return {"host": host, "addresses": addresses, "private": private}

    with ThreadPoolExecutor(max_workers=min(max(1, workers), max(1, len(selected)))) as pool:
        futures = {pool.submit(resolve, host): host for host in selected}
        for future in as_completed(futures):
            item = future.result()
            if item.get("error"):
                unresolved.append({"host": item["host"], "reason": item["error"]})
                continue
            if scope is not None:
                decision = scope.check_host(item["host"], resolved_ips=item.get("addresses"))
                if not decision.allowed:
                    rejected.append(
                        {"host": item["host"], "reason": f"out of scope after resolution: {decision.reason}"}
                    )
                    continue
            resolved.append(item)
    resolved.sort(key=lambda item: item["host"])
    unresolved.sort(key=lambda item: item["host"])
    rejected.sort(key=lambda item: item["host"])
    return {
        "resolved": resolved,
        "unresolved": unresolved,
        "rejected": rejected,
        "deferred": sorted(deferred),
    }


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
