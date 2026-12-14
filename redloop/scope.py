"""Engagement scope: the authorization boundary every target action must pass.

The scope file is the contract. The harness checks it inside the tool layer,
not only in the prompt, so a confused model cannot walk out of bounds.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import shlex
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from .util import iso_ts, read_json, sha256_text

METADATA_HOSTS = {
    "169.254.169.254",
    "fd00:ec2::254",
    "100.100.100.200",
    "192.0.0.192",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

METADATA_NETS = [
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("100.100.100.200/32"),
]


class ScopeError(ValueError):
    pass


class RateLimitError(RuntimeError):
    pass


@dataclass(frozen=True)
class ScopeTarget:
    kind: str  # domain | ip | cidr | url
    value: str
    ports: tuple[int, ...] | None = None
    include_subdomains: bool = False
    url_host: str | None = None
    url_port: int | None = None

    def matches_port(self, port: int | None) -> bool:
        if port is None or not self.ports:
            return True
        return port in self.ports

    def matches_host(self, host: str) -> bool:
        host = normalize_host(host)
        if self.kind == "domain":
            base = normalize_host(self.value)
            return host == base or (self.include_subdomains and host.endswith("." + base))
        if self.kind == "ip":
            return host == normalize_host(self.value)
        if self.kind == "cidr":
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(self.value, strict=False)
            except ValueError:
                return False
        if self.kind == "url":
            return self.url_host is not None and host == self.url_host
        return False

    def describe(self) -> str:
        suffix = f" ports={','.join(map(str, self.ports))}" if self.ports else ""
        return f"{self.kind}:{self.value}{suffix}"


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str
    target: str | None = None
    matched: list[ScopeTarget] = field(default_factory=list)
    resolved_ips: list[str] = field(default_factory=list)
    private: bool = False

    def __bool__(self) -> bool:
        return self.allowed


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host.rstrip(".")


def _url_origin(value: str) -> tuple[str, str, int | None, str]:
    parts = urlsplit(value.strip())
    scheme = parts.scheme.lower()
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return (
        scheme,
        normalize_host(parts.hostname or ""),
        parts.port or default_port,
        parts.path or "/",
    )


def _url_target_covers(pattern: str, url: str) -> bool:
    """Return True when a URL scope target authorizes a request URL.

    A target path is a subtree: `/` covers the whole origin, `/app` covers
    `/app` and `/app/...` but not `/application`. Wildcard patterns keep
    fnmatch semantics.
    """
    pattern = str(pattern or "").strip()
    if not pattern:
        return False
    if any(ch in pattern for ch in "*?["):
        return fnmatch.fnmatch(url, pattern) or fnmatch.fnmatch(
            url.rstrip("/"), pattern.rstrip("/")
        )
    p_scheme, p_host, p_port, p_path = _url_origin(pattern)
    u_scheme, u_host, u_port, u_path = _url_origin(url)
    if (p_scheme, p_host, p_port) != (u_scheme, u_host, u_port):
        return False
    base = p_path.rstrip("/") or "/"
    if base == "/":
        return True
    requested = u_path.rstrip("/") or "/"
    return requested == base or requested.startswith(base + "/")


def is_metadata_host(host: str) -> bool:
    host = normalize_host(host)
    if host in METADATA_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in METADATA_NETS)


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


class RateLimiter:
    """Per-host + global request budget. Thread-safe and deliberately simple."""

    def __init__(self, per_host_rps: float = 2.0, max_requests: int = 0):
        self.per_host_rps = max(0.1, float(per_host_rps or 0.1))
        self.max_requests = int(max_requests or 0)
        self._lock = threading.Lock()
        self._hosts: dict[str, deque[float]] = defaultdict(deque)
        self._total = 0

    def reserve(self, host: str) -> None:
        host = normalize_host(host)
        while True:
            with self._lock:
                if self.max_requests and self._total >= self.max_requests:
                    raise RateLimitError(
                        f"global request budget reached ({self._total}/{self.max_requests})"
                    )
                now = time.monotonic()
                q = self._hosts[host]
                while q and now - q[0] >= 1.0:
                    q.popleft()
                wait = 0.0
                if len(q) >= max(1, int(self.per_host_rps)):
                    wait = max(0.0, 1.0 - (now - q[0]))
                if wait <= 0:
                    q.append(now)
                    self._total += 1
                    return
            time.sleep(min(wait, 2.0))

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_requests": self._total,
                "per_host_rps": self.per_host_rps,
                "max_requests": self.max_requests or None,
            }


class Scope:
    def __init__(self, raw: dict[str, Any], path: str | None = None):
        self.raw = raw
        self.path = path
        self.engagement = str(raw.get("engagement") or "unnamed-engagement")
        self.authorized_by = str(raw.get("authorized_by") or "")
        self.notes = str(raw.get("notes") or "")
        self.allow_private = bool(raw.get("allow_private_networks", False))
        self.allow_metadata = bool(raw.get("allow_metadata_endpoints", False))
        self.allowed_actions = {str(a).lower() for a in raw.get("allowed_actions", ["recon", "http_get", "validate"])}
        self.forbidden_actions = {str(a).lower() for a in raw.get("forbidden_actions", ["dos", "destructive"])}
        rl = raw.get("rate_limit") or {}
        self.per_host_rps = float(rl.get("per_host_rps", 2))
        self.max_requests = int(rl.get("max_requests", 0) or 0)
        self.rate_limiter = RateLimiter(self.per_host_rps, self.max_requests)
        self.expires = self._parse_expiry(raw.get("expires"))
        self.targets = self._parse_targets(raw.get("targets") or [])
        if not self.targets:
            raise ScopeError("scope has no targets")
        self.hash = sha256_text(json.dumps(raw, sort_keys=True, ensure_ascii=False))

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        raw = read_json(path)
        if not isinstance(raw, dict):
            raise ScopeError("scope file must contain a JSON object")
        return cls(raw, str(path))

    @staticmethod
    def _parse_expiry(value: Any) -> datetime | None:
        if not value:
            return None
        text = str(value).replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ScopeError(f"invalid expires value: {value!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _parse_targets(self, items: Iterable[Any]) -> list[ScopeTarget]:
        out: list[ScopeTarget] = []
        for item in items:
            if isinstance(item, str):
                item = {"kind": "domain", "value": item}
            if not isinstance(item, dict):
                raise ScopeError("each target must be an object or a string")
            kind = str(item.get("kind") or "domain").lower()
            value = str(item.get("value") or "").strip()
            if not value:
                raise ScopeError("target value is empty")
            ports_raw = item.get("ports")
            ports = None
            if ports_raw:
                try:
                    ports = tuple(sorted({int(p) for p in ports_raw}))
                except (TypeError, ValueError) as exc:
                    raise ScopeError(f"invalid ports for {value!r}") from exc
            include_subdomains = bool(item.get("include_subdomains", kind == "domain"))
            if kind == "domain":
                value = normalize_host(value)
                if "/" in value or ":" in value:
                    raise ScopeError(f"domain target must not contain a scheme, path, or port: {value!r}")
                out.append(ScopeTarget("domain", value, ports, include_subdomains))
            elif kind == "ip":
                ip = ipaddress.ip_address(value)
                out.append(ScopeTarget("ip", str(ip), ports))
            elif kind == "cidr":
                net = ipaddress.ip_network(value, strict=False)
                out.append(ScopeTarget("cidr", str(net), ports))
            elif kind == "url":
                parts = urlsplit(value)
                if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
                    raise ScopeError(f"URL target must be http(s) with a host: {value!r}")
                port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
                out.append(
                    ScopeTarget(
                        "url",
                        value,
                        ports or (port,),
                        url_host=normalize_host(parts.hostname),
                        url_port=port,
                    )
                )
            else:
                raise ScopeError(f"unknown target kind: {kind!r}")
        return out

    def expired(self, now: datetime | None = None) -> bool:
        if self.expires is None:
            return False
        return (now or datetime.now(timezone.utc)) > self.expires

    def allows_subdomains(self, host: str) -> bool:
        """Return True when some domain target for this host grants subdomains."""
        host = normalize_host(host)
        if not host:
            return False
        return any(
            target.kind == "domain"
            and target.include_subdomains
            and target.matches_host(host)
            for target in self.targets
        )

    def action_allowed(self, action: str) -> bool:
        action = action.lower()
        if action in self.forbidden_actions or "*" in self.forbidden_actions:
            return False
        if "*" in self.allowed_actions:
            return True
        if action in self.allowed_actions:
            return True
        # A broad "exploit" grant also covers writes.
        if action in {"write", "exploit"} and "exploit" in self.allowed_actions:
            return True
        return False

    def check_host(
        self,
        host: str,
        port: int | None = None,
        resolved_ips: Iterable[str] | None = None,
        now: datetime | None = None,
    ) -> ScopeDecision:
        if self.expired(now):
            return ScopeDecision(False, f"scope expired at {iso_ts(self.expires.timestamp())}")
        host = normalize_host(host)
        if not host:
            return ScopeDecision(False, "empty host")
        if is_metadata_host(host) and not self.allow_metadata:
            return ScopeDecision(False, "cloud metadata endpoint is blocked by policy")

        matched = [t for t in self.targets if t.matches_host(host) and t.matches_port(port)]
        if not matched:
            return ScopeDecision(False, f"host {host!r} is not in scope")

        ips = [str(ip) for ip in (resolved_ips or [])]
        for ip in ips:
            if is_metadata_host(ip) and not self.allow_metadata:
                return ScopeDecision(False, "resolved cloud metadata address is blocked by policy", matched=matched)
        private = any(is_private_ip(ip) for ip in ips)
        if private and not self.allow_private:
            explicit = any(t.kind in {"ip", "cidr"} for t in matched)
            if not explicit:
                return (
                    ScopeDecision(
                        False,
                        "host resolves to a private/loopback address; set allow_private_networks",
                        matched=matched,
                        resolved_ips=ips,
                        private=True,
                    )
                )
        target = matched[0].describe()
        return ScopeDecision(True, f"in scope via {target}", target=target, matched=matched, resolved_ips=ips, private=private)

    def check_url(
        self,
        url: str,
        resolved_ips: Iterable[str] | None = None,
        now: datetime | None = None,
    ) -> ScopeDecision:
        try:
            parts = urlsplit(url.strip())
        except ValueError:
            return ScopeDecision(False, "invalid URL")
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            return ScopeDecision(False, f"scheme {scheme!r} is not allowed (http/https only)")
        if not parts.hostname:
            return ScopeDecision(False, "URL has no host")
        host = normalize_host(parts.hostname)
        port = parts.port or (443 if scheme == "https" else 80)
        decision = self.check_host(host, port, resolved_ips=resolved_ips, now=now)
        if not decision.allowed:
            return decision
        # A URL target covers its origin and path subtree: a target with path
        # "/" (or no path) covers every path on that origin, and a target with
        # a deeper path covers that path and anything beneath it. Wildcard
        # patterns retain fnmatch semantics.
        host_grant = any(t.kind in {"domain", "ip", "cidr"} for t in decision.matched)
        if not host_grant:
            normalized = url.strip()
            patterns = [t.value for t in decision.matched if t.kind == "url"]
            if not any(_url_target_covers(p, normalized) for p in patterns):
                return ScopeDecision(
                    False,
                    f"URL path is not covered by a URL target (host {host} is in scope)",
                    matched=decision.matched,
                    resolved_ips=decision.resolved_ips,
                )
        return decision

    def status(self) -> dict[str, Any]:
        return {
            "engagement": self.engagement,
            "authorized_by": self.authorized_by,
            "expires": self.expires.isoformat() if self.expires else None,
            "expired": self.expired(),
            "targets": [t.describe() for t in self.targets],
            "allowed_actions": sorted(self.allowed_actions),
            "forbidden_actions": sorted(self.forbidden_actions),
            "allow_private_networks": self.allow_private,
            "allow_metadata_endpoints": self.allow_metadata,
            "rate_limit": {"per_host_rps": self.per_host_rps, "max_requests": self.max_requests or None},
            "requests": self.rate_limiter.stats(),
            "scope_hash": self.hash,
            "notes": self.notes,
        }

    def summary_lines(self, max_targets: int = 20) -> list[str]:
        lines = [
            f"Engagement: {self.engagement}",
            f"Authorized by: {self.authorized_by or '(not stated)'}",
            f"Expires: {self.expires.isoformat() if self.expires else 'no expiry set'}",
            "Targets:",
        ]
        for t in self.targets[:max_targets]:
            lines.append(f"  - {t.describe()}")
        if len(self.targets) > max_targets:
            lines.append(f"  - ... {len(self.targets) - max_targets} more")
        lines.append(f"Allowed actions: {', '.join(sorted(self.allowed_actions)) or '(none)'}")
        lines.append(
            f"Rate limit: {self.per_host_rps}/s per host, "
            f"{self.max_requests or 'unlimited'} total requests"
        )
        return lines

    def check_target_string(self, value: str) -> ScopeDecision:
        """Accept a URL, host:port, IP, or CIDR string for CLI checks."""
        value = value.strip()
        if value.startswith("http://") or value.startswith("https://"):
            return self.check_url(value)
        if "/" in value and ":" not in value:
            return self.check_host(value)
        if value.count(":") == 1 and not value.startswith("["):
            host, _, port_s = value.partition(":")
            try:
                port = int(port_s)
            except ValueError:
                port = None
            return self.check_host(host, port)
        return self.check_host(value)
