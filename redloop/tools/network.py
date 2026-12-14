"""Scope-checked DNS, TCP port, and TLS reconnaissance helpers."""

from __future__ import annotations

import json
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..targets import normalize_hosts, resolve_hosts
from ..util import json_dumps


def _parse_ports(value: Any) -> list[int]:
    if value is None:
        return [80, 443]
    if isinstance(value, list):
        ports = [int(p) for p in value]
    else:
        text = str(value).strip()
        if text.startswith("[") and text.endswith("]"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                return _parse_ports(parsed)
        ports = []
        for chunk in text.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "-" in chunk:
                start_s, end_s = chunk.split("-", 1)
                start, end = int(start_s), int(end_s)
                if end < start or end - start > 500:
                    raise ValueError("port range is too large")
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(chunk))
    ports = sorted({p for p in ports if 1 <= p <= 65535})
    if len(ports) > 200:
        raise ValueError("at most 200 ports per call")
    return ports


def build_network_tools() -> list[ToolSpec]:
    def dns_lookup(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        host = str(args.get("host") or "").strip()
        if not host:
            return ToolResult("host is required", is_error=True)
        decision = ctx.scope.check_host(host)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError as exc:
            return ToolResult(f"DNS lookup failed: {exc}", is_error=True)
        addresses = sorted({info[4][0] for info in infos})
        hosts = sorted({info[4][1] if len(info[4]) > 1 else "" for info in infos})
        second = ctx.scope.check_host(host, resolved_ips=addresses)
        if not second.allowed:
            return ToolResult(f"SCOPE DENIED after resolution: {second.reason}", is_error=True)
        return ToolResult(
            json_dumps(
                {
                    "host": host,
                    "addresses": addresses,
                    "canonical_names": sorted({h for h in hosts if h}),
                    "private": second.private,
                    "scope": second.target,
                }
            )
        )

    def port_check(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        host = str(args.get("host") or "").strip()
        if not host:
            return ToolResult("host is required", is_error=True)
        try:
            ports = _parse_ports(args.get("ports"))
        except (ValueError, TypeError) as exc:
            return ToolResult(f"invalid ports: {exc}", is_error=True)
        timeout = min(max(float(args.get("timeout") or 2), 0.2), 10)

        base = ctx.scope.check_host(host)
        if not base.allowed:
            return ToolResult(f"SCOPE DENIED: {base.reason}", is_error=True)
        try:
            resolved_ips = sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
        except OSError:
            resolved_ips = []
        base = ctx.scope.check_host(host, resolved_ips=resolved_ips)
        if not base.allowed:
            return ToolResult(f"SCOPE DENIED: {base.reason}", is_error=True)

        allowed_ports = []
        skipped = []
        for port in ports:
            d = ctx.scope.check_host(host, port=port, resolved_ips=resolved_ips)
            if d.allowed:
                allowed_ports.append(port)
            else:
                skipped.append({"port": port, "reason": d.reason})
        if not allowed_ports:
            return ToolResult(
                json_dumps({"host": host, "skipped": skipped, "results": []}),
                is_error=True,
            )

        def probe(port: int) -> dict[str, Any]:
            started = time.monotonic()
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    state = "open"
            except (ConnectionRefusedError, socket.timeout, OSError):
                state = "closed"
            return {"port": port, "state": state, "elapsed_ms": int((time.monotonic() - started) * 1000)}

        results = []
        with ThreadPoolExecutor(max_workers=min(24, len(allowed_ports))) as pool:
            futures = {pool.submit(probe, p): p for p in allowed_ports}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    results.append({"port": futures[future], "state": "error", "error": str(exc)})
        results.sort(key=lambda r: r["port"])
        return ToolResult(
            json_dumps(
                {
                    "host": host,
                    "results": results,
                    "open": [r["port"] for r in results if r["state"] == "open"],
                    "skipped": skipped,
                }
            )
        )

    def tls_info(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        host = str(args.get("host") or "").strip()
        port = int(args.get("port") or 443)
        if not host:
            return ToolResult("host is required", is_error=True)
        decision = ctx.scope.check_host(host, port=port)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        try:
            resolved_ips = sorted({info[4][0] for info in socket.getaddrinfo(host, port)})
        except OSError:
            resolved_ips = []
        decision = ctx.scope.check_host(host, port=port, resolved_ips=resolved_ips)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        timeout = min(max(float(args.get("timeout") or 5), 1), 20)
        context = ssl.create_default_context()
        if not bool(args.get("verify_tls", True)):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    payload = {
                        "host": host,
                        "port": port,
                        "version": tls.version(),
                        "cipher": tls.cipher()[0] if tls.cipher() else None,
                        "subject": cert.get("subject"),
                        "issuer": cert.get("issuer"),
                        "notBefore": cert.get("notBefore"),
                        "notAfter": cert.get("notAfter"),
                        "serialNumber": cert.get("serialNumber"),
                        "subjectAltName": cert.get("subjectAltName"),
                    }
        except (OSError, ssl.SSLError) as exc:
            return ToolResult(f"TLS probe failed: {type(exc).__name__}: {exc}", is_error=True)
        return ToolResult(json_dumps(payload))

    def host_triage(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        raw = args.get("hosts")
        if isinstance(raw, str):
            values = [part for part in raw.replace(",", " ").split() if part]
        elif isinstance(raw, list):
            values = raw
        else:
            return ToolResult("hosts must be an array or a whitespace/comma string", is_error=True)
        raw_mx = args.get("mx_only") or []
        if isinstance(raw_mx, str):
            raw_mx = raw_mx.replace(",", " ").split()
        mx_only = {
            str(item).strip().lower().rstrip(".")
            for item in raw_mx
            if str(item).strip()
        }
        normalized = normalize_hosts(
            values, ctx.scope, mx_only=mx_only, reject_mx_like=True
        )
        max_hosts = min(max(int(args.get("max_hosts") or 300), 1), 500)
        if bool(args.get("resolve", True)):
            resolved = resolve_hosts(
                normalized["accepted"], ctx.scope, max_hosts=max_hosts
            )
        else:
            resolved = {"resolved": [], "unresolved": [], "rejected": [], "deferred": []}
        if ctx.graph is not None:
            from ..world.projector import GraphProjector

            projector = GraphProjector(ctx.graph, ctx.scope)
            for host in normalized["accepted"][:max_hosts]:
                projector.project_host_hint(host, "host_triage")
        resolved_rows = [item["host"] for item in resolved["resolved"]]
        unresolved_rows = [
            f"{item['host']} ({item['reason']})" for item in resolved["unresolved"]
        ]
        addresses = {
            item["host"]: (item.get("addresses") or [])[:2]
            for item in resolved["resolved"][:20]
        }
        return ToolResult(
            json_dumps(
                {
                    "accepted": normalized["accepted"][:40],
                    "count": len(normalized["accepted"]),
                    "resolved": resolved_rows,
                    "unresolved": unresolved_rows,
                    "addresses": addresses,
                    "deferred": resolved["deferred"],
                    "rejected": normalized["rejected"][:20],
                    "mx_only": sorted(mx_only)[:20],
                    "rejected_after_resolution": resolved["rejected"][:20],
                    "counts": {
                        "resolved": len(resolved_rows),
                        "unresolved": len(unresolved_rows),
                        "deferred": len(resolved["deferred"]),
                        "rejected": len(normalized["rejected"]),
                    },
                }
            )
        )

    return [
        ToolSpec(
            name="host_triage",
            description=(
                "Normalize discovered hostnames, strip mailboxes and MX-only names, dedupe, "
                "scope-check, resolve, and return compact resolved/unresolved/deferred/rejected "
                "lists plus addresses for the first 20 resolved hosts. Nothing in scope is "
                "silently skipped: every host is resolved, unresolved, or deferred."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "hosts": {
                        "oneOf": [
                            {"type": "array", "items": {"type": "string"}},
                            {"type": "string"},
                        ]
                    },
                    "mx_only": {"type": "array", "items": {"type": "string"}},
                    "max_hosts": {"type": "integer"},
                    "resolve": {"type": "boolean"},
                },
                "required": ["hosts"],
            },
            handler=host_triage,
            action="recon",
        ),
        ToolSpec(
            name="dns_lookup",
            description="Resolve an in-scope hostname and show its addresses. Scope is re-checked after resolution.",
            parameters={
                "type": "object",
                "properties": {"host": {"type": "string"}},
                "required": ["host"],
            },
            handler=dns_lookup,
            action="recon",
        ),
        ToolSpec(
            name="port_check",
            description="TCP-connect a bounded set of ports on an in-scope host. Read-only recon; no banners are grabbed.",
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "ports": {},
                    "timeout": {"type": "number"},
                },
                "required": ["host"],
            },
            handler=port_check,
            action="recon",
        ),
        ToolSpec(
            name="tls_info",
            description="Read the TLS certificate and negotiated parameters for an in-scope host:port.",
            parameters={
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "port": {"type": "integer"},
                    "timeout": {"type": "number"},
                    "verify_tls": {"type": "boolean"},
                },
                "required": ["host"],
            },
            handler=tls_info,
            action="recon",
        ),
    ]
