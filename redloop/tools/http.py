"""Scope-enforced HTTP client with automatic evidence capture."""

from __future__ import annotations

import base64
import http.client
import json
import socket
import ssl
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from .base import ToolContext, ToolResult, ToolSpec
from ..evidence import EvidenceStore
from ..redact import redact_body, redact_headers, redact_url
from ..util import json_dumps, truncate

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


def _resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos})


def _decode_body(raw: bytes, content_type: str) -> tuple[str, str]:
    if "text" in content_type or "json" in content_type or "xml" in content_type or "javascript" in content_type:
        return raw.decode("utf-8", "replace"), "utf-8"
    try:
        text = raw.decode("utf-8")
        if all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in text[:2000]):
            return text, "utf-8"
    except Exception:
        pass
    return base64.b64encode(raw).decode("ascii"), "base64"


def _transcript(
    method: str,
    url: str,
    req_headers: dict[str, str],
    req_body: bytes | None,
    status: int,
    resp_headers: list[tuple[str, str]],
    resp_body: str,
) -> str:
    lines = [f"{method} {redact_url(url)} HTTP/1.1"]
    for key, value in redact_headers(req_headers).items():
        lines.append(f"{key}: {value}")
    if req_body:
        body_text = req_body.decode("utf-8", "replace")
        lines.extend(["", redact_body(body_text, req_headers.get("Content-Type", ""))])
    lines.extend(["", f"HTTP/1.1 {status}", "--- response headers ---"])
    for key, value in redact_headers(resp_headers):
        lines.append(f"{key}: {value}")
    lines.extend(["", "--- response body (bounded) ---", resp_body])
    return "\n".join(lines)


def build_http_tool() -> ToolSpec:
    def http_request(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        method = str(args.get("method") or "GET").upper()
        if method not in ALLOWED_METHODS:
            return ToolResult(f"method {method!r} is not allowed", is_error=True)
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)

        headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items()}
        headers = {k: v for k, v in headers.items() if k.lower() != "content-length"}
        body = args.get("body")
        body_format = str(args.get("body_format") or "").lower()
        if body_format == "form" and isinstance(body, dict):
            body_bytes = urlencode({str(k): str(v) for k, v in body.items()}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(body, (dict, list)):
            if "application/x-www-form-urlencoded" in headers.get("Content-Type", "").lower() and isinstance(body, dict):
                body_bytes = urlencode({str(k): str(v) for k, v in body.items()}).encode("utf-8")
            else:
                body_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
        elif body is not None:
            body_bytes = str(body).encode("utf-8")
        else:
            body_bytes = None

        timeout = min(max(float(args.get("timeout") or 20), 1), 120)
        follow = bool(args.get("follow_redirects", False))
        verify_tls = bool(args.get("verify_tls", True))
        max_bytes = min(max(int(args.get("max_bytes") or 1_000_000), 1024), max(ctx.config.max_evidence_bytes, 1_000_000))
        preview_bytes = min(max(int(args.get("preview_bytes") or 40_000), 1024), 8_000_000)
        stealth = getattr(ctx, "stealth", None)
        stealth_enabled = bool(stealth is not None and getattr(stealth, "enabled", False))
        if stealth_enabled:
            headers = stealth.headers(url, headers)
        else:
            headers.setdefault("User-Agent", "redloop/0.1 (authorized-assessment)")
            headers.setdefault("Accept", "*/*")

        if verify_tls:
            ssl_ctx = ssl.create_default_context()
        else:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        client_cert = str(
            args.get("client_cert") or getattr(ctx.config, "client_cert", "") or ""
        ).strip()
        client_key = str(
            args.get("client_key") or getattr(ctx.config, "client_key", "") or ""
        ).strip()
        client_key_password = args.get("client_key_password")
        if client_key_password in (None, ""):
            client_key_password = getattr(ctx.config, "client_key_password", "") or None
        if client_cert:
            cert_path = Path(client_cert).expanduser()
            key_path = Path(client_key).expanduser() if client_key else None
            if not cert_path.is_file():
                return ToolResult(f"client certificate file not found: {cert_path}", is_error=True)
            if key_path is not None and not key_path.is_file():
                return ToolResult(f"client key file not found: {key_path}", is_error=True)
            try:
                ssl_ctx.load_cert_chain(
                    certfile=str(cert_path),
                    keyfile=str(key_path) if key_path else None,
                    password=str(client_key_password) if client_key_password else None,
                )
            except Exception as exc:  # noqa: BLE001 - surface cert errors clearly
                return ToolResult(
                    f"client certificate failed to load: {type(exc).__name__}: {exc}",
                    is_error=True,
                )
        elif client_key:
            return ToolResult("client_key requires client_cert", is_error=True)

        redirects: list[dict[str, Any]] = []
        current_url = url
        current_method = method
        current_body = body_bytes
        started = time.monotonic()

        for hop in range(6):
            parts = urlsplit(current_url)
            if parts.scheme not in {"http", "https"} or not parts.hostname:
                return ToolResult(f"invalid or unsupported URL: {current_url}", is_error=True)
            host = parts.hostname
            port = parts.port or (443 if parts.scheme == "https" else 80)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query

            resolved = _resolve(host, port)
            decision = ctx.scope.check_url(current_url, resolved_ips=resolved)
            if not decision.allowed:
                return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True, meta={"scope_denied": True})

            try:
                ctx.scope.rate_limiter.reserve(host)
            except Exception as exc:
                return ToolResult(f"RATE LIMIT: {exc}", is_error=True)
            if stealth_enabled:
                try:
                    stealth.before_request(host)
                except Exception:  # noqa: BLE001 - pacing must not break the request
                    pass

            request_headers = dict(headers)
            if ctx.cookies is not None:
                cookie = ctx.cookies.header(host)
                if cookie and "Cookie" not in request_headers:
                    request_headers["Cookie"] = cookie
            if current_body is None:
                request_headers.pop("Content-Type", None)
            conn: http.client.HTTPConnection | http.client.HTTPSConnection
            if parts.scheme == "https":
                conn = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=ssl_ctx
                )
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)

            tls_info: dict[str, Any] = {}
            try:
                conn.request(current_method, path, body=current_body, headers=request_headers)
                resp = conn.getresponse()
                raw = resp.read(max_bytes + 1)
                truncated = len(raw) > max_bytes
                raw = raw[:max_bytes]
                resp_headers = resp.getheaders()
                content_type = resp.getheader("Content-Type") or ""
                body_text, encoding = _decode_body(raw, content_type)
                body_preview = truncate(body_text, preview_bytes)
                if truncated:
                    body_preview += f"\n[... response truncated at {max_bytes} bytes ...]"
                body_preview = redact_body(body_preview, content_type)
                status = resp.status
                if ctx.cookies is not None:
                    set_cookies = [value for key_name, value in resp_headers if key_name.lower() == "set-cookie"]
                    if set_cookies:
                        ctx.cookies.update(host, set_cookies)

                if parts.scheme == "https" and getattr(conn, "sock", None):
                    try:
                        cert = conn.sock.getpeercert()  # type: ignore[attr-defined]
                        if isinstance(cert, dict):
                            tls_info = {
                                "subject": cert.get("subject"),
                                "issuer": cert.get("issuer"),
                                "notAfter": cert.get("notAfter"),
                            }
                    except Exception:
                        pass
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                return ToolResult(f"HTTP request failed: {type(exc).__name__}: {exc}", is_error=True)
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

            location = dict((k.lower(), v) for k, v in resp_headers).get("location")
            if follow and status in {301, 302, 303, 307, 308} and location:
                nxt = urljoin(current_url, location)
                redirects.append({"from": redact_url(current_url), "to": redact_url(nxt), "status": status})
                if status == 303:
                    current_method = "GET"
                    current_body = None
                current_url = nxt
                continue

            elapsed = int((time.monotonic() - started) * 1000)
            transcript = _transcript(
                current_method,
                current_url,
                request_headers,
                current_body,
                status,
                resp_headers,
                body_preview,
            )
            evidence = EvidenceStore(
                ctx.engagement_dir,
                redact=ctx.config.redact_evidence,
                max_bytes=ctx.config.max_evidence_bytes,
            ).save(
                "http",
                transcript,
                f"{current_method} {redact_url(current_url)} -> {status}",
                metadata={"status": status, "url": redact_url(current_url), "method": current_method},
            )
            payload = {
                "status": status,
                "url": redact_url(current_url),
                "method": current_method,
                "elapsed_ms": elapsed,
                "content_type": content_type,
                "headers": redact_headers(resp_headers),
                "body_preview": body_preview,
                "body_bytes": len(raw),
                "body_encoding": encoding,
                "truncated": truncated,
                "redirects": redirects,
                "evidence_id": evidence["id"],
                "evidence_sha256": evidence["sha256"],
                "tls": tls_info,
                "client_cert_present": bool(client_cert),
            }
            return ToolResult(json_dumps(payload), meta={"status": status, "evidence_id": evidence["id"]})

        return ToolResult("too many redirects", is_error=True, meta={"redirects": redirects})

    return ToolSpec(
        name="http_request",
        description="Make an HTTP(S) request to an in-scope target. Supports client-certificate/mTLS authentication via config or args, follows redirects only if asked, saves evidence automatically, and captures a redacted transcript.",
        parameters={
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": sorted(ALLOWED_METHODS)},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "body": {},
                "body_format": {"type": "string", "enum": ["json", "form"]},
                "timeout": {"type": "number"},
                "follow_redirects": {"type": "boolean"},
                "verify_tls": {"type": "boolean"},
                "max_bytes": {"type": "integer"},
                "preview_bytes": {"type": "integer"},
                "client_cert": {"type": "string"},
                "client_key": {"type": "string"},
                "client_key_password": {"type": "string"},
            },
            "required": ["url"],
        },
        handler=http_request,
        action="http",
        active=True,
    )
