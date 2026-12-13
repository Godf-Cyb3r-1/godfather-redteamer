"""Schema intake tools: OpenAPI, GraphQL introspection, WebSocket handshake."""

from __future__ import annotations

import base64
import json
import socket
import ssl
from typing import Any
from urllib.parse import urlsplit

from .base import ToolContext, ToolResult, ToolSpec
from ..intake.openapi import ingest_graphql, ingest_openapi, load_spec
from ..util import json_dumps


def build_intake_tools() -> list[ToolSpec]:
    def openapi_ingest(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        source = str(args.get("url") or args.get("path") or "").strip()
        if not source:
            return ToolResult("url or path is required", is_error=True)

        def fetch(url: str):
            return ctx.registry.execute("http_request", {"url": url, "method": "GET"}, ctx)

        try:
            spec = load_spec(source, ctx.config.workspace, fetch if source.startswith("http") else None)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return ToolResult(f"failed to load schema: {exc}", is_error=True)
        base_url = str(args.get("base_url") or "")
        if not base_url and source.startswith("http"):
            parts = urlsplit(source)
            base_url = f"{parts.scheme}://{parts.netloc}"
        if ctx.graph is None:
            return ToolResult("graph is not available", is_error=True)
        counts = ingest_openapi(ctx.graph, ctx.scope, spec, base_url)
        if ctx.coverage is not None:
            ctx.coverage.generate_from_graph(ctx.graph, ctx.scope, ctx.config)
        return ToolResult(json_dumps({"source": source, **counts}))

    def graphql_introspect(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        query = (
            "query RedLoopIntrospection { __schema { types { name kind "
            "fields { name args { name } type { name kind ofType { name kind } } } } } }"
        )
        result = ctx.registry.execute(
            "http_request",
            {
                "url": url,
                "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "body": {"query": query},
            },
            ctx,
        )
        if result.is_error:
            return result
        try:
            payload = json.loads(result.content)
            body = json.loads(payload.get("body_preview") or "{}")
        except (json.JSONDecodeError, TypeError) as exc:
            return ToolResult(f"introspection response is not JSON: {exc}", is_error=True)
        if payload.get("status") not in {200} or body.get("errors"):
            return ToolResult(json_dumps({"status": payload.get("status"), "errors": body.get("errors")}), is_error=True)
        if ctx.graph is None:
            return ToolResult("graph is not available", is_error=True)
        counts = ingest_graphql(ctx.graph, ctx.scope, body, url)
        if ctx.coverage is not None:
            ctx.coverage.generate_from_graph(ctx.graph, ctx.scope, ctx.config)
        return ToolResult(json_dumps({"url": url, **counts, "evidence_id": payload.get("evidence_id")}))

    def websocket_probe(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        parts = urlsplit(url)
        if parts.scheme not in {"ws", "wss"} or not parts.hostname:
            return ToolResult("url must be ws:// or wss://", is_error=True)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "wss" else 80)
        decision = ctx.scope.check_host(host, port=port)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        key = base64.b64encode(b"redloop-websocket").decode()
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"User-Agent: redloop/0.9\r\n\r\n"
        ).encode()
        try:
            sock = socket.create_connection((host, port), timeout=10)
            if parts.scheme == "wss":
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=host)
            sock.sendall(request)
            data = sock.recv(8192)
            sock.close()
        except (OSError, ssl.SSLError) as exc:
            return ToolResult(f"WebSocket probe failed: {type(exc).__name__}: {exc}", is_error=True)
        text = data.decode("utf-8", "replace")
        first = text.split("\r\n", 1)[0]
        headers = {}
        for line in text.split("\r\n")[1:]:
            if ":" in line:
                key_name, value = line.split(":", 1)
                headers[key_name.strip().lower()] = value.strip()
        return ToolResult(
            json_dumps(
                {
                    "url": url,
                    "status_line": first,
                    "upgraded": "101" in first,
                    "headers": headers,
                }
            )
        )

    return [
        ToolSpec(
            name="openapi_ingest",
            description="Load an OpenAPI/Swagger JSON spec from an in-scope URL or a local path and ingest endpoints, parameters, object types, and state actions into the graph.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "path": {"type": "string"},
                    "base_url": {"type": "string"},
                },
            },
            handler=openapi_ingest,
            action="recon",
        ),
        ToolSpec(
            name="graphql_introspect",
            description="POST a GraphQL introspection query to an in-scope endpoint and ingest types/fields into the graph.",
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
            handler=graphql_introspect,
            action="recon",
        ),
        ToolSpec(
            name="websocket_probe",
            description="Perform a scope-checked WebSocket handshake and report the upgrade response.",
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
            handler=websocket_probe,
            action="recon",
        ),
    ]
