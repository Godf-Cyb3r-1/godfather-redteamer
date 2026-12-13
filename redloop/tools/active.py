"""Active input probes: parameter differentials and mass-assignment checks."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import ToolContext, ToolResult, ToolSpec
from ..util import json_dumps

DEFAULT_PAYLOADS = [
    "redloop-marker-7f3a",
    "'",
    '"',
    "<redloop>",
    "..%2f..%2fredloop",
]

MASS_FIELDS = ["role", "roles", "is_admin", "isAdmin", "tenant_id", "owner_id", "price", "status", "verified"]


def _set_query(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(key, item) for key, item in parse_qsl(parts.query, keep_blank_values=True) if key != name]
    query.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _fetch(ctx: ToolContext, url: str, method: str, body: Any = None) -> tuple[str, dict[str, Any]]:
    result = ctx.registry.execute(
        "http_request",
        {"url": url, "method": method, "body": body, "timeout": 20},
        ctx,
    )
    if result.is_error:
        return result.content, {}
    try:
        data = json.loads(result.content)
        return "", data
    except json.JSONDecodeError:
        return result.content, {}


def build_active_tools() -> list[ToolSpec]:
    def input_probe(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        parameter = str(args.get("parameter") or "").strip()
        if not url or not parameter:
            return ToolResult("url and parameter are required", is_error=True)
        location = str(args.get("location") or "query").lower()
        method = str(args.get("method") or ("GET" if location == "query" else "POST")).upper()
        payloads = [str(item) for item in (args.get("payloads") or DEFAULT_PAYLOADS)][:10]
        results = []
        baseline_url = _set_query(url, parameter, "redloop-baseline") if location == "query" else url
        baseline_body = {parameter: "redloop-baseline"} if location == "body" else None
        error, baseline = _fetch(ctx, baseline_url, method, baseline_body)
        if error:
            return ToolResult(f"baseline failed: {error}", is_error=True)
        base_body = str(baseline.get("body_preview") or "")
        for payload in payloads:
            target_url = _set_query(url, parameter, payload) if location == "query" else url
            body = {parameter: payload} if location == "body" else None
            error, data = _fetch(ctx, target_url, method, body)
            if error:
                results.append({"payload": payload, "error": error[:300]})
                continue
            response_body = str(data.get("body_preview") or "")
            status_changed = data.get("status") != baseline.get("status")
            length_delta = int(data.get("body_bytes") or 0) - int(baseline.get("body_bytes") or 0)
            reflected = payload in response_body
            error_markers = any(
                marker in response_body.lower()
                for marker in ("sql syntax", "syntax error", "stack trace", "exception", "ora-", "postgres", "mysql")
            )
            results.append(
                {
                    "payload": payload,
                    "status": data.get("status"),
                    "status_changed": status_changed,
                    "length_delta": length_delta,
                    "reflected": reflected,
                    "error_markers": error_markers,
                    "evidence_id": data.get("evidence_id"),
                }
            )
        return ToolResult(
            json_dumps(
                {
                    "url": url,
                    "parameter": parameter,
                    "location": location,
                    "method": method,
                    "baseline_status": baseline.get("status"),
                    "results": results,
                    "differential": any(
                        item.get("status_changed") or item.get("reflected") or item.get("error_markers") or abs(item.get("length_delta") or 0) > 50
                        for item in results
                    ),
                }
            )
        )

    def mass_assignment_probe(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        method = str(args.get("method") or "PATCH").upper()
        fields = [str(item) for item in (args.get("fields") or MASS_FIELDS)][:20]
        body = {field: "redloop_probe" for field in fields}
        error, data = _fetch(ctx, url, method, body)
        if error:
            return ToolResult(f"mass-assignment probe failed: {error}", is_error=True)
        response_body = str(data.get("body_preview") or "")
        accepted = [field for field in fields if field.lower() in response_body.lower()]
        return ToolResult(
            json_dumps(
                {
                    "url": url,
                    "method": method,
                    "fields_sent": fields,
                    "status": data.get("status"),
                    "accepted_fields_visible": accepted,
                    "evidence_id": data.get("evidence_id"),
                    "differential": bool(accepted) or data.get("status") in {200, 201, 204},
                }
            )
        )

    return [
        ToolSpec(
            name="input_probe",
            description="Send baseline and marker payloads to one parameter, then report reflection, status, length, and error differentials with evidence.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "parameter": {"type": "string"},
                    "location": {"type": "string", "enum": ["query", "body"]},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH"]},
                    "payloads": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url", "parameter"],
            },
            handler=input_probe,
            action="http",
        ),
        ToolSpec(
            name="mass_assignment_probe",
            description="Send privilege/billing fields to an in-scope write endpoint and report whether the response accepts or exposes them.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "method": {"type": "string", "enum": ["POST", "PUT", "PATCH"]},
                    "fields": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["url"],
            },
            handler=mass_assignment_probe,
            action="http",
        ),
    ]
