"""Coverage feedback for LLM-driven tool calls.

The planner records coverage when it executes a batch. When the model chooses a
tool directly, the same evidence should still close or advance the frontier.
This module maps tool results to obligation properties and matching endpoints.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

TOOL_PROPERTIES: dict[str, set[str]] = {
    "id_enumerate": {"authz.object", "tenant.isolation"},
    "auth_compare": {"authz.object", "authz.field", "authz.function", "tenant.isolation"},
    "auth_matrix": {"authz.object", "authz.field", "authz.function", "tenant.isolation"},
    "input_probe": {"input.injection"},
    "ssti_probe": {"input.ssti"},
    "orm_probe": {"data.orm_leak"},
    "mass_assignment_probe": {"input.mass_assignment"},
    "state_probe": {"state.idempotency", "race.condition"},
    "ssrf_probe": {"input.ssrf"},
    "xxe_probe": {"input.xxe"},
    "upload_probe": {"upload.insecure"},
    "deserialization_probe": {"input.deserialization"},
    "http_request": {"data.exposure", "http.method", "cache.deception"},
    "proxy_control": {"data.exposure", "http.method", "cache.deception"},
    "tls_info": {"transport.tls"},
    "http2_probe": {"transport.http2"},
    "passive_dns": {"recon.passive_dns"},
    "crawl": {"recon.coverage"},
    "host_triage": {"recon.coverage"},
    "js_analyze": {"recon.coverage"},
    "api_discover": {"recon.coverage"},
}

HOST_ONLY = {"recon.coverage", "recon.passive_dns", "transport.tls", "transport.http2"}


def _payload(result: Any) -> dict[str, Any]:
    try:
        value = json.loads(result.content)
        return value if isinstance(value, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _path_matches(template: str, path: str) -> bool:
    if template == path:
        return True
    pattern = re.escape(template).replace(re.escape("{id}"), r"\d+")
    return bool(re.fullmatch(pattern, path))


def _property_status(tool: str, prop: str, payload: dict[str, Any]) -> str:
    """Per-property status: a 404 closes an endpoint, not a data-exposure test."""
    if tool in {"http_request", "proxy_control"}:
        code = payload.get("status")
        if isinstance(code, int):
            if code >= 500:
                return "inconclusive"
            if prop == "http.method":
                if code in {200, 204, 301, 302, 303, 307, 308, 400, 401, 403, 405}:
                    return "covered"
                if code == 404:
                    return "na"
            if prop in {"data.exposure", "cache.deception"}:
                if 200 <= code < 400:
                    return "covered"
                if code in {401, 403}:
                    return "inconclusive"
                return "na"
    return _status(tool, payload)


def _status(tool: str, payload: dict[str, Any]) -> str:
    if tool in {"id_enumerate", "auth_compare", "auth_matrix"}:
        suspicious = (
            payload.get("differential")
            or payload.get("hits")
            or payload.get("diff_count")
            or payload.get("status_diff")
            or payload.get("length_delta")
            or payload.get("keys_only_a")
            or payload.get("keys_only_b")
        )
        return "inconclusive" if suspicious else "covered"
    if tool in {"input_probe", "mass_assignment_probe", "state_probe", "ssrf_probe", "xxe_probe", "upload_probe", "deserialization_probe", "ssti_probe", "orm_probe"}:
        return "inconclusive" if payload.get("differential") else "covered"
    if tool in {"http_request", "proxy_control"}:
        status = payload.get("status")
        if isinstance(status, int) and status >= 500:
            return "inconclusive"
    return "covered"


def record_tool_result(
    coverage: Any,
    graph: Any,
    tool: str,
    args: dict[str, Any],
    result: Any,
) -> None:
    """Advance matching obligations from a model-chosen tool result."""
    if coverage is None or getattr(result, "is_error", False):
        return
    properties = TOOL_PROPERTIES.get(tool)
    url = str(args.get("url") or "")
    if not url:
        payload_args = args.get("payload")
        if isinstance(payload_args, dict):
            url = str(payload_args.get("url") or "")
    if not properties or not url:
        return
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    if not host:
        return
    payload = _payload(result)
    evidence_id = payload.get("evidence_id") or getattr(result, "evidence_id", None)
    for obligation in coverage.list(limit=10000):
        prop = str(obligation.get("property") or "")
        if prop not in properties or obligation.get("status") not in {"open", "inconclusive"}:
            continue
        context = obligation.get("context") or {}
        if str(context.get("host") or "").lower() != host:
            continue
        context_path = str(context.get("path") or "/")
        if prop not in HOST_ONLY and not _path_matches(path, context_path):
            continue
        obligation_status = _property_status(tool, prop, payload)
        coverage.update(
            str(obligation["id"]),
            status=obligation_status,
            evidence=[str(evidence_id)] if evidence_id else None,
            note=f"llm action: {tool} -> {obligation_status}",
        )
