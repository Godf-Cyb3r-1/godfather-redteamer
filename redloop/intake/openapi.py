"""OpenAPI and GraphQL schema intake into the world graph."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from ..scope import Scope
from ..world import schema
from ..world.entities import normalize_host
from ..world.graph import GraphStore
from ..world.projector import GraphProjector

STATE_ACTIONS = {
    "create", "invite", "accept", "approve", "reject", "submit", "cancel",
    "transfer", "delete", "restore", "verify", "reset", "upgrade", "downgrade",
    "activate", "deactivate", "pay", "refund", "redeem", "claim", "confirm",
    "complete", "start", "stop", "suspend", "resume", "link", "unlink",
}


def _object_name(path: str) -> str | None:
    for segment in reversed(path.strip("/").split("/")):
        raw = segment
        segment = segment.strip("{}")
        if raw != segment or not segment or segment in {"api", "v1", "v2", "v3", "v4"}:
            continue
        if segment.isdigit() or segment.lower() in STATE_ACTIONS or segment.lower() in {"id", "uuid", "slug", "key"}:
            continue
        if segment.endswith("s") and len(segment) > 3:
            segment = segment[:-1]
        return segment[:1].upper() + segment[1:]
    return None


def _state_action(path: str, operation_id: str = "") -> str | None:
    path_text = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(path))
    path_matches = [token for token in re.split(r"[/_\-\s]", path_text.lower()) if token in STATE_ACTIONS]
    if path_matches:
        return path_matches[-1]
    op_text = re.sub(r"([a-z])([A-Z])", r"\1 \2", str(operation_id))
    op_matches = [token for token in re.split(r"[/_\-\s]", op_text.lower()) if token in STATE_ACTIONS]
    return op_matches[-1] if op_matches else None


def _parameters(operation: dict[str, Any], path_item: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for param in list(path_item.get("parameters") or []) + list(operation.get("parameters") or []):
        name = str(param.get("name") or "")
        location = str(param.get("in") or "")
        if name and location in {"query", "header", "path"} and location != "header":
            out.append((location, name))
    body = operation.get("requestBody") or {}
    for media_type, content in (body.get("content") or {}).items():
        if "json" not in str(media_type):
            continue
        schema_obj = content.get("schema") or {}
        for name in (schema_obj.get("properties") or {}):
            out.append(("body", str(name)))
    return out


def parse_openapi(spec: dict[str, Any], base_url: str = "") -> list[dict[str, Any]]:
    servers = spec.get("servers") or []
    base = base_url or (servers[0].get("url") if servers else "")
    base = str(base or "").rstrip("/")
    endpoints = []
    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            if not isinstance(operation, dict):
                continue
            concrete = re.sub(r"\{[^}]+\}", "1", str(path))
            url = base + "/" + concrete.lstrip("/") if base else concrete
            params = _parameters(operation, path_item)
            operation_id = str(operation.get("operationId") or "")
            endpoints.append(
                {
                    "url": url,
                    "method": method.upper(),
                    "path": str(path),
                    "parameters": params,
                    "object": _object_name(str(path)),
                    "action": _state_action(str(path), operation_id),
                    "operation_id": operation_id,
                }
            )
    return endpoints


def ingest_openapi(
    graph: GraphStore,
    scope: Scope | None,
    spec: dict[str, Any],
    base_url: str = "",
) -> dict[str, Any]:
    projector = GraphProjector(graph, scope)
    endpoints = parse_openapi(spec, base_url)
    counts = {"endpoints": 0, "parameters": 0, "objects": 0, "states": 0}
    for item in endpoints:
        if scope is not None and not scope.check_url(item["url"]).allowed:
            continue
        endpoint = projector.project_api_endpoint(item["url"], item["method"], item["parameters"], "openapi")
        if not endpoint:
            continue
        counts["endpoints"] += 1
        counts["parameters"] += len(item["parameters"])
        if item["object"]:
            node = f"object:{item['object'].lower()}"
            graph.upsert_node(node, schema.OBJECT_TYPE, item["object"], props={"source": "openapi"})
            graph.upsert_edge(endpoint, node, schema.RETURNS_TYPE)
            graph.upsert_edge(endpoint, node, schema.ACCEPTS)
            counts["objects"] += 1
        if item["action"]:
            state = f"state:{item['action']}"
            graph.upsert_node(state, schema.STATE, item["action"], props={"source": "openapi"})
            graph.upsert_edge(endpoint, state, schema.TRANSITIONS_TO)
            counts["states"] += 1
    counts["parsed"] = len(endpoints)
    return counts


def ingest_graphql(
    graph: GraphStore,
    scope: Scope | None,
    schema_data: dict[str, Any],
    endpoint_url: str,
) -> dict[str, Any]:
    projector = GraphProjector(graph, scope)
    endpoint = projector.project_endpoint_hint(endpoint_url, "POST", "graphql")
    schema_types = (schema_data.get("data") or schema_data).get("__schema", {}).get("types", [])
    projector.graph.upsert_node(
        f"graphql:{normalize_host(endpoint_url)}",
        schema.OBJECT_TYPE,
        "GraphQLSchema",
        props={"source": "introspection", "url": endpoint_url},
    )
    counts = {"types": 0, "fields": 0}
    for type_obj in schema_types:
        name = str(type_obj.get("name") or "")
        if not name or name.startswith("__"):
            continue
        type_node = f"type:{name.lower()}"
        projector.graph.upsert_node(type_node, schema.OBJECT_TYPE, name, props={"kind": type_obj.get("kind"), "source": "graphql"})
        counts["types"] += 1
        for field in type_obj.get("fields") or []:
            field_name = str(field.get("name") or "")
            if not field_name:
                continue
            field_node = f"field:{name.lower()}.{field_name.lower()}"
            projector.graph.upsert_node(
                field_node,
                schema.PARAMETER,
                field_name,
                props={"location": "field", "type": name, "source": "graphql"},
            )
            projector.graph.upsert_edge(type_node, field_node, schema.HAS_FIELD)
            counts["fields"] += 1
        # A field returning another object is a graph edge.
        for field in type_obj.get("fields") or []:
            field_type = ((field.get("type") or {}).get("name") or "").lower()
            if field_type:
                projector.graph.upsert_edge(type_node, f"type:{field_type}", schema.RETURNS_TYPE, props={"field": field.get("name")})
    return counts


def load_spec(path_or_url: str, workspace: str | Path, http_fetch: Any = None) -> dict[str, Any]:
    value = str(path_or_url)
    if value.startswith(("http://", "https://")):
        if http_fetch is None:
            raise ValueError("URL schema requires an HTTP fetcher")
        result = http_fetch(value)
        if result.is_error:
            raise ValueError(result.content)
        try:
            data = json.loads(result.content)
            body = (data.get("body_preview") or "") if isinstance(data, dict) else ""
            return json.loads(body) if body else data
        except json.JSONDecodeError as exc:
            raise ValueError(f"schema response is not JSON: {exc}")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = Path(workspace) / path
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore

            return yaml.safe_load(text)
        except ImportError as exc:
            raise ValueError("PyYAML is not installed; use JSON or install pyyaml") from exc
    return json.loads(text)
