"""Project tool results and session events into the world graph."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

from . import entities, schema
from .graph import GraphStore

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
HREF_RE = re.compile(r'(?:href|src)=["\']([^"\']+)["\']', re.I)


def _json(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        parsed = json.loads(str(value))
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


class GraphProjector:
    def __init__(self, graph: GraphStore, scope: Any = None):
        self.graph = graph
        self.scope = scope

    @staticmethod
    def _prov(seq: Any) -> list[str]:
        return [f"event:{seq}"] if seq is not None else []

    def project_scope(self, session: Any) -> None:
        if self.scope is None:
            return
        prov = self._prov("scope")
        engagement = entities.engagement_id(self.scope.hash)
        self.graph.upsert_node(
            engagement,
            schema.ENGAGEMENT,
            self.scope.engagement,
            props={
                "authorized_by": self.scope.authorized_by,
                "expires": self.scope.expires.isoformat() if self.scope.expires else None,
                "scope_hash": self.scope.hash,
            },
            provenance=prov,
        )
        for target in self.scope.targets:
            target_node = entities.scope_target_id(target.kind, target.value)
            self.graph.upsert_node(
                target_node,
                schema.SCOPE_TARGET,
                target.value,
                props={
                    "kind": target.kind,
                    "ports": list(target.ports) if target.ports else None,
                    "include_subdomains": target.include_subdomains,
                },
                provenance=prov,
            )
            self.graph.upsert_edge(engagement, target_node, schema.COVERS, provenance=prov)
        if session is not None:
            sess = entities.session_id(session.id)
            self.graph.upsert_node(
                sess,
                schema.SESSION,
                session.id,
                props={"role": session.meta.get("role"), "parent": session.meta.get("parent")},
                provenance=prov,
            )
            self.graph.upsert_edge(engagement, sess, schema.HAS_SESSION, provenance=prov)

    def project_endpoint_hint(self, url: str, method: str = "GET", source: str = "js") -> None:
        self._endpoint(url, method, {}, self._prov(source))

    def project_api_endpoint(
        self,
        url: str,
        method: str,
        parameters: list[tuple[str, str]],
        source: str = "openapi",
    ) -> str | None:
        body = {name: "" for location, name in parameters if location == "body"}
        _, _, endpoint = self._endpoint(url, method, {"body": body}, self._prov(source))
        if not endpoint:
            return None
        for location, name in parameters:
            if location == "query":
                param = entities.parameter_id(endpoint, location, name)
                self.graph.upsert_node(
                    param,
                    schema.PARAMETER,
                    name,
                    props={"location": location, "name": name, "endpoint": endpoint},
                    provenance=self._prov(source),
                )
                self.graph.upsert_edge(endpoint, param, schema.HAS_PARAMETER, provenance=self._prov(source))
        return endpoint

    def project_host_hint(self, host: str, source: str = "recon") -> None:
        self._host(host, self._prov(source), props={"source": source})

    def project_tool(
        self,
        session: Any,
        name: str,
        args: dict[str, Any],
        content: Any,
        meta: dict[str, Any] | None = None,
        seq: Any = None,
        ref: str | None = None,
    ) -> None:
        data = _json(content)
        prov = self._prov(seq)
        sess = entities.session_id(session.id) if session is not None else None
        if name == "http_request":
            self._http(sess, args, data, prov, ref or seq)
        elif name == "proxy_control":
            action = str(args.get("action") or "").lower()
            inner = args.get("payload") if isinstance(args.get("payload"), dict) else {}
            if action in {"send", "replay", "replay_flow"} and data.get("status") is not None:
                self._http(sess, inner, data, prov, ref or seq)
            else:
                self._mcp(
                    sess,
                    {"server": "mitm-studio", "tool": "mitm_studio", "action": action},
                    content,
                    prov,
                    ref or seq,
                )
        elif name in {"browser_open", "browser_action"}:
            payload = args.get("arguments") if isinstance(args.get("arguments"), dict) else {}
            url = str(args.get("url") or payload.get("url") or "")
            self._browser(sess, url, content, prov, ref or seq)
        elif name == "dns_lookup":
            self._dns(data, prov)
        elif name == "port_check":
            self._ports(data, prov)
        elif name == "tls_info":
            self._tls(data, prov)
        elif name in {"capture_evidence", "read_evidence"}:
            self._evidence(data, prov)
        elif name in {"record_finding", "update_finding"}:
            self._finding(sess, data, prov)
        elif name == "spawn_subagent":
            self._subagent(sess, data, prov)
        elif name == "mcp_call":
            self._mcp(sess, args, content, prov, ref or seq)

    def project_session_events(self, session: Any) -> None:
        """Replay one session's log into the graph (used by `graph rebuild`)."""
        self.project_scope(session)
        calls: dict[str, dict[str, Any]] = {}
        for event in session.events():
            etype = event.get("type")
            data = event.get("data") or {}
            if etype == "tool/call":
                calls[str(data.get("call_id"))] = data
            elif etype == "tool/result":
                call = calls.get(str(data.get("call_id"))) or {}
                self.project_tool(
                    session,
                    str(data.get("name") or call.get("name") or ""),
                    call.get("arguments") or {},
                    data.get("content") or "",
                    data.get("meta") or {},
                    seq=event.get("seq"),
                    ref=str(data.get("call_id") or event.get("seq")),
                )

    # ---------------------------------------------------------------- helpers

    def _host(self, host: str, prov: list[str], props: dict[str, Any] | None = None) -> str:
        node = entities.host_id(host)
        self.graph.upsert_node(node, schema.HOST, entities.normalize_host(host), props=props or {}, provenance=prov)
        return node

    def _ip(self, ip: str, prov: list[str]) -> str:
        node = entities.ip_id(ip)
        self.graph.upsert_node(node, schema.IP, entities.normalize_ip(ip), provenance=prov)
        return node

    def _service(self, host: str, port: int, prov: list[str]) -> str:
        node = entities.service_id(host, port)
        self.graph.upsert_node(
            node,
            schema.SERVICE,
            f"{entities.normalize_host(host)}:{port}/tcp",
            props={"host": entities.normalize_host(host), "port": int(port), "proto": "tcp"},
            provenance=prov,
        )
        self.graph.upsert_edge(self._host(host, prov), node, schema.HAS_SERVICE, provenance=prov)
        return node

    def _endpoint(
        self,
        url: str,
        method: str,
        args: dict[str, Any],
        prov: list[str],
    ) -> tuple[str | None, str | None, str | None]:
        host, port, path, _ = entities.url_parts(url)
        if not host:
            return None, None, None
        host_node = self._host(host, prov)
        service_node = self._service(host, port, prov)
        endpoint = entities.endpoint_id(host, method, path)
        self.graph.upsert_node(
            endpoint,
            schema.ENDPOINT,
            f"{method.upper()} {path}",
            props={
                "host": host,
                "port": port,
                "method": method.upper(),
                "path": path,
                "url": url,
            },
            provenance=prov,
        )
        self.graph.upsert_edge(service_node, endpoint, schema.HAS_ENDPOINT, provenance=prov)
        for location, name in entities.extract_parameters(url, args.get("body")):
            param = entities.parameter_id(endpoint, location, name)
            self.graph.upsert_node(
                param,
                schema.PARAMETER,
                name,
                props={"location": location, "name": name, "endpoint": endpoint},
                provenance=prov,
            )
            self.graph.upsert_edge(endpoint, param, schema.HAS_PARAMETER, provenance=prov)
        return host_node, service_node, endpoint

    def _evidence(self, data: dict[str, Any], prov: list[str]) -> str | None:
        ev_id = data.get("id")
        if not ev_id:
            return None
        node = entities.evidence_id(str(ev_id))
        self.graph.upsert_node(
            node,
            schema.EVIDENCE,
            str(ev_id),
            props={
                "label": data.get("label"),
                "sha256": data.get("sha256"),
                "kind": data.get("kind"),
                "redacted": data.get("redacted"),
            },
            provenance=prov,
        )
        return node

    def _target_node(self, target: str, prov: list[str]) -> str:
        kind, value = entities.target_kind(target)
        if kind == "url":
            _, _, endpoint = self._endpoint(value, "GET", {}, prov)
            if endpoint:
                return endpoint
        if kind == "ip":
            return self._ip(value, prov)
        if kind in {"host", "cidr"}:
            return self._host(value, prov)
        node = "asset:" + hashlib.sha256(target.encode()).hexdigest()[:12]
        self.graph.upsert_node(node, schema.ASSET, target, provenance=prov)
        return node

    # ---------------------------------------------------------------- tools

    def _http(self, sess: str | None, args: dict[str, Any], data: dict[str, Any], prov: list[str], ref: Any) -> None:
        url = str(data.get("url") or args.get("url") or "")
        method = str(data.get("method") or args.get("method") or "GET")
        host_node, service_node, endpoint = self._endpoint(url, method, args, prov)
        if not endpoint:
            return
        obs = entities.observation_id(f"http:{ref}")
        self.graph.upsert_node(
            obs,
            schema.OBSERVATION,
            f"{method.upper()} {url} -> {data.get('status')}",
            props={
                "kind": "http",
                "status": data.get("status"),
                "content_type": data.get("content_type"),
                "body_bytes": data.get("body_bytes"),
                "elapsed_ms": data.get("elapsed_ms"),
                "url": url,
                "method": method.upper(),
                "evidence_id": data.get("evidence_id"),
                "redirects": data.get("redirects") or [],
            },
            provenance=prov,
        )
        self.graph.upsert_edge(endpoint, obs, schema.RETURNS, provenance=prov)
        if sess:
            self.graph.upsert_edge(sess, obs, schema.PRODUCED, provenance=prov)
        if data.get("evidence_id"):
            ev = self._evidence({"id": data["evidence_id"], "kind": "http"}, prov)
            if ev:
                self.graph.upsert_edge(obs, ev, schema.SUPPORTED_BY, provenance=prov)
        for link in self._extract_links(str(data.get("body_preview") or ""), url):
            lhost, _, _, _ = entities.url_parts(link)
            if not lhost:
                continue
            if self.scope is not None and not self.scope.check_url(link).allowed:
                continue
            lnode = self._host(lhost, prov)
            self.graph.upsert_edge(endpoint, lnode, schema.REFERENCES, props={"url": link}, provenance=prov)
        self._roles(endpoint, str(data.get("body_preview") or ""), prov)

    def _browser(
        self,
        sess: str | None,
        url: str,
        content: Any,
        prov: list[str],
        ref: Any,
    ) -> None:
        if not url:
            return
        _, _, endpoint = self._endpoint(url, "GET", {}, prov)
        if not endpoint:
            return
        obs = entities.observation_id(f"browser:{ref}")
        self.graph.upsert_node(
            obs,
            schema.OBSERVATION,
            f"BROWSER {url}",
            props={"kind": "browser", "url": url, "content_preview": str(content)[:1000]},
            provenance=prov,
        )
        self.graph.upsert_edge(endpoint, obs, schema.RETURNS, provenance=prov)
        if sess:
            self.graph.upsert_edge(sess, obs, schema.PRODUCED, provenance=prov)

    def _roles(self, endpoint: str, text: str, prov: list[str]) -> None:
        try:
            parsed = json.loads(text)
        except (json.JSONDecodeError, TypeError):
            return
        values: set[str] = set()

        def walk(value: Any, depth: int = 0) -> None:
            if depth > 8 or len(values) >= 20:
                return
            if isinstance(value, dict):
                for key, item in value.items():
                    if str(key).lower() in {"role", "roles", "permissions", "scopes"}:
                        if isinstance(item, str):
                            values.add(item[:64])
                        elif isinstance(item, list):
                            values.update(str(entry)[:64] for entry in item if isinstance(entry, (str, int)))
                    walk(item, depth + 1)
            elif isinstance(value, list):
                for item in value[:20]:
                    walk(item, depth + 1)

        walk(parsed)
        for value in sorted(values):
            role_node = f"role:{value.lower()}"
            self.graph.upsert_node(role_node, schema.ROLE, value, props={"source": "response"}, provenance=prov)
            self.graph.upsert_edge(endpoint, role_node, schema.REVEALS, provenance=prov)

    def _extract_links(self, text: str, base_url: str) -> list[str]:
        if not text:
            return []
        found = set(URL_RE.findall(text))
        for value in HREF_RE.findall(text):
            if value.startswith("//"):
                found.add("https:" + value)
            elif value.startswith("/"):
                parts = urlsplit(base_url)
                found.add(f"{parts.scheme}://{parts.netloc}{value}")
            elif value.startswith("http"):
                found.add(value)
        return sorted(found)[:25]

    def _dns(self, data: dict[str, Any], prov: list[str]) -> None:
        host = str(data.get("host") or "")
        if not host:
            return
        host_node = self._host(host, prov)
        for address in data.get("addresses") or []:
            ip_node = self._ip(str(address), prov)
            self.graph.upsert_edge(host_node, ip_node, schema.RESOLVES_TO, provenance=prov)

    def _ports(self, data: dict[str, Any], prov: list[str]) -> None:
        host = str(data.get("host") or "")
        if not host:
            return
        host_node = self._host(host, prov)
        for result in data.get("results") or []:
            if result.get("state") != "open":
                continue
            service = self._service(host, int(result.get("port") or 0), prov)
            self.graph.upsert_edge(host_node, service, schema.EXPOSES, provenance=prov)

    def _tls(self, data: dict[str, Any], prov: list[str]) -> None:
        host = str(data.get("host") or "")
        if not host:
            return
        port = int(data.get("port") or 443)
        service = self._service(host, port, prov)
        cert = {key: data.get(key) for key in ("subject", "issuer", "notAfter", "serialNumber", "subjectAltName")}
        cert_node = entities.certificate_id(cert)
        self.graph.upsert_node(
            cert_node,
            schema.CERTIFICATE,
            cert_node,
            props=cert,
            provenance=prov,
        )
        self.graph.upsert_edge(service, cert_node, schema.PRESENTS, provenance=prov)

    def _finding(self, sess: str | None, data: dict[str, Any], prov: list[str]) -> None:
        finding = data.get("finding") if isinstance(data.get("finding"), dict) else data
        fid = finding.get("id")
        if not fid:
            return
        node = entities.finding_id(str(fid))
        self.graph.upsert_node(
            node,
            schema.FINDING,
            str(finding.get("title") or fid),
            props={
                "severity": finding.get("severity"),
                "status": finding.get("status"),
                "confidence": finding.get("confidence"),
                "target": finding.get("target"),
                "cwe": finding.get("cwe"),
                "cvss": finding.get("cvss"),
            },
            provenance=prov,
        )
        target = str(finding.get("target") or "")
        if target:
            target_node = self._target_node(target, prov)
            self.graph.upsert_edge(node, target_node, schema.AFFECTS, provenance=prov)
        for ev_id in finding.get("evidence_ids") or []:
            ev = self._evidence({"id": str(ev_id)}, prov)
            if ev:
                self.graph.upsert_edge(node, ev, schema.SUPPORTED_BY, provenance=prov)
        if sess:
            self.graph.upsert_edge(sess, node, schema.PRODUCED, provenance=prov)

    def _subagent(self, sess: str | None, data: dict[str, Any], prov: list[str]) -> None:
        child = data.get("session_id")
        if not child:
            return
        child_node = entities.session_id(str(child))
        self.graph.upsert_node(
            child_node,
            schema.SESSION,
            str(child),
            props={"role": data.get("role"), "parent": sess},
            provenance=prov,
        )
        if sess:
            self.graph.upsert_edge(sess, child_node, schema.SPAWNED, provenance=prov)

    def _mcp(self, sess: str | None, args: dict[str, Any], content: Any, prov: list[str], ref: Any) -> None:
        obs = entities.observation_id(f"mcp:{ref}")
        self.graph.upsert_node(
            obs,
            schema.OBSERVATION,
            f"MCP {args.get('server')}/{args.get('tool')}",
            props={
                "kind": "mcp",
                "server": args.get("server"),
                "tool": args.get("tool"),
                "content_preview": str(content)[:1000],
            },
            provenance=prov,
        )
        if sess:
            self.graph.upsert_edge(sess, obs, schema.PRODUCED, provenance=prov)
            self.graph.upsert_edge(sess, obs, schema.USED_MCP, provenance=prov)
