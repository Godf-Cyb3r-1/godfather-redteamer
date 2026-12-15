"""Built-in HTTP traffic engine fallback for the MITM Studio MCP server.

The native MITM Studio (mitmproxy inside a proot container) remains the
preferred backend when present.  When it is not installed, this module serves
the same single ``mitm_studio`` tool with HTTP send/replay, flow history,
rules, and basic analysis so RedLoop's proxy_control keeps working without
missing-binary errors.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ..mcp_base import StdioServer, fail, json_text, ok, tool

DEFAULT_MAX_BODY = 200_000

ACTION_HELP = {
    "proxy": ["status", "start {port?}", "stop", "capture {enabled}", "mode {mode?}", "scope {enabled?, hosts?, h1?}"],
    "traffic": ["flows {limit?}", "flow {flow_id}", "summary {limit?}", "search {query?, domain?, method?, limit?}", "clear", "delete_flow {flow_id}"],
    "rules": ["rules", "rule_add {type, pattern?, method?, key?, value?}", "rule_delete {rule_id}", "rule_clear", "block {pattern|flow_id}", "set_request_body", "set_response_body", "replace_request_body", "replace_response_body", "set_header", "remove_header"],
    "actions": ["send {method, url, headers?, body?, timeout?}", "replay {flow_id, method?, url?, headers?, body?}", "replay_flow {flow_id, ...}", "fuzz {flow_id, target_param, param_type, payload_category}"],
    "analysis": ["api_patterns {domain?, limit?}", "openapi {domain?, limit?}", "auth {flow_ids?}", "codegen {flow_ids}", "analyze {flow_id?}"],
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _headers_to_dict(value: Any) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    if isinstance(value, list):
        out: dict[str, str] = {}
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                out[str(item[0])] = str(item[1])
            elif isinstance(item, dict) and "name" in item:
                out[str(item["name"])] = str(item.get("value", ""))
        return out
    return {}


def _pattern_matches(pattern: str, method: str, url: str) -> bool:
    try:
        return bool(re.search(pattern or ".*", url))
    except re.error:
        return pattern in url


class FallbackStudio:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.running = True
        self.port = 8080
        self.capture = True
        self.mode = "agent"
        self.scope: dict[str, Any] = {"enabled": False, "hosts": [], "h1": False}
        self.rules: list[dict[str, Any]] = []
        self.flows: list[dict[str, Any]] = []
        self.variables: dict[str, str] = {}
        self._flow_counter = 0
        self._rule_counter = 0
        self.sent_count = 0
        self.error_count = 0
        self.bytes = 0

    # ------------------------------------------------------------- helpers
    def _add_flow(
        self,
        method: str,
        url: str,
        status: int | None,
        response_headers: list[list[str]],
        response_body: str,
        response_bytes: int,
        request_headers: dict[str, str],
        request_body: str,
    ) -> dict[str, Any]:
        with self.lock:
            self._flow_counter += 1
            flow_id = f"f_{self._flow_counter}"
            parts = urllib.parse.urlsplit(url)
            flow = {
                "id": flow_id,
                "time": time.time(),
                "method": method,
                "url": url,
                "scheme": parts.scheme,
                "host": parts.hostname or "",
                "port": parts.port or (443 if parts.scheme == "https" else 80),
                "path": parts.path or "/",
                "query": parts.query,
                "status_code": status,
                "status": status,
                "request": {
                    "method": method,
                    "url": url,
                    "headers": request_headers,
                    "body": request_body,
                },
                "response": {
                    "status_code": status,
                    "headers": response_headers,
                    "body": response_body,
                },
                "response_bytes": response_bytes,
            }
            self.flows.append(flow)
            self.bytes += response_bytes
            self.sent_count += 1
            return flow

    def _apply_rules(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: str,
    ) -> tuple[bool, dict[str, str], str, list[dict[str, Any]]]:
        blocked = False
        headers = dict(headers)
        body_out = body
        applied: list[dict[str, Any]] = []
        for rule in list(self.rules):
            if rule.get("method") and rule["method"].upper() != method.upper():
                continue
            if not _pattern_matches(str(rule.get("pattern") or ".*"), method, url):
                continue
            kind = str(rule.get("type") or "")
            key = str(rule.get("key") or "")
            value = str(rule.get("value") or "")
            if kind == "block_request":
                blocked = True
            elif kind == "inject_request_header" and key:
                headers[key] = value
            elif kind == "remove_request_header" and key:
                headers.pop(key, None)
            elif kind == "set_request_body":
                body_out = value
            elif kind == "replace_request_body" and key:
                body_out = body_out.replace(key, value)
            elif kind.startswith("inject_response_header") or kind.startswith("remove_response_header") or kind.startswith("set_response_body") or kind.startswith("replace_response_body"):
                pass
            else:
                continue
            applied.append(rule)
        return blocked, headers, body_out, applied

    def _send(
        self,
        method: str,
        url: str,
        headers: Any = None,
        body: Any = None,
        timeout: float = 30.0,
        max_body: int = DEFAULT_MAX_BODY,
    ) -> tuple[dict[str, Any], int]:
        method = (method or "GET").upper()
        if not url:
            return {"ok": False, "error": "missing_url"}, 1
        if not self.running:
            return {
                "ok": False,
                "error": "studio_proxy_not_running",
                "message": "Start the Studio proxy first (action='start').",
            }, 1
        request_headers = _headers_to_dict(headers)
        body_text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else (body or "")
        if body_text and not isinstance(body_text, str):
            body_text = json.dumps(body_text)
        blocked, request_headers, body_text, applied = self._apply_rules(method, url, request_headers, body_text)
        if blocked:
            self.error_count += 1
            return {"ok": False, "error": "blocked_by_rule", "url": url, "method": method}, 1
        data = body_text.encode("utf-8") if body_text and method not in {"GET", "HEAD"} else None
        request = urllib.request.Request(url, data=data, method=method)
        for key, value in request_headers.items():
            request.add_header(key, value)
        opener = urllib.request.build_opener(_NoRedirect())
        status: int | None = None
        reason = ""
        response_headers: list[list[str]] = []
        raw = b""
        try:
            with opener.open(request, timeout=max(float(timeout or 30.0), 0.1)) as response:
                status = response.status
                reason = getattr(response, "reason", "") or ""
                response_headers = [[str(k), str(v)] for k, v in response.headers.items()]
                raw = response.read(max_body + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            reason = str(exc.reason or "")
            response_headers = [[str(k), str(v)] for k, v in exc.headers.items()] if exc.headers else []
            raw = exc.read(max_body + 1) if exc.fp else b""
        except Exception as exc:  # noqa: BLE001 - surface as tool JSON
            self.error_count += 1
            return {
                "ok": False,
                "error": type(exc).__name__,
                "message": str(exc),
                "url": url,
                "method": method,
            }, 1
        body_out = raw[:max_body].decode("utf-8", "replace")
        response_applied: list[dict[str, Any]] = []
        for rule in list(self.rules):
            if rule.get("method") and rule["method"].upper() != method.upper():
                continue
            if not _pattern_matches(str(rule.get("pattern") or ".*"), method, url):
                continue
            kind = str(rule.get("type") or "")
            key = str(rule.get("key") or "")
            value = str(rule.get("value") or "")
            if kind == "inject_response_header" and key:
                response_headers = [[k, v] for k, v in response_headers if str(k).lower() != key.lower()]
                response_headers.append([key, value])
                response_applied.append(rule)
            elif kind == "remove_response_header" and key:
                response_headers = [[k, v] for k, v in response_headers if str(k).lower() != key.lower()]
                response_applied.append(rule)
            elif kind == "set_response_body":
                body_out = value
                response_applied.append(rule)
            elif kind == "replace_response_body" and key:
                body_out = body_out.replace(key, value)
                response_applied.append(rule)
        flow = self._add_flow(method, url, status, response_headers, body_out, len(body_out.encode("utf-8", "replace")), request_headers, body_text)
        out = {
            "ok": True,
            "status": status,
            "url": url,
            "headers": response_headers,
            "body": body_out,
            "body_bytes": len(raw),
            "body_truncated": len(raw) > max_body,
            "via_proxy": False,
            "engine": "builtin",
            "flow_id": flow["id"],
        }
        if reason:
            out["reason"] = reason
        if applied or response_applied:
            out["rules_applied"] = [rule.get("id") for rule in applied + response_applied]
        return out, 0

    def _find_flow(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        flow_id = str(payload.get("flow_id") or payload.get("id") or "")
        for flow in reversed(self.flows):
            if flow.get("id") == flow_id:
                return flow
        return None

    # ------------------------------------------------------------- actions
    def dispatch(self, action: str, payload: dict[str, Any]) -> tuple[str, bool]:
        a = (str(action or "")).strip().lower()
        p = dict(payload or {})
        if a in {"actions", "help", "list_tools"}:
            return ok(ACTION_HELP)
        if a == "status":
            return ok(
                {
                    "ok": True,
                    "running": self.running,
                    "port": self.port,
                    "capture": self.capture,
                    "rules": len(self.rules),
                    "flows": len(self.flows),
                    "bytes": self.bytes,
                    "errors": self.error_count,
                    "done": self.sent_count,
                    "blocked": 0,
                    "analyzed": 0,
                    "client": "agent",
                    "mode": self.mode,
                    "read_only": False,
                    "engine": "builtin",
                    "mode_info": {"client": "agent", "mode": self.mode, "label": "Built-in HTTP fallback"},
                }
            )
        if a in {"start", "proxy_start", "start_proxy"}:
            self.running = True
            if p.get("port"):
                try:
                    self.port = int(p["port"])
                except (TypeError, ValueError):
                    pass
            return ok({"ok": True, "running": True, "port": self.port, "engine": "builtin"})
        if a in {"stop", "proxy_stop", "stop_proxy"}:
            self.running = False
            return ok({"ok": True, "running": False})
        if a == "capture":
            self.capture = bool(p.get("enabled", True))
            return ok({"ok": True, "capture": self.capture})
        if a == "mode":
            if p.get("mode"):
                self.mode = str(p["mode"])
            return ok({"ok": True, "mode": self.mode})
        if a == "scope":
            if any(key in p for key in ("enabled", "hosts", "h1")):
                if "enabled" in p:
                    self.scope["enabled"] = bool(p["enabled"])
                if "hosts" in p:
                    hosts = p["hosts"]
                    self.scope["hosts"] = hosts if isinstance(hosts, list) else [x.strip() for x in str(hosts).split(",") if x.strip()]
                if "h1" in p:
                    self.scope["h1"] = bool(p["h1"])
            return ok({"ok": True, **self.scope})
        if a in {"flows", "summary", "get_traffic_summary"}:
            limit = int(p.get("limit") or 500)
            rows = self.flows[-limit:]
            summaries = [
                {
                    "id": flow["id"],
                    "method": flow["method"],
                    "url": flow["url"],
                    "host": flow["host"],
                    "path": flow["path"],
                    "status": flow["status"],
                    "status_code": flow["status_code"],
                    "time": flow["time"],
                    "response_bytes": flow.get("response_bytes", 0),
                }
                for flow in rows
            ]
            return ok({"ok": True, "flows": summaries, "total": len(self.flows), "limit": limit})
        if a in {"flow", "inspect_flow", "flow_detail", "schema", "get_flow_schema"}:
            flow = self._find_flow(p)
            if not flow:
                return ok({"ok": False, "error": "flow_not_found", "flow_id": p.get("flow_id") or p.get("id")})
            return ok(flow)
        if a in {"inspect_flows"}:
            ids = p.get("flow_ids") or p.get("ids") or p.get("flow_id") or []
            if isinstance(ids, str):
                ids = [part.strip() for part in ids.split(",") if part.strip()]
            found = [flow for flow in self.flows if flow.get("id") in set(ids)]
            return ok({"ok": True, "flows": found})
        if a in {"search", "search_traffic"}:
            query = str(p.get("query") or "").lower()
            domain = str(p.get("domain") or "").lower()
            method = str(p.get("method") or "").upper()
            limit = int(p.get("limit") or 50)
            rows = []
            for flow in self.flows:
                if domain and domain not in flow.get("host", "").lower():
                    continue
                if method and flow.get("method") != method:
                    continue
                if query:
                    haystack = json.dumps(flow, default=str).lower()
                    if query not in haystack:
                        continue
                rows.append(
                    {
                        "id": flow["id"],
                        "method": flow["method"],
                        "url": flow["url"],
                        "status": flow["status"],
                        "status_code": flow["status_code"],
                    }
                )
                if len(rows) >= limit:
                    break
            return ok({"ok": True, "results": rows, "count": len(rows)})
        if a in {"clear", "clear_traffic"}:
            self.flows.clear()
            return ok({"ok": True, "cleared": True})
        if a == "delete_flow":
            flow = self._find_flow(p)
            if not flow:
                return ok({"ok": False, "error": "flow_not_found"})
            self.flows = [item for item in self.flows if item.get("id") != flow.get("id")]
            return ok({"ok": True, "deleted": flow.get("id")})
        if a in {"send", "replay", "replay_flow"}:
            if a == "send":
                if "headers" not in p and p.get("headers_json"):
                    try:
                        p["headers"] = json.loads(p["headers_json"])
                    except json.JSONDecodeError:
                        return ok({"ok": False, "error": "bad_headers_json"})
                result, _code = self._send(
                    str(p.get("method") or "GET"),
                    str(p.get("url") or ""),
                    p.get("headers"),
                    p.get("body"),
                    float(p.get("timeout") or 30.0),
                    int(p.get("max_body") or DEFAULT_MAX_BODY),
                )
                return json_text(result), False
            flow = self._find_flow(p)
            if not flow and a == "replay_flow":
                flow = self._find_flow(p)
            if not flow:
                return ok({"ok": False, "error": "flow_not_found", "flow_id": p.get("flow_id") or p.get("id")})
            request = flow.get("request") or {}
            headers = p.get("headers") if p.get("headers") is not None else request.get("headers")
            if isinstance(headers, str):
                try:
                    headers = json.loads(headers)
                except json.JSONDecodeError:
                    headers = {}
            result, _code = self._send(
                str(p.get("method") or flow.get("method") or request.get("method") or "GET"),
                str(p.get("url") or flow.get("url") or request.get("url") or ""),
                headers,
                p.get("body") if "body" in p else request.get("body"),
                float(p.get("timeout") or 30.0),
                int(p.get("max_body") or DEFAULT_MAX_BODY),
            )
            return json_text(result), False
        if a in {"rules", "list_rules"}:
            return ok({"ok": True, "rules": list(self.rules)})
        if a in {"rule_add"} or a in {"set_request_body", "request_body", "edit_request_body", "set_response_body", "response_body", "edit_response_body", "replace_request_body", "replace_response_body", "set_header", "inject_header", "remove_header", "block"}:
            if a == "rule_add":
                kind = str(p.get("type") or "inject_request_header")
                pattern = str(p.get("pattern") or ".*")
                method = str(p.get("method") or "")
                key = str(p.get("key") or "")
                value = str(p.get("value") or "")
            elif a in {"set_request_body", "request_body", "edit_request_body"}:
                kind, pattern, method, key, value = "set_request_body", str(p.get("pattern") or ".*"), str(p.get("method") or ""), "", str(p.get("body", p.get("value", "")))
            elif a in {"set_response_body", "response_body", "edit_response_body"}:
                kind, pattern, method, key, value = "set_response_body", str(p.get("pattern") or ".*"), str(p.get("method") or ""), "", str(p.get("body", p.get("value", "")))
            elif a == "replace_request_body":
                kind, pattern, method, key, value = "replace_request_body", str(p.get("pattern") or ".*"), str(p.get("method") or ""), str(p.get("search", p.get("key", ""))), str(p.get("replace", p.get("value", "")))
            elif a == "replace_response_body":
                kind, pattern, method, key, value = "replace_response_body", str(p.get("pattern") or ".*"), str(p.get("method") or ""), str(p.get("search", p.get("key", ""))), str(p.get("replace", p.get("value", "")))
            elif a in {"set_header", "inject_header"}:
                phase = str(p.get("phase") or "request")
                kind = "inject_request_header" if phase == "request" else "inject_response_header"
                pattern, method, key, value = str(p.get("pattern") or ".*"), str(p.get("method") or ""), str(p.get("key") or ""), str(p.get("value") or "")
            elif a == "remove_header":
                phase = str(p.get("phase") or "request")
                kind = "remove_request_header" if phase == "request" else "remove_response_header"
                pattern, method, key, value = str(p.get("pattern") or ".*"), str(p.get("method") or ""), str(p.get("key") or ""), ""
            else:  # block
                if p.get("flow_id") or p.get("id"):
                    flow = self._find_flow(p)
                    if not flow:
                        return ok({"ok": False, "error": "flow_not_found"})
                    pattern = re.escape(flow.get("url", ""))
                else:
                    pattern = str(p.get("pattern") or ".*")
                kind, method, key, value = "block_request", str(p.get("method") or ""), "", ""
            with self.lock:
                self._rule_counter += 1
                rule = {
                    "id": f"r_{self._rule_counter}",
                    "type": kind,
                    "pattern": pattern,
                    "method": method,
                    "key": key,
                    "value": value,
                }
                self.rules.append(rule)
            return ok({"ok": True, "rule": rule, **rule})
        if a == "rule_delete":
            rule_id = str(p.get("rule_id") or p.get("id") or "")
            before = len(self.rules)
            self.rules = [rule for rule in self.rules if rule.get("id") != rule_id]
            return ok({"ok": True, "deleted": rule_id, "count": before - len(self.rules)})
        if a in {"rule_clear", "clear_rules"}:
            deleted = [rule.get("id") for rule in self.rules]
            self.rules.clear()
            return ok({"ok": True, "deleted": deleted})
        if a in {"set_variable", "set_session_variable"}:
            self.variables[str(p.get("name") or "")] = str(p.get("value", ""))
            return ok({"ok": True, "name": p.get("name"), "value": p.get("value")})
        if a in {"extract_variable", "extract_session_variable"}:
            flow = self._find_flow(p)
            if not flow:
                return ok({"ok": False, "error": "flow_not_found"})
            text = json.dumps(flow, default=str)
            match = re.search(str(p.get("regex_pattern") or p.get("pattern") or ""), text)
            value = match.group(int(p.get("group_index") or 1)) if match else None
            if value is not None:
                self.variables[str(p.get("name") or "")] = value
            return ok({"ok": True, "name": p.get("name"), "value": value})
        if a in {"api_patterns", "get_api_patterns", "openapi", "export_openapi_spec"}:
            domain = str(p.get("domain") or "").lower()
            patterns: dict[str, dict[str, Any]] = {}
            for flow in self.flows:
                if domain and domain not in str(flow.get("host") or "").lower():
                    continue
                path = re.sub(r"/[0-9a-fA-F-]{8,}(?=/|$)", "/{id}", str(flow.get("path") or "/"))
                path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
                key = f"{flow.get('method')} {path}"
                entry = patterns.setdefault(key, {"method": flow.get("method"), "path": path, "count": 0, "statuses": []})
                entry["count"] += 1
                if flow.get("status") not in entry["statuses"]:
                    entry["statuses"].append(flow.get("status"))
            if a in {"openapi", "export_openapi_spec"}:
                spec = {"openapi": "3.0.3", "info": {"title": "Built-in traffic spec", "version": "1.0.0"}, "paths": {}}
                for key, entry in patterns.items():
                    method = str(entry["method"] or "GET").lower()
                    spec["paths"].setdefault(entry["path"], {})[method] = {"summary": key}
                return ok(spec)
            return ok({"ok": True, "domain": domain or None, "patterns": list(patterns.values()), "count": len(patterns)})
        if a in {"auth", "detect_auth_pattern"}:
            found: list[dict[str, Any]] = []
            for flow in self.flows:
                headers = _headers_to_dict((flow.get("request") or {}).get("headers"))
                for key, value in headers.items():
                    if key.lower() in {"authorization", "cookie", "x-api-key", "x-auth-token"}:
                        found.append({"flow_id": flow["id"], "header": key, "present": bool(value), "preview": value[:12] + ("..." if len(value) > 12 else "")})
            return ok({"ok": True, "auth": found[:100]})
        if a in {"codegen", "generate_scraper_code"}:
            ids = p.get("flow_ids") or p.get("ids") or []
            if isinstance(ids, str):
                ids = [part.strip() for part in ids.split(",") if part.strip()]
            selected = [flow for flow in self.flows if flow["id"] in set(ids)] or self.flows[-1:]
            snippets = []
            for flow in selected[:20]:
                snippets.append(
                    "import aiohttp, asyncio\n\n"
                    "async def main(session):\n"
                    f"    async with session.request({flow['method']!r}, {flow['url']!r}) as response:\n"
                    "        print(response.status, await response.text())\n"
                )
            return ok({"ok": True, "code": "\n".join(snippets), "framework": p.get("target_framework") or "aiohttp"})
        if a in {"analyze"}:
            flow = self._find_flow(p) if (p.get("flow_id") or p.get("id")) else (self.flows[-1] if self.flows else None)
            if not flow:
                return ok({"ok": True, "summary": "No flows captured yet."})
            return ok({"ok": True, "flow_id": flow["id"], "summary": f"{flow['method']} {flow['url']} -> {flow['status']}", "status": flow["status"]})
        if a in {"fuzz", "fuzz_endpoint"}:
            flow = self._find_flow(p)
            if not flow:
                return ok({"ok": False, "error": "flow_not_found"})
            target_param = str(p.get("target_param") or "")
            category = str(p.get("payload_category") or "sqli").lower()
            payloads_by_category = {
                "sqli": ["'", "\" OR 1=1--", "1' AND SLEEP(0)--"],
                "xss": ["<script>alert(1)</script>", "\"><svg onload=alert(1)>", "javascript:alert(1)"],
                "traversal": ["../../../../etc/passwd", "..%2f..%2fetc%2fpasswd", "/etc/passwd"],
                "ssrf": ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/"],
                "ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>"],
            }
            payloads = payloads_by_category.get(category) or payloads_by_category["sqli"]
            url = str(flow.get("url") or "")
            method = str(flow.get("method") or "GET")
            headers = _headers_to_dict((flow.get("request") or {}).get("headers"))
            body = str((flow.get("request") or {}).get("body") or "")
            results = []
            for payload in payloads:
                parts = urllib.parse.urlsplit(url)
                query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
                new_body = body
                if target_param and target_param in query:
                    query[target_param] = [payload]
                elif target_param and target_param in new_body:
                    new_body = new_body.replace(target_param + "=" + target_param, target_param + "=" + urllib.parse.quote(payload, safe=""))
                    new_body = re.sub(rf"({re.escape(target_param)}=)[^&]*", lambda m: m.group(1) + urllib.parse.quote(payload, safe=""), new_body)
                elif target_param:
                    query[target_param] = [payload]
                new_url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query, doseq=True)))
                result, _ = self._send(method, new_url, headers, new_body, float(p.get("timeout") or 10.0))
                results.append(
                    {
                        "payload": payload,
                        "ok": result.get("ok", False),
                        "status": result.get("status"),
                        "length": len(str(result.get("body") or "")),
                        "error": result.get("error"),
                    }
                )
            return ok({"ok": True, "flow_id": flow["id"], "param": target_param, "category": category, "results": results})
        if a in {"load_file", "load_traffic_file"}:
            file_path = str(p.get("file_path") or "")
            try:
                with open(file_path, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                entries = data.get("flows") if isinstance(data, dict) else data
                loaded = 0
                if isinstance(entries, list):
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        request = entry.get("request") or {}
                        response = entry.get("response") or {}
                        self._add_flow(
                            str(entry.get("method") or request.get("method") or "GET"),
                            str(entry.get("url") or request.get("url") or ""),
                            entry.get("status") or response.get("status_code"),
                            response.get("headers") if isinstance(response.get("headers"), list) else [],
                            str(response.get("body") or ""),
                            int(entry.get("response_bytes") or len(str(response.get("body") or ""))),
                            _headers_to_dict(request.get("headers")),
                            str(request.get("body") or ""),
                        )
                        loaded += 1
                return ok({"ok": True, "loaded": loaded})
            except Exception as exc:
                return ok({"ok": False, "error": type(exc).__name__, "message": str(exc)})
        if a in {"extract", "extract_from_flow"}:
            flow = self._find_flow(p)
            if not flow:
                return ok({"ok": False, "error": "flow_not_found"})
            body = str((flow.get("response") or {}).get("body") or "")
            return ok({"ok": True, "flow_id": flow["id"], "body": body[:20000]})
        return ok({"ok": False, "error": "unknown_action", "action": action, "actions": ACTION_HELP})


def build_server() -> StdioServer:
    studio = FallbackStudio()

    def mitm_studio(args: dict[str, Any]) -> tuple[str, bool]:
        action = str(args.get("action") or "")
        payload = args.get("payload")
        if payload is not None and not isinstance(payload, dict):
            return fail({"ok": False, "error": "payload must be an object"})
        return studio.dispatch(action, payload or {})

    tools = [
        tool(
            "mitm_studio",
            "Single MITM Studio tool: proxy control, traffic, rules, edits, and sending (built-in HTTP fallback engine).",
            {"action": {"type": "string"}, "payload": {"type": "object"}},
            ["action"],
        )
    ]
    return StdioServer(
        "mitm-studio-builtin",
        "0.1.0-builtin",
        tools,
        {"mitm_studio": mitm_studio},
        instructions="Built-in HTTP traffic engine. The native MITM Studio proot backend was not detected.",
    )


def main() -> None:
    build_server().serve()


def run_status_server(args: list[str]) -> int:
    """Minimal /api/status endpoint used by RedLoop's ensure hook in fallback mode."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    port = 8082
    listen = 8080
    iterator = iter(range(len(args)))
    for index in iterator:
        arg = args[index]
        if arg == "--port" and index + 1 < len(args):
            port = int(args[index + 1])
        elif arg == "--listen" and index + 1 < len(args):
            listen = int(args[index + 1])

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            payload = {
                "ok": True,
                "running": True,
                "port": listen,
                "capture": True,
                "rules": 0,
                "flows": 0,
                "bytes": 0,
                "client": "agent",
                "mode": "agent",
                "read_only": False,
                "engine": "builtin",
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            if length:
                self.rfile.read(length)
            body = json.dumps({"ok": True, "engine": "builtin"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *values: Any) -> None:  # noqa: A003
            return

    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        return 0
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    main()
