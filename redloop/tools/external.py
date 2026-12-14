"""External engagement recon: crawl, JS extraction, API discovery, auth diffs.

All target requests go through the registered `http_request` tool, so scope,
rate limits, evidence, and graph projection behave exactly as they do for a
manual request. Only GET/HEAD are used here; active methods stay behind the
normal policy path.
"""

from __future__ import annotations

import copy
import hashlib
from concurrent.futures import ThreadPoolExecutor
import itertools
import json
import os
import re
import socket
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlsplit

from .base import ToolContext, ToolResult, ToolSpec
from ..cookies import CookieJar
from ..util import json_dumps, truncate
from ..world.projector import GraphProjector

LINK_RE = re.compile(r'(?:href|src|action)=["\']([^"\']+)["\']', re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>`]+", re.I)
PATH_RE = re.compile(r'["\'`](/(?:api|v\d|graphql|rest|internal|admin|auth|oauth|user|billing|invoice)[A-Za-z0-9_\-./?=&%{}:]*)["\'`]', re.I)
PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_\-]{2,})=?")

BUILTIN_SUBDOMAINS = [
    "www", "api", "app", "admin", "portal", "dashboard", "auth", "sso", "login",
    "staging", "stage", "dev", "test", "qa", "uat", "beta", "demo", "sandbox",
    "internal", "intranet", "vpn", "git", "gitlab", "jenkins", "ci", "build",
    "status", "health", "metrics", "grafana", "kibana", "sentry", "docs",
    "support", "help", "billing", "payments", "files", "cdn", "static", "assets",
]

API_PATHS = [
    "/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs",
    "/.well-known/openapi.json", "/api", "/api/v1", "/api/v2",
    "/graphql", "/graphiql", "/actuator", "/actuator/health",
    "/health", "/status", "/metrics", "/debug", "/console",
]


def _fetch(
    ctx: ToolContext,
    url: str,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: Any = None,
    body_format: str = "",
) -> tuple[ToolResult, dict[str, Any]]:
    args = {
        "url": url,
        "method": method,
        "headers": headers or {},
        "body": body,
        "timeout": 20,
        "max_bytes": 500_000,
    }
    if body_format:
        args["body_format"] = body_format
    result = ctx.registry.execute("http_request", args, ctx)
    data: dict[str, Any] = {}
    if not result.is_error:
        try:
            parsed = json.loads(result.content)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            pass
    return result, data


def _project(ctx: ToolContext, url: str, result: ToolResult, method: str = "GET", body: Any = None) -> None:
    if ctx.graph is None:
        return
    ref = hashlib.sha256((url + method).encode()).hexdigest()[:12]
    GraphProjector(ctx.graph, ctx.scope).project_tool(
        ctx.session,
        "http_request",
        {"url": url, "method": method, "body": body},
        result.content,
        result.meta or {},
        seq=None,
        ref=ref,
    )
    if ctx.coverage is not None:
        try:
            ctx.coverage.generate_from_graph(ctx.graph, ctx.scope, ctx.config)
        except Exception:
            pass


def _links(base_url: str, body: str, same_host: bool) -> list[str]:
    base = urlsplit(base_url)
    found: set[str] = set()
    for raw in LINK_RE.findall(body) + URL_RE.findall(body):
        raw = raw.strip()
        if not raw or raw.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            continue
        absolute = urljoin(base_url, raw)
        parts = urlsplit(absolute)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            continue
        if same_host and parts.hostname.lower() != (base.hostname or "").lower():
            continue
        found.add(absolute.split("#", 1)[0])
    return sorted(found)


def build_external_tools() -> list[ToolSpec]:
    def crawl(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        start = str(args.get("url") or "").strip()
        if not start:
            return ToolResult("url is required", is_error=True)
        max_pages = min(max(int(args.get("max_pages") or 20), 1), 60)
        max_depth = min(max(int(args.get("max_depth") or 2), 0), 4)
        same_host = bool(args.get("same_host", True))
        queue: list[tuple[str, int]] = [(start, 0)]
        seen: set[str] = set()
        pages: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        while queue and len(pages) < max_pages:
            url, depth = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            if not ctx.scope.check_url(url).allowed:
                continue
            result, data = _fetch(ctx, url)
            if result.is_error:
                errors.append({"url": url, "error": result.content[:500]})
                continue
            _project(ctx, url, result)
            body = str(data.get("body_preview") or "")
            pages.append(
                {
                    "url": url,
                    "status": data.get("status"),
                    "bytes": data.get("body_bytes"),
                    "evidence_id": data.get("evidence_id"),
                    "depth": depth,
                }
            )
            if depth >= max_depth:
                continue
            for link in _links(url, body, same_host):
                if link not in seen and ctx.scope.check_url(link).allowed:
                    queue.append((link, depth + 1))
        return ToolResult(
            json_dumps(
                {
                    "start": start,
                    "pages": pages,
                    "page_count": len(pages),
                    "errors": errors,
                    "discovered": sorted(seen),
                }
            )
        )

    def js_analyze(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        result, data = _fetch(ctx, url)
        if result.is_error:
            return result
        _project(ctx, url, result)
        body = str(data.get("body_preview") or "")
        endpoints: list[str] = []
        for raw in PATH_RE.findall(body):
            absolute = urljoin(url, raw)
            if absolute not in endpoints:
                endpoints.append(absolute)
        for raw in URL_RE.findall(body):
            if raw not in endpoints:
                endpoints.append(raw)
        parameters = sorted({name for endpoint in endpoints for name in PARAM_RE.findall(endpoint)})
        in_scope = []
        for endpoint in endpoints[:200]:
            if ctx.scope.check_url(endpoint).allowed:
                in_scope.append(endpoint)
                if ctx.graph is not None:
                    GraphProjector(ctx.graph, ctx.scope).project_endpoint_hint(endpoint, "GET", "js")
        return ToolResult(
            json_dumps(
                {
                    "url": url,
                    "endpoints": endpoints[:200],
                    "in_scope": in_scope,
                    "parameters": parameters,
                    "evidence_id": data.get("evidence_id"),
                }
            )
        )

    def api_discover(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        base = str(args.get("base_url") or "").strip()
        if not base:
            return ToolResult("base_url is required", is_error=True)
        max_requests = min(max(int(args.get("max_requests") or 20), 1), 40)
        results = []
        for path in API_PATHS[:max_requests]:
            url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
            if not ctx.scope.check_url(url).allowed:
                continue
            result, data = _fetch(ctx, url)
            if result.is_error:
                continue
            status = data.get("status")
            if status in {404, 405}:
                continue
            _project(ctx, url, result)
            results.append(
                {
                    "url": url,
                    "status": status,
                    "content_type": data.get("content_type"),
                    "bytes": data.get("body_bytes"),
                    "evidence_id": data.get("evidence_id"),
                }
            )
        return ToolResult(json_dumps({"base_url": base, "count": len(results), "results": results}))

    def auth_compare(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        identity_a = str(args.get("identity_a") or "").strip()
        identity_b = str(args.get("identity_b") or "").strip()
        method = str(args.get("method") or "GET").upper()
        body = args.get("body")
        if not url or not identity_a or not identity_b:
            return ToolResult("url, identity_a, and identity_b are required", is_error=True)
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
            return ToolResult("unsupported method", is_error=True)
        if method not in {"GET", "HEAD"} and not ctx.config.allow_active:
            return ToolResult("state-changing auth comparison requires --allow-active", is_error=True)
        headers_a, error_a = _identity_session(ctx, identity_a)
        headers_b, error_b = _identity_session(ctx, identity_b)
        if headers_a is None or headers_b is None:
            return ToolResult(
                f"identity session failed: {error_a or error_b or 'unknown identity'}; "
                f"configured: {', '.join(sorted(ctx.config.identities)) or '(none)'}",
                is_error=True,
            )
        result_a, data_a = _fetch(ctx, url, headers_a, method=method, body=body)
        result_b, data_b = _fetch(ctx, url, headers_b, method=method, body=body)
        if result_a.is_error or result_b.is_error:
            return ToolResult(
                json_dumps(
                    {
                        "identity_a": {"error": result_a.content[:500]},
                        "identity_b": {"error": result_b.content[:500]},
                    }
                ),
                is_error=True,
            )
        _project(ctx, url, result_a, method=method, body=body)
        _project(ctx, url, result_b, method=method, body=body)
        body_a = str(data_a.get("body_preview") or "")
        body_b = str(data_b.get("body_preview") or "")
        keys_a = _json_keys(body_a)
        keys_b = _json_keys(body_b)
        return ToolResult(
            json_dumps(
                {
                    "url": url,
                    "identity_a": identity_a,
                    "identity_b": identity_b,
                    "status_a": data_a.get("status"),
                    "status_b": data_b.get("status"),
                    "status_diff": data_a.get("status") != data_b.get("status"),
                    "length_a": len(body_a),
                    "length_b": len(body_b),
                    "length_delta": len(body_a) - len(body_b),
                    "keys_only_a": sorted(keys_a - keys_b),
                    "keys_only_b": sorted(keys_b - keys_a),
                    "evidence_a": data_a.get("evidence_id"),
                    "evidence_b": data_b.get("evidence_id"),
                }
            )
        )

    def auth_matrix(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        method = str(args.get("method") or "GET").upper()
        body = args.get("body")
        if not url:
            return ToolResult("url is required", is_error=True)
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
            return ToolResult("unsupported method", is_error=True)
        if method not in {"GET", "HEAD"} and not ctx.config.allow_active:
            return ToolResult("state-changing auth matrix requires --allow-active", is_error=True)
        configured = list((ctx.config.identities or {}).keys())
        identities = [str(item) for item in (args.get("identities") or configured)]
        identities = [item for item in identities if item in configured]
        if len(identities) < 2:
            return ToolResult("at least two configured identities are required", is_error=True)
        max_pairs = min(max(int(args.get("max_pairs") or 12), 1), 30)
        pairs = list(itertools.combinations(identities, 2))[:max_pairs]
        results = []

        def run_pair(pair: tuple[str, str]) -> dict[str, Any]:
            left, right = pair
            headers_left, error_left = _identity_session(ctx, left)
            headers_right, error_right = _identity_session(ctx, right)
            if headers_left is None or headers_right is None:
                return {"identity_a": left, "identity_b": right, "error": True, "reason": error_left or error_right}
            result_left, data_left = _fetch(ctx, url, headers_left, method=method, body=body)
            result_right, data_right = _fetch(ctx, url, headers_right, method=method, body=body)
            if result_left.is_error or result_right.is_error:
                return {"identity_a": left, "identity_b": right, "error": True}
            _project(ctx, url, result_left, method=method, body=body)
            _project(ctx, url, result_right, method=method, body=body)
            body_left = str(data_left.get("body_preview") or "")
            body_right = str(data_right.get("body_preview") or "")
            keys_left = _json_keys(body_left)
            keys_right = _json_keys(body_right)
            diff = (
                data_left.get("status") != data_right.get("status")
                or len(body_left) != len(body_right)
                or bool(keys_left - keys_right)
                or bool(keys_right - keys_left)
            )
            return {
                "identity_a": left,
                "identity_b": right,
                "status_a": data_left.get("status"),
                "status_b": data_right.get("status"),
                "length_delta": len(body_left) - len(body_right),
                "keys_only_a": sorted(keys_left - keys_right),
                "keys_only_b": sorted(keys_right - keys_left),
                "diff": diff,
                "evidence_a": data_left.get("evidence_id"),
                "evidence_b": data_right.get("evidence_id"),
            }

        with ThreadPoolExecutor(max_workers=min(4, len(pairs))) as pool:
            results = list(pool.map(run_pair, pairs))
        return ToolResult(
            json_dumps(
                {
                    "url": url,
                    "identities": identities,
                    "pairs": results,
                    "diff_count": sum(1 for item in results if item.get("diff")),
                }
            )
        )

    def subdomain_enum(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        domain = str(args.get("domain") or "").strip().lower().rstrip(".")
        if not domain:
            return ToolResult("domain is required", is_error=True)
        decision = ctx.scope.check_host(domain)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        if not ctx.scope.allows_subdomains(domain):
            # Do not query CT, resolve wordlist candidates, or touch subdomains
            # when the scope target does not include them.
            return ToolResult(
                json_dumps(
                    {
                        "domain": domain,
                        "hosts": [domain],
                        "count": 1,
                        "rejected": [],
                        "ct_error": "",
                        "wordlist_error": "",
                        "subdomains_allowed": False,
                        "note": (
                            "include_subdomains is false for this target; "
                            "skipped CT and wordlist subdomain enumeration"
                        ),
                    }
                )
            )
        max_hosts = min(max(int(args.get("max_hosts") or 300), 1), 1000)
        hosts: set[str] = {domain}
        ct_error = ""
        if bool(args.get("use_ct", True)):
            try:
                ct_hosts = _crtsh(domain)
                hosts.update(ct_hosts)
            except Exception as exc:  # noqa: BLE001
                ct_error = f"{type(exc).__name__}: {exc}"
        wordlist = PathLike(args.get("wordlist"))
        wordlist_error = ""
        try:
            words = _wordlist(wordlist) if wordlist else BUILTIN_SUBDOMAINS
        except OSError as exc:
            words = BUILTIN_SUBDOMAINS
            wordlist_error = f"{type(exc).__name__}: {exc}"
        for word in words[: max(0, max_hosts - len(hosts))]:
            candidate = f"{word}.{domain}"
            try:
                socket.getaddrinfo(candidate, None)
            except OSError:
                continue
            hosts.add(candidate)
        from ..targets import normalize_hosts

        normalized = normalize_hosts(sorted(hosts), ctx.scope, reject_mx_like=True)
        in_scope = normalized["accepted"][:max_hosts]
        if ctx.graph is not None:
            projector = GraphProjector(ctx.graph, ctx.scope)
            for host in in_scope:
                projector.project_host_hint(host, "subdomain_enum")
        return ToolResult(
            json_dumps(
                {
                    "domain": domain,
                    "hosts": in_scope,
                    "count": len(in_scope),
                    "rejected": normalized["rejected"][:50],
                    "ct_error": ct_error,
                    "wordlist_error": wordlist_error,
                    "subdomains_allowed": True,
                }
            )
        )

    return [
        ToolSpec(
            name="crawl",
            description="Bounded same-site crawl from an in-scope URL. Discovers links, records evidence, and updates the graph.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "max_pages": {"type": "integer"},
                    "max_depth": {"type": "integer"},
                    "same_host": {"type": "boolean"},
                },
                "required": ["url"],
            },
            handler=crawl,
            action="recon",
        ),
        ToolSpec(
            name="js_analyze",
            description="Fetch a JavaScript file and extract in-scope API paths, URLs, and parameter names.",
            parameters={
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
            handler=js_analyze,
            action="recon",
        ),
        ToolSpec(
            name="api_discover",
            description="Probe common OpenAPI, GraphQL, actuator, and API version paths on an in-scope base URL.",
            parameters={
                "type": "object",
                "properties": {
                    "base_url": {"type": "string"},
                    "max_requests": {"type": "integer"},
                },
                "required": ["base_url"],
            },
            handler=api_discover,
            action="recon",
        ),
        ToolSpec(
            name="auth_compare",
            description="Send the same GET/HEAD request as two configured identities and diff status, length, and JSON keys. Secrets stay in config and are never returned.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "identity_a": {"type": "string"},
                    "identity_b": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
                    "body": {},
                },
                "required": ["url", "identity_a", "identity_b"],
            },
            handler=auth_compare,
            action="recon",
        ),
        ToolSpec(
            name="auth_matrix",
            description="Test all configured identity pairs on one in-scope URL and return the authorization differential matrix.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "identities": {"type": "array", "items": {"type": "string"}},
                    "max_pairs": {"type": "integer"},
                    "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]},
                    "body": {},
                },
                "required": ["url"],
            },
            handler=auth_matrix,
            action="recon",
        ),
        ToolSpec(
            name="subdomain_enum",
            description="Enumerate subdomains via certificate transparency plus a bounded DNS wordlist. Only in-scope results are returned.",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "wordlist": {"type": "string"},
                    "use_ct": {"type": "boolean"},
                    "max_hosts": {"type": "integer"},
                },
                "required": ["domain"],
            },
            handler=subdomain_enum,
            action="recon",
        ),
    ]


def _identity_session(ctx: ToolContext, name: str) -> tuple[dict[str, str] | None, str]:
    """Return request headers for an identity, bootstrapping a login session if configured."""
    item = (ctx.config.identities or {}).get(name)
    if not isinstance(item, dict):
        return None, f"unknown identity {name!r}"
    cache = getattr(ctx, "_identity_sessions", None)
    if cache is None:
        cache = {}
        setattr(ctx, "_identity_sessions", cache)
    if name in cache:
        return dict(cache[name]), ""
    headers = item.get("headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    headers = {str(k): os.path.expandvars(str(v)) for k, v in headers.items()}
    recipe = item.get("login")
    if isinstance(recipe, dict) and recipe.get("url"):
        login_url = str(recipe["url"])
        login_method = str(recipe.get("method") or "POST").upper()
        if login_method not in {"GET", "HEAD"} and not ctx.config.allow_active:
            return None, "identity login requires --allow-active"
        if login_method not in {"GET", "HEAD"} and not ctx.scope.action_allowed("write"):
            return None, "scope does not allow the identity login write"
        jar = CookieJar()
        login_ctx = copy.copy(ctx)
        login_ctx.cookies = jar
        body = recipe.get("body") or {}
        body_format = "form" if recipe.get("form") or str(recipe.get("body_format") or "").lower() == "form" else ""
        result, _ = _fetch(
            login_ctx,
            login_url,
            recipe.get("headers") if isinstance(recipe.get("headers"), dict) else None,
            method=login_method,
            body=body,
            body_format=body_format,
        )
        if result.is_error:
            return None, f"login request failed: {result.content[:300]}"
        host = (urlsplit(login_url).hostname or "").lower()
        cookie = jar.header(host)
        if cookie:
            headers["Cookie"] = cookie
        if not headers:
            return None, "login succeeded but produced no cookies or headers"
    if not headers:
        return None, f"identity {name!r} has no headers or login recipe"
    cache[name] = dict(headers)
    return headers, ""


def _json_keys(body: str) -> set[str]:
    try:
        parsed = json.loads(body)
    except Exception:
        return set()
    if isinstance(parsed, dict):
        return set(parsed)
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return set(parsed[0])
    return set()


def _crtsh(domain: str) -> set[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "redloop/0.4 (authorized-recon)"})
    with urllib.request.urlopen(req, timeout=20) as response:
        rows = json.loads(response.read().decode("utf-8", "replace"))
    hosts = set()
    for row in rows:
        for name in str(row.get("name_value") or "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith("." + domain) or name == domain:
                hosts.add(name)
    return hosts


BUILTIN_WORDLIST_ALIASES = {
    "common", "default", "builtin", "short", "subdomains", "top", "quick",
}


def _wordlist(path: Any) -> list[str]:
    if not path:
        return BUILTIN_SUBDOMAINS
    name = str(path).strip()
    if name.lower() in BUILTIN_WORDLIST_ALIASES:
        return BUILTIN_SUBDOMAINS
    candidate = PathLike(name)
    if candidate is None or not candidate.is_file():
        raise FileNotFoundError(f"wordlist not found: {name}")
    text = candidate.read_text(encoding="utf-8", errors="replace")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def PathLike(value: Any):
    from pathlib import Path
    return Path(str(value)).expanduser() if value else None
