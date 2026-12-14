"""Protocol and artifact surface: source maps, HTTP/2, APK, buckets, passive DNS."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .base import ToolContext, ToolResult, ToolSpec
from ..util import ensure_dir, json_dumps

URL_RE = re.compile(r"https?://[^\s\"'`<>]+", re.I)
PATH_RE = re.compile(
    r'["\'`](/(?:api|v\d|graphql|rest|internal|admin|auth|oauth|user|billing|invoice|upload|files|debug)[A-Za-z0-9_\-./?=&%{}:]*)["\'`]',
    re.I,
)
SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("firebase", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com", re.I)),
]
PERMISSION_RE = re.compile(r"android\.permission\.[A-Z0-9_]+")
PACKAGE_RE = re.compile(r"\b(?:package\s*=\s*[\"']?)([a-zA-Z][\w]*(?:\.[a-zA-Z][\w]*){2,})", re.I)
DOMAIN_PACKAGE_RE = re.compile(r"\b([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,})\b")
NATIVE_RE = re.compile(r"lib/([^/]+)/")


def _json(content: str) -> dict[str, Any]:
    try:
        value = json.loads(content)
        return value if isinstance(value, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _http(
    ctx: ToolContext,
    url: str,
    method: str = "GET",
    body: Any = None,
    headers: dict[str, str] | None = None,
    preview_bytes: int = 40_000,
    max_bytes: int = 2_000_000,
) -> tuple[Any, dict[str, Any]]:
    result = ctx.registry.execute(
        "http_request",
        {
            "url": url,
            "method": method,
            "headers": headers or {},
            "body": body,
            "timeout": 25,
            "preview_bytes": preview_bytes,
            "max_bytes": max_bytes,
        },
        ctx,
    )
    return result, _json(result.content)


def _redact(value: str) -> str:
    if len(value) <= 10:
        return "***"
    return value[:6] + "…" + value[-4:]


def _find_secrets(text: str) -> list[dict[str, str]]:
    found: dict[str, str] = {}
    for name, pattern in SECRET_PATTERNS:
        match = pattern.search(text or "")
        if match:
            found[name] = _redact(match.group(0))
    return [{"type": key, "value": value} for key, value in found.items()]


def _strings(data: bytes) -> str:
    ascii_text = " ".join(re.findall(r"[\x20-\x7e]{4,}", data.decode("latin-1", "ignore")))
    utf16_text = data.decode("utf-16-le", "ignore")
    utf16_text = " ".join(re.findall(r"[\x20-\x7e]{4,}", utf16_text))
    return ascii_text + "\n" + utf16_text


def _recv_exact(sock: Any, size: int) -> bytes:
    chunks = []
    while size > 0:
        chunk = sock.recv(size)
        if not chunk:
            break
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


class _ScopedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, ctx: ToolContext):
        self.ctx = ctx

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            resolved = sorted({info[4][0] for info in socket.getaddrinfo(host, port)})
        except OSError:
            resolved = []
        if not self.ctx.scope.check_url(newurl, resolved_ips=resolved).allowed:
            raise urllib.error.HTTPError(newurl, 403, "redirect left the authorized scope", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _scoped_download(
    ctx: ToolContext,
    url: str,
    target: Path,
    cap: int = 200_000_000,
    headers: dict[str, str] | None = None,
) -> int:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        resolved = sorted({info[4][0] for info in socket.getaddrinfo(host, port)})
    except OSError:
        resolved = []
    decision = ctx.scope.check_url(url, resolved_ips=resolved)
    if not decision.allowed:
        raise ValueError(f"SCOPE DENIED: {decision.reason}")
    ctx.scope.rate_limiter.reserve(host)
    opener = urllib.request.build_opener(_ScopedRedirect(ctx))
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "redloop/0.1 (authorized-assessment)", **(headers or {})},
    )
    with opener.open(request, timeout=60) as response:
        raw = response.read(cap + 1)
    if len(raw) > cap:
        raise ValueError(f"download exceeds the {cap} byte cap")
    target.write_bytes(raw)
    return len(raw)


def build_protocol_tools() -> list[ToolSpec]:
    def js_sourcemap(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        url = str(args.get("url") or "").strip()
        if not url:
            return ToolResult("url is required", is_error=True)
        if url.endswith(".map"):
            candidates = [url]
        else:
            parts = urllib.parse.urlsplit(url)
            candidates = [
                urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path + ".map", parts.query, "")),
                url,
            ]
        result = None
        payload: dict[str, Any] = {}
        used = ""
        headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        for candidate in candidates:
            result, payload = _http(
                ctx,
                candidate,
                "GET",
                headers=headers,
                preview_bytes=5_000_000,
                max_bytes=6_000_000,
            )
            if not result.is_error and payload.get("status") == 200:
                used = candidate
                break
        if result is None or result.is_error:
            return result or ToolResult("source map fetch failed", is_error=True)
        body = str(payload.get("body_preview") or "")
        try:
            source_map = json.loads(body)
        except json.JSONDecodeError:
            return ToolResult(
                json_dumps({"url": used or url, "status": payload.get("status"), "is_source_map": False, "body_preview": body[:1000]}),
                is_error=False,
            )
        sources = [str(item) for item in (source_map.get("sources") or [])][:500]
        contents = [str(item) for item in (source_map.get("sourcesContent") or []) if item]
        joined = "\n".join(contents)
        urls = sorted(set(URL_RE.findall(joined)))[:100]
        paths = sorted(set(PATH_RE.findall(joined)))[:100]
        secrets = _find_secrets(joined)
        saved = []
        if bool(args.get("save", True)) and contents:
            root = ensure_dir(Path(ctx.engagement_dir) / "sourcemaps" / hashlib.sha256((used or url).encode()).hexdigest()[:12])
            for index, (name, content) in enumerate(zip(sources, contents)):
                safe = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(name).name or f"source-{index}.js")
                if safe in {"", ".", ".."}:
                    safe = f"source-{index}.js"
                target = root / safe
                try:
                    target.write_text(content[:2_000_000], encoding="utf-8", errors="replace")
                    saved.append(str(target))
                except OSError:
                    continue
        return ToolResult(
            json_dumps(
                {
                    "url": used or url,
                    "status": payload.get("status"),
                    "is_source_map": True,
                    "sources": sources,
                    "sources_count": len(sources),
                    "saved_count": len(saved),
                    "saved_dir": str(Path(saved[0]).parent) if saved else "",
                    "urls": urls,
                    "paths": paths,
                    "secrets": secrets,
                    "evidence_id": payload.get("evidence_id"),
                    "differential": bool(paths or urls or secrets),
                }
            )
        )

    def http2_probe(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        raw_url = str(args.get("url") or "").strip()
        host = str(args.get("host") or "").strip()
        port = int(args.get("port") or 0)
        if raw_url:
            parts = urllib.parse.urlsplit(raw_url)
            host = host or (parts.hostname or "")
            port = port or parts.port or (443 if parts.scheme == "https" else 80)
        if not host:
            return ToolResult("url or host is required", is_error=True)
        port = port or 443
        decision = ctx.scope.check_host(host, port=port)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        try:
            resolved = sorted({info[4][0] for info in socket.getaddrinfo(host, port)})
        except OSError:
            resolved = []
        decision = ctx.scope.check_host(host, port=port, resolved_ips=resolved)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED after resolution: {decision.reason}", is_error=True)

        try:
            ctx.scope.rate_limiter.reserve(host)
        except Exception as exc:  # noqa: BLE001 - rate limiter is a scope control
            return ToolResult(f"RATE LIMIT: {exc}", is_error=True)
        timeout = min(max(float(args.get("timeout") or 5), 1), 15)
        tls_alpn = ""
        h2 = False
        settings: list[dict[str, int]] = []
        error = ""
        if port in {443, 8443} or raw_url.startswith("https://"):
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            try:
                ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])
                with socket.create_connection((host, port), timeout=timeout) as sock:
                    with ssl_ctx.wrap_socket(sock, server_hostname=host) as tls:
                        tls_alpn = tls.selected_alpn_protocol() or ""
                        if tls_alpn == "h2":
                            tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                            header = _recv_exact(tls, 9)
                            if len(header) == 9:
                                length = int.from_bytes(header[:3], "big")
                                frame_type = header[3]
                                payload = _recv_exact(tls, length) if length else b""
                                h2 = frame_type == 4
                                if frame_type == 4:
                                    for offset in range(0, len(payload) - 5, 6):
                                        setting_id, value = struct.unpack(">HI", payload[offset : offset + 6])
                                        settings.append({"id": setting_id, "value": value})
                                elif frame_type == 7:
                                    error = "GOAWAY received"
            except (OSError, ssl.SSLError) as exc:
                error = f"{type(exc).__name__}: {exc}"

        h2c = False
        h2c_status = None
        if raw_url:
            settings_payload = struct.pack(">HI", 3, 100)
            header_value = base64.urlsafe_b64encode(settings_payload).decode("ascii").rstrip("=")
            upgrade = ctx.registry.execute(
                "http_request",
                {
                    "url": raw_url,
                    "method": "GET",
                    "headers": {
                        "Connection": "Upgrade, HTTP2-Settings",
                        "Upgrade": "h2c",
                        "HTTP2-Settings": header_value,
                    },
                    "timeout": 15,
                },
                ctx,
            )
            upgrade_payload = _json(upgrade.content)
            h2c_status = upgrade_payload.get("status")
            h2c = h2c_status == 101 or "h2c" in str(upgrade_payload.get("headers") or "").lower()
        return ToolResult(
            json_dumps(
                {
                    "host": host,
                    "port": port,
                    "tls_alpn": tls_alpn,
                    "h2": h2,
                    "settings": settings[:20],
                    "h2c": h2c,
                    "h2c_status": h2c_status,
                    "error": error,
                    "supported": bool(h2 or h2c),
                }
            )
        )

    def apk_analyze(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        raw_path = str(args.get("path") or "").strip()
        url = str(args.get("url") or "").strip()
        if url and not raw_path:
            name = Path(urllib.parse.urlsplit(url).path).name or "app.apk"
            target = ensure_dir(Path(ctx.engagement_dir) / "downloads") / re.sub(r"[^A-Za-z0-9_.-]", "_", name)
            try:
                _scoped_download(
                    ctx,
                    url,
                    target,
                    cap=200_000_000,
                    headers=args.get("headers") if isinstance(args.get("headers"), dict) else None,
                )
                raw_path = str(target)
            except (OSError, ValueError, RuntimeError, urllib.error.URLError) as exc:
                return ToolResult(f"APK download failed: {type(exc).__name__}: {exc}", is_error=True)
        if not raw_path:
            return ToolResult("path or url is required", is_error=True)
        path = Path(raw_path).expanduser()
        if not path.exists() or not path.is_file():
            return ToolResult(f"APK not found: {path}", is_error=True)
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                manifest = archive.read("AndroidManifest.xml") if "AndroidManifest.xml" in names else b""
                dex_names = [name for name in names if name.startswith("classes") and name.endswith(".dex")]
                dex_text = "\n".join(_strings(archive.read(name)) for name in dex_names[:12])
                asset_names = [name for name in names if name.startswith(("assets/", "res/raw/")) and not name.endswith("/")]
                asset_text = "\n".join(
                    _strings(archive.read(name)) for name in asset_names[:40] if archive.getinfo(name).file_size < 2_000_000
                )
                native = sorted({match.group(1) for name in names for match in [NATIVE_RE.search(name)] if match})
        except (zipfile.BadZipFile, OSError, KeyError) as exc:
            return ToolResult(f"APK analysis failed: {type(exc).__name__}: {exc}", is_error=True)
        manifest_text = _strings(manifest)
        combined = "\n".join([manifest_text, dex_text, asset_text])
        permissions = sorted(set(PERMISSION_RE.findall(combined)))[:100]
        package = ""
        match = PACKAGE_RE.search(manifest_text)
        if match:
            package = match.group(1)
        if not package:
            candidates = sorted(set(DOMAIN_PACKAGE_RE.findall(dex_text)), key=len, reverse=True)
            package = next((item for item in candidates if "." in item and not item.startswith(("android.", "java.", "kotlin."))), "")
        urls = sorted(set(URL_RE.findall(combined)))[:200]
        paths = sorted(set(PATH_RE.findall(combined)))[:200]
        secrets = _find_secrets(combined)
        summary_path: Path | None = ensure_dir(Path(ctx.engagement_dir) / "apk") / (path.stem + ".json")
        summary = {
            "path": str(path),
            "package": package,
            "permissions": permissions,
            "urls": urls,
            "paths": paths,
            "secrets": secrets,
            "native_abis": native,
            "entry_count": len(names),
            "dex_count": len(dex_names),
        }
        try:
            summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        except OSError:
            summary_path = None
        return ToolResult(
            json_dumps(
                {
                    **summary,
                    "summary_path": str(summary_path) if summary_path else "",
                    "differential": bool(urls or paths or secrets or permissions),
                }
            )
        )

    def cloud_bucket_probe(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        bucket = str(args.get("bucket") or "").strip().strip("/")
        if not bucket:
            return ToolResult("bucket is required", is_error=True)
        provider = str(args.get("provider") or "auto").lower()
        base_url = str(args.get("base_url") or "").strip().rstrip("/")
        if base_url:
            urls = [f"{base_url}/{bucket}", f"{base_url}/{bucket}?list-type=2"]
        elif provider == "s3":
            urls = [f"https://{bucket}.s3.amazonaws.com/?list-type=2", f"https://s3.amazonaws.com/{bucket}?list-type=2"]
        elif provider == "gcs":
            urls = [f"https://storage.googleapis.com/{bucket}", f"https://{bucket}.storage.googleapis.com/"]
        elif provider == "azure":
            urls = [f"https://{bucket}.blob.core.windows.net/?comp=list", f"https://{bucket}.blob.core.windows.net/?restype=container&comp=list"]
        elif provider == "auto":
            urls = [
                f"https://{bucket}.s3.amazonaws.com/?list-type=2",
                f"https://storage.googleapis.com/{bucket}",
                f"https://{bucket}.blob.core.windows.net/?comp=list",
            ]
        else:
            return ToolResult("provider must be auto, s3, gcs, azure, or use base_url", is_error=True)
        results = []
        skipped = []
        public = []
        for url in urls:
            decision = ctx.scope.check_url(url)
            if not decision.allowed:
                skipped.append({"url": url, "reason": decision.reason})
                continue
            result, payload = _http(ctx, url, "GET", max_bytes=1_000_000)
            body = str(payload.get("body_preview") or "")
            listing = payload.get("status") == 200 and any(
                marker in body for marker in ("<ListBucketResult", "<EnumerationResults", "<Contents>", "<Blob>")
            )
            item = {
                "url": url,
                "status": payload.get("status"),
                "public_listing": listing,
                "bytes": payload.get("body_bytes"),
                "markers": [marker for marker in ("ListBucketResult", "EnumerationResults", "Contents", "Blob") if marker in body],
                "evidence_id": payload.get("evidence_id"),
                "error": result.content[:300] if result.is_error else "",
            }
            results.append(item)
            if listing:
                public.append(item)
        return ToolResult(
            json_dumps(
                {
                    "bucket": bucket,
                    "provider": provider,
                    "results": results,
                    "public_listing": public,
                    "skipped": skipped,
                    "differential": bool(public),
                }
            )
        )

    def passive_dns(ctx: ToolContext, args: dict[str, Any]) -> ToolResult:
        domain = str(args.get("domain") or "").strip().lower().rstrip(".")
        if not domain:
            return ToolResult("domain is required", is_error=True)
        decision = ctx.scope.check_host(domain)
        if not decision.allowed:
            return ToolResult(f"SCOPE DENIED: {decision.reason}", is_error=True)
        types = [str(item).upper() for item in (args.get("types") or ["A", "AAAA", "CNAME", "MX", "NS", "TXT"])][:8]
        use_ct = bool(args.get("use_ct", True))
        subdomains_allowed = ctx.scope.allows_subdomains(domain)
        ct_skipped = bool(use_ct and not subdomains_allowed)
        resolve_public = bool(args.get("resolve_public", True))
        name_values: set[str] = {domain}
        mx_values: set[str] = set()
        records: list[dict[str, Any]] = []
        errors: list[str] = []
        if use_ct and subdomains_allowed:
            try:
                from .external import _crtsh

                name_values.update(_crtsh(domain))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"ct: {type(exc).__name__}: {exc}")
        if resolve_public:
            for record_type in types:
                url = "https://dns.google/resolve?" + urllib.parse.urlencode({"name": domain, "type": record_type})
                try:
                    request = urllib.request.Request(url, headers={"User-Agent": "redloop/0.1 (authorized-recon)"})
                    with urllib.request.urlopen(request, timeout=15) as response:
                        data = json.loads(response.read().decode("utf-8", "replace"))
                except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
                    errors.append(f"dns:{record_type}: {type(exc).__name__}: {exc}")
                    continue
                for answer in data.get("Answer") or []:
                    name = str(answer.get("name") or "").rstrip(".").lower()
                    value = str(answer.get("data") or "").rstrip(".").lower()
                    record = {"name": name, "type": str(answer.get("type")), "ttl": answer.get("TTL"), "data": value}
                    records.append(record)
                    record_type = record["type"]
                    if record_type in {"15", "MX"}:
                        if value:
                            mx_values.add(value)
                    else:
                        if name:
                            name_values.add(name)
                        if record_type in {"5", "CNAME", "2", "NS"} and value:
                            name_values.add(value)
        try:
            addresses = sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
        except OSError as exc:
            addresses = []
            errors.append(f"getaddrinfo: {exc}")
        after = ctx.scope.check_host(domain, resolved_ips=addresses)
        if not after.allowed:
            return ToolResult(f"SCOPE DENIED after resolution: {after.reason}", is_error=True)
        from ..targets import normalize_host, normalize_hosts

        name_hosts = set()
        for value in name_values:
            host, reason = normalize_host(value)
            if not reason:
                name_hosts.add(host)
        mx_only = set()
        for value in mx_values:
            host, reason = normalize_host(value)
            if not reason and host not in name_hosts:
                mx_only.add(host)
        normalized = normalize_hosts(sorted(name_values), ctx.scope, mx_only=mx_only)
        in_scope = normalized["accepted"]
        if ctx.graph is not None:
            from ..world.projector import GraphProjector

            projector = GraphProjector(ctx.graph, ctx.scope)
            for host in in_scope:
                projector.project_host_hint(host, "passive_dns")
            if addresses:
                projector.project_tool(
                    ctx.session,
                    "dns_lookup",
                    {"host": domain},
                    json_dumps({"host": domain, "addresses": addresses}),
                )
        return ToolResult(
            json_dumps(
                {
                    "domain": domain,
                    "records": records[:500],
                    "addresses": addresses,
                    "hosts": in_scope[:1000],
                    "host_count": len(in_scope),
                    "mx_only": sorted(mx_only)[:100],
                    "rejected": normalized["rejected"][:100],
                    "errors": errors[:20],
                    "differential": len(in_scope) > 1,
                    "subdomains_allowed": subdomains_allowed,
                    "ct_skipped": ct_skipped,
                }
            )
        )

    return [
        ToolSpec(
            name="js_sourcemap",
            description="Fetch a JavaScript source map, extract sources/routes/secrets, and save the reconstructed sources.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                    "save": {"type": "boolean"},
                },
                "required": ["url"],
            },
            handler=js_sourcemap,
            action="recon",
        ),
        ToolSpec(
            name="http2_probe",
            description="Check HTTP/2 over TLS ALPN, parse the server SETTINGS frame, and test h2c upgrade.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "host": {"type": "string"},
                    "port": {"type": "integer"},
                    "timeout": {"type": "number"},
                },
            },
            handler=http2_probe,
            action="recon",
        ),
        ToolSpec(
            name="apk_analyze",
            description="Inspect an APK for package/permissions, URLs, API paths, native ABIs, and redacted secret indicators.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                },
            },
            handler=apk_analyze,
            action="local",
        ),
        ToolSpec(
            name="cloud_bucket_probe",
            description="Check S3, GCS, or Azure blob endpoints for anonymous bucket listing; skip out-of-scope providers.",
            parameters={
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "provider": {"type": "string", "enum": ["auto", "s3", "gcs", "azure"]},
                    "base_url": {"type": "string"},
                },
                "required": ["bucket"],
            },
            handler=cloud_bucket_probe,
            action="local",
        ),
        ToolSpec(
            name="passive_dns",
            description="Passive DNS and certificate-transparency inventory for an in-scope domain.",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string"},
                    "types": {"type": "array", "items": {"type": "string"}},
                    "use_ct": {"type": "boolean"},
                    "resolve_public": {"type": "boolean"},
                },
                "required": ["domain"],
            },
            handler=passive_dns,
            action="recon",
        ),
    ]
