"""Pure-Python fallback for the Aegis scope-broker MCP server."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..mcp_base import StdioServer, fail, json_text, ok, tool


def _scope_dir() -> Path:
    return Path(os.environ.get("SCOPE_DIR") or (Path.home() / ".config" / "opencode" / "scopes")).expanduser().resolve()


def _audit_log() -> Path:
    explicit = os.environ.get("SCOPE_AUDIT_LOG")
    if explicit:
        return Path(explicit).expanduser().resolve()
    home = Path(os.environ.get("REDLOOP_HOME") or (Path.home() / ".redloop")).expanduser()
    return (home / "logs" / "scope-audit.jsonl").resolve()


def _allow_mutating() -> bool:
    return os.environ.get("SCOPE_ALLOW_MUTATING") == "1"


class ScopeState:
    def __init__(self) -> None:
        self.current: dict[str, Any] | None = None

    def audit(self, entry: dict[str, Any]) -> None:
        try:
            path = _audit_log()
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}, default=str) + "\n")
        except Exception:
            pass

    def normalize(self, obj: Any, source: str) -> dict[str, Any]:
        if not isinstance(obj, dict):
            raise ValueError("scope must be an object")
        if not isinstance(obj.get("inScope"), list):
            raise ValueError("scope.inScope must be an array")
        if obj.get("outOfScope") is not None and not isinstance(obj.get("outOfScope"), list):
            raise ValueError("scope.outOfScope must be an array")
        return {
            "programId": str(obj.get("programId") or "unnamed"),
            "inScope": [str(item) for item in obj.get("inScope") or []],
            "outOfScope": [str(item) for item in (obj.get("outOfScope") or [])],
            "allowedTestTypes": [str(item) for item in (obj.get("allowedTestTypes") or [])]
            if isinstance(obj.get("allowedTestTypes"), list)
            else [],
            "source": source or "inline",
            "loadedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "raw": obj,
        }

    def load_file(self, file_name: str) -> dict[str, Any]:
        root = _scope_dir()
        target = (root / file_name).resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"scope path must stay inside SCOPE_DIR ({root})") from exc
        return self.normalize(json.loads(target.read_text(encoding="utf-8")), str(target))


def _parse_pattern(raw: str) -> dict[str, str] | None:
    text = raw.strip().lower()
    if not text:
        return None
    scheme = ""
    if "://" in text:
        scheme, text = text.split("://", 1)
        scheme = scheme.split(":", 1)[0]
    if "/" in text:
        host, path = text.split("/", 1)
        path = "/" + path
    else:
        host, path = text, "/"
    if ":" in host:
        host = host.rsplit(":", 1)[0]
    host = host.rstrip(".")
    if not host:
        return None
    path = path.rstrip("/") or "/"
    if path == "/*":
        path = "/"
    return {"scheme": scheme, "host": host, "path": path}


def _parse_target(raw: str) -> dict[str, str]:
    text = str(raw).strip()
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    return {
        "scheme": parts.scheme.lower(),
        "host": (parts.hostname or "").lower().rstrip("."),
        "path": (parts.path.rstrip("/") or "/"),
        "href": text,
    }


def _host_matches(pattern: dict[str, str], target: dict[str, str]) -> bool:
    host = pattern["host"]
    if host.startswith("*."):
        suffix = host[2:]
        return target["host"] == suffix or target["host"].endswith("." + suffix)
    return target["host"] == host


def _path_matches(pattern: dict[str, str], target: dict[str, str]) -> bool:
    if pattern["path"] == "/":
        return True
    return target["path"] == pattern["path"] or target["path"].startswith(pattern["path"] + "/")


def evaluate(current: dict[str, Any] | None, value: Any) -> dict[str, Any]:
    if not current:
        return {"allowed": False, "reason": "no scope loaded (fail closed)"}
    try:
        target = _parse_target(value)
    except Exception:
        return {"allowed": False, "reason": "invalid target URL"}
    for raw in current.get("outOfScope") or []:
        pattern = _parse_pattern(raw)
        if not pattern:
            continue
        if pattern["scheme"] and pattern["scheme"] != target["scheme"]:
            continue
        if _host_matches(pattern, target) and _path_matches(pattern, target):
            return {"allowed": False, "reason": f"out of scope: {raw}", "target": target}
    if not current.get("inScope"):
        return {"allowed": False, "reason": "empty inScope list (fail closed)", "target": target}
    for raw in current.get("inScope") or []:
        pattern = _parse_pattern(raw)
        if not pattern:
            continue
        if pattern["scheme"] and pattern["scheme"] != target["scheme"]:
            continue
        if _host_matches(pattern, target) and _path_matches(pattern, target):
            return {
                "allowed": True,
                "reason": f"matched: {raw}",
                "target": target,
                "matched": raw,
            }
    return {"allowed": False, "reason": "target does not match any inScope entry", "target": target}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _do_fetch(url: str, method: str, headers: dict[str, str], body: Any, max_bytes: int, state: ScopeState) -> tuple[str, bool]:
    idempotent = method in {"GET", "HEAD", "OPTIONS"}
    if not idempotent and not _allow_mutating():
        state.audit({"tool": "guarded_fetch", "url": url, "method": method, "allowed": False, "reason": "mutating method disabled"})
        return (
            f"Refused: {method} is state-changing. Set SCOPE_ALLOW_MUTATING=1 and re-check the engagement rules before enabling it.",
            True,
        )
    data = body.encode("utf-8") if isinstance(body, str) and not idempotent else None
    opener = urllib.request.build_opener(_NoRedirect())
    hops = 0
    final_url = url
    while True:
        gate = evaluate(state.current, final_url)
        state.audit(
            {
                "tool": "guarded_fetch",
                "url": final_url,
                "method": method,
                "hop": hops,
                "allowed": gate["allowed"],
                "reason": gate["reason"],
            }
        )
        if not gate["allowed"]:
            return (f"Blocked by scope: {gate['reason']} ({final_url})", True)
        request = urllib.request.Request(final_url, data=data, method=method)
        for key, value in (headers or {}).items():
            request.add_header(str(key), str(value))
        try:
            with opener.open(request, timeout=30) as response:
                raw = response.read(max_bytes + 1)
                status = response.status
                status_text = getattr(response, "reason", "") or ""
                response_headers = dict(response.headers.items())
                final_response_url = response.geturl() or final_url
                location = response.headers.get("location")
        except urllib.error.HTTPError as exc:
            raw = exc.read(max_bytes + 1) if exc.fp else b""
            status = exc.code
            status_text = str(exc.reason or "")
            response_headers = dict(exc.headers.items()) if exc.headers else {}
            location = exc.headers.get("location") if exc.headers else None
            final_response_url = final_url
        if 300 <= status < 400 and location:
            hops += 1
            if hops > 4:
                return ("Error: too many redirects", True)
            final_url = urljoin(final_url, location)
            continue
        body_text = raw[:max_bytes].decode("utf-8", "replace")
        out = {
            "url": final_url,
            "status": status,
            "statusText": status_text,
            "redirected": hops > 0,
            "headers": response_headers,
            "bytes": len(raw),
            "truncated": len(raw) > max_bytes,
            "body": body_text,
        }
        return json_text(out), False


def build_server() -> StdioServer:
    state = ScopeState()

    def scope_set(args: dict[str, Any]) -> tuple[str, bool]:
        try:
            if args.get("scope"):
                state.current = state.normalize(args["scope"], "inline")
            elif args.get("file"):
                state.current = state.load_file(str(args["file"]))
            else:
                raise ValueError("provide either `file` or `scope`")
            state.audit({"tool": "scope_set", "programId": state.current["programId"], "source": state.current["source"]})
            return ok(
                {
                    "loaded": state.current["programId"],
                    "source": state.current["source"],
                    "inScope": len(state.current["inScope"]),
                    "outOfScope": len(state.current["outOfScope"]),
                    "allowedTestTypes": state.current["allowedTestTypes"],
                    "note": "WARNING: empty inScope means every target is denied" if not state.current["inScope"] else None,
                }
            )
        except Exception as exc:
            return fail(f"Error: {exc}")

    def scope_status(_args: dict[str, Any]) -> tuple[str, bool]:
        if not state.current:
            return ok({"loaded": False, "scopeDir": str(_scope_dir()), "auditLog": str(_audit_log())})
        current = state.current
        return ok(
            {
                "loaded": True,
                "programId": current["programId"],
                "source": current["source"],
                "loadedAt": current["loadedAt"],
                "inScope": current["inScope"],
                "outOfScope": current["outOfScope"],
                "allowedTestTypes": current["allowedTestTypes"],
                "scopeDir": str(_scope_dir()),
                "auditLog": str(_audit_log()),
            }
        )

    def scope_check(args: dict[str, Any]) -> tuple[str, bool]:
        result = evaluate(state.current, args.get("url"))
        state.audit({"tool": "scope_check", "url": args.get("url"), "allowed": result["allowed"], "reason": result["reason"]})
        return ok(result)

    def scope_list_files(_args: dict[str, Any]) -> tuple[str, bool]:
        root = _scope_dir()
        try:
            files = sorted(path.name for path in root.iterdir() if path.suffix == ".json")
        except OSError as exc:
            return fail(f"Error: cannot read SCOPE_DIR {root}: {exc}")
        return ok({"scopeDir": str(root), "files": files})

    def guarded_fetch(args: dict[str, Any]) -> tuple[str, bool]:
        url = str(args.get("url") or "")
        method = str(args.get("method") or "GET").upper()
        headers = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        body = args.get("body")
        try:
            max_bytes = min(int(args.get("maxBytes") or 1_048_576), 8_388_608)
        except (TypeError, ValueError):
            max_bytes = 1_048_576
        try:
            return _do_fetch(url, method, {str(k): str(v) for k, v in headers.items()}, body, max_bytes, state)
        except Exception as exc:
            return fail(f"Error: {exc}")

    tools = [
        tool(
            "scope_set",
            "Load an engagement scope from a JSON file inside SCOPE_DIR, or from an inline scope object. Replaces the active scope.",
            {"file": {"type": "string"}, "scope": {"type": "object"}},
        ),
        tool("scope_status", "Show the currently loaded scope and its source."),
        tool(
            "scope_check",
            "Check whether a URL is in the loaded scope. Returns allowed, the matched rule, and the reason.",
            {"url": {"type": "string"}},
            ["url"],
        ),
        tool(
            "guarded_fetch",
            "Fetch an in-scope URL through the scope gate. Refuses out-of-scope targets, follows redirects only after re-checking each hop, and writes an audit entry. Mutating methods require SCOPE_ALLOW_MUTATING=1.",
            {
                "url": {"type": "string"},
                "method": {"type": "string"},
                "headers": {"type": "object"},
                "body": {"type": "string"},
                "maxBytes": {"type": "number"},
            },
            ["url"],
        ),
        tool("scope_list_files", "List JSON scope files available in SCOPE_DIR."),
    ]
    handlers = {
        "scope_set": scope_set,
        "scope_status": scope_status,
        "scope_check": scope_check,
        "scope_list_files": scope_list_files,
        "guarded_fetch": guarded_fetch,
    }
    if os.environ.get("SCOPE_FILE"):
        try:
            state.current = state.load_file(os.environ["SCOPE_FILE"])
        except Exception as exc:
            import sys

            print(f"[scope-broker] failed to load SCOPE_FILE: {exc}", file=sys.stderr)
    return StdioServer("aegis-scope-broker", "0.1.0", tools, handlers)


def main() -> None:
    build_server().serve()


if __name__ == "__main__":
    main()
