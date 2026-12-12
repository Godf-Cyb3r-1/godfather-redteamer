"""Redaction helpers for evidence, logs, and terminal display.

The goal is to keep credentials out of the model transcript and out of
evidence files by default. Raw capture is opt-in and explicit.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
}

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "pass",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "private_key",
    "client_secret",
    "authorization",
    "cookie",
    "session",
    "sessionid",
    "csrf",
    "xsrf",
}

SENSITIVE_QUERY = {"token", "key", "api_key", "apikey", "secret", "password", "signature", "sig", "code"}

_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_BASIC_RE = re.compile(r"(?i)\b(basic\s+)([A-Za-z0-9+/=]{8,})")
_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?token|client[_-]?secret)"
    r"(\s*[:=]\s*)([^\s\"',;&]{4,})"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
    re.S,
)

REDACTED = "[REDACTED]"


def redact_value(value: str) -> str:
    if not value:
        return value
    value = _PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", value)
    value = _BEARER_RE.sub(lambda m: m.group(1) + REDACTED, value)
    value = _BASIC_RE.sub(lambda m: m.group(1) + REDACTED, value)
    value = _KV_RE.sub(lambda m: m.group(1) + m.group(2) + REDACTED, value)
    return value


def redact_text(text: str) -> str:
    return redact_value(text)


def redact_headers(headers: Any) -> Any:
    """Accepts a dict or a list of [name, value] pairs."""
    if isinstance(headers, dict):
        return {
            k: (REDACTED if k.lower() in SENSITIVE_HEADERS else redact_value(str(v)))
            for k, v in headers.items()
        }
    if isinstance(headers, list):
        out = []
        for item in headers:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                k, v = item
                out.append([k, REDACTED if str(k).lower() in SENSITIVE_HEADERS else redact_value(str(v))])
            else:
                out.append(item)
        return out
    return headers


def redact_json(obj: Any, depth: int = 0) -> Any:
    if depth > 20:
        return "[DEPTH LIMIT]"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = REDACTED
            else:
                out[k] = redact_json(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [redact_json(v, depth + 1) for v in obj]
    if isinstance(obj, str):
        return redact_value(obj)
    return obj


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_value(url)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, _ = userinfo.split(":", 1)
            netloc = f"{user}:{REDACTED}@{host}"
        else:
            netloc = f"{userinfo}@{host}"
    query = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        query.append((k, REDACTED if k.lower() in SENSITIVE_QUERY else v))
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), parts.fragment))


def redact_args(args: Any) -> Any:
    """Redact tool arguments for display while preserving shape."""
    if isinstance(args, dict):
        out = {}
        for k, v in args.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = REDACTED
            elif str(k).lower() in {"url", "uri"} and isinstance(v, str):
                out[k] = redact_url(v)
            elif str(k).lower() in {"headers"}:
                out[k] = redact_headers(v)
            elif str(k).lower() in {"body", "data", "content"} and isinstance(v, str):
                out[k] = _redact_body(v)
            else:
                out[k] = redact_args(v)
        return out
    if isinstance(args, list):
        return [redact_args(v) for v in args]
    if isinstance(args, str):
        return redact_value(args)
    return args


def _redact_body(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.dumps(redact_json(json.loads(text)), ensure_ascii=False)
        except Exception:
            pass
    return redact_value(text)


def redact_body(text: str, content_type: str = "") -> str:
    if "json" in content_type.lower():
        return _redact_body(text)
    return redact_value(text)
