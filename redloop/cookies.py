"""Minimal in-memory cookie jar for authenticated HTTP flows."""

from __future__ import annotations

from typing import Any


class CookieJar:
    def __init__(self):
        self._cookies: dict[str, dict[str, str]] = {}

    def update(self, host: str, set_cookie_headers: list[str]) -> None:
        host = (host or "").lower()
        jar = self._cookies.setdefault(host, {})
        for header in set_cookie_headers or []:
            first = str(header).split(";", 1)[0]
            if "=" not in first:
                continue
            name, value = first.split("=", 1)
            name = name.strip()
            if name:
                jar[name] = value.strip()

    def header(self, host: str) -> str:
        jar = self._cookies.get((host or "").lower()) or {}
        return "; ".join(f"{name}={value}" for name, value in sorted(jar.items()))

    def set(self, host: str, name: str, value: str) -> None:
        """Set one cookie directly (used by fixation and replay probes)."""
        if not name:
            return
        jar = self._cookies.setdefault((host or "").lower(), {})
        jar[str(name)] = str(value)

    def get(self, host: str, name: str) -> str | None:
        jar = self._cookies.get((host or "").lower()) or {}
        return jar.get(str(name))

    def clear(self, host: str | None = None) -> None:
        if host:
            self._cookies.pop(host.lower(), None)
        else:
            self._cookies.clear()

    def export(self) -> dict[str, Any]:
        return {host: dict(values) for host, values in self._cookies.items()}
