"""Error translation helpers.

All SDK/transport failures become plain dictionaries so an agent can branch on
``error.code`` (and ``retryable``) instead of parsing prose.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import instabox


class ToolError(Exception):
    """A user-facing tool error with a stable machine-readable code."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "tool_error",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}

    def payload(self) -> Dict[str, Any]:
        error: Dict[str, Any] = {"code": self.code, "message": str(self)}
        for key, value in self.details.items():
            if key not in error:
                error[key] = value
        return {"ok": False, "error": error}


def api_error_details(exc: BaseException) -> Dict[str, Any]:
    """Turn an instabox SDK exception into a JSON-safe error object."""
    if isinstance(exc, instabox.APIError):
        return {
            "type": type(exc).__name__,
            "code": getattr(exc, "code", "api_error"),
            "message": getattr(exc, "message", str(exc)),
            "status": getattr(exc, "status", None),
            "retryable": bool(getattr(exc, "retryable", False)),
            "retry_after_seconds": getattr(exc, "retry_after", None),
            "request_id": getattr(exc, "request_id", None),
            "operation_id": getattr(exc, "operation_id", None),
        }
    if isinstance(exc, instabox.WaitTimeoutError):
        return {
            "type": type(exc).__name__,
            "code": "wait_timeout",
            "message": str(exc),
            "retryable": True,
        }
    if isinstance(exc, instabox.APIConnectionError):
        return {
            "type": type(exc).__name__,
            "code": "connection_error",
            "message": str(exc),
            "retryable": True,
        }
    if isinstance(exc, ToolError):
        return exc.payload()["error"]
    return {
        "type": type(exc).__name__,
        "code": "internal_error",
        "message": str(exc),
        "retryable": False,
    }


def exception_result(exc: BaseException, *, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build the structured payload for a failed single operation."""
    payload: Dict[str, Any] = {"ok": False}
    if context:
        payload.update(context)
    payload["error"] = api_error_details(exc)
    return payload
