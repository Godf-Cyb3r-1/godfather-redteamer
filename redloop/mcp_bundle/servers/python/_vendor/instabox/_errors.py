from __future__ import annotations

from typing import Any, Optional

from ._types import retry_after_seconds


class InstaboxError(Exception):
    """Base class of every error the SDK raises."""


class APIError(InstaboxError):
    """A non-2xx response, or a failed operation, with the API's error fields."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status: Optional[int] = None,
        request_id: Optional[str] = None,
        retryable: bool = False,
        operation_id: Optional[str] = None,
        retry_after: Optional[float] = None,
        body: Any = None,
    ) -> None:
        self.message = message
        self.code = code
        self.status = status
        self.request_id = request_id
        self.retryable = retryable
        self.operation_id = operation_id
        self.retry_after = retry_after
        self.body = body
        super().__init__(str(self))

    def __str__(self) -> str:
        s = self.code
        if self.message:
            s += ": " + self.message
        if self.operation_id:
            s += f" (operation {self.operation_id})"
        if self.request_id:
            s += f" [request {self.request_id}]"
        return s

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(code={self.code!r}, message={self.message!r}, "
            f"status={self.status!r}, request_id={self.request_id!r}, "
            f"retryable={self.retryable!r}, operation_id={self.operation_id!r}, "
            f"retry_after={self.retry_after!r})"
        )


class BadRequestError(APIError):
    """400."""


class AuthenticationError(APIError):
    """401, or no API key configured (code ``missing_api_key``)."""


class PermissionDeniedError(APIError):
    """403."""


class NotFoundError(APIError):
    """404."""


class ConflictError(APIError):
    """409, e.g. ``machine_not_running`` or ``operation_conflict``."""


class RateLimitError(APIError):
    """429."""


class ServerError(APIError):
    """5xx."""


class OperationFailedError(APIError):
    """An operation ended in state ``failed``; the fields are the operation's error."""


class WaitTimeoutError(InstaboxError, TimeoutError):
    """A wait for an operation or a ready sandbox ran out of time."""


_BY_STATUS = {
    400: BadRequestError,
    401: AuthenticationError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    429: RateLimitError,
}

_CODE_FOR_STATUS = {
    400: "bad_request",
    401: "unauthenticated",
    403: "permission_denied",
    404: "not_found",
    429: "quota_exceeded",
}

_GATEWAY_STATUS = {502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout"}


def error_from_response(
    status: int, body: Any, text: str, retry_after: Optional[float] = None
) -> APIError:
    cls = _BY_STATUS.get(status, ServerError if status >= 500 else APIError)
    err = body.get("error") if isinstance(body, dict) else None
    if isinstance(err, dict) and err.get("code"):
        return cls(
            err.get("message") or "",
            code=err["code"],
            status=status,
            request_id=err.get("requestId") or None,
            retryable=bool(err.get("retryable")),
            operation_id=err.get("operationId"),
            retry_after=retry_after if retry_after is not None else retry_after_seconds(err),
            body=body,
        )
    gateway = status in (502, 503, 504)
    msg = text.strip()
    if gateway or msg.startswith("<"):
        # Not the API's answer: a proxy's page (the load balancer's HTML
        # 502 when an API server restarts or drops the connection).
        msg = ""
    if len(msg) > 200:
        msg = msg[:200] + "…"
    code = _CODE_FOR_STATUS.get(status, "internal" if status >= 500 else "bad_request")
    if gateway:
        code = "host_unavailable"
        msg = (
            f"{status} {_GATEWAY_STATUS[status]} from the load balancer in front of the API: "
            "the API server did not answer (it may be restarting); try again, "
            "and for an exec check whether the command ran"
        )
    return cls(
        msg or f"HTTP {status}",
        code=code,
        status=status,
        retryable=gateway,
        retry_after=retry_after,
        body=body,
    )


class APIConnectionError(InstaboxError):
    """The request did not get a response (network error or client-side timeout)."""
