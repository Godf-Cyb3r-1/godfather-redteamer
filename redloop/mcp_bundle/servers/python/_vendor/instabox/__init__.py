from importlib import metadata as _metadata

from ._client import (
    DEFAULT_BASE_URL,
    DEFAULT_TEMPLATE,
    MAX_STDIN_BYTES,
    MAX_UPLOAD_BYTES,
    Client,
    FileStream,
)
from ._errors import (
    APIConnectionError,
    APIError,
    AuthenticationError,
    BadRequestError,
    ConflictError,
    InstaboxError,
    NotFoundError,
    OperationFailedError,
    PermissionDeniedError,
    RateLimitError,
    ServerError,
    WaitTimeoutError,
)
from ._types import (
    ComputerUseImage,
    ComputerUseResult,
    DownloadResult,
    ErrorInfo,
    ExecResult,
    FileEntry,
    FileWritten,
    GPUQueueEntry,
    GPUQueuePage,
    Machine,
    MachineLease,
    MachinePage,
    MachineQueue,
    MachineSpec,
    MinimumLease,
    Operation,
    Snapshot,
    Template,
    TemplateGPUType,
    UploadResult,
)

try:
    # The version pip installed: CI sets it at build time (scripts/next_version.py stamp), so
    # it is not written here.
    __version__ = _metadata.version("instabox-sdk")
except _metadata.PackageNotFoundError:  # imported from a source tree that was never installed
    __version__ = "0+unknown"

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_TEMPLATE",
    "MAX_STDIN_BYTES",
    "MAX_UPLOAD_BYTES",
    "APIConnectionError",
    "APIError",
    "AuthenticationError",
    "BadRequestError",
    "Client",
    "ComputerUseImage",
    "ComputerUseResult",
    "ConflictError",
    "DownloadResult",
    "ErrorInfo",
    "ExecResult",
    "FileEntry",
    "FileStream",
    "FileWritten",
    "GPUQueueEntry",
    "GPUQueuePage",
    "InstaboxError",
    "Machine",
    "MachineLease",
    "MachinePage",
    "MachineQueue",
    "MachineSpec",
    "MinimumLease",
    "NotFoundError",
    "Operation",
    "OperationFailedError",
    "PermissionDeniedError",
    "RateLimitError",
    "ServerError",
    "Snapshot",
    "Template",
    "TemplateGPUType",
    "UploadResult",
    "WaitTimeoutError",
]
