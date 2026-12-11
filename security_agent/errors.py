"""Explicit, typed tool errors.

The spec asks that "not found / no permission / timeout" come back as explicit
errors, never as a silent empty result. Every tool failure is raised as an MCP
``ToolError`` whose message starts with one of these codes, so the agent (and a
human reading the transcript) can tell "nothing there" from "couldn't look".
"""

from __future__ import annotations

from enum import StrEnum

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from mcp.server.mcpserver.exceptions import ToolError


class ErrorCode(StrEnum):
    INVALID_INPUT = "INVALID_INPUT"
    NOT_FOUND = "NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    TIMEOUT = "TIMEOUT"
    RATE_LIMITED = "RATE_LIMITED"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"
    NOT_CONFIGURED = "NOT_CONFIGURED"


def tool_error(code: ErrorCode, message: str) -> ToolError:
    return ToolError(f"{code}: {message}")


_AWS_PERMISSION_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnrecognizedClientException",
    "InvalidClientTokenId",
    "ExpiredToken",
    "ExpiredTokenException",
}
_AWS_NOT_FOUND_CODES = {
    "ResourceNotFoundException",
    "InvalidInstanceID.NotFound",
    "InvalidInstanceID.Malformed",
    "LoadBalancerNotFound",
    "InvalidResourceId",
}
_AWS_THROTTLE_CODES = {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"}


def from_aws(exc: Exception, what: str) -> ToolError:
    """Map a boto3/botocore exception to an explicit tool error."""
    if isinstance(exc, NoCredentialsError):
        return tool_error(ErrorCode.NOT_CONFIGURED, f"{what}: no AWS credentials found")
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        msg = exc.response.get("Error", {}).get("Message", str(exc))
        if code in _AWS_PERMISSION_CODES:
            return tool_error(ErrorCode.PERMISSION_DENIED, f"{what}: {code}: {msg}")
        if code in _AWS_NOT_FOUND_CODES:
            return tool_error(ErrorCode.NOT_FOUND, f"{what}: {code}: {msg}")
        if code in _AWS_THROTTLE_CODES:
            return tool_error(ErrorCode.RATE_LIMITED, f"{what}: {code}: {msg}")
        return tool_error(ErrorCode.UPSTREAM_ERROR, f"{what}: {code}: {msg}")
    if isinstance(exc, BotoCoreError):
        name = type(exc).__name__
        if "Timeout" in name:
            return tool_error(ErrorCode.TIMEOUT, f"{what}: {exc}")
        return tool_error(ErrorCode.UPSTREAM_ERROR, f"{what}: {exc}")
    return tool_error(ErrorCode.UPSTREAM_ERROR, f"{what}: {exc}")
