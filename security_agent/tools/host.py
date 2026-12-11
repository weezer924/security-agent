"""inspect_host: look inside a server through a fixed SSM document.

This is the only tool that executes anything on a host, so it is fenced in
from several sides:

* The model cannot send a command. It picks a ``check`` from an enum; the SSM
  document (deploy/ssm/host-inspect.yaml) maps each check to a fixed read-only
  script, and SSM itself enforces allowedValues / allowedPattern on every
  parameter.
* Only instances the operator listed (``--inspect-host`` /
  SECURITY_AGENT_INSPECT_INSTANCES) can be targeted; only web roots the
  operator listed (SECURITY_AGENT_WEB_ROOTS) can be searched.
* IAM (deploy/terraform) allows ssm:SendCommand only for that document and
  only on instances carrying the opt-in tag.
* Output is line-capped by the script, capped again here, and redacted before
  it is returned.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Any, Literal

from botocore.exceptions import ClientError
from pydantic import BaseModel, Field

from ..errors import ErrorCode, from_aws, tool_error
from ..util import redact

Check = Literal["packages", "listening_ports", "processes", "recent_web_files", "cron"]
CHECKS: tuple[str, ...] = ("packages", "listening_ports", "processes", "recent_web_files", "cron")
DAYS = ("1", "3", "7", "14", "30")
DEFAULT_DOCUMENT = "SecurityAgent-HostInspect"
MAX_LINES = 400
MAX_LINE_CHARS = 300
SSM_OUTPUT_LIMIT = 24_000  # GetCommandInvocation truncates StandardOutputContent at 24,000 chars
POLL_SECONDS = 2.0
MAX_WAIT_SECONDS = 120.0
_INSTANCE = re.compile(r"^(i|mi)-[0-9a-f]{8,17}$")
_NAME_FILTER = re.compile(r"^[A-Za-z0-9.+_-]{0,64}$")
# Same pattern the SSM document enforces; checked here too so a bad operator setting fails early and clearly.
_WEB_ROOT = re.compile(
    r"^/(var/www|srv|opt|usr/share/nginx|home/[a-z_][a-z0-9_-]{0,31}/public_html)(/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,4}$")
_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "Undeliverable", "Terminated", "InvalidPlatform",
             "AccessDenied", "DeliveryTimedOut", "ExecutionTimedOut"}

_sleep: Callable[[float], None] = time.sleep  # swapped out in tests


class HostInspection(BaseModel):
    instance_id: str
    check: str
    status: str = Field(description="SSM invocation status, e.g. Success")
    exit_code: int | None
    lines: list[str] = Field(description="Redacted output lines; '## ...' lines are section headers")
    truncated: bool = Field(description="Output hit a line or size cap; narrow with name_filter / days")
    command_id: str


def _csv_env(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").split(",") if x.strip()]


def allowed_instances() -> list[str]:
    return _csv_env("SECURITY_AGENT_INSPECT_INSTANCES")


def allowed_web_roots() -> list[str]:
    return _csv_env("SECURITY_AGENT_WEB_ROOTS") or ["/var/www"]


def inspect_host(instance_id: str, check: str, *, web_root: str | None, days: str, name_filter: str | None,
                 aws: Callable[[str], Any]) -> HostInspection:
    allowed = allowed_instances()
    if not allowed:
        raise tool_error(ErrorCode.NOT_CONFIGURED,
                         "host inspection is off: no instances listed (--inspect-host / SECURITY_AGENT_INSPECT_INSTANCES)")
    if not _INSTANCE.match(instance_id) or instance_id not in allowed:
        raise tool_error(ErrorCode.PERMISSION_DENIED,
                         f"{instance_id} is not in the operator's inspection list ({', '.join(allowed)})")
    if check not in CHECKS:
        raise tool_error(ErrorCode.INVALID_INPUT, f"check must be one of {', '.join(CHECKS)}")
    if days not in DAYS:
        raise tool_error(ErrorCode.INVALID_INPUT, f"days must be one of {', '.join(DAYS)}")
    roots = allowed_web_roots()
    root = web_root or roots[0]
    if root not in roots:
        raise tool_error(ErrorCode.PERMISSION_DENIED, f"web_root {root} is not in the configured roots ({', '.join(roots)})")
    if not _WEB_ROOT.match(root):
        raise tool_error(ErrorCode.INVALID_INPUT,
                         f"web_root {root} is outside what the SSM document accepts (/var/www, /srv, /opt, ...)")
    nf = name_filter or ""
    if not _NAME_FILTER.match(nf):
        raise tool_error(ErrorCode.INVALID_INPUT, "name_filter may only contain letters, digits and . + _ -")

    ssm = aws("ssm")
    document = os.environ.get("SECURITY_AGENT_SSM_DOCUMENT", DEFAULT_DOCUMENT)
    try:
        sent = ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName=document,
            Parameters={"check": [check], "webRoot": [root], "days": [days], "nameFilter": [nf]},
            TimeoutSeconds=60,
            Comment=f"security-agent inspect_host {check}"[:100],
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "InvalidDocument":
            raise tool_error(ErrorCode.NOT_CONFIGURED,
                             f"SSM document {document} not found; deploy deploy/ssm/host-inspect.yaml") from exc
        if exc.response.get("Error", {}).get("Code") in ("InvalidInstanceId",):
            raise tool_error(ErrorCode.NOT_FOUND,
                             f"{instance_id} is not a managed SSM instance (agent missing, offline, or no instance profile)") from exc
        raise from_aws(exc, f"SSM SendCommand on {instance_id}") from exc
    except Exception as exc:  # noqa: BLE001
        raise from_aws(exc, f"SSM SendCommand on {instance_id}") from exc
    command_id = sent["Command"]["CommandId"]

    waited = 0.0
    inv: dict[str, Any] = {}
    while True:
        _sleep(POLL_SECONDS)
        waited += POLL_SECONDS
        try:
            inv = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvocationDoesNotExist" and waited < MAX_WAIT_SECONDS:
                continue  # eventual consistency right after SendCommand
            raise from_aws(exc, f"SSM GetCommandInvocation {command_id}") from exc
        if inv.get("Status") in _TERMINAL:
            break
        if waited >= MAX_WAIT_SECONDS:
            raise tool_error(ErrorCode.TIMEOUT, f"{check} on {instance_id} still {inv.get('Status')} after {int(waited)}s "
                                                f"(command {command_id})")

    status = inv.get("Status", "Unknown")
    if status in ("AccessDenied",):
        raise tool_error(ErrorCode.PERMISSION_DENIED, f"SSM denied {check} on {instance_id}")
    if status in ("Undeliverable", "DeliveryTimedOut", "InvalidPlatform"):
        raise tool_error(ErrorCode.NOT_FOUND, f"{instance_id}: command {status} (SSM agent offline or not Linux)")
    out = inv.get("StandardOutputContent") or ""
    truncated = len(out) >= SSM_OUTPUT_LIMIT
    raw = out.splitlines()
    if len(raw) > MAX_LINES:
        raw, truncated = raw[:MAX_LINES], True
    lines = [redact(line[:MAX_LINE_CHARS]) for line in raw]
    if status != "Success":
        err = (inv.get("StandardErrorContent") or "")[:500]
        lines.append(f"## stderr: {redact(err)}")
    return HostInspection(instance_id=instance_id, check=check, status=status, exit_code=inv.get("ResponseCode"),
                          lines=lines, truncated=truncated, command_id=command_id)
