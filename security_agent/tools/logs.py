"""query_logs: pull matching lines from CloudWatch Logs or a container.

source forms:
  * ``<log group>`` or ``cloudwatch:<log group>``  CloudWatch Logs
  * ``docker:<container>``                         ``docker logs`` on this host

``pattern`` is a regular expression, e.g. a webshell-upload-shaped POST:
``POST .*\\.php.* (200|403)`` or ``multipart/form-data``. Every returned line
is redacted (IPs hashed, tokens/emails/cookies removed) before it leaves the
tool, so raw PII never reaches the model's context.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from ..errors import ErrorCode, from_aws, tool_error
from ..models import LogLine, LogQueryResult
from ..util import iso, parse_range, redact

SCAN_CAP = 20_000  # events read client-side before we stop and report truncated
MAX_LIMIT = 500


def _compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise tool_error(ErrorCode.INVALID_INPUT, f"invalid regex {pattern!r}: {exc}") from exc


def _cloudwatch(group: str, start: datetime, end: datetime, rx: re.Pattern[str], limit: int,
                logs: Any) -> LogQueryResult:
    lines: list[LogLine] = []
    scanned = 0
    truncated = False
    kw: dict[str, Any] = {
        "logGroupName": group,
        "startTime": int(start.timestamp() * 1000),
        "endTime": int(end.timestamp() * 1000),
    }
    try:
        for page in logs.get_paginator("filter_log_events").paginate(**kw):
            for ev in page.get("events", []):
                scanned += 1
                msg = ev.get("message", "")
                if rx.search(msg):
                    if len(lines) >= limit:
                        truncated = True
                        break
                    ts = datetime.fromtimestamp(ev["timestamp"] / 1000, tz=UTC)
                    lines.append(LogLine(timestamp=iso(ts), source=f"{group}:{ev.get('logStreamName', '')}",
                                         message=redact(msg.rstrip())))
                if scanned >= SCAN_CAP:
                    truncated = True
                    break
            if truncated:
                break
    except Exception as exc:  # noqa: BLE001
        raise from_aws(exc, f"CloudWatch Logs {group}") from exc
    return LogQueryResult(lines=lines, truncated=truncated, scanned=scanned)


def _docker(container: str, start: datetime, end: datetime, rx: re.Pattern[str], limit: int,
            run: Callable[..., subprocess.CompletedProcess[str]]) -> LogQueryResult:
    if not shutil.which("docker") and run is subprocess.run:
        raise tool_error(ErrorCode.NOT_CONFIGURED, "docker CLI not found on this host")
    cmd = ["docker", "logs", "--timestamps", "--since", iso(start), "--until", iso(end), container]
    try:
        proc = run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired as exc:
        raise tool_error(ErrorCode.TIMEOUT, f"docker logs {container} took over 60s") from exc
    if proc.returncode != 0:
        err = proc.stderr.strip()
        code = ErrorCode.NOT_FOUND if "No such container" in err else (
            ErrorCode.PERMISSION_DENIED if "permission denied" in err.lower() else ErrorCode.UPSTREAM_ERROR)
        raise tool_error(code, f"docker logs {container}: {err[:300]}")
    lines: list[LogLine] = []
    scanned = 0
    truncated = False
    # docker writes the app's stdout and stderr to the two streams; search both.
    for raw in (proc.stdout + proc.stderr).splitlines():
        scanned += 1
        ts, _, msg = raw.partition(" ")
        if rx.search(msg):
            if len(lines) >= limit:
                truncated = True
                break
            lines.append(LogLine(timestamp=ts, source=f"docker:{container}", message=redact(msg)))
    lines.sort(key=lambda line: line.timestamp)
    return LogQueryResult(lines=lines, truncated=truncated, scanned=scanned)


def query_logs(source: str, start: str, end: str | None, pattern: str, limit: int, *,
               aws: Callable[[str], Any], run: Callable[..., Any] = subprocess.run) -> LogQueryResult:
    if not 1 <= limit <= MAX_LIMIT:
        raise tool_error(ErrorCode.INVALID_INPUT, f"limit must be 1..{MAX_LIMIT}")
    s, e = parse_range(start, end)
    rx = _compile(pattern)
    if source.startswith("docker:"):
        return _docker(source.removeprefix("docker:"), s, e, rx, limit, run)
    group = source.removeprefix("cloudwatch:")
    if not group:
        raise tool_error(ErrorCode.INVALID_INPUT, "source is empty")
    return _cloudwatch(group, s, e, rx, limit, aws("logs"))
