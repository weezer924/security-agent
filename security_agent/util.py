"""Small shared helpers: time ranges, redaction, on-disk cache."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .errors import ErrorCode, tool_error

# ---------------------------------------------------------------- time ranges

_REL = re.compile(r"^-(\d+)([smhd])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def parse_time(value: str | None, *, now: datetime | None = None) -> datetime:
    """Parse ISO-8601 or a relative offset like '-24h' / '-7d'. None means now."""
    now = now or datetime.now(UTC)
    if value is None or value == "now":
        return now
    m = _REL.match(value.strip())
    if m:
        return now - timedelta(**{_UNITS[m.group(2)]: int(m.group(1))})
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise tool_error(ErrorCode.INVALID_INPUT, f"cannot parse time {value!r}; use ISO-8601 or '-24h'") from exc
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_range(start: str, end: str | None) -> tuple[datetime, datetime]:
    now = datetime.now(UTC)
    s, e = parse_time(start, now=now), parse_time(end, now=now)
    if s >= e:
        raise tool_error(ErrorCode.INVALID_INPUT, f"time_range start {s.isoformat()} is not before end {e.isoformat()}")
    return s, e


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


# ------------------------------------------------------------------ redaction
# Logs carry IPs, tokens and personal data. The spec says: redact before it
# reaches the prompt. IPs are replaced by a stable short hash so the agent can
# still correlate "same client hit us 40 times" without seeing the address.

_SALT = os.environ.get("SECURITY_AGENT_REDACT_SALT", "security-agent")

_PATTERNS: list[tuple[re.Pattern[str], str | None]] = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_ACCESS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[JWT]"),
    (re.compile(r"(?i)\b(bearer|token|basic)\s+[A-Za-z0-9._~+/=-]{12,}"), r"\1 [TOKEN]"),
    (
        re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|token|session|sid|auth)=([^&\s\"']+)"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"(?i)\b(cookie|set-cookie|authorization):\s*[^\r\n]+"), r"\1: [REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    (re.compile(r"\b(?:\+?\d{1,3}[-\s]?)?0\d{1,4}-\d{1,4}-\d{3,4}\b"), "[PHONE]"),
]
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b")
_PRIVATE = re.compile(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")


def ip_token(ip: str) -> str:
    """Stable pseudonym for an IP: private ranges stay readable, public ones are hashed."""
    if _PRIVATE.match(ip):
        return ip
    digest = hashlib.sha256(f"{_SALT}:{ip}".encode()).hexdigest()[:8]
    return f"ip-{digest}"


def keep_ips() -> bool:
    return os.environ.get("SECURITY_AGENT_KEEP_IPS") == "1"


def redact(text: str, *, hash_ips: bool | None = None) -> str:
    if hash_ips is None:
        hash_ips = not keep_ips()
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    if hash_ips:
        text = _IPV4.sub(lambda m: ip_token(m.group(0)), text)
        text = _IPV6.sub(lambda m: ip_token(m.group(0)), text)
    return text


# ---------------------------------------------------------------------- cache
# Same input, same result (spec: 幂等 + 可缓存). Only CVE lookups are cached;
# logs and CloudTrail are time-sensitive and always hit the source.


class DiskCache:
    def __init__(self, root: Path | None = None, ttl_seconds: int = 6 * 3600) -> None:
        default = Path(os.environ.get("SECURITY_AGENT_CACHE", Path.home() / ".cache" / "security-agent"))
        self.root = root or default
        self.ttl = ttl_seconds

    def _path(self, key: str) -> Path:
        return self.root / f"{hashlib.sha256(key.encode()).hexdigest()}.json"

    def get(self, key: str) -> Any | None:
        p = self._path(key)
        try:
            if time.time() - p.stat().st_mtime > self.ttl:
                return None
            return json.loads(p.read_text())
        except (OSError, ValueError):
            return None

    def set(self, key: str, value: Any) -> None:
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            self._path(key).write_text(json.dumps(value))
        except OSError:
            pass  # cache is best-effort


class NullCache(DiskCache):
    def get(self, key: str) -> Any | None:  # noqa: ARG002
        return None

    def set(self, key: str, value: Any) -> None:
        return None
