"""query_cloudtrail: did anyone actually touch anything?

Uses CloudTrail ``LookupEvents`` (90 days of management events, read-only).
LookupEvents accepts a single lookup attribute, so the most selective filter
is sent to AWS (event_name, then resource, then actor) and the rest are
applied client-side.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from ..errors import ErrorCode, from_aws, tool_error
from ..models import CloudTrailEvent, CloudTrailFilters, CloudTrailQueryResult
from ..util import iso, parse_range, redact

MAX_LIMIT = 500


def _actor(detail: dict[str, Any], fallback: str | None) -> str:
    ui = detail.get("userIdentity") or {}
    issuer = ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName")
    return ui.get("userName") or issuer or ui.get("arn") or ui.get("invokedBy") or fallback or "unknown"


def _resource(ev: dict[str, Any]) -> str | None:
    names = [r.get("ResourceName") for r in ev.get("Resources") or [] if r.get("ResourceName")]
    return ", ".join(names) or None


def _matches(value: str | None, needle: str | None) -> bool:
    return needle is None or (value is not None and needle.lower() in value.lower())


def query_cloudtrail(start: str, end: str | None, filters: CloudTrailFilters | None, limit: int, *,
                     aws: Callable[[str], Any]) -> CloudTrailQueryResult:
    if not 1 <= limit <= MAX_LIMIT:
        raise tool_error(ErrorCode.INVALID_INPUT, f"limit must be 1..{MAX_LIMIT}")
    f = filters or CloudTrailFilters()
    s, e = parse_range(start, end)
    kw: dict[str, Any] = {"StartTime": s, "EndTime": e}
    if f.event_name:
        kw["LookupAttributes"] = [{"AttributeKey": "EventName", "AttributeValue": f.event_name}]
    elif f.resource:
        kw["LookupAttributes"] = [{"AttributeKey": "ResourceName", "AttributeValue": f.resource}]
    elif f.actor:
        kw["LookupAttributes"] = [{"AttributeKey": "Username", "AttributeValue": f.actor}]

    events: list[CloudTrailEvent] = []
    truncated = False
    try:
        for page in aws("cloudtrail").get_paginator("lookup_events").paginate(**kw):
            for ev in page.get("Events", []):
                detail = json.loads(ev.get("CloudTrailEvent") or "{}")
                actor = _actor(detail, ev.get("Username"))
                resource = _resource(ev)
                name = ev.get("EventName") or detail.get("eventName", "")
                if not (_matches(actor, f.actor) and _matches(name, f.event_name)
                        and _matches(resource, f.resource)):
                    continue
                if len(events) >= limit:
                    truncated = True
                    break
                src_ip = detail.get("sourceIPAddress")
                events.append(CloudTrailEvent(
                    time=iso(ev["EventTime"]) if hasattr(ev.get("EventTime"), "astimezone") else str(ev.get("EventTime")),
                    actor=actor,
                    action=f"{ev.get('EventSource') or detail.get('eventSource', '')}:{name}",
                    resource=resource,
                    # AWS service principals (e.g. ec2.amazonaws.com) stay readable; IPs are hashed.
                    source_ip=redact(src_ip) if src_ip else None,
                    result=detail.get("errorCode") or "success",
                ))
            if truncated:
                break
    except Exception as exc:  # noqa: BLE001
        raise from_aws(exc, "CloudTrail LookupEvents") from exc
    return CloudTrailQueryResult(events=events, truncated=truncated)
