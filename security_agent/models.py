"""Fixed output schemas for the tools (fixed schemas, per the interface spec).

The field names match the interface doc. A few optional fields were added
(``ecosystem``, ``detail``, ``url``) where the agent needs them to chain tools;
they never replace a spec field.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

InventoryType = Literal["os-package", "app-dependency", "service"]


class InventoryItem(BaseModel):
    name: str
    version: str
    type: InventoryType
    location: str = Field(description="Where it was found: file path, host id, or manifest path")
    ecosystem: str | None = Field(
        default=None,
        description="Package ecosystem for lookup_cves (npm, pip, composer, rubygems, go) or 'cpe' for services",
    )
    direct: bool | None = Field(default=None, description="Declared directly by the project (npm); None if unknown")
    dev: bool | None = Field(default=None, description="Dev-only dependency; None if unknown")


class InventoryPage(BaseModel):
    items: list[InventoryItem]
    total: int = Field(description="Items matching the filters across all pages")
    offset: int
    next_cursor: str | None = Field(description="Pass back as `cursor` for the next page; null on the last page")
    counts: dict[str, int] = Field(description="Matching items per ecosystem/type, across all pages")


class PackageRef(BaseModel):
    name: str
    version: str
    ecosystem: str | None = Field(
        default=None,
        description="npm, pip, composer, rubygems, go, maven, nuget, rust; omit or 'cpe' for services like php/wordpress/apache",
    )


Severity = Literal["critical", "high", "medium", "low", "unknown"]


class CveRecord(BaseModel):
    cve_id: str = Field(description="CVE id, or the GHSA id when the advisory has no CVE")
    severity: Severity
    affected_range: str = Field(description="Affected version range as published, e.g. '>= 7.4.0, < 7.4.33'")
    summary: str
    source: Literal["nvd", "github-advisory"]
    published_at: str
    url: str | None = None
    fixed_version: str | None = None


class CveLookupResult(BaseModel):
    name: str
    version: str
    ecosystem: str | None
    cves: list[CveRecord]


ExposureType = Literal["cloudflare", "alb", "origin-ip", "origin-port"]


class ExposureEntry(BaseModel):
    path_or_host: str
    type: ExposureType
    port: int | None
    internet_reachable: bool
    detail: str | None = Field(default=None, description="Why it is or is not reachable (SG rule, scheme, proxy)")


class LogLine(BaseModel):
    timestamp: str
    source: str
    message: str = Field(description="Redacted log message")


class LogQueryResult(BaseModel):
    lines: list[LogLine]
    truncated: bool = Field(description="True if more matches existed beyond `limit` or the scan cap")
    scanned: int | None = None


class CloudTrailEvent(BaseModel):
    time: str
    actor: str
    action: str = Field(description="eventSource:eventName")
    resource: str | None
    source_ip: str | None
    result: str = Field(description="'success' or the AWS error code")


class CloudTrailQueryResult(BaseModel):
    events: list[CloudTrailEvent]
    truncated: bool


class TimeRange(BaseModel):
    start: str = Field(description="ISO-8601 time or relative like '-24h', '-7d'")
    end: str | None = Field(default=None, description="ISO-8601 time; defaults to now")


class CloudTrailFilters(BaseModel):
    actor: str | None = Field(default=None, description="IAM user/role name (CloudTrail Username)")
    event_name: str | None = Field(default=None, description="e.g. AuthorizeSecurityGroupIngress, CreateAccessKey")
    resource: str | None = Field(default=None, description="Resource name or ARN")
