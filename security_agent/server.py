"""MCP server exposing the read-only security tools (five data tools + opt-in host inspection).

Run over stdio:  ``security-agent-mcp``  (or ``python -m security_agent.server``)

Every tool is annotated read-only and idempotent. Nothing here changes
infrastructure: changes (applying config, upgrades, mass email, key rotation)
are proposals produced by the agent and approved by a human, outside this layer.

AWS access uses the default credential chain. Give it a least-privilege,
read-only role: see ``iam/security-agent-readonly.json``.
"""

from __future__ import annotations

import os
from pathlib import Path
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from typing import Annotated, Any, Literal

import boto3
import httpx
from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations
from pydantic import Field

from .models import (
    CloudTrailFilters,
    CloudTrailQueryResult,
    CveLookupResult,
    ExposureEntry,
    InventoryPage,
    LogQueryResult,
    PackageRef,
    TimeRange,
)
from .tools import cloudtrail, cves, exposure, host, inventory, logs
from .util import DiskCache

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True)


@dataclass
class Deps:
    """Injected clients, so tests can swap in stubs."""

    aws: Callable[[str], Any] = field(default_factory=lambda: _boto_client)
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=30, follow_redirects=True))
    cache: DiskCache = field(default_factory=DiskCache)
    run: Callable[..., Any] | None = None
    default_scope: list[str] | None = None
    allowed_roots: list[Path] | None = None


@cache
def _boto_client(service: str) -> Any:
    session = boto3.Session(profile_name=os.environ.get("SECURITY_AGENT_AWS_PROFILE") or None)
    return session.client(service)


def build_server(deps: Deps | None = None) -> MCPServer:
    d = deps or Deps()
    if d.default_scope is None and (env_scope := os.environ.get("SECURITY_AGENT_SCOPE")):
        d.default_scope = [s for s in env_scope.split(",") if s]
    if d.allowed_roots is None:
        # Allowlist for local paths: SECURITY_AGENT_ALLOWED_PATHS, else the default scope, else the cwd.
        env_allowed = os.environ.get("SECURITY_AGENT_ALLOWED_PATHS")
        allowed = [a for a in env_allowed.split(",") if a] if env_allowed else [
            s for s in (d.default_scope or []) if not s.startswith("host:")]
        d.allowed_roots = [Path(a) for a in allowed] or [Path.cwd()]
    mcp = MCPServer(
        "security-agent",
        instructions=(
            "Read-only security tools. Chain them: list_inventory -> lookup_cves -> map_exposure -> "
            "inspect_host (if hosts are configured) -> query_logs / query_cloudtrail. Errors start with a code (NOT_FOUND, PERMISSION_DENIED, TIMEOUT, ...); "
            "an empty list means the source was checked and had nothing."
        ),
    )

    @mcp.tool(annotations=READ_ONLY)
    def list_inventory(
        scope: Annotated[list[str] | None, Field(
            description="Repo dirs, lockfiles, .yaml manifests, or host:<ec2-instance-id> (SSM inventory). "
                        "Local paths must be inside the operator's allowed scope. Defaults to that scope.")] = None,
        type: Annotated[Literal["os-package", "app-dependency", "service"] | None,
                        Field(description="Only return this type")] = None,
        name: Annotated[str | None, Field(description="Only names containing this text (case-insensitive)")] = None,
        direct_only: Annotated[bool, Field(description="Only direct dependencies (plus services/OS packages)")] = False,
        include_dev: Annotated[bool, Field(description="Include dev-only dependencies")] = True,
        cursor: Annotated[str | None, Field(description="next_cursor from the previous page")] = None,
        limit: Annotated[int, Field(ge=1, le=500, description="Items per page")] = inventory.DEFAULT_PAGE_SIZE,
    ) -> InventoryPage:
        """List services and dependencies with versions: what are we actually running?

        Paginated: check `total` and keep calling with `next_cursor` until it is null, or the inventory is
        incomplete. Order is stable: services, OS packages, direct deps, then transitive and dev-only.
        Items feed lookup_cves directly (name, version, ecosystem); one page fits one lookup_cves call."""
        items = inventory.list_inventory(scope, type, ssm_client_factory=lambda: d.aws("ssm"),
                                         default_scope=d.default_scope, allowed_roots=d.allowed_roots)
        return inventory.page(items, cursor=cursor, limit=limit, name=name, direct_only=direct_only,
                              include_dev=include_dev)

    @mcp.tool(annotations=READ_ONLY)
    def lookup_cves(
        items: Annotated[list[PackageRef], Field(description="Packages to check, at most 200")],
    ) -> list[CveLookupResult]:
        """Look up known CVEs for exact versions (GitHub Advisory for package ecosystems, NVD for services).

        Returns facts only: the published affected range. Deciding whether we are actually affected is your job,
        using exposure and log evidence."""
        return cves.lookup_cves(items, http=d.http, cache=d.cache)

    @mcp.tool(annotations=READ_ONLY)
    def map_exposure(
        target: Annotated[str, Field(description="i-<instance id>, alb:<load balancer name>, or 'account'")],
    ) -> list[ExposureEntry]:
        """List every internet-reachable entry point for a target: origin IP and ports, ALB listeners, Cloudflare.

        Use it to decide whether a vulnerable component is actually exposed, and on which paths a mitigation
        must apply (a fix on one path does not cover the others)."""
        return exposure.map_exposure(target, aws=d.aws, http=d.http)

    @mcp.tool(annotations=READ_ONLY)
    def query_logs(
        source: Annotated[str, Field(description="CloudWatch log group (or cloudwatch:<group>) or docker:<container>")],
        time_range: TimeRange,
        pattern: Annotated[str, Field(description="Regex, e.g. 'POST .*multipart/form-data' or 'webshell'")],
        limit: Annotated[int, Field(ge=1, le=500)] = 100,
    ) -> LogQueryResult:
        """Pull log lines matching a regex in a time range. Lines are redacted (IPs hashed, tokens removed)."""
        kwargs: dict[str, Any] = {"aws": d.aws}
        if d.run is not None:
            kwargs["run"] = d.run
        return logs.query_logs(source, time_range.start, time_range.end, pattern, limit, **kwargs)

    @mcp.tool(annotations=READ_ONLY)
    def query_cloudtrail(
        time_range: TimeRange,
        filters: CloudTrailFilters | None = None,
        limit: Annotated[int, Field(ge=1, le=500)] = 200,
    ) -> CloudTrailQueryResult:
        """Find account-level actions in CloudTrail (last 90 days): did anyone actually change anything?"""
        return cloudtrail.query_cloudtrail(time_range.start, time_range.end, filters, limit, aws=d.aws)

    @mcp.tool(annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                                          open_world_hint=True))
    def inspect_host(
        instance_id: Annotated[str, Field(description="EC2 instance id; must be in the operator's inspection list")],
        check: Annotated[host.Check, Field(description=(
            "packages: installed packages and versions; listening_ports: listening sockets with owning process; "
            "processes: running processes (args redacted); recent_web_files: script files recently modified under "
            "the web root, and script files in upload/cache/tmp dirs; cron: crontabs and systemd timers"))],
        web_root: Annotated[str | None, Field(description="One of the operator's configured web roots")] = None,
        days: Annotated[Literal["1", "3", "7", "14", "30"], Field(description="Look-back for recent_web_files")] = "7",
        name_filter: Annotated[str | None, Field(description="Package name substring for `packages`")] = None,
    ) -> host.HostInspection:
        """Run one fixed, read-only check inside a server via SSM Run Command (no free-form commands).

        Use it to confirm what is really installed and running, whether a vulnerable service is listening, and
        whether there are signs of compromise (unexpected script files in upload dirs, odd cron entries).
        Each call runs a command on the host, so ask only for the checks you need."""
        return host.inspect_host(instance_id, check, web_root=web_root, days=days, name_filter=name_filter, aws=d.aws)

    return mcp


def main() -> None:
    build_server().run("stdio")


if __name__ == "__main__":
    main()
