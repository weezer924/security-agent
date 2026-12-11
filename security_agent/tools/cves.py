"""lookup_cves: facts only, no verdicts.

Package ecosystems go to the GitHub Advisory Database (``GET /advisories``
with ``affects=name@version``). Services and OS packages (php, wordpress,
apache, openssl...) go to NVD's CVE API 2.0 with a CPE ``virtualMatchString``.

The tool returns what each advisory says is affected. Whether *we* are
affected (is the vulnerable code path reachable, is it exposed, was it
exploited) is the agent's call, made with the other tools' context.
"""

from __future__ import annotations

import os
import random
import time
from collections.abc import Callable
from typing import Any

import httpx

from ..errors import ErrorCode, tool_error
from ..models import CveLookupResult, CveRecord, PackageRef
from ..util import DiskCache

GITHUB_API = "https://api.github.com/advisories"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

GH_ECOSYSTEMS = {"npm", "pip", "composer", "rubygems", "go", "maven", "nuget", "rust", "erlang", "pub", "swift"}

# Common services -> CPE vendor:product. Anything else can be given as an
# explicit "cpe:2.3:a:vendor:product" name in the inventory manifest.
CPE_PRODUCTS = {
    "php": "php:php",
    "wordpress": "wordpress:wordpress",
    "apache": "apache:http_server",
    "httpd": "apache:http_server",
    "apache2": "apache:http_server",
    "nginx": "f5:nginx",
    "openssl": "openssl:openssl",
    "openssh": "openbsd:openssh",
    "mysql": "oracle:mysql",
    "mariadb": "mariadb:mariadb",
    "postgresql": "postgresql:postgresql",
    "redis": "redis:redis",
    "node": "nodejs:node.js",
    "nodejs": "nodejs:node.js",
    "python": "python:python",
    "tomcat": "apache:tomcat",
    "docker": "docker:docker",
    "sudo": "sudo_project:sudo",
    "bash": "gnu:bash",
    "glibc": "gnu:glibc",
    "curl": "haxx:curl",
}

_SEV = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}


def _sev(value: str | None) -> str:
    return _SEV.get((value or "").lower(), "unknown")


# --------------------------------------------------------------- GitHub path


def _github(item: PackageRef, http: httpx.Client) -> list[CveRecord]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    params = {"ecosystem": item.ecosystem, "affects": f"{item.name}@{item.version}", "per_page": 100}
    records: list[CveRecord] = []
    url: str | None = GITHUB_API
    while url:
        resp = _get(http, url, params=params if url == GITHUB_API else None, headers=headers, source="GitHub Advisory")
        for adv in resp.json():
            vuln = next(
                (v for v in adv.get("vulnerabilities") or []
                 if (v.get("package") or {}).get("name", "").lower() == item.name.lower()),
                (adv.get("vulnerabilities") or [{}])[0],
            )
            records.append(CveRecord(
                cve_id=adv.get("cve_id") or adv["ghsa_id"],
                severity=_sev(adv.get("severity")),
                affected_range=vuln.get("vulnerable_version_range") or "unknown",
                summary=adv.get("summary") or "",
                source="github-advisory",
                published_at=adv.get("published_at") or "",
                url=adv.get("html_url"),
                fixed_version=vuln.get("first_patched_version"),
            ))
        url = resp.links.get("next", {}).get("url")
    return records


# ------------------------------------------------------------------ NVD path


def _cpe_prefix(name: str) -> str:
    if name.startswith("cpe:2.3:"):
        parts = name.split(":")
        if len(parts) < 5:
            raise tool_error(ErrorCode.INVALID_INPUT, f"CPE {name!r} needs at least cpe:2.3:part:vendor:product")
        return ":".join(parts[:5])
    product = CPE_PRODUCTS.get(name.lower())
    if not product:
        raise tool_error(
            ErrorCode.INVALID_INPUT,
            f"no CPE mapping for {name!r}; give an ecosystem, or name it as 'cpe:2.3:a:<vendor>:<product>'",
        )
    return f"cpe:2.3:a:{product}"


def _nvd_range(cve: dict[str, Any], cpe_prefix: str, version: str) -> tuple[str, str | None]:
    """Pull the matching cpeMatch range out of the CVE's configurations."""
    product = cpe_prefix.split(":")[3:5]
    ranges: list[str] = []
    fixed: str | None = None
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                crit = m.get("criteria", "").split(":")
                if not m.get("vulnerable") or crit[3:5] != product:
                    continue
                parts = []
                if v := m.get("versionStartIncluding"):
                    parts.append(f">= {v}")
                if v := m.get("versionStartExcluding"):
                    parts.append(f"> {v}")
                if v := m.get("versionEndExcluding"):
                    parts.append(f"< {v}")
                    fixed = fixed or v
                if v := m.get("versionEndIncluding"):
                    parts.append(f"<= {v}")
                if not parts and len(crit) > 5 and crit[5] not in ("*", "-"):
                    parts.append(f"= {crit[5]}")
                if parts:
                    ranges.append(", ".join(parts))
    return ("; ".join(dict.fromkeys(ranges)) or f"includes {version} (per NVD CPE match)"), fixed


def _nvd_severity(cve: dict[str, Any]) -> str:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key) or []:
            if sev := (m.get("cvssData") or {}).get("baseSeverity"):
                return _sev(sev)
    for m in metrics.get("cvssMetricV2") or []:
        if sev := m.get("baseSeverity"):
            return _sev(sev)
    return "unknown"


def _nvd(item: PackageRef, http: httpx.Client) -> list[CveRecord]:
    prefix = _cpe_prefix(item.name)
    headers = {"apiKey": key} if (key := os.environ.get("NVD_API_KEY")) else {}
    records: list[CveRecord] = []
    start = 0
    while True:
        params = {"virtualMatchString": f"{prefix}:{item.version}", "resultsPerPage": 2000, "startIndex": start}
        data = _get(http, NVD_API, params=params, headers=headers, source="NVD").json()
        for wrapper in data.get("vulnerabilities", []):
            cve = wrapper["cve"]
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            rng, fixed = _nvd_range(cve, prefix, item.version)
            records.append(CveRecord(
                cve_id=cve["id"],
                severity=_nvd_severity(cve),
                affected_range=rng,
                summary=desc[:600],
                source="nvd",
                published_at=cve.get("published", ""),
                url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                fixed_version=fixed,
            ))
        start += data.get("resultsPerPage", 0) or 0
        if not data.get("resultsPerPage") or start >= data.get("totalResults", 0):
            break
    return records


# ----------------------------------------------------------------- transport


MAX_ATTEMPTS = 4
MAX_WAIT_SECONDS = 60.0  # never sleep longer than this for one wait; report RATE_LIMITED instead
_sleep: Callable[[float], None] = time.sleep  # swapped out in tests


def _rate_limited(resp: httpx.Response) -> bool:
    if resp.status_code == 429:
        return True
    # GitHub signals rate limits with 403 + x-ratelimit-remaining: 0 or a "rate limit" message;
    # NVD with 403 and no body when the rolling window is exhausted.
    return resp.status_code in (403, 503) and (
        resp.headers.get("x-ratelimit-remaining") == "0" or "rate limit" in resp.text.lower()
        or (resp.request.url.host == "services.nvd.nist.gov" and resp.status_code in (403, 503)))


def _wait_seconds(resp: httpx.Response, attempt: int) -> float:
    if ra := resp.headers.get("retry-after"):
        try:
            return float(ra)
        except ValueError:
            pass
    if reset := resp.headers.get("x-ratelimit-reset"):
        try:
            return max(0.0, float(reset) - time.time()) + 1
        except ValueError:
            pass
    # NVD asks clients to pause ~6s between requests; exponential from there, with jitter.
    return 6.0 * (2 ** attempt) + random.uniform(0, 1)


def _get(http: httpx.Client, url: str, *, params: dict[str, Any] | None, headers: dict[str, str],
         source: str) -> httpx.Response:
    for attempt in range(MAX_ATTEMPTS):
        try:
            resp = http.get(url, params=params, headers=headers)
        except httpx.TimeoutException as exc:
            if attempt + 1 < MAX_ATTEMPTS:
                _sleep(2.0 * (attempt + 1))
                continue
            raise tool_error(ErrorCode.TIMEOUT, f"{source} timed out after {MAX_ATTEMPTS} attempts") from exc
        except httpx.HTTPError as exc:
            raise tool_error(ErrorCode.UPSTREAM_ERROR, f"{source}: {exc}") from exc

        if _rate_limited(resp) or resp.status_code in (502, 503, 504):
            wait = _wait_seconds(resp, attempt)
            if attempt + 1 < MAX_ATTEMPTS and wait <= MAX_WAIT_SECONDS:
                _sleep(wait)
                continue
            if _rate_limited(resp):
                raise tool_error(ErrorCode.RATE_LIMITED,
                                 f"{source} still rate limited after {attempt + 1} attempts "
                                 f"(next window in ~{int(wait)}s); set GITHUB_TOKEN / NVD_API_KEY or retry later")
            raise tool_error(ErrorCode.UPSTREAM_ERROR, f"{source} returned {resp.status_code} after retries")
        if resp.status_code in (401, 403):
            raise tool_error(ErrorCode.PERMISSION_DENIED, f"{source} returned {resp.status_code}: {resp.text[:200]}")
        if resp.status_code == 404:
            raise tool_error(ErrorCode.NOT_FOUND, f"{source} returned 404 for {resp.request.url}")
        if resp.status_code >= 400:
            raise tool_error(ErrorCode.UPSTREAM_ERROR, f"{source} returned {resp.status_code}: {resp.text[:200]}")
        return resp
    raise AssertionError("unreachable")


def lookup_cves(items: list[PackageRef], *, http: httpx.Client, cache: DiskCache) -> list[CveLookupResult]:
    if not items:
        raise tool_error(ErrorCode.INVALID_INPUT, "items is empty")
    if len(items) > 200:
        raise tool_error(ErrorCode.INVALID_INPUT, f"{len(items)} items; send at most 200 per call")
    out: list[CveLookupResult] = []
    for item in items:
        eco = (item.ecosystem or "cpe").lower()
        if eco not in GH_ECOSYSTEMS and eco != "cpe":
            raise tool_error(ErrorCode.INVALID_INPUT, f"unknown ecosystem {item.ecosystem!r} for {item.name}")
        key = f"cves:v1:{eco}:{item.name}@{item.version}"
        cached = cache.get(key)
        if cached is not None:
            records = [CveRecord.model_validate(r) for r in cached]
        else:
            records = _github(item, http) if eco in GH_ECOSYSTEMS else _nvd(item, http)
            records.sort(key=lambda r: (["critical", "high", "medium", "low", "unknown"].index(r.severity), r.cve_id))
            cache.set(key, [r.model_dump() for r in records])
        out.append(CveLookupResult(name=item.name, version=item.version, ecosystem=item.ecosystem, cves=records))
    return out
