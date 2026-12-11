import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from security_agent.models import PackageRef
from security_agent.tools.cves import lookup_cves
from security_agent.util import DiskCache, NullCache

GH_ADVISORY = [{
    "ghsa_id": "GHSA-35jh-r3h4-6jhm", "cve_id": "CVE-2021-23337", "severity": "high",
    "summary": "Command Injection in lodash", "published_at": "2021-05-06T16:05:51Z",
    "html_url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
    "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "lodash"},
                         "vulnerable_version_range": "< 4.17.21", "first_patched_version": "4.17.21"}],
}, {
    "ghsa_id": "GHSA-xxxx-no-cve", "cve_id": None, "severity": "moderate", "summary": "ReDoS",
    "published_at": "2020-01-01T00:00:00Z", "html_url": None,
    "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "lodash"}, "vulnerable_version_range": "< 4.17.21",
                         "first_patched_version": None}],
}]

NVD_PHP = {
    "resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
    "vulnerabilities": [{"cve": {
        "id": "CVE-2024-4577", "published": "2024-06-09T20:15:11.000",
        "descriptions": [{"lang": "en", "value": "PHP-CGI argument injection on Windows."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "CRITICAL"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "8.1.0", "versionEndExcluding": "8.1.29"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "7.4.0", "versionEndExcluding": "7.4.34"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
        ]}]}],
    }}],
}


def make_http(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_github_advisory_path():
    seen = []

    def handler(req: httpx.Request):
        seen.append(req)
        assert req.url.host == "api.github.com"
        assert req.url.params["ecosystem"] == "npm"
        assert req.url.params["affects"] == "lodash@4.17.20"
        return httpx.Response(200, json=GH_ADVISORY)

    [res] = lookup_cves([PackageRef(name="lodash", version="4.17.20", ecosystem="npm")], http=make_http(handler),
                        cache=NullCache())
    assert [c.cve_id for c in res.cves] == ["CVE-2021-23337", "GHSA-xxxx-no-cve"]
    first = res.cves[0]
    assert first.severity == "high" and first.affected_range == "< 4.17.21" and first.fixed_version == "4.17.21"
    assert res.cves[1].severity == "medium"
    assert first.source == "github-advisory"


def test_nvd_path_extracts_matching_range():
    def handler(req: httpx.Request):
        assert req.url.host == "services.nvd.nist.gov"
        assert req.url.params["virtualMatchString"] == "cpe:2.3:a:php:php:7.4.10"
        return httpx.Response(200, json=NVD_PHP)

    [res] = lookup_cves([PackageRef(name="php", version="7.4.10")], http=make_http(handler), cache=NullCache())
    [c] = res.cves
    assert c.cve_id == "CVE-2024-4577" and c.severity == "critical" and c.source == "nvd"
    assert ">= 7.4.0, < 7.4.34" in c.affected_range


def test_explicit_cpe_name():
    def handler(req: httpx.Request):
        assert req.url.params["virtualMatchString"] == "cpe:2.3:a:apache:http_server:2.4.51"
        return httpx.Response(200, json={"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []})

    [res] = lookup_cves([PackageRef(name="cpe:2.3:a:apache:http_server", version="2.4.51", ecosystem="cpe")],
                        http=make_http(handler), cache=NullCache())
    assert res.cves == []


def test_cache_makes_lookup_idempotent(tmp_path):
    calls = 0

    def handler(req):
        nonlocal calls
        calls += 1
        return httpx.Response(200, json=GH_ADVISORY)

    cache = DiskCache(tmp_path)
    item = [PackageRef(name="lodash", version="4.17.20", ecosystem="npm")]
    a = lookup_cves(item, http=make_http(handler), cache=cache)
    b = lookup_cves(item, http=make_http(handler), cache=cache)
    assert calls == 1 and a == b


@pytest.mark.parametrize("status,body,code", [
    (429, "slow down", "RATE_LIMITED"),
    (403, "API rate limit exceeded", "RATE_LIMITED"),
    (401, "bad credentials", "PERMISSION_DENIED"),
    (403, "Resource not accessible", "PERMISSION_DENIED"),
    (500, "boom", "UPSTREAM_ERROR"),
])
def test_http_errors_are_explicit(status, body, code):
    http = make_http(lambda req: httpx.Response(status, text=body))
    with pytest.raises(ToolError, match=code):
        lookup_cves([PackageRef(name="lodash", version="1", ecosystem="npm")], http=http, cache=NullCache())


def test_rate_limit_backs_off_then_succeeds(no_sleep):
    responses = iter([
        httpx.Response(429, headers={"retry-after": "3"}, text="slow down"),
        httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, text="API rate limit exceeded"),
        httpx.Response(200, json=GH_ADVISORY),
    ])
    [res] = lookup_cves([PackageRef(name="lodash", version="4.17.20", ecosystem="npm")],
                        http=make_http(lambda req: next(responses)), cache=NullCache())
    assert len(res.cves) == 2
    assert no_sleep[0] == 3.0 and len(no_sleep) == 2


def test_nvd_403_window_backs_off(no_sleep):
    responses = iter([httpx.Response(403, text=""), httpx.Response(200, json=NVD_PHP)])
    [res] = lookup_cves([PackageRef(name="php", version="7.4.10")], http=make_http(lambda req: next(responses)),
                        cache=NullCache())
    assert res.cves and 6.0 <= no_sleep[0] <= 7.0


def test_rate_limit_gives_up_after_max_attempts(no_sleep):
    calls = 0

    def handler(req):
        nonlocal calls
        calls += 1
        return httpx.Response(429, headers={"retry-after": "1"})

    with pytest.raises(ToolError, match="RATE_LIMITED: .* after 4 attempts"):
        lookup_cves([PackageRef(name="lodash", version="1", ecosystem="npm")], http=make_http(handler),
                    cache=NullCache())
    assert calls == 4 and len(no_sleep) == 3


def test_long_reset_is_not_slept_through(no_sleep):
    import time
    http = make_http(lambda req: httpx.Response(403, headers={
        "x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(time.time()) + 3600)}, text="rate limit"))
    with pytest.raises(ToolError, match="RATE_LIMITED"):
        lookup_cves([PackageRef(name="lodash", version="1", ecosystem="npm")], http=http, cache=NullCache())
    assert no_sleep == []


def test_timeout_retries_then_is_explicit(no_sleep):
    def handler(req):
        raise httpx.ReadTimeout("slow", request=req)

    with pytest.raises(ToolError, match="TIMEOUT"):
        lookup_cves([PackageRef(name="php", version="7.4.10")], http=make_http(handler), cache=NullCache())
    assert len(no_sleep) == 3


def test_unknown_service_needs_cpe():
    with pytest.raises(ToolError, match="INVALID_INPUT: no CPE mapping"):
        lookup_cves([PackageRef(name="someapp", version="1.0")], http=make_http(lambda r: None), cache=NullCache())
