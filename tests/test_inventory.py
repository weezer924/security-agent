from security_agent.tools.inventory import list_inventory, normalize_version
import pytest
from mcp.server.mcpserver.exceptions import ToolError


def _no_ssm():
    raise AssertionError("SSM should not be called")


def test_scans_all_lockfiles_and_manifest(fixtures):
    items = list_inventory([str(fixtures / "repo")], None, ssm_client_factory=_no_ssm, allowed_roots=[fixtures])
    got = {(i.name, i.version, i.type, i.ecosystem) for i in items}
    assert ("lodash", "4.17.20", "app-dependency", "npm") in got
    assert ("@babel/core", "7.12.3", "app-dependency", "npm") in got
    assert ("monolog/monolog", "2.3.5", "app-dependency", "composer") in got
    assert ("phpunit/phpunit", "9.5.10", "app-dependency", "composer") in got
    assert ("django", "3.2.1", "app-dependency", "pip") in got
    assert ("requests", "2.25.0", "app-dependency", "pip") in got
    assert ("rack", "2.2.3", "app-dependency", "rubygems") in got
    assert ("nokogiri", "1.13.3", "app-dependency", "rubygems") in got
    assert ("golang.org/x/net", "0.7.0", "app-dependency", "go") in got
    assert ("github.com/gin-gonic/gin", "1.9.0", "app-dependency", "go") in got
    assert ("php", "7.4.10", "service", "cpe") in got
    assert ("cpe:2.3:a:apache:http_server", "2.4.51", "service", "cpe") in got
    assert ("openssl", "1.1.1k", "os-package", "cpe") in got
    # unpinned requirement and node_modules are skipped
    assert not any(i.name == "flask" for i in items)
    assert not any(i.name == "ignored" for i in items)
    php = next(i for i in items if i.name == "php")
    assert php.location == "web-prod (i-0abc123)"


def test_type_filter(fixtures):
    items = list_inventory([str(fixtures / "repo")], "service", ssm_client_factory=_no_ssm, allowed_roots=[fixtures])
    assert {i.name for i in items} == {"php", "wordpress", "cpe:2.3:a:apache:http_server"}


def test_missing_path_is_explicit_error(tmp_path):
    with pytest.raises(ToolError, match="NOT_FOUND"):
        list_inventory([str(tmp_path / "missing")], None, ssm_client_factory=_no_ssm, allowed_roots=[tmp_path])


def test_scope_outside_allowlist_is_refused(fixtures, tmp_path):
    with pytest.raises(ToolError, match="PERMISSION_DENIED: .* outside the allowed scope"):
        list_inventory(["/"], None, ssm_client_factory=_no_ssm, allowed_roots=[fixtures / "repo"])
    with pytest.raises(ToolError, match="PERMISSION_DENIED"):
        list_inventory([str(fixtures / "repo" / ".." / "..")], None, ssm_client_factory=_no_ssm,
                       allowed_roots=[fixtures / "repo"])


def test_symlink_escape_is_refused(fixtures, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "link").symlink_to(fixtures / "repo")
    with pytest.raises(ToolError, match="PERMISSION_DENIED"):
        list_inventory([str(allowed / "link")], None, ssm_client_factory=_no_ssm, allowed_roots=[allowed])


def test_default_allowlist_is_cwd(monkeypatch, fixtures):
    monkeypatch.chdir(fixtures / "repo" / "api")
    assert list_inventory(["."], None, ssm_client_factory=_no_ssm)
    with pytest.raises(ToolError, match="PERMISSION_DENIED"):
        list_inventory([str(fixtures / "repo" / "web")], None, ssm_client_factory=_no_ssm)


def test_ssm_host(aws):
    aws.stub("ssm").add_response(
        "list_inventory_entries",
        {"Entries": [{"Name": "httpd", "Version": "2.4.51"}, {"Name": "openssl", "Version": "1:1.0.2k"}]},
        {"InstanceId": "i-0abc", "TypeName": "AWS:Application", "MaxResults": 50},
    )
    items = list_inventory(["host:i-0abc"], None, ssm_client_factory=lambda: aws("ssm"))
    assert [(i.name, i.type, i.location) for i in items] == [
        ("httpd", "os-package", "host:i-0abc"), ("openssl", "os-package", "host:i-0abc")]


def test_ssm_permission_denied(aws):
    aws.stub("ssm").add_client_error("list_inventory_entries", service_error_code="AccessDeniedException")
    with pytest.raises(ToolError, match="PERMISSION_DENIED"):
        list_inventory(["host:i-0abc"], None, ssm_client_factory=lambda: aws("ssm"))


def test_ssm_empty_is_not_found(aws):
    aws.stub("ssm").add_response("list_inventory_entries", {"Entries": []})
    with pytest.raises(ToolError, match="NOT_FOUND"):
        list_inventory(["host:i-0abc"], None, ssm_client_factory=lambda: aws("ssm"))


@pytest.mark.parametrize("raw,want", [("v1.2.3", "1.2.3"), ("^4.0.0", "4.0.0"), ("==2.0", "2.0"), ("1.0.0+build", "1.0.0")])
def test_normalize(raw, want):
    assert normalize_version(raw) == want
