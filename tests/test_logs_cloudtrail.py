import json
import subprocess
from datetime import UTC, datetime

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from security_agent.models import CloudTrailFilters
from security_agent.tools.cloudtrail import query_cloudtrail
from security_agent.tools.logs import query_logs
from security_agent.util import redact

T0 = int(datetime(2026, 3, 15, 3, 0, tzinfo=UTC).timestamp() * 1000)


def test_cloudwatch_filters_and_redacts(aws):
    aws.stub("logs").add_response("filter_log_events", {"events": [
        {"timestamp": T0, "logStreamName": "apache", "message":
            '198.51.100.7 - - "POST /wp-content/x.php HTTP/1.1" 403 "multipart/form-data" token=abcdef123456'},
        {"timestamp": T0 + 1000, "logStreamName": "apache", "message": '10.0.0.4 - - "GET / HTTP/1.1" 200'},
        {"timestamp": T0 + 2000, "logStreamName": "apache", "message":
            '198.51.100.7 - - "POST /index.php HTTP/1.1" 403 "multipart/form-data" user=a@b.co'},
    ]})
    res = query_logs("/web/apache", "2026-03-15T00:00:00Z", "2026-03-16T00:00:00Z", r"POST .*multipart", 100, aws=aws)
    assert len(res.lines) == 2 and res.truncated is False and res.scanned == 3
    msg = res.lines[0].message
    assert "198.51.100.7" not in msg and msg.startswith("ip-")
    assert "abcdef123456" not in msg and "token=[REDACTED]" in msg
    assert "[EMAIL]" in res.lines[1].message
    # same IP -> same pseudonym, so the agent can still correlate
    assert res.lines[0].message.split()[0] == res.lines[1].message.split()[0]
    assert res.lines[0].timestamp == "2026-03-15T03:00:00Z"


def test_cloudwatch_limit_marks_truncated(aws):
    aws.stub("logs").add_response("filter_log_events", {"events": [
        {"timestamp": T0 + i, "message": f"POST {i}"} for i in range(5)]})
    res = query_logs("g", "2026-03-15T00:00:00Z", "2026-03-16T00:00:00Z", "POST", 2, aws=aws)
    assert len(res.lines) == 2 and res.truncated is True


def test_cloudwatch_missing_group(aws):
    aws.stub("logs").add_client_error("filter_log_events", service_error_code="ResourceNotFoundException")
    with pytest.raises(ToolError, match="NOT_FOUND"):
        query_logs("nope", "-1h", None, "x", 10, aws=aws)


def test_docker_source():
    def fake_run(cmd, **kw):
        assert cmd[:3] == ["docker", "logs", "--timestamps"] and cmd[-1] == "web"
        out = "2026-03-15T03:00:00Z POST /x.php 403\n2026-03-15T03:00:01Z GET / 200\n"
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    res = query_logs("docker:web", "2026-03-15T00:00:00Z", "2026-03-16T00:00:00Z", "POST", 10,
                     aws=lambda s: None, run=fake_run)
    assert [line.message for line in res.lines] == ["POST /x.php 403"]


def test_docker_missing_container():
    def fake_run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Error: No such container: web")

    with pytest.raises(ToolError, match="NOT_FOUND"):
        query_logs("docker:web", "-1h", None, "x", 10, aws=lambda s: None, run=fake_run)


def test_bad_regex_and_range():
    with pytest.raises(ToolError, match="INVALID_INPUT: invalid regex"):
        query_logs("g", "-1h", None, "(", 10, aws=lambda s: None)
    with pytest.raises(ToolError, match="INVALID_INPUT"):
        query_logs("g", "2026-03-16T00:00:00Z", "2026-03-15T00:00:00Z", "x", 10, aws=lambda s: None)


def _ct(name, user, ip, error=None, resource=None):
    detail = {"eventName": name, "sourceIPAddress": ip,
              "userIdentity": {"type": "IAMUser", "userName": user, "arn": f"arn:aws:iam::1:user/{user}"}}
    if error:
        detail["errorCode"] = error
    ev = {"EventName": name, "EventSource": "ec2.amazonaws.com", "Username": user,
          "EventTime": datetime(2026, 3, 15, 4, 0, tzinfo=UTC), "CloudTrailEvent": json.dumps(detail)}
    if resource:
        ev["Resources"] = [{"ResourceType": "AWS::EC2::SecurityGroup", "ResourceName": resource}]
    return ev


def test_cloudtrail_maps_and_filters(aws):
    aws.stub("cloudtrail").add_response("lookup_events", {"Events": [
        _ct("AuthorizeSecurityGroupIngress", "deploy", "198.51.100.7", resource="sg-web"),
        _ct("AuthorizeSecurityGroupIngress", "alice", "ec2.amazonaws.com", error="UnauthorizedOperation",
            resource="sg-other"),
    ]})
    res = query_cloudtrail("2026-03-15T00:00:00Z", "2026-03-16T00:00:00Z",
                           CloudTrailFilters(event_name="AuthorizeSecurityGroupIngress", resource="sg-web"), 50,
                           aws=aws)
    [ev] = res.events
    assert ev.actor == "deploy" and ev.action == "ec2.amazonaws.com:AuthorizeSecurityGroupIngress"
    assert ev.resource == "sg-web" and ev.result == "success" and ev.source_ip.startswith("ip-")
    assert ev.time == "2026-03-15T04:00:00Z"


def test_cloudtrail_error_result_and_service_ip(aws):
    aws.stub("cloudtrail").add_response("lookup_events", {"Events": [
        _ct("CreateAccessKey", "alice", "ec2.amazonaws.com", error="AccessDenied")]})
    [ev] = query_cloudtrail("-1d", None, None, 10, aws=aws).events
    assert ev.result == "AccessDenied" and ev.source_ip == "ec2.amazonaws.com"


def test_cloudtrail_permission(aws):
    aws.stub("cloudtrail").add_client_error("lookup_events", service_error_code="AccessDeniedException")
    with pytest.raises(ToolError, match="PERMISSION_DENIED"):
        query_cloudtrail("-1d", None, None, 10, aws=aws)


def test_redact_keeps_private_ips_and_strips_secrets():
    s = redact("10.0.1.5 " + "AKIA" + "ABCDEFGHIJKLMNOP" + " Authorization: Bearer abc.def password=hunter2")  # fake key
    assert s.startswith("10.0.1.5 [AWS_ACCESS_KEY]")
    assert "hunter2" not in s and "abc.def" not in s
