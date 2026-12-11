"""A typical multi-path exposure: one web EC2 reachable via origin IP:80, a side port 8080, and an ALB."""

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from security_agent.tools.exposure import map_exposure

INSTANCE = {
    "InstanceId": "i-0web", "PublicIpAddress": "203.0.113.10", "PrivateIpAddress": "10.0.1.5",
    "Tags": [{"Key": "Name", "Value": "web-prod"}], "SecurityGroups": [{"GroupId": "sg-web", "GroupName": "web"}],
}
SG_WEB = {"SecurityGroups": [{"GroupId": "sg-web", "GroupName": "web", "Description": "", "OwnerId": "1",
    "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    ]}]}
SG_ALB = {"SecurityGroups": [{"GroupId": "sg-alb", "GroupName": "alb", "Description": "", "OwnerId": "1",
    "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
ALB = {"LoadBalancerArn": "arn:aws:elasticloadbalancing:ap-northeast-1:1:loadbalancer/app/main/abc",
       "DNSName": "main-123.ap-northeast-1.elb.amazonaws.com", "LoadBalancerName": "main",
       "Scheme": "internet-facing", "SecurityGroups": ["sg-alb"]}
TG_ARN = "arn:aws:elasticloadbalancing:ap-northeast-1:1:targetgroup/web/abc"


def test_instance_shows_every_path(aws):
    ec2, elb = aws.stub("ec2"), aws.stub("elbv2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [INSTANCE]}]}, {"InstanceIds": ["i-0web"]})
    ec2.add_response("describe_security_groups", SG_WEB, {"GroupIds": ["sg-web"]})
    elb.add_response("describe_load_balancers", {"LoadBalancers": [ALB]})
    elb.add_response("describe_target_groups", {"TargetGroups": [{"TargetGroupArn": TG_ARN}]},
                     {"LoadBalancerArn": ALB["LoadBalancerArn"]})
    elb.add_response("describe_target_health", {"TargetHealthDescriptions": [{"Target": {"Id": "i-0web"}}]},
                     {"TargetGroupArn": TG_ARN})
    ec2.add_response("describe_security_groups", SG_ALB, {"GroupIds": ["sg-alb"]})
    elb.add_response("describe_listeners", {"Listeners": [
        {"Port": 443, "Protocol": "HTTPS"}, {"Port": 80, "Protocol": "HTTP"}]},
        {"LoadBalancerArn": ALB["LoadBalancerArn"]})

    entries = map_exposure("i-0web", aws=aws, http=None)
    got = {(e.type, e.port, e.internet_reachable) for e in entries}
    assert got == {
        ("origin-ip", 80, True),
        ("origin-port", 8080, True),   # the forgotten side service
        ("alb", 443, True),
        ("alb", 80, False),            # listener exists but SG doesn't open it
    }
    assert not any(e.port == 22 for e in entries)  # SSH only open to 10/8
    aws.assert_done()
    # public IP and ALB DNS name never leave the tool
    text = " ".join(f"{e.path_or_host} {e.detail}" for e in entries)
    assert "203.0.113.10" not in text and "elb.amazonaws.com" not in text
    origin = next(e for e in entries if e.port == 80 and e.type == "origin-ip")
    assert origin.path_or_host.startswith("ip-") and "web-prod" in origin.path_or_host
    assert any(e.path_or_host.startswith("main (elb dns ") for e in entries)


def test_exposure_ip_matches_log_pseudonym(aws):
    from security_agent.util import redact
    ec2, elb = aws.stub("ec2"), aws.stub("elbv2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [INSTANCE]}]})
    ec2.add_response("describe_security_groups", SG_WEB)
    elb.add_response("describe_load_balancers", {"LoadBalancers": []})
    entries = map_exposure("i-0web", aws=aws, http=None)
    assert entries[0].path_or_host.split()[0] == redact("203.0.113.10")


def test_keep_ips_opt_out(aws, monkeypatch):
    monkeypatch.setenv("SECURITY_AGENT_KEEP_IPS", "1")
    ec2, elb = aws.stub("ec2"), aws.stub("elbv2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [INSTANCE]}]})
    ec2.add_response("describe_security_groups", SG_WEB)
    elb.add_response("describe_load_balancers", {"LoadBalancers": []})
    entries = map_exposure("i-0web", aws=aws, http=None)
    assert entries[0].path_or_host.startswith("203.0.113.10")


def test_instance_without_public_ip(aws):
    ec2, elb = aws.stub("ec2"), aws.stub("elbv2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-priv", "SecurityGroups": []}]}]})
    elb.add_response("describe_load_balancers", {"LoadBalancers": []})
    [e] = map_exposure("i-priv", aws=aws, http=None)
    assert e.internet_reachable is False and e.detail == "no public IP"


def test_not_found_is_explicit(aws):
    aws.stub("ec2").add_client_error("describe_instances", service_error_code="InvalidInstanceID.NotFound")
    aws.stub("elbv2")
    with pytest.raises(ToolError, match="NOT_FOUND"):
        map_exposure("i-nope", aws=aws, http=None)


def test_permission_denied_is_explicit(aws):
    aws.stub("ec2").add_client_error("describe_instances", service_error_code="UnauthorizedOperation")
    aws.stub("elbv2")
    with pytest.raises(ToolError, match="PERMISSION_DENIED"):
        map_exposure("i-0web", aws=aws, http=None)


def test_bad_target():
    with pytest.raises(ToolError, match="INVALID_INPUT"):
        map_exposure("www.example.com", aws=lambda s: None, http=None)
