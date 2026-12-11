"""map_exposure: every way the internet can reach a target.

A service is often reachable on more paths than the one people think about:
a CDN, a load balancer that accepts any Host header, the origin IP, and a
side service on another port. Locking down one security group doesn't cover
them all, so this tool enumerates each path separately:

  * origin-ip    EC2 public IP on a port the security group opens to 0.0.0.0/0
  * origin-port  same, but a non-standard port (8080, 8443...) often a
                 forgotten side service
  * alb          internet-facing ALB/NLB listeners that route to the target
  * cloudflare   proxied Cloudflare DNS records pointing at the IP or the ALB
                 (only when CLOUDFLARE_API_TOKEN is set)

Target forms: ``i-0abc...`` (one instance), ``alb:<name>`` (one load
balancer), or ``account`` (every public instance and internet-facing LB in the
configured region). All calls are Describe*/List* only.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import httpx
from mcp.server.mcpserver.exceptions import ToolError

from ..errors import ErrorCode, from_aws, tool_error
from ..models import ExposureEntry
from ..util import ip_token, keep_ips, redact

STANDARD_PORTS = {80, 443}
_OPEN = {"0.0.0.0/0", "::/0"}


def _show_ip(ip: str) -> str:
    """Public IPs leave the tool as the same pseudonym query_logs uses, so the two still correlate."""
    return ip if keep_ips() else ip_token(ip)


def _show_lb(lb: dict[str, Any]) -> str:
    if keep_ips():
        return f"{lb['DNSName']} ({lb['LoadBalancerName']})"
    return f"{lb['LoadBalancerName']} (elb dns {ip_token(lb['DNSName'].lower())})"


def _open_ports(sg_ids: list[str], ec2: Any) -> dict[int | None, str]:
    """Ports opened to the whole internet by these SGs -> the rule that opens them.

    Key None means "all traffic" (IpProtocol -1).
    """
    if not sg_ids:
        return {}
    groups = ec2.describe_security_groups(GroupIds=sg_ids)["SecurityGroups"]
    opened: dict[int | None, str] = {}
    for g in groups:
        for perm in g.get("IpPermissions", []):
            cidrs = {r.get("CidrIp") for r in perm.get("IpRanges", [])} | {
                r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])
            }
            if not cidrs & _OPEN:
                continue
            rule = f"{g['GroupId']} allows {perm.get('IpProtocol')} {perm.get('FromPort', 'all')}-{perm.get('ToPort', 'all')} from internet"
            if perm.get("IpProtocol") == "-1":
                opened[None] = rule
                continue
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            if hi - lo > 1024:
                opened[None] = rule  # wide range; treat like all ports
                continue
            for p in range(lo, hi + 1):
                opened[p] = rule
    return opened


def _instance_entries(inst: dict[str, Any], ec2: Any) -> list[ExposureEntry]:
    ip = inst.get("PublicIpAddress")
    name = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), inst["InstanceId"])
    sg_ids = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
    if not ip:
        return [ExposureEntry(path_or_host=f"{name} ({inst['InstanceId']})", type="origin-ip", port=None,
                              internet_reachable=False, detail="no public IP")]
    opened = _open_ports(sg_ids, ec2)
    host = f"{_show_ip(ip)} ({name})"
    if not opened:
        return [ExposureEntry(path_or_host=host, type="origin-ip", port=None, internet_reachable=False,
                              detail=f"public IP but no SG rule open to 0.0.0.0/0 ({', '.join(sg_ids)})")]
    out = []
    for port, rule in sorted(opened.items(), key=lambda kv: -1 if kv[0] is None else kv[0]):
        typ = "origin-ip" if port is None or port in STANDARD_PORTS else "origin-port"
        out.append(ExposureEntry(path_or_host=host, type=typ, port=port, internet_reachable=True, detail=rule))
    return out


def _lb_entries(lb: dict[str, Any], elb: Any, ec2: Any, *, only_targets: set[str] | None) -> list[ExposureEntry]:
    arn = lb["LoadBalancerArn"]
    if only_targets is not None:
        tg_arns = [tg["TargetGroupArn"] for tg in elb.describe_target_groups(LoadBalancerArn=arn)["TargetGroups"]]
        ids: set[str] = set()
        for tg_arn in tg_arns:
            for d in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]:
                ids.add(d["Target"]["Id"])
        if not ids & only_targets:
            return []
    internet = lb.get("Scheme") == "internet-facing"
    opened = _open_ports(lb.get("SecurityGroups", []), ec2) if lb.get("SecurityGroups") else None
    out = []
    for lst in elb.describe_listeners(LoadBalancerArn=arn)["Listeners"]:
        port = lst["Port"]
        if not internet:
            reach, why = False, "internal scheme"
        elif opened is None:
            reach, why = True, "internet-facing, no security group (NLB)"
        elif port in opened or None in opened:
            reach, why = True, f"internet-facing; {opened.get(port) or opened.get(None)}"
        else:
            reach, why = False, "internet-facing but SG does not open this port to 0.0.0.0/0"
        out.append(ExposureEntry(
            path_or_host=_show_lb(lb), type="alb", port=port,
            internet_reachable=reach,
            detail=f"{lst['Protocol']} listener; {why}. Any Host header reaches the default rule unless restricted.",
        ))
    return out


def _show_target(content: str) -> str:
    if keep_ips():
        return content
    return redact(content) if content[:1].isdigit() or ":" in content else f"elb dns {ip_token(content.rstrip('.').lower())}"


def _cloudflare_entries(targets: set[str], http: httpx.Client) -> list[ExposureEntry]:
    token = os.environ.get("CLOUDFLARE_API_TOKEN")
    if not token or not targets:
        return []
    headers = {"Authorization": f"Bearer {token}"}
    out = []
    try:
        zones = http.get("https://api.cloudflare.com/client/v4/zones", headers=headers, params={"per_page": 50})
        zones.raise_for_status()
        for zone in zones.json().get("result", []):
            recs = http.get(f"https://api.cloudflare.com/client/v4/zones/{zone['id']}/dns_records",
                            headers=headers, params={"per_page": 500})
            recs.raise_for_status()
            for r in recs.json().get("result", []):
                if r.get("content", "").rstrip(".").lower() in targets:
                    out.append(ExposureEntry(
                        path_or_host=r["name"], type="cloudflare", port=443, internet_reachable=True,
                        detail=f"{r['type']} -> {_show_target(r['content'])}, proxied={r.get('proxied')}. "
                               "Origin stays reachable directly unless its SG only allows Cloudflare IPs.",
                    ))
    except httpx.HTTPStatusError as exc:
        code = ErrorCode.PERMISSION_DENIED if exc.response.status_code in (401, 403) else ErrorCode.UPSTREAM_ERROR
        raise tool_error(code, f"Cloudflare API {exc.response.status_code}") from exc
    except httpx.HTTPError as exc:
        raise tool_error(ErrorCode.UPSTREAM_ERROR, f"Cloudflare API: {exc}") from exc
    return out


def map_exposure(target: str, *, aws: Callable[[str], Any], http: httpx.Client) -> list[ExposureEntry]:
    target = target.strip()
    if not target:
        raise tool_error(ErrorCode.INVALID_INPUT, "target is empty; use i-<id>, alb:<name>, or account")
    ec2, elb = aws("ec2"), aws("elbv2")
    entries: list[ExposureEntry] = []
    cf_targets: set[str] = set()
    try:
        if target.startswith("i-"):
            res = ec2.describe_instances(InstanceIds=[target])["Reservations"]
            insts = [i for r in res for i in r["Instances"]]
            if not insts:
                raise tool_error(ErrorCode.NOT_FOUND, f"instance {target} not found")
            for inst in insts:
                entries += _instance_entries(inst, ec2)
                if ip := inst.get("PublicIpAddress"):
                    cf_targets.add(ip)
            for page in elb.get_paginator("describe_load_balancers").paginate():
                for lb in page["LoadBalancers"]:
                    lb_entries = _lb_entries(lb, elb, ec2, only_targets={target} | {
                        i.get("PrivateIpAddress") for i in insts if i.get("PrivateIpAddress")})
                    if lb_entries:
                        entries += lb_entries
                        cf_targets.add(lb["DNSName"].lower())
        elif target.startswith("alb:"):
            name = target.removeprefix("alb:")
            lbs = elb.describe_load_balancers(Names=[name])["LoadBalancers"]
            for lb in lbs:
                entries += _lb_entries(lb, elb, ec2, only_targets=None)
                cf_targets.add(lb["DNSName"].lower())
        elif target == "account":
            for page in ec2.get_paginator("describe_instances").paginate(
                    Filters=[{"Name": "instance-state-name", "Values": ["running"]}]):
                for r in page["Reservations"]:
                    for inst in r["Instances"]:
                        if inst.get("PublicIpAddress"):
                            entries += _instance_entries(inst, ec2)
                            cf_targets.add(inst["PublicIpAddress"])
            for page in elb.get_paginator("describe_load_balancers").paginate():
                for lb in page["LoadBalancers"]:
                    if lb.get("Scheme") == "internet-facing":
                        entries += _lb_entries(lb, elb, ec2, only_targets=None)
                        cf_targets.add(lb["DNSName"].lower())
        else:
            raise tool_error(ErrorCode.INVALID_INPUT, f"unknown target {target!r}; use i-<id>, alb:<name>, or account")
    except ToolError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise from_aws(exc, f"map_exposure({target})") from exc
    entries += _cloudflare_entries(cf_targets, http)
    return entries
