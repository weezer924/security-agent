"""Ship a finished run: full run directory to S3, a short summary to Slack.

Publishing is separate from the MCP tools on purpose. The tools stay
read-only; this runs after the agent is done, from the CLI / CI job.

The Slack message is built only from structured fields (counts, severities,
CVE ids, components, verdicts, proposal titles) plus the S3 location. No log
lines, evidence text or model prose goes to Slack; that stays in the
encrypted bucket for the reviewer.
"""

from __future__ import annotations

import mimetypes
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from .assessment import Assessment

SEVERITY_ORDER = ["critical", "high", "medium", "low", "unknown"]
MAX_FINDINGS_IN_SLACK = 10


class PublishError(RuntimeError):
    pass


def parse_s3_uri(uri: str) -> tuple[str, str]:
    u = urlparse(uri)
    if u.scheme != "s3" or not u.netloc:
        raise PublishError(f"not an s3:// URI: {uri}")
    return u.netloc, u.path.lstrip("/").rstrip("/")


def upload_run(run_dir: Path, s3_uri: str, s3: Any, *, kms_key_id: str | None = None) -> str:
    """Upload every file in run_dir under <s3_uri>/<run id>/. Returns the run's S3 URI."""
    bucket, prefix = parse_s3_uri(s3_uri)
    run_prefix = f"{prefix}/{run_dir.name}" if prefix else run_dir.name
    extra: dict[str, str] = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": kms_key_id} if kms_key_id else {
        "ServerSideEncryption": "AES256"}
    files = sorted(p for p in run_dir.rglob("*") if p.is_file())
    if not files:
        raise PublishError(f"{run_dir} is empty")
    for f in files:
        key = f"{run_prefix}/{f.relative_to(run_dir).as_posix()}"
        args = dict(extra, ContentType=mimetypes.guess_type(f.name)[0] or "text/plain")
        s3.upload_file(str(f), bucket, key, ExtraArgs=args)
    return f"s3://{bucket}/{run_prefix}/"


def slack_payload(a: Assessment, *, run_id: str, s3_location: str | None, run_url: str | None,
                  cost_usd: float | None = None) -> dict[str, Any]:
    affected = [f for f in a.findings if f.verdict != "not_affected"]
    sev = Counter(f.severity for f in affected)
    sev_text = " / ".join(f"{k} {sev[k]}" for k in SEVERITY_ORDER if sev[k]) or "none"
    exploited = [f for f in a.findings if f.exploitation in ("suspected", "confirmed")]
    icon = ":rotating_light:" if exploited or sev["critical"] else (":warning:" if affected else ":white_check_mark:")

    lines = [f"{icon} *Weekly security scan* `{run_id}`",
             f"Findings: {len(a.findings)} ({len(affected)} affected or unknown; {sev_text})"]
    if exploited:
        lines.append(f"*Exploitation suspected/confirmed:* {', '.join(f'{f.cve_id} ({f.component})' for f in exploited)}")
    ranked = sorted(affected, key=lambda f: (SEVERITY_ORDER.index(f.severity), f.verdict != "affected"))
    for f in ranked[:MAX_FINDINGS_IN_SLACK]:
        lines.append(f"• `{f.cve_id}` {f.component} · {f.severity} · {f.verdict} · exploitation: {f.exploitation}")
    if len(ranked) > MAX_FINDINGS_IN_SLACK:
        lines.append(f"…and {len(ranked) - MAX_FINDINGS_IN_SLACK} more")
    if a.proposals:
        lines.append(f"Proposals awaiting approval ({len(a.proposals)}):")
        for p in a.proposals:
            flag = " (irreversible)" if not p.reversible else ""
            lines.append(f"• {p.id} {p.title}{flag}")
    if a.gaps:
        lines.append(f"Not checked: {len(a.gaps)} item(s); see report")
    tail = []
    if s3_location:
        tail.append(f"Report: `{s3_location}report.md`")
    if run_url:
        tail.append(f"<{run_url}|CI run>")
    if cost_usd is not None:
        tail.append(f"model cost ~${cost_usd:.2f}")
    if tail:
        lines.append(" · ".join(tail))
    lines.append("Nothing has been applied. Review with `security-agent review` after downloading the run.")
    return {"text": "\n".join(lines)}


def failure_payload(*, reason: str, run_url: str | None) -> dict[str, Any]:
    text = f":x: *Weekly security scan failed*: {reason[:300]}"
    if run_url:
        text += f"\n<{run_url}|CI run logs>"
    return {"text": text}


def post_slack(webhook_url: str, payload: dict[str, Any], http: httpx.Client | None = None) -> None:
    if not webhook_url.startswith("https://hooks.slack.com/"):
        raise PublishError("SLACK_WEBHOOK_URL must be a Slack incoming webhook (https://hooks.slack.com/...)")
    client = http or httpx.Client(timeout=15)
    resp = client.post(webhook_url, json=payload)
    if resp.status_code != 200:
        raise PublishError(f"Slack webhook returned {resp.status_code}: {resp.text[:200]}")
