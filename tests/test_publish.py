from __future__ import annotations

import json

import httpx
import pytest

from security_agent.assessment import Assessment
from security_agent.publish import PublishError, failure_payload, post_slack, slack_payload, upload_run
from tests.test_agent_and_review import ASSESSMENT


class FakeS3:
    def __init__(self):
        self.calls = []

    def upload_file(self, filename, bucket, key, ExtraArgs=None):  # noqa: N803 (boto3 signature)
        self.calls.append((bucket, key, ExtraArgs))


def _assessment(**over):
    data = json.loads(json.dumps(ASSESSMENT))
    data["findings"][0]["evidence"] = ["GET /secret-path from ip-1a2b3c4d user=bob 403"]
    data["summary"] = "free text the model wrote, may quote logs"
    data.update(over)
    return Assessment.model_validate(data)


def test_upload_run_encrypts_everything_under_run_prefix(tmp_path):
    run = tmp_path / "20261214T000000Z"
    (run / "approved" / "P1").mkdir(parents=True)
    (run / "assessment.json").write_text("{}")
    (run / "report.md").write_text("# r")
    (run / "approved" / "P1" / "APPLY.md").write_text("x")
    s3 = FakeS3()
    loc = upload_run(run, "s3://scans/security-agent/", s3)
    assert loc == "s3://scans/security-agent/20261214T000000Z/"
    keys = sorted(k for _, k, _ in s3.calls)
    assert keys == ["security-agent/20261214T000000Z/approved/P1/APPLY.md",
                    "security-agent/20261214T000000Z/assessment.json",
                    "security-agent/20261214T000000Z/report.md"]
    assert all(b == "scans" and a["ServerSideEncryption"] == "AES256" for b, _, a in s3.calls)


def test_upload_run_kms(tmp_path):
    run = tmp_path / "r"
    run.mkdir()
    (run / "report.md").write_text("x")
    s3 = FakeS3()
    upload_run(run, "s3://scans", s3, kms_key_id="alias/scans")
    assert s3.calls[0][1] == "r/report.md"
    assert s3.calls[0][2]["ServerSideEncryption"] == "aws:kms" and s3.calls[0][2]["SSEKMSKeyId"] == "alias/scans"


def test_upload_rejects_bad_uri(tmp_path):
    with pytest.raises(PublishError):
        upload_run(tmp_path, "https://scans/x", FakeS3())


def test_slack_summary_has_structure_but_no_raw_text():
    text = slack_payload(_assessment(), run_id="20261214T000000Z",
                         s3_location="s3://scans/security-agent/20261214T000000Z/",
                         run_url="https://github.com/o/r/actions/runs/1", cost_usd=1.234)["text"]
    assert "CVE-2024-4577" in text and "php@7.4.10" in text and "critical 1" in text
    assert "P1 Block multipart POST at Apache" in text and "P2 Upgrade to PHP 8.4 (irreversible)" in text
    assert "s3://scans/security-agent/20261214T000000Z/report.md" in text and "~$1.23" in text
    # evidence and model prose stay out of Slack
    assert "secret-path" not in text and "bob" not in text and "free text" not in text
    assert "Nothing has been applied" in text


def test_slack_clean_run():
    text = slack_payload(_assessment(findings=[], proposals=[]), run_id="r", s3_location=None, run_url=None)["text"]
    assert text.startswith(":white_check_mark:") and "Findings: 0" in text


def test_post_slack():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, text="ok")

    post_slack("https://hooks.slack.com/services/T/B/x", {"text": "hi"},
               http=httpx.Client(transport=httpx.MockTransport(handler)))
    assert seen == [{"text": "hi"}]
    with pytest.raises(PublishError, match="incoming webhook"):
        post_slack("https://evil.example.com/hook", {"text": "hi"})
    with pytest.raises(PublishError, match="404"):
        post_slack("https://hooks.slack.com/services/T/B/x", {"text": "hi"},
                   http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404, text="no_service"))))


def test_failure_payload():
    p = failure_payload(reason="boom", run_url="https://github.com/o/r/actions/runs/1")
    assert p["text"].startswith(":x:") and "actions/runs/1" in p["text"]
