from __future__ import annotations

import json
from types import SimpleNamespace as NS

import httpx
import pytest

from security_agent.agent import AgentError, run_agent, save_run
from security_agent.review import load_decisions, review
from security_agent.server import Deps, build_server
from security_agent.util import NullCache

ASSESSMENT = {
    "summary": "PHP 7.4.10 on web-prod has a critical CVE reachable on three paths. No sign of success.",
    "findings": [{
        "id": "F1", "cve_id": "CVE-2024-4577", "component": "php@7.4.10", "location": "web-prod",
        "severity": "critical", "verdict": "unknown", "exposure": "origin-ip:80, origin-port:8080, alb:443",
        "exploitation": "attempted_blocked", "evidence": ["3 multipart POSTs, all 403"], "reasoning": "...",
    }],
    "proposals": [
        {"id": "P1", "title": "Block multipart POST at Apache", "kind": "mitigation_config", "finding_ids": ["F1"],
         "risk": "low", "reversible": True, "rationale": "Covers every path", "steps": ["apply conf", "reload"],
         "verification": ["multipart POST -> 403", "GET / -> 200"], "rollback": "remove conf, reload",
         "artifacts": [{"filename": "../../etc/evil.conf", "content": "<If ...>"}]},
        {"id": "P2", "title": "Upgrade to PHP 8.4", "kind": "upgrade_pr", "finding_ids": ["F1"], "risk": "high",
         "reversible": False, "rationale": "root fix", "steps": ["merge PR"], "verification": ["smoke"],
         "rollback": "redeploy previous tag"},
    ],
    "gaps": [],
}


def block(**kw):
    return NS(**kw)


def response(*content, stop="tool_use", usage=None):
    return NS(content=list(content), stop_reason=stop,
              usage=usage or NS(input_tokens=10, output_tokens=5, cache_creation_input_tokens=0,
                                cache_read_input_tokens=0))


class FakeStream:
    def __init__(self, resp):
        self.resp = resp

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get_final_message(self):
        return self.resp


class FakeClient:
    def __init__(self, script):
        self.script = list(script)
        self.requests = []
        self.beta = NS(messages=NS(stream=self._stream))

    def _stream(self, **kw):
        self.requests.append(json.loads(json.dumps(kw, default=lambda o: o.__dict__)))
        return FakeStream(self.script.pop(0))


@pytest.fixture
def server(fixtures):
    return build_server(Deps(aws=lambda s: None, http=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json=[]))), cache=NullCache(), default_scope=[str(fixtures / "repo")]))


async def test_loop_runs_tools_then_returns_assessment(server):
    client = FakeClient([
        response(block(type="text", text="Starting with inventory."),
                 block(type="tool_use", id="t1", name="list_inventory", input={"type": "service"})),
        response(block(type="tool_use", id="t2", name="submit_assessment", input=ASSESSMENT)),
    ])
    assessment, runlog = await run_agent("assess", server, client=client)
    assert assessment.findings[0].cve_id == "CVE-2024-4577"
    assert [c["name"] for c in runlog.tool_calls] == ["list_inventory"]

    req = client.requests[0]
    assert req["model"] == "claude-opus-5-5"
    assert req["thinking"] == {"type": "adaptive"}
    assert req["fallbacks"] == "default"
    assert req["cache_control"] == {"type": "ephemeral"}
    names = {t["name"] for t in req["tools"]}
    assert names == {"list_inventory", "lookup_cves", "map_exposure", "inspect_host", "query_logs", "query_cloudtrail",
                     "submit_assessment"}
    # the tool result for list_inventory is fed back as JSON with the manifest services
    tool_result = client.requests[1]["messages"][2]["content"][0]
    assert tool_result["tool_use_id"] == "t1" and "wordpress" in tool_result["content"]


async def test_tool_errors_reach_the_model_as_errors(server):
    client = FakeClient([
        response(block(type="tool_use", id="t1", name="list_inventory", input={"scope": ["/nope"]})),
        response(block(type="tool_use", id="t2", name="submit_assessment", input=ASSESSMENT)),
    ])
    await run_agent("assess", server, client=client)
    result = client.requests[1]["messages"][2]["content"][0]
    assert result["is_error"] is True and "PERMISSION_DENIED" in result["content"]


async def test_invalid_assessment_is_bounced_back(server):
    bad = dict(ASSESSMENT, findings=[{"id": "F1"}])
    client = FakeClient([
        response(block(type="tool_use", id="t1", name="submit_assessment", input=bad)),
        response(block(type="tool_use", id="t2", name="submit_assessment", input=ASSESSMENT)),
    ])
    assessment, _ = await run_agent("assess", server, client=client)
    assert client.requests[1]["messages"][2]["content"][0]["is_error"] is True
    assert len(assessment.proposals) == 2


async def test_refusal_stops(server):
    client = FakeClient([response(stop="refusal")])
    with pytest.raises(AgentError, match="declined"):
        await run_agent("assess", server, client=client)


async def test_nudges_once_then_fails(server):
    client = FakeClient([response(block(type="text", text="done"), stop="end_turn"),
                         response(block(type="text", text="still done"), stop="end_turn")])
    with pytest.raises(AgentError, match="without calling submit_assessment"):
        await run_agent("assess", server, client=client)


async def test_review_records_decisions_and_exports(tmp_path, server):
    client = FakeClient([response(block(type="tool_use", id="t", name="submit_assessment", input=ASSESSMENT))])
    assessment, runlog = await run_agent("assess", server, client=client)
    run_dir = tmp_path / "run"
    save_run(run_dir, assessment, runlog, "assess")
    assert "CVE-2024-4577" in (run_dir / "report.md").read_text()

    # approve P1; try to approve irreversible P2 but fail the confirmation -> skipped
    answers = iter(["a", "looks right", "a", "wrong-id"])
    out = []
    decisions = review(run_dir, ask=lambda _: next(answers), show=out.append, reviewer="alice")
    assert decisions["P1"].decision == "approved" and decisions["P1"].by == "alice"
    assert decisions["P1"].note == "looks right"
    assert decisions["P2"].decision == "skipped"
    exported = run_dir / "approved" / "P1"
    assert (exported / "evil.conf").exists()          # path traversal stripped
    assert not (tmp_path / "etc").exists()
    assert "remove conf" in (exported / "APPLY.md").read_text()
    assert not (run_dir / "approved" / "P2").exists()
    assert set(load_decisions(run_dir)) == {"P1", "P2"}

    # second pass only revisits the skipped one
    answers = iter(["r", ""])
    decisions = review(run_dir, ask=lambda _: next(answers), show=out.append, reviewer="alice")
    assert decisions["P2"].decision == "rejected"


def test_cost_accounting_uses_cache_prices():
    from security_agent.agent import RunLog
    rl = RunLog()
    rl.add_usage(NS(input_tokens=1_000_000, output_tokens=100_000, cache_creation_input_tokens=200_000,
                    cache_read_input_tokens=2_000_000), "claude-opus-5-5")
    # 1M*$4 + 0.1M*$20 + 0.2M*$5 + 2M*$0.20
    assert rl.cost_usd == pytest.approx(4 + 2 + 1 + 0.4)


async def test_budget_asks_to_wrap_up_then_blocks_tools(server):
    pricey = NS(input_tokens=1_000_000, output_tokens=0, cache_creation_input_tokens=0, cache_read_input_tokens=0)
    client = FakeClient([
        # $4 > $3 budget: after this turn the agent gets the operator notice
        response(block(type="tool_use", id="t1", name="list_inventory", input={}), usage=pricey),
        # it tries another read tool anyway -> refused
        response(block(type="tool_use", id="t2", name="lookup_cves",
                       input={"items": [{"name": "php", "version": "7.4.10"}]})),
        response(block(type="tool_use", id="t3", name="submit_assessment", input=ASSESSMENT)),
    ])
    events = []
    assessment, runlog = await run_agent("assess", server, client=client, max_cost_usd=3.0,
                                         on_event=lambda k, d: events.append(k))
    assert runlog.budget_hit and "budget" in events
    notice = client.requests[1]["messages"][-1]
    assert notice["role"] == "system" and "submit_assessment now" in notice["content"]
    refused = client.requests[2]["messages"][-1]["content"][0]
    assert refused["is_error"] and "BUDGET_EXHAUSTED" in refused["content"]
    assert [c["name"] for c in runlog.tool_calls] == ["list_inventory"]
    assert assessment.proposals


async def test_hard_stop_past_budget(server):
    huge = NS(input_tokens=5_000_000, output_tokens=0, cache_creation_input_tokens=0, cache_read_input_tokens=0)
    client = FakeClient([response(block(type="tool_use", id="t1", name="list_inventory", input={}), usage=huge)])
    with pytest.raises(AgentError, match="hard stop"):
        await run_agent("assess", server, client=client, max_cost_usd=5.0)


def test_cli_passes_only_tool_env_to_server(monkeypatch):
    from security_agent.cli import server_env
    monkeypatch.setenv("AWS_PROFILE", "ro")
    monkeypatch.setenv("GITHUB_TOKEN", "gh")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
    env = server_env()
    assert env["AWS_PROFILE"] == "ro" and env["GITHUB_TOKEN"] == "gh"
    assert "ANTHROPIC_API_KEY" not in env


async def test_oversized_tool_result_is_refused_not_cut(server, monkeypatch):
    monkeypatch.setattr("security_agent.agent.MAX_TOOL_RESULT_CHARS", 200)
    client = FakeClient([
        response(block(type="tool_use", id="t1", name="list_inventory", input={})),
        response(block(type="tool_use", id="t2", name="submit_assessment", input=ASSESSMENT)),
    ])
    await run_agent("assess", server, client=client)
    result = client.requests[1]["messages"][2]["content"][0]
    assert result["is_error"] is True and result["content"].startswith("RESULT_TOO_LARGE")
    assert "wordpress" not in result["content"]
