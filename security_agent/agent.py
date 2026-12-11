"""The agent loop: Claude + the read-only MCP tools -> an Assessment for human review.

A manual loop (not the SDK tool runner) on purpose: the design principle is
"agent proposes, human approves", so the loop owns exactly where the agent's
work stops. It can read through MCP, and its only output is
``submit_assessment``, which is saved to disk and never executed.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anthropic
from mcp import Client
from pydantic import ValidationError

from .assessment import Assessment, submit_assessment_tool
from .prompts import SYSTEM_PROMPT

log = logging.getLogger(__name__)

MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TURNS = 40
MAX_TOOL_RESULT_CHARS = 60_000
DEFAULT_MAX_COST_USD = 5.0
HARD_STOP_FACTOR = 1.5  # past budget * this, stop even without an assessment

# USD per million tokens: input, output, cache write (5 min), cache read.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00, 5.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 2.50, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.125, 0.01),
    "claude-fable-5-2": (8.00, 40.00, 10.00, 0.20),
}

BUDGET_NOTICE = (
    "Operator notice: this run has used its cost budget (${spent:.2f} of ${cap:.2f}). Do not call any more "
    "read tools. Call submit_assessment now with what you have, and list everything you did not get to check in gaps."
)


class AgentError(RuntimeError):
    pass


@dataclass
class RunLog:
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    cost_usd: float = 0.0
    turns: int = 0
    budget_hit: bool = False

    def add_usage(self, usage: Any, model: str) -> None:
        p_in, p_out, p_cw, p_cr = PRICES.get(model, PRICES[MODEL])
        cw = getattr(usage, "cache_creation_input_tokens", 0) or 0
        cr = getattr(usage, "cache_read_input_tokens", 0) or 0
        self.input_tokens += usage.input_tokens
        self.output_tokens += usage.output_tokens
        self.cache_write_tokens += cw
        self.cache_read_tokens += cr
        # Estimate at the requested model's prices. A refusal fallback can bill another model's rates.
        self.cost_usd += (usage.input_tokens * p_in + usage.output_tokens * p_out + cw * p_cw + cr * p_cr) / 1e6


def mcp_tools_to_anthropic(tools: list[Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "description": t.description or "",
            "input_schema": t.input_schema,
            "eager_input_streaming": True,
        }
        for t in tools
    ]


def _tool_result_text(result: Any) -> tuple[str, bool]:
    """Return (text, is_error). An oversized result is refused, never cut: half a JSON list reads as a
    complete one, which is how a partial inventory turns into "no CVEs found"."""
    if result.structured_content is not None:
        text = json.dumps(result.structured_content, ensure_ascii=False)
    else:
        text = "\n".join(getattr(c, "text", "") for c in result.content)
    if len(text) > MAX_TOOL_RESULT_CHARS:
        return (f"RESULT_TOO_LARGE: {len(text)} chars (cap {MAX_TOOL_RESULT_CHARS}). Nothing was returned. "
                "Call again with a smaller `limit`, fewer `items`, a narrower time range, or a filter."), True
    return text, False


async def run_agent(
    task: str,
    mcp_server: Any,
    *,
    client: Any | None = None,
    model: str = MODEL,
    effort: str = "high",
    max_turns: int = MAX_TURNS,
    max_cost_usd: float = DEFAULT_MAX_COST_USD,
    on_event: Any = None,
) -> tuple[Assessment, RunLog]:
    """Run until the model submits an assessment. ``mcp_server`` is anything ``mcp.Client`` accepts."""
    client = client or anthropic.AsyncAnthropic()
    runlog = RunLog()
    emit = on_event or (lambda kind, data: None)
    # Errors are returned out of the MCP client context and raised after it closes,
    # so callers get a plain AgentError instead of an anyio ExceptionGroup.
    outcome = await _loop(task, mcp_server, client, model, effort, max_turns, max_cost_usd, runlog, emit)
    if isinstance(outcome, AgentError):
        raise outcome
    return outcome, runlog


async def _loop(task: str, mcp_server: Any, client: Any, model: str, effort: str, max_turns: int,
                max_cost_usd: float, runlog: RunLog, emit: Any) -> Assessment | AgentError:
    async with Client(mcp_server) as mcp:
        listed = await mcp.list_tools()
        tools = mcp_tools_to_anthropic(listed.tools) + [submit_assessment_tool() | {"eager_input_streaming": True}]
        tool_names = {t["name"] for t in tools}
        messages: list[dict[str, Any]] = [{"role": "user", "content": task}]
        nudged = False

        for _ in range(max_turns):
            runlog.turns += 1
            async with client.beta.messages.stream(
                model=model,
                max_tokens=64_000,
                system=SYSTEM_PROMPT,
                tools=tools,
                messages=messages,
                thinking={"type": "adaptive"},
                output_config={"effort": effort},
                betas=[FALLBACK_BETA],
                fallbacks="default",
                # Each turn resends the whole history; caching the prefix (tools, system, earlier turns)
                # bills it at the cache-read rate instead of full input price.
                cache_control={"type": "ephemeral"},
            ) as stream:
                response = await stream.get_final_message()

            runlog.add_usage(response.usage, model)
            emit("cost", runlog.cost_usd)
            if runlog.cost_usd >= max_cost_usd * HARD_STOP_FACTOR:
                return AgentError(f"cost ${runlog.cost_usd:.2f} passed the hard stop "
                                  f"(${max_cost_usd * HARD_STOP_FACTOR:.2f}) without an assessment")
            messages.append({"role": "assistant", "content": response.content})

            if response.stop_reason == "refusal":
                details = getattr(response, "stop_details", None)
                return AgentError(f"model declined the request (and fallbacks): {details}")
            if response.stop_reason == "max_tokens":
                return AgentError("hit max_tokens mid-turn; the tool input may be truncated")
            if response.stop_reason == "pause_turn":
                continue

            tool_uses = [b for b in response.content if b.type == "tool_use"]
            for b in response.content:
                if b.type == "text" and b.text.strip():
                    emit("text", b.text)

            if not tool_uses:
                if nudged:
                    return AgentError("model ended without calling submit_assessment")
                nudged = True
                messages.append({"role": "user", "content": "Finish by calling submit_assessment with your findings."})
                continue

            results: list[dict[str, Any]] = []
            submitted: Assessment | None = None
            for tu in tool_uses:
                if tu.name not in tool_names:
                    results.append({"type": "tool_result", "tool_use_id": tu.id, "is_error": True,
                                    "content": f"unknown tool {tu.name}"})
                    continue
                if not isinstance(tu.input, dict):
                    results.append({"type": "tool_result", "tool_use_id": tu.id, "is_error": True,
                                    "content": "INVALID_JSON: tool input was not a JSON object; send it again"})
                    continue
                if tu.name == "submit_assessment":
                    try:
                        submitted = Assessment.model_validate(tu.input)
                        results.append({"type": "tool_result", "tool_use_id": tu.id,
                                        "content": "Saved for human review."})
                    except ValidationError as exc:
                        results.append({"type": "tool_result", "tool_use_id": tu.id, "is_error": True,
                                        "content": f"Assessment does not match the schema, fix and resend:\n{exc}"})
                    continue
                if runlog.budget_hit:
                    results.append({"type": "tool_result", "tool_use_id": tu.id, "is_error": True,
                                    "content": "BUDGET_EXHAUSTED: no more read tools; call submit_assessment now."})
                    continue
                emit("tool", {"name": tu.name, "input": tu.input})
                res = await mcp.call_tool(tu.name, tu.input)
                text, too_large = _tool_result_text(res)
                is_error = bool(res.is_error) or too_large
                runlog.tool_calls.append({"name": tu.name, "input": tu.input, "is_error": is_error,
                                          "chars": len(text)})
                results.append({"type": "tool_result", "tool_use_id": tu.id, "content": text,
                                "is_error": is_error})
            messages.append({"role": "user", "content": results})
            if submitted is not None:
                return submitted
            if not runlog.budget_hit and runlog.cost_usd >= max_cost_usd:
                runlog.budget_hit = True
                emit("budget", runlog.cost_usd)
                # Mid-conversation system message: operator channel, keeps the cached prefix intact.
                messages.append({"role": "system", "content": BUDGET_NOTICE.format(spent=runlog.cost_usd,
                                                                                  cap=max_cost_usd)})

    return AgentError(f"no assessment after {max_turns} turns")


# ---------------------------------------------------------------- persistence


def save_run(run_dir: Path, assessment: Assessment, runlog: RunLog, task: str) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "assessment.json").write_text(assessment.model_dump_json(indent=2))
    (run_dir / "task.txt").write_text(task)
    (run_dir / "runlog.json").write_text(json.dumps(runlog.__dict__, indent=2, ensure_ascii=False, default=str))
    (run_dir / "report.md").write_text(render_report(assessment))


def render_report(a: Assessment) -> str:
    out = ["# Security assessment", "", a.summary, "", "## Findings", ""]
    if not a.findings:
        out.append("No findings.")
    for f in a.findings:
        out += [
            f"### {f.id} · {f.cve_id} · {f.component} ({f.severity})",
            f"- Verdict: **{f.verdict}**  |  Exploitation: **{f.exploitation}**",
            f"- Location: {f.location}",
            f"- Exposure: {f.exposure}",
            "- Evidence:",
            *[f"  - {e}" for e in f.evidence],
            "",
            f.reasoning,
            "",
        ]
    out += ["## Proposals (need approval)", ""]
    for p in a.proposals:
        out += [
            f"### {p.id} · {p.title}",
            f"- Kind: {p.kind}  |  Risk: {p.risk}  |  Reversible: {'yes' if p.reversible else 'NO'}",
            f"- Addresses: {', '.join(p.finding_ids)}",
            "",
            p.rationale,
            "",
            "Steps:",
            *[f"{i}. {s}" for i, s in enumerate(p.steps, 1)],
            "",
            "Verification:",
            *[f"- {v}" for v in p.verification],
            "",
            f"Rollback: {p.rollback}",
            "",
        ]
        for art in p.artifacts:
            out += [f"`{art.filename}`", "", "```", art.content, "```", ""]
    if a.gaps:
        out += ["## Not checked", "", *[f"- {g}" for g in a.gaps], ""]
    return "\n".join(out)
