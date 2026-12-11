"""Command line: ``security-agent scan`` then ``security-agent review``."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from mcp import StdioServerParameters

from . import review as review_mod
from .agent import MODEL, AgentError, run_agent, save_run
from .prompts import task_prompt


# The MCP server process only gets the variables its tools need. The stdio client
# otherwise passes just PATH/HOME, so AWS_PROFILE etc. would be lost; and the
# Anthropic key never needs to reach the tool process.
_SERVER_ENV_PREFIXES = ("AWS_", "SECURITY_AGENT_")
_SERVER_ENV_KEYS = {"GITHUB_TOKEN", "NVD_API_KEY", "CLOUDFLARE_API_TOKEN", "HOME", "PATH", "DOCKER_HOST",
                    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"}


def server_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k in _SERVER_ENV_KEYS or k.startswith(_SERVER_ENV_PREFIXES)}


def _scan(args: argparse.Namespace) -> int:
    task = task_prompt(scope=args.scope, targets=args.target, log_sources=args.log_source, since=args.since,
                       notes=args.notes)
    env = server_env()
    local = [str(Path(x).expanduser().resolve()) for x in args.scope if not x.startswith("host:")]
    if args.scope:
        env["SECURITY_AGENT_SCOPE"] = ",".join(local + [x for x in args.scope if x.startswith("host:")])
    if local:
        # The model may only read the paths given on the command line.
        env["SECURITY_AGENT_ALLOWED_PATHS"] = ",".join(local)
    server = StdioServerParameters(command=sys.executable, args=["-m", "security_agent.server"], env=env)

    def on_event(kind: str, data: object) -> None:
        if kind == "tool":
            print(f"  -> {data['name']}({json.dumps(data['input'], ensure_ascii=False)[:160]})", file=sys.stderr)
        elif kind == "budget":
            print(f"  ! cost budget reached (${data:.2f}); asking the agent to wrap up", file=sys.stderr)
        elif kind == "text" and args.verbose:
            print(f"  {data}", file=sys.stderr)

    try:
        assessment, runlog = asyncio.run(run_agent(task, server, model=args.model, effort=args.effort,
                                                   max_cost_usd=args.max_cost, on_event=on_event))
    except AgentError as exc:
        print(f"agent stopped: {exc}", file=sys.stderr)
        return 2
    run_dir = Path(args.runs) / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    save_run(run_dir, assessment, runlog, task)
    print(f"\n{assessment.summary}\n")
    print(f"{len(assessment.findings)} findings, {len(assessment.proposals)} proposals. "
          f"Estimated cost ${runlog.cost_usd:.2f} (tokens in {runlog.input_tokens}, cache read "
          f"{runlog.cache_read_tokens}, cache write {runlog.cache_write_tokens}, out {runlog.output_tokens}).")
    print(f"Report: {run_dir / 'report.md'}")
    print(f"Review: security-agent review {run_dir}")
    return 0


def _review(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    if not (run_dir / "assessment.json").exists():
        print(f"{run_dir} has no assessment.json", file=sys.stderr)
        return 1
    decisions = review_mod.review(run_dir, reviewer=args.reviewer, only=args.only or None)
    counts = {k: sum(1 for d in decisions.values() if d.decision == k) for k in ("approved", "rejected", "skipped")}
    print(f"\nDone: {counts['approved']} approved, {counts['rejected']} rejected, {counts['skipped']} skipped.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="security-agent", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="Run the agent and save an assessment for review")
    s.add_argument("--scope", action="append", default=[],
                   help="Repo dir, lockfile, manifest .yaml, or host:<instance-id>. Repeatable.")
    s.add_argument("--target", action="append", default=[], help="Exposure target: i-<id>, alb:<name>, account")
    s.add_argument("--log-source", action="append", default=[], help="Log group or docker:<container>")
    s.add_argument("--since", default="-7d", help="Evidence window start, e.g. -7d or 2026-03-01T00:00:00Z")
    s.add_argument("--notes", help="Extra context for the agent (incident notes, what you suspect)")
    s.add_argument("--runs", default="runs", help="Where to save runs")
    s.add_argument("--model", default=MODEL)
    s.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    s.add_argument("--max-cost", type=float, default=5.0,
                   help="USD budget for model calls (estimate). At the budget the agent is told to submit what it "
                        "has; at 1.5x the run stops. Default 5.")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=_scan)

    r = sub.add_parser("review", help="Approve or reject the proposals of a run")
    r.add_argument("run_dir")
    r.add_argument("--reviewer", help="Name recorded with each decision (default: OS user)")
    r.add_argument("--only", action="append", help="Review only this proposal id. Repeatable.")
    r.set_defaults(fn=_review)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
