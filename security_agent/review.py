"""Human approval gate.

``security-agent review runs/<id>`` walks through each proposal and records an
approve / reject / skip decision with who and when. Approved proposals have
their artifacts written to ``runs/<id>/approved/<proposal id>/`` together with
the steps, ready for the human to apply. This module never applies anything.
"""

from __future__ import annotations

import getpass
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from .assessment import Assessment, Proposal

Decision = Literal["approved", "rejected", "skipped"]


class DecisionRecord(BaseModel):
    proposal_id: str
    decision: Decision
    by: str
    at: str
    note: str | None = None


def load(run_dir: Path) -> Assessment:
    return Assessment.model_validate_json((run_dir / "assessment.json").read_text())


def load_decisions(run_dir: Path) -> dict[str, DecisionRecord]:
    p = run_dir / "decisions.json"
    if not p.exists():
        return {}
    return {d["proposal_id"]: DecisionRecord.model_validate(d) for d in json.loads(p.read_text())}


def _save_decisions(run_dir: Path, decisions: dict[str, DecisionRecord]) -> None:
    (run_dir / "decisions.json").write_text(
        json.dumps([d.model_dump() for d in decisions.values()], indent=2, ensure_ascii=False))


def _export(run_dir: Path, p: Proposal) -> Path:
    out = run_dir / "approved" / p.id
    out.mkdir(parents=True, exist_ok=True)
    for art in p.artifacts:
        name = Path(art.filename).name or "artifact.txt"  # no path traversal from model output
        (out / name).write_text(art.content)
    steps = [f"# {p.id}: {p.title}", "", "## Steps", *[f"{i}. {s}" for i, s in enumerate(p.steps, 1)],
             "", "## Verification", *[f"- {v}" for v in p.verification], "", "## Rollback", p.rollback, ""]
    (out / "APPLY.md").write_text("\n".join(steps))
    return out


def describe(p: Proposal) -> str:
    flag = "" if p.reversible else "  [IRREVERSIBLE]"
    lines = [f"{p.id} · {p.title}{flag}", f"  kind={p.kind} risk={p.risk} findings={','.join(p.finding_ids)}",
             f"  {p.rationale}", "  steps:"]
    lines += [f"    {i}. {s}" for i, s in enumerate(p.steps, 1)]
    if p.artifacts:
        lines.append("  artifacts: " + ", ".join(a.filename for a in p.artifacts))
    return "\n".join(lines)


def review(run_dir: Path, *, ask: Callable[[str], str] = input, show: Callable[[str], None] = print,
           reviewer: str | None = None, only: list[str] | None = None) -> dict[str, DecisionRecord]:
    assessment = load(run_dir)
    decisions = load_decisions(run_dir)
    who = reviewer or getpass.getuser()
    for p in assessment.proposals:
        if only and p.id not in only:
            continue
        if p.id in decisions and decisions[p.id].decision != "skipped":
            show(f"{p.id}: already {decisions[p.id].decision} by {decisions[p.id].by}")
            continue
        show("")
        show(describe(p))
        while True:
            answer = ask(f"Approve {p.id}? [a]pprove / [r]eject / [s]kip: ").strip().lower()
            if answer in {"a", "approve", "r", "reject", "s", "skip"}:
                break
        decision: Decision = {"a": "approved", "r": "rejected", "s": "skipped"}[answer[0]]
        if decision == "approved" and not p.reversible:
            confirm = ask(f"{p.id} is marked irreversible. Type the id again to confirm: ").strip()
            if confirm != p.id:
                show("Not confirmed; skipped.")
                decision = "skipped"
        note = ask("Note (optional): ").strip() or None if decision != "skipped" else None
        decisions[p.id] = DecisionRecord(proposal_id=p.id, decision=decision, by=who,
                                         at=datetime.now(UTC).isoformat(), note=note)
        _save_decisions(run_dir, decisions)
        if decision == "approved":
            out = _export(run_dir, p)
            show(f"Approved. Artifacts and steps written to {out}. Nothing has been applied.")
    return decisions
