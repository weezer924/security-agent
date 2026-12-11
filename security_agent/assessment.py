"""What the agent hands to a human: findings + proposals.

The agent's only "write" is ``submit_assessment``, which saves this object to
``runs/<run id>/assessment.json``. Nothing in it is executed. A human reviews
each proposal with ``security-agent review`` and approves or rejects it.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["affected", "not_affected", "unknown"]
Exploitation = Literal["not_checked", "none_found", "attempted_blocked", "suspected", "confirmed"]
ProposalKind = Literal[
    "mitigation_config",  # e.g. Apache/WAF rule that blocks the vulnerable path
    "upgrade_pr",         # version bump with rollback plan
    "access_change",      # security group, IAM, account lock, key rotation
    "notification_draft", # user / stakeholder notice
    "investigation",      # further evidence to collect before deciding
]


class Finding(BaseModel):
    id: str = Field(description="Short id like F1")
    cve_id: str
    component: str = Field(description="name@version")
    location: str
    severity: Literal["critical", "high", "medium", "low", "unknown"]
    verdict: Verdict = Field(description="Are WE affected, given the code path and exposure?")
    exposure: str = Field(description="Which internet paths reach it, from map_exposure")
    exploitation: Exploitation
    evidence: list[str] = Field(description="Concrete evidence: tool results, log counts, CloudTrail events")
    reasoning: str


class Artifact(BaseModel):
    filename: str = Field(description="e.g. apache-mitigation.conf, upgrade-pr.md, notice-email.md")
    content: str


class Proposal(BaseModel):
    id: str = Field(description="Short id like P1")
    title: str
    kind: ProposalKind
    finding_ids: list[str]
    risk: Literal["low", "medium", "high"] = Field(description="Risk of applying the change itself")
    reversible: bool
    rationale: str
    steps: list[str] = Field(description="Exact steps a human runs after approval, in order")
    verification: list[str] = Field(description="Test cases that show the mitigation works and nothing broke")
    rollback: str
    artifacts: list[Artifact] = Field(default_factory=list)


class Assessment(BaseModel):
    summary: str = Field(description="3-5 sentences: what is at risk, what was found, what to approve first")
    findings: list[Finding]
    proposals: list[Proposal]
    gaps: list[str] = Field(default_factory=list, description="What could not be checked and why (tool errors)")


def submit_assessment_tool() -> dict:
    schema = Assessment.model_json_schema()
    return {
        "name": "submit_assessment",
        "description": (
            "Submit the final assessment for human review. Call exactly once, at the end. Nothing in it is executed; "
            "a human approves or rejects each proposal."
        ),
        "input_schema": schema,
    }
