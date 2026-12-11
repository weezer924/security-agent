# Architecture

This document explains what security-agent is made of, how data moves through it, and where the safety
boundaries are. For setup and day-to-day running, see [OPERATIONS.md](OPERATIONS.md).

## Design in one paragraph

Known-CVE scanners answer "does this dependency have a CVE?". This project answers "does that CVE matter to *us*, is
it reachable, and did anyone use it?", then drafts the smallest fix. It is split into two layers with a hard line
between them: a **read-only tool layer** (an MCP server with five tools) and an **agent layer** (Claude in a tool
loop) whose only output is a written assessment. Every change to infrastructure is a *proposal*; a human approves
it, and a human applies it. The code has no path that changes anything outside `runs/`.

## Components

```mermaid
flowchart TB
    subgraph local["Operator machine or CI runner"]
        CLI["security-agent CLI<br/>scan · review · publish"]
        AGENT["Agent loop<br/>manual tool loop, budget,<br/>result-size limit"]
        RUNS[("runs/&lt;id&gt;/<br/>assessment · report<br/>decisions")]
        subgraph mcp["MCP server (separate process, read-only)"]
                T1[list_inventory]
            T2[lookup_cves]
            T3[map_exposure]
            T4[query_logs]
            T5[query_cloudtrail]
        end
        CLI --> AGENT
        AGENT <-->|"MCP over stdio"| mcp
        AGENT -->|"submit_assessment"| RUNS
        CLI -->|"review: approve / reject"| RUNS
    end

    subgraph sources["Read-only data sources"]
        SRC[("Repos, lockfiles,<br/>inventory manifest")]
        AWS["AWS: SSM, EC2, ELB,<br/>CloudWatch Logs, CloudTrail"]
        ADV["GitHub Advisory DB"]
        NVD["NVD CVE API"]
        CF["Cloudflare API (optional)"]
    end

    CLAUDE["Claude API<br/>claude-opus-5-5"]

    subgraph outputs["Outputs"]
        S3[("S3: full run,<br/>private, encrypted")]
        SLACK["Slack: summary only"]
    end

    mcp -->|"read-only calls"| sources
    AGENT <-->|"prompts, redacted tool results"| CLAUDE
    CLI -->|"publish"| outputs
```

| Component | Code | Responsibility |
| --- | --- | --- |
| MCP server | `security_agent/server.py`, `security_agent/tools/` | Five read-only tools with fixed schemas and explicit error codes |
| Agent loop | `security_agent/agent.py`, `prompts.py` | Drives Claude through the tools; enforces budget and result-size limits; ends at `submit_assessment` |
| Assessment model | `security_agent/assessment.py` | Findings (verdict, exposure, exploitation, evidence) and proposals (artifact, verification, rollback) |
| Review | `security_agent/review.py` | Human approval gate with an audit trail; exports approved artifacts |
| Publish | `security_agent/publish.py` | Uploads a run to S3; posts a structured summary to Slack |
| CLI | `security_agent/cli.py` | `scan`, `review`, `publish` |
| Scheduling | `.github/workflows/weekly-scan.yml`, `deploy/terraform/` | Weekly run in GitHub Actions with OIDC into AWS |

## The tool layer

All five tools are annotated read-only and idempotent. Their outputs are Pydantic models, so the shape never drifts
between runs (which is what makes week-over-week comparison possible). Failures are never an empty list: each error
starts with a code the agent can reason about.

| Tool | Reads | Notes |
| --- | --- | --- |
| `list_inventory` | Lockfiles (npm, pip, poetry, composer, bundler, go), a YAML manifest, SSM Inventory | Paginated with a cursor tied to the inventory; local paths limited to an allowlist |
| `lookup_cves` | GitHub Advisory DB (packages), NVD CPE match (services, OS packages) | Facts only, no verdicts; 6 h disk cache; rate-limit backoff |
| `map_exposure` | EC2 instances and security groups, ELBv2 listeners and targets, Cloudflare DNS | Lists every internet path separately; addresses are pseudonymised |
| `query_logs` | CloudWatch Logs `FilterLogEvents`, `docker logs` | Regex filter, scan cap, redaction before return |
| `query_cloudtrail` | CloudTrail `LookupEvents` | Most selective filter server-side, the rest client-side |

Error codes: `INVALID_INPUT`, `NOT_FOUND`, `PERMISSION_DENIED`, `TIMEOUT`, `RATE_LIMITED`, `NOT_CONFIGURED`,
`UPSTREAM_ERROR`. The agent loop adds `RESULT_TOO_LARGE` (result over the size cap; refused, never truncated) and
`BUDGET_EXHAUSTED`.

## One scan, step by step

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator / CI
    participant A as Agent loop
    participant C as Claude API
    participant M as MCP server
    participant X as AWS / Advisory / NVD

    Op->>A: security-agent scan --scope ... --target ... --max-cost 5
    A->>M: start over stdio (only AWS_*, advisory tokens, SECURITY_AGENT_* in env)
    A->>C: system prompt + task + tool list (prompt cached)
    loop until submit_assessment
        C-->>A: tool_use (e.g. list_inventory, cursor)
        A->>M: call_tool
        M->>X: read-only API calls
        X-->>M: raw data
        M-->>A: redacted, schema-checked result (or coded error)
        A->>A: size check, cost accounting
        A->>C: tool_result
        Note over A,C: at budget: operator notice, further reads refused<br/>at 1.5x budget: run stops
    end
    C-->>A: submit_assessment {findings, proposals, gaps}
    A->>A: validate against schema (bounce back if invalid)
    A->>Op: runs/RUN_ID/ assessment.json, report.md, runlog.json
```

What the agent is told to do, in order: page through the whole inventory; look up CVEs per page; triage each
critical/high CVE into `affected / not_affected / unknown` with the reason; for anything affected, map *every*
internet path; search logs and CloudTrail for the request shape the CVE needs; then propose the smallest change that
covers all paths, followed by the root fix and hardening. Tool errors go into `gaps`, never into "nothing found".

## Proposal lifecycle (agent proposes, human approves)

```mermaid
stateDiagram-v2
    [*] --> Proposed: submit_assessment
    Proposed --> Approved: review, "a"<br/>(irreversible: type the id again)
    Proposed --> Rejected: review, "r"
    Proposed --> Skipped: review, "s"
    Skipped --> Approved: later review
    Skipped --> Rejected: later review
    Approved --> Exported: artifacts + APPLY.md written<br/>to runs/RUN_ID/approved/P#/
    Exported --> Applied: a human runs the steps<br/>(outside this tool)
    Rejected --> [*]
    Applied --> [*]
```

Every decision is stored in `decisions.json` with the reviewer and a timestamp. Exported filenames are stripped to
their basename, so a model-written `../../etc/x` lands as `x` inside the run directory.

## What leaves the boundary

```mermaid
flowchart LR
    subgraph inside["Inside: your machine / CI runner"]
        direction TB
        RAW["Raw data<br/>lockfiles, log lines,<br/>CloudTrail events, IPs"]
        RED["Redaction in the tools<br/>public IP → ip-xxxxxxxx<br/>ALB DNS → hash<br/>tokens, keys, cookies,<br/>emails, phones removed"]
        RUN[("runs/&lt;id&gt;/")]
        RAW --> RED
    end
    subgraph outside["Leaves the boundary"]
        direction TB
        CLAUDE["Claude API<br/><i>redacted tool results</i>"]
        ADV["GitHub Advisory / NVD<br/><i>name@version, CPE only</i>"]
        S3[("S3<br/><i>full run, SSE, TLS only</i>")]
        SLACK["Slack<br/><i>counts, CVE ids, components,<br/>verdicts, proposal titles</i>"]
    end
    RED --> CLAUDE
    RAW --> ADV
    RUN --> S3
    RUN --> SLACK
```

| Destination | What is sent | What is not |
| --- | --- | --- |
| Claude API | Package names/versions and file paths, redacted log lines, CloudTrail actors/actions/resources, pseudonymised exposure entries, operator notes | Raw public IPs, tokens, keys, cookies, emails (best-effort regex redaction) |
| GitHub Advisory / NVD | `name@version` / CPE string | Anything about your infrastructure |
| S3 | The whole run directory, encrypted at rest, TLS only | — |
| Slack | Structured counts and identifiers, S3 location, CI link | Evidence, log lines, model-written prose |
| MCP server process env | `AWS_*`, advisory tokens, `SECURITY_AGENT_*`, proxy settings | The Anthropic API key |

Redaction is regex-based. URL paths, user agents and query strings other than known secret keys pass through; treat
the Claude API as a recipient of log content.

## Guardrails

| Risk | Guardrail | Where |
| --- | --- | --- |
| Agent changes infrastructure | No write tools exist; AWS role is read-only (+ S3 put on one prefix in CI) | `server.py`, `iam/`, `deploy/terraform/` |
| Model reads arbitrary local files | Path allowlist from `--scope`, symlink-resolved | `tools/inventory.py` |
| Partial data read as complete | Paginated inventory with totals; oversized results refused, not cut | `tools/inventory.py`, `agent.py` |
| Errors read as "clean" | Coded errors; prompt requires them in `gaps` | `errors.py`, `prompts.py` |
| Runaway cost | Prompt caching; budget notice at `--max-cost`, hard stop at 1.5x; 40-turn cap | `agent.py` |
| Upstream rate limits | Retry-After / reset aware backoff, 4 attempts, no wait over 60 s | `tools/cves.py` |
| Prompt injection via logs | Model has no side effects; evidence is shown to the reviewer; Slack carries no prose | `review.py`, `publish.py` |
| Irreversible step approved by accident | Second confirmation by typing the proposal id | `review.py` |
| Safety-classifier refusal on security text | Server-side fallbacks; clear error if the whole chain declines | `agent.py` |
