# Architecture

This document explains what security-agent is made of, how data moves through it, and where the safety
boundaries are. For setup and day-to-day running, see [OPERATIONS.md](OPERATIONS.md).

## Design in one paragraph

Known-CVE scanners answer "does this dependency have a CVE?". This project answers "does that CVE matter to *us*, is
it reachable, and did anyone use it?", then drafts the smallest fix. It is split into two layers with a hard line
between them: a **read-only tool layer** (an MCP server with five data tools and an opt-in host inspection tool) and an **agent layer** (Claude in a tool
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
            T6["inspect_host<br/>(opt-in)"]
        end
        CLI --> AGENT
        AGENT <-->|"MCP over stdio"| mcp
        AGENT -->|"submit_assessment"| RUNS
        CLI -->|"review: approve / reject"| RUNS
    end

    subgraph sources["Read-only data sources"]
        SRC[("Repos, lockfiles,<br/>inventory manifest")]
        AWS["AWS: SSM, EC2, ELB,<br/>CloudWatch Logs, CloudTrail"]
        HOST["EC2 hosts (tagged)<br/>via SSM Run Command,<br/>fixed read-only document"]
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
| MCP server | `security_agent/server.py`, `security_agent/tools/` | Read-only tools with fixed schemas and explicit error codes |
| Agent loop | `security_agent/agent.py`, `prompts.py` | Drives Claude through the tools; enforces budget and result-size limits; ends at `submit_assessment` |
| Assessment model | `security_agent/assessment.py` | Findings (verdict, exposure, exploitation, evidence) and proposals (artifact, verification, rollback) |
| Review | `security_agent/review.py` | Human approval gate with an audit trail; exports approved artifacts |
| Publish | `security_agent/publish.py` | Uploads a run to S3; posts a structured summary to Slack |
| CLI | `security_agent/cli.py` | `scan`, `review`, `publish` |
| Scheduling | `.github/workflows/weekly-scan.yml`, `deploy/terraform/` | Weekly run in GitHub Actions with OIDC into AWS |

## The tool layer

All tools are annotated read-only and idempotent. Their outputs are Pydantic models, so the shape never drifts
between runs (which is what makes week-over-week comparison possible). Failures are never an empty list: each error
starts with a code the agent can reason about.

| Tool | Reads | Notes |
| --- | --- | --- |
| `list_inventory` | Lockfiles (npm, pip, poetry, composer, bundler, go), a YAML manifest, SSM Inventory | Paginated with a cursor tied to the inventory; local paths limited to an allowlist |
| `lookup_cves` | GitHub Advisory DB (packages), NVD CPE match (services, OS packages) | Facts only, no verdicts; 6 h disk cache; rate-limit backoff |
| `map_exposure` | EC2 instances and security groups, ELBv2 listeners and targets, Cloudflare DNS | Lists every internet path separately; addresses are pseudonymised |
| `query_logs` | CloudWatch Logs `FilterLogEvents`, `docker logs` | Regex filter, scan cap, redaction before return |
| `query_cloudtrail` | CloudTrail `LookupEvents` | Most selective filter server-side, the rest client-side |
| `inspect_host` | Inside an EC2 host, through one SSM document | Off unless instances are listed; fixed checks only; see [Host inspection](#host-inspection) |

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

## Host inspection

Some questions can only be answered from inside the server: is the vulnerable package really the installed one,
is the service listening, did a script file appear in an upload directory. `inspect_host` answers them through SSM
Run Command, without SSH, without an agent of our own on the host, and without letting the model write commands.

```mermaid
sequenceDiagram
    autonumber
    participant C as Claude
    participant T as inspect_host (MCP)
    participant S as AWS SSM
    participant H as EC2 host (tagged)

    C->>T: instance_id, check = recent_web_files, days = 7
    T->>T: instance in operator list? check / days in enum?<br/>web_root in configured roots and pattern?
    T->>S: SendCommand(document = SecurityAgent-HostInspect, parameters)
    S->>S: IAM: this document only, instance has opt-in tag<br/>document: allowedValues / allowedPattern
    S->>H: run the fixed script for that check (60 s timeout)
    H-->>S: stdout (line-capped by the script)
    T->>S: GetCommandInvocation (poll)
    S-->>T: status, exit code, output (max 24,000 chars)
    T-->>C: max 400 lines of 300 chars, redacted
```

| Check | What it runs (read-only) |
| --- | --- |
| `packages` | `dpkg-query -W` or `rpm -qa`, optional name filter, 800 lines max |
| `listening_ports` | `ss -ltnup` (falls back to `netstat`), with owning process |
| `processes` | `ps -eo user,pid,ppid,etimes,comm,args`, top 200 by CPU |
| `recent_web_files` | `find` under the web root for script files modified in the last N days, plus script files in `uploads/`, `upload/`, `cache/`, `tmp/` of any age |
| `cron` | `/etc/crontab`, `/etc/cron.d/*`, user crontabs, `systemctl list-timers` |

Layers that keep it to these checks:

1. **Operator allowlist:** only instances passed with `--inspect-host` (CI: `INSPECT_INSTANCES`) and web roots from
   `--web-root` are accepted; everything else is refused before any AWS call.
2. **Fixed document:** the model chooses an enum value, not a command. SSM rejects any parameter outside
   `allowedValues` / `allowedPattern`; parameters land inside single quotes, and the patterns exclude quotes, `$`,
   `;`, spaces and `..`.
3. **IAM:** `ssm:SendCommand` is allowed for that one document ARN, and on instances only when
   `ssm:resourceTag/SecurityAgentInspect` is `true`.
4. **Output:** capped by the script, by SSM (24,000 chars), and by the tool; redacted like logs.

**Residual risk, stated plainly:**

- This *does* execute commands on production hosts, as root (the SSM agent's user). The checks are read-only, but
  `find` over a large web root and `ps`/`ss` cost some CPU and I/O for a few seconds.
- Whoever can edit the SSM document or the role policy can turn this into arbitrary execution. Protect those with
  the same care as SSH access: restrict `ssm:UpdateDocument` / `iam:PutRolePolicy`, review changes to
  `deploy/ssm/host-inspect.yaml`.
- Process arguments and cron lines can contain secrets in forms the regex redaction misses; that text reaches the
  Claude API.
- SSM keeps command history (and output, if you configure output to S3/CloudWatch) under your account's settings.
- A compromised host can lie. Treat a clean result as "no evidence found", not proof of a clean host.

## Guardrails

| Risk | Guardrail | Where |
| --- | --- | --- |
| Agent changes infrastructure | No write tools exist; AWS role is read-only (+ S3 put on one prefix in CI) | `server.py`, `iam/`, `deploy/terraform/` |
| Model reads arbitrary local files | Path allowlist from `--scope`, symlink-resolved | `tools/inventory.py` |
| Partial data read as complete | Paginated inventory with totals; oversized results refused, not cut | `tools/inventory.py`, `agent.py` |
| Errors read as "clean" | Coded errors; prompt requires them in `gaps` | `errors.py`, `prompts.py` |
| Runaway cost | Prompt caching; budget notice at `--max-cost`, hard stop at 1.5x; 40-turn cap | `agent.py` |
| Host inspection becomes remote execution | Fixed SSM document with enumerated/patterned parameters; operator instance allowlist; IAM limited to that document and tagged instances | `tools/host.py`, `deploy/ssm/`, `deploy/terraform/` |
| Upstream rate limits | Retry-After / reset aware backoff, 4 attempts, no wait over 60 s | `tools/cves.py` |
| Prompt injection via logs | Model has no side effects; evidence is shown to the reviewer; Slack carries no prose | `review.py`, `publish.py` |
| Irreversible step approved by accident | Second confirmation by typing the proposal id | `review.py` |
| Safety-classifier refusal on security text | Server-side fallbacks; clear error if the whole chain declines | `agent.py` |
