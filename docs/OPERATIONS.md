# Operations

How to run security-agent on a schedule, what a normal week looks like, and what to do when something breaks.
For how it works inside, see [ARCHITECTURE.md](ARCHITECTURE.md). Setup steps are the checklist in the
[README](../README.md#setup-checklist).

## The weekly pipeline

```mermaid
flowchart TD
    CRON(["Monday 00:00 UTC<br/>or Run workflow"]) --> PRE{"preflight:<br/>required vars and<br/>secrets present?"}
    PRE -- no --> SKIP["Notice + job summary<br/>listing what is missing<br/>(job succeeds, nothing called)"]
    PRE -- yes --> CO["Clone SCAN_REPOS<br/>(read-only PAT, .git removed)<br/>+ write manifest secret"]
    CO --> OIDC["Assume AWS role via OIDC<br/>(trusts repo + environment only)"]
    OIDC --> SCAN["security-agent scan<br/>--max-cost"]
    SCAN --> UP["publish: upload runs/&lt;id&gt;/<br/>to S3 (SSE)"]
    UP --> SL["publish: Slack summary<br/>counts, CVEs, proposal titles,<br/>S3 location"]
    SL --> HUMAN["Engineer downloads the run,<br/>security-agent review,<br/>applies approved steps"]
    CO -. failure .-> FAIL["Slack failure notice<br/>+ CI run link"]
    OIDC -. failure .-> FAIL
    SCAN -. failure .-> FAIL
    UP -. failure .-> FAIL
```

| Stage | Identity | Can write to |
| --- | --- | --- |
| Clone | `SCAN_REPO_TOKEN` (fine-grained PAT, Contents: read) | Runner disk only |
| Scan | OIDC role `security-agent-weekly-scan` | Nothing (read-only actions) |
| Host inspection (opt-in) | Same role | Nothing; may run the one SSM document on tagged instances (read-only checks, as root on the host) |
| Publish | Same role | `s3://<bucket>/<prefix>/*` only, encrypted uploads only |
| Slack | Incoming webhook | The one channel the webhook belongs to |

## A normal week

1. Monday morning the Slack message arrives. Green check: no affected findings. Warning: findings to triage.
   Siren: a critical finding, or exploitation marked suspected/confirmed.
2. If there is anything to act on, download and review:
   ```bash
   aws s3 cp --recursive s3://<bucket>/security-agent/<run id>/ runs/<run id>/
   less runs/<run id>/report.md
   security-agent review runs/<run id> --reviewer <you>
   ```
3. For each approved proposal, follow `runs/<run id>/approved/<P#>/APPLY.md`: apply the artifact, run the listed
   verification cases, keep the rollback step at hand.
4. Optionally upload `decisions.json` back next to the run so the audit trail lives with the evidence.

Siren messages deserve the same day. Read the findings' `evidence` in `report.md` first: the verdict is the
model's judgement, the evidence is what the tools returned.

## Failure modes

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| Job summary "Weekly scan skipped: not configured yet" | Missing variables or secrets in the `security-scan` environment | Add the ones listed; run manually once |
| Fails at "Configure AWS credentials" | Role trust mismatch: repo name, environment name, or OIDC provider missing | Check the role trust `sub` is `repo:<owner>/<repo>:environment:security-scan` |
| Fails at "Check out repositories" | PAT expired or lacks access to a repo in `SCAN_REPOS` | Rotate the PAT (below) |
| `agent stopped: model declined the request` | Safety classifiers declined, fallbacks too | Re-run; if it repeats, shorten `--notes` and narrow log patterns |
| `agent stopped: cost ... passed the hard stop` | Very large scope or logs | Raise `max_cost` for a manual run, or narrow `SCAN_REPOS` / `LOG_SOURCES` |
| Slack shows "Not checked: N item(s)" | Tool errors recorded in `gaps` (often `RATE_LIMITED` or `PERMISSION_DENIED`) | Read the gaps in `report.md`; add `ADVISORY_GITHUB_TOKEN` / `NVD_API_KEY`, or the missing IAM action |
| Fails at upload with `AccessDenied` | `S3_URI` prefix differs from the Terraform `prefix` | Make them match |
| `inspect_host` returns `NOT_FOUND ... not a managed SSM instance` | SSM agent offline or instance has no SSM instance profile | Check the instance in Systems Manager → Fleet Manager |
| `inspect_host` returns `PERMISSION_DENIED` from SSM | Instance lacks the `SecurityAgentInspect=true` tag, or `enable_host_inspection` is off | Tag the instance / apply Terraform with the flag |
| `inspect_host` returns `NOT_CONFIGURED: SSM document ... not found` | Document not created in this region | `enable_host_inspection = true` in the scan region |
| No Slack message at all | Webhook revoked, or failure before the notify step | Check the Actions run; rotate the webhook |
| Scheduled run did not start | Workflow disabled, or not on the default branch | Actions tab, enable workflow; scheduled runs only use the default branch |

## Cost

- **Model:** estimated per run from token usage and printed by `scan` (also in `runlog.json` and the Slack
  message). Prompt caching bills repeated history at the cache-read rate. `--max-cost` (default $5) makes the agent
  wrap up; 1.5x stops the run. A refusal fallback can bill another model's rates, so the estimate can be low in
  that case.
- **AWS:** the read APIs used here (`Describe*`, `LookupEvents`, `ListInventoryEntries`) have no per-call charge;
  `FilterLogEvents` is not billed per GB scanned the way Logs Insights is. S3 storage is small and expires after
  `retention_days` (default 180).
- **GitHub Actions:** one job of roughly 5 to 20 minutes per week.

To watch the trend, compare `cost_usd` in `runlog.json` across runs in S3.

## Rotating credentials

| Credential | Where it lives | Rotate when | How |
| --- | --- | --- | --- |
| `ANTHROPIC_API_KEY` | Environment secret | Schedule, or on exposure | Create a new key in the Claude Console, update the secret, delete the old key |
| `SLACK_WEBHOOK_URL` | Environment secret | Channel change, or on exposure | Slack app → Incoming Webhooks → add new, update secret, revoke old |
| `SCAN_REPO_TOKEN` | Environment secret | Before its expiry date (fine-grained PATs expire) | New fine-grained PAT, Contents read-only on the scan repos, update secret |
| `ADVISORY_GITHUB_TOKEN`, `NVD_API_KEY` | Environment secrets | On exposure | Replace; they only raise rate limits |
| AWS | No stored key: OIDC issues 1-hour credentials per run | n/a | To revoke, delete the role or tighten its trust policy |

After any rotation, run the workflow once by hand and check Slack and S3.

## Changing what is scanned

| Change | Where |
| --- | --- |
| Repositories | `SCAN_REPOS` variable (and give the PAT access) |
| Services / OS versions not in lockfiles | `SECURITY_INVENTORY_YAML` secret |
| Hosts and load balancers for exposure | `EXPOSURE_TARGETS` (`i-...`, `alb:<name>`, `account`) |
| Hosts to inspect inside | Tag the instance `SecurityAgentInspect=true` and add it to `INSPECT_INSTANCES`; web roots in `WEB_ROOTS` |
| Log groups | `LOG_SOURCES`, plus the log group in the role's `logs:FilterLogEvents` resource if you narrow it |
| Schedule | `cron` in `.github/workflows/weekly-scan.yml` |
| Budget / window for one run | Run workflow inputs `max_cost`, `since` |

## Host inspection: before you turn it on

It runs fixed read-only commands as root on the hosts you list. Before enabling it on production:

- Agree with whoever owns those servers; SSM command history will show `security-agent inspect_host <check>`.
- Restrict who can change `SecurityAgent-HostInspect` (`ssm:UpdateDocument`) and the role's policies.
- Try it on a staging host first: `security-agent scan --inspect-host i-... --max-cost 1`.
- To stop it at once: remove the tag from the instance, or empty `INSPECT_INSTANCES`, or set
  `enable_host_inspection = false`.

## Turning it off

- Pause: Actions tab → weekly-scan → Disable workflow.
- Remove access: `terraform destroy` in `deploy/terraform/` (empty the bucket first if you want to keep nothing),
  delete the environment secrets, revoke the PAT and webhook.

## Local development

```bash
pip install -e ".[dev]"
pytest -q                    # all external calls are stubbed
security-agent-mcp           # the MCP server alone, for Claude Desktop / Claude Code
```

Tests stub AWS with botocore `Stubber`, HTTP with `httpx.MockTransport`, and the model with a scripted client
against the real in-process MCP server, so CI never needs credentials.
