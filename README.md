# security-agent

CVE detection → targeted mitigation, built on MCP. **The agent proposes, a human approves.**

Scanners like Dependabot, Trivy and Snyk already tell you a dependency has a CVE. This agent answers the next
question: *does this CVE actually affect us?* It combines the version inventory with internet exposure, access logs
and CloudTrail, then drafts the smallest mitigation that covers every entry point, the root-cause upgrade, and any
notice that needs to go out. Nothing is applied until a person approves it.

A common failure mode it is built to catch: a self-managed PHP application reachable through several entry points at
once (a CDN, a load balancer that accepts any Host header, the origin IP, a forgotten side service on another port).
Locking down one security group doesn't close the others, so a mitigation has to sit at a layer every path passes
through. `map_exposure` exists to make all of those paths visible up front.

Docs: [简介（中文）](docs/OVERVIEW.zh-CN.md) · [Architecture](docs/ARCHITECTURE.md) (components, data flow, guardrails) · [Operations](docs/OPERATIONS.md) (weekly pipeline, failures, cost, credential rotation)

## How it fits together

```
 security-agent scan ──► Claude (claude-opus-5-5, manual tool loop)
                           │  read-only MCP tools (security-agent-mcp)
                           ├─ list_inventory    lockfiles, manifest, SSM inventory
                           ├─ lookup_cves       GitHub Advisory DB, NVD
                           ├─ map_exposure      EC2 / SG / ALB / Cloudflare
                           ├─ query_logs        CloudWatch Logs, docker logs (redacted)
                           └─ query_cloudtrail  LookupEvents
                           ▼
                         submit_assessment ──► runs/<id>/assessment.json + report.md
                                                  │
 security-agent review runs/<id> ◄────────────────┘  approve / reject / skip each proposal
                           ▼
                         runs/<id>/approved/<P#>/  artifacts + APPLY.md (applied by a human)
```

| Layer | Automatic | Needs a human |
| --- | --- | --- |
| Scan, CVE lookup, exposure map | ✅ read-only | |
| Log and CloudTrail forensics | ✅ read-only, redacted | |
| Mitigation config, upgrade PR text, notice draft, tests | ✅ drafted as artifacts | |
| Applying config to prod, forced upgrades, mass email, SG / key changes | | ✅ approve in `review`, then apply |

## The tools

All tools are read-only, idempotent, and return fixed schemas (`security_agent/models.py`). Failures are explicit:
every error starts with a code (`NOT_FOUND`, `PERMISSION_DENIED`, `TIMEOUT`, `RATE_LIMITED`, `NOT_CONFIGURED`,
`INVALID_INPUT`, `UPSTREAM_ERROR`), and an empty list always means "checked, nothing there".

| Tool | Input | Output (per item) |
| --- | --- | --- |
| `list_inventory` | `scope?` (dirs, lockfiles, `.yaml` manifest, `host:<instance-id>`), `type?`, `name?`, `direct_only?`, `include_dev?`, `cursor?`, `limit?` (default 200) | page of `{name, version, type, location, ecosystem, direct, dev}` + `total`, `next_cursor`, `counts` |
| `lookup_cves` | `items: [{name, version, ecosystem?}]` | `{cve_id, severity, affected_range, summary, source, published_at, url, fixed_version}` |
| `map_exposure` | `target`: `i-<id>`, `alb:<name>`, or `account` | `{path_or_host, type, port, internet_reachable, detail}` |
| `query_logs` | `source` (log group or `docker:<name>`), `time_range`, `pattern` (regex), `limit` | `{timestamp, source, message}` + `truncated` |
| `query_cloudtrail` | `time_range`, `filters {actor, event_name, resource}`, `limit` | `{time, actor, action, resource, source_ip, result}` + `truncated` |
| `inspect_host` (opt-in) | `instance_id` (from the operator's list), `check` (`packages`, `listening_ports`, `processes`, `recent_web_files`, `cron`), `web_root?`, `days?`, `name_filter?` | `{status, exit_code, lines, truncated, command_id}` |

Notes:

- **Inventory** reads `package-lock.json`, `requirements.txt` (pinned lines), `poetry.lock`, `composer.lock`,
  `Gemfile.lock`, `go.mod`, plus a `security-inventory.yaml` manifest for things no lockfile describes (PHP,
  WordPress, Apache...). See `examples/security-inventory.yaml`.
- **CVE lookup** sends package ecosystems to the GitHub Advisory Database and services to NVD (CPE match). It returns
  facts only; the agent decides whether we are affected. Results are cached on disk for 6 hours.
- **Inventory is paginated.** A large monorepo lockfile is thousands of packages, far more than one tool result can
  carry, and a result that gets cut off silently looks complete. `list_inventory` returns pages in a stable order
  (services, OS packages, direct deps, then transitive, dev-only last) with `total` and a `next_cursor`; the agent
  is told to page until `next_cursor` is null. A cursor is tied to the inventory and filters it came from, so a
  changed lockfile mid-run is an error, not a skipped page. In the agent loop, any tool result over the size cap is
  refused with `RESULT_TOO_LARGE` instead of being truncated.
- **Host inspection runs fixed checks only.** `inspect_host` is the one tool that executes on a server: it calls SSM
  Run Command with a shipped document (`deploy/ssm/host-inspect.yaml`) whose five checks are read-only and whose
  parameters SSM validates against enums and patterns. The model never writes a command. It is off unless
  instances are passed with `--inspect-host`, and IAM only allows that one document on instances tagged
  `SecurityAgentInspect=true`. See [Architecture](docs/ARCHITECTURE.md#host-inspection) for the residual risk.
- **Local paths are allowlisted.** The model chooses the `scope` argument, so `list_inventory` only reads paths
  under the roots the operator gave (`--scope`, or `SECURITY_AGENT_ALLOWED_PATHS`; default: the current directory).
  Anything else, including `..` and symlink escapes, returns `PERMISSION_DENIED`.
- **Exposure output hides addresses.** Public IPs become the same `ip-xxxxxxxx` pseudonyms the log tool uses (so
  "this IP is our origin" still correlates), and ALB DNS names become `<lb name> (elb dns <hash>)`.
- **CVE lookups back off on rate limits** (429, GitHub 403 with `x-ratelimit-remaining: 0`, NVD 403/503), honouring
  `Retry-After` / `x-ratelimit-reset`, up to 4 attempts. A wait longer than 60 s is not slept through; the tool
  returns `RATE_LIMITED` and the agent records the gap.
- **Logs** are redacted before they leave the tool: public IPs become stable pseudonyms (`ip-1a2b3c4d`, so repeat
  visitors can still be correlated), and tokens, keys, cookies, emails and phone numbers are removed.
- **CloudTrail** sends the most selective filter to `LookupEvents` (which accepts one) and applies the rest locally.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ant auth login   # or set ANTHROPIC_API_KEY
```

AWS: use a dedicated read-only role. `iam/security-agent-readonly.json` lists the only actions the tools call.
Host inspection additionally needs `iam/security-agent-host-inspect.json`, the SSM document from
`deploy/ssm/host-inspect.yaml`, and the `SecurityAgentInspect=true` tag on each instance.

| Variable | Purpose |
| --- | --- |
| `AWS_PROFILE` / `SECURITY_AGENT_AWS_PROFILE`, `AWS_REGION` | AWS credentials and region |
| `GITHUB_TOKEN` | Higher GitHub Advisory rate limit (no scopes needed) |
| `NVD_API_KEY` | Higher NVD rate limit |
| `CLOUDFLARE_API_TOKEN` | Optional: include proxied Cloudflare records in `map_exposure` (Zone:Read, DNS:Read) |
| `SECURITY_AGENT_SCOPE` | Default inventory scope, comma-separated |
| `SECURITY_AGENT_ALLOWED_PATHS` | Local roots `list_inventory` may read (set automatically from `--scope`) |
| `SECURITY_AGENT_INSPECT_INSTANCES`, `SECURITY_AGENT_WEB_ROOTS` | Hosts `inspect_host` may target and web roots it may search (set from `--inspect-host` / `--web-root`) |
| `SECURITY_AGENT_SSM_DOCUMENT` | SSM document name (default `SecurityAgent-HostInspect`) |
| `SECURITY_AGENT_KEEP_IPS=1` | Turn off IP / ALB DNS pseudonymisation (logs, CloudTrail, exposure) |

`security-agent scan` starts the MCP server with only the variables its tools need (`AWS_*`, `GITHUB_TOKEN`,
`NVD_API_KEY`, `CLOUDFLARE_API_TOKEN`, `SECURITY_AGENT_*`, proxy settings). The Anthropic key never reaches the
tool process.

## Use

```bash
security-agent scan \
  --scope ./my-app --scope ./security-inventory.yaml \
  --target i-0abc123 \
  --log-source /web/apache --log-source docker:web \
  --inspect-host i-0abc123 --web-root /var/www \
  --since -7d --max-cost 5 \
  --notes "Seeing multipart POSTs to unexpected .php paths"

security-agent review runs/20261211T050000Z
```

`scan` prints the summary and writes `report.md`. `review` shows each proposal and records the decision, reviewer
and time in `decisions.json`. Proposals marked irreversible need the id typed again. Approved proposals are exported
to `runs/<id>/approved/<P#>/` with their artifacts and an `APPLY.md`. **The tool never applies them.**

The MCP server also works on its own in any MCP client (Claude Desktop, Claude Code):
see `examples/claude-desktop-config.json`.

## Scheduled runs (GitHub Actions template)

`.github/workflows/weekly-scan.yml` runs the scan every Monday 00:00 UTC (09:00 JST) on GitHub's runners, and on
demand from the Actions tab (**Run workflow**, with an optional budget and window). Nothing runs on your machine.
Each run:

1. checks out the repositories listed in `SCAN_REPOS` (and/or writes the `SECURITY_INVENTORY_YAML` manifest),
2. assumes the AWS role through OIDC (no long-lived AWS keys in GitHub) and runs `security-agent scan` with
   `--max-cost`,
3. uploads the whole `runs/<id>/` directory to the private bucket (server-side encrypted),
4. posts a short summary to Slack: counts, severities, CVE ids, components, verdicts, proposal titles and the S3
   location. No log lines, evidence or model prose go to Slack,
5. posts a failure notice to Slack if any step fails.

Nothing is applied. To act on a run, download it and review it locally:

```bash
aws s3 cp --recursive s3://<bucket>/security-agent/<run id>/ runs/<run id>/
security-agent review runs/<run id>
```

**Template-safe:** until the required settings below exist, the workflow's `preflight` job ends with a notice
listing what is missing and the scan job is skipped. An unconfigured copy never fails or calls any API.

### Setup checklist

Everything goes in one GitHub **environment** named `security-scan` (Settings → Environments). The AWS role only
trusts jobs running in that environment. You can add required reviewers there if each run should need a click.

**AWS** (in the account to scan; `deploy/terraform/`):

- [ ] Copy `terraform.tfvars.example` to `terraform.tfvars`, set `github_repo` (the repo that runs the workflow) and
      a new `bucket_name`. Set `create_oidc_provider = false` if the account already trusts GitHub Actions.
- [ ] `terraform init && terraform plan`, review, then `terraform apply`. It creates: the GitHub OIDC provider, role
      `security-agent-weekly-scan` with the read-only policy from `iam/` plus `s3:PutObject` on `<bucket>/<prefix>/*`
      only, and a bucket with public access blocked, SSE, versioning, TLS-only and encrypted-upload-only policies,
      and 180-day expiry.
- [ ] Optional, host inspection: set `enable_host_inspection = true` (creates the SSM document and lets the role run
      it), tag each instance to inspect with `SecurityAgentInspect=true`, make sure it is SSM-managed (SSM agent +
      instance profile with `AmazonSSMManagedInstanceCore`), then list it in `INSPECT_INSTANCES`.

**Environment variables** (Settings → Environments → security-scan → Variables):

| Name | Required | Example |
| --- | --- | --- |
| `AWS_ROLE_ARN` | yes | Terraform output `role_arn` |
| `AWS_REGION` | yes | `ap-northeast-1` |
| `S3_URI` | yes | Terraform output `s3_uri` |
| `SCAN_REPOS` | yes, unless the manifest secret is set | `my-org/api,my-org/web` |
| `EXPOSURE_TARGETS` | no | `i-0abc123,alb:main` (or `account`) |
| `LOG_SOURCES` | no | `/web/apache,/api/app` |
| `INSPECT_INSTANCES` | no (host inspection off when empty) | `i-0abc123,i-0def456` |
| `WEB_ROOTS` | no | `/var/www` (default) |
| `KMS_KEY_ID` | no | use SSE-KMS instead of SSE-S3 |

**Environment secrets:**

| Name | Required | What |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | yes | API key for the scan |
| `SLACK_WEBHOOK_URL` | yes | Slack incoming webhook for the target channel (Slack app → Incoming Webhooks) |
| `SCAN_REPO_TOKEN` | if `SCAN_REPOS` is set | Fine-grained PAT, **Contents: read-only** on just those repos |
| `SECURITY_INVENTORY_YAML` | no | Contents of a `security-inventory.yaml` (services/OS versions); kept out of git |
| `ADVISORY_GITHUB_TOKEN` | no | Any token, raises the GitHub Advisory rate limit |
| `NVD_API_KEY` | no | Raises the NVD rate limit |

**Then:**

- [ ] Actions tab → weekly-scan → **Run workflow** once by hand and check the Slack message and the S3 objects.
- [ ] After that it runs every Monday by itself. Scheduled workflows only run from the default branch.

Each run costs model tokens up to `--max-cost` (default $5) plus a few Actions minutes.

## Model and API settings

`claude-opus-5-5` with adaptive thinking at `high` effort (`--effort` to change), streaming.

Cost control: automatic prompt caching is on (`cache_control` on every request), so the growing history is billed at
the cache-read rate after the first turn. `--max-cost` (default $5, estimated from token usage at list prices) sets a
budget: when a turn crosses it, the agent gets an operator notice to submit what it has, further read-tool calls are
refused with `BUDGET_EXHAUSTED`, and at 1.5x the budget the run stops. `scan` prints the estimated cost and the cache
read/write token counts. Server-side refusal
fallbacks are on (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`), since security triage text can
trip safety classifiers; if the whole chain declines, the run stops with a clear error. The loop is a manual tool loop
rather than the SDK tool runner so the approval boundary is explicit: the model's only output is `submit_assessment`.

## Tests

```bash
pytest -q
```

AWS calls are stubbed with botocore `Stubber`, GitHub Advisory / NVD with `httpx.MockTransport`, and the agent loop
with a scripted fake client against the real in-process MCP server. The exposure test covers a typical multi-path
shape (origin :80, side port :8080, ALB listeners).

## Next steps

- Memory + dedup: compare with the previous run and report only new or changed findings.
- Approval in Slack: post proposals, apply on an approve button, keep the audit trail.
- More inventory sources (container images via ECR scan results, ECS task definitions).
