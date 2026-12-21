# SID — Systems Intelligence Daemon

**A deterministic security gate for CI/CD and infrastructure configuration, with optional AI-assisted triage.**

SID scans repository configuration before it becomes a production problem. Its core engine is rule-based: the same files and rule version produce the same findings, with no model call and no AI API cost. An optional AI layer can prioritise and explain findings, but it cannot create, remove, or change deterministic detections.

## Design principles

1. **Deterministic detection first.** Security rules are explicit, versioned, testable, and repeatable.
2. **AI has one bounded job.** It adds advisory prioritisation to findings already produced by the rule engine. It is not a scanner and does not decide whether a build is safe.
3. **Cost is opt-in.** AI triage is disabled by default. The deterministic tier requires no AI credentials.
4. **Trust is a product feature.** When AI triage is enabled, SID sends finding metadata only: rule ID, severity, title, summary, file path, line, and remediation. It does not send source-code snippets or environment values.
5. **Fail behaviour is explicit.** Teams choose whether findings fail the workflow and set the severity threshold.

## What SID checks

| Area | Rule | Severity | Check |
|---|---|---:|---|
| GitHub Actions | `SID-CI-000` | High | A workflow YAML file cannot be parsed. |
| GitHub Actions | `SID-CI-001` | High | External actions and reusable workflows are not pinned to a full commit SHA. |
| GitHub Actions | `SID-CI-002` | Medium | A job has no explicit token permission policy and the workflow has no top-level policy. |
| GitHub Actions | `SID-CI-003` | High | Workflow or job grants `write-all` token permissions. |
| GitHub Actions | `SID-CI-004` | Medium | Checkout persists its authentication token in local Git configuration. |
| GitHub Actions | `SID-CI-005` | Critical | A `pull_request_target` job checks out the pull-request head. |
| GitHub Actions | `SID-CI-006` | High | Untrusted issue or pull-request text is interpolated directly into a shell `run` script. |
| GitHub Actions | `SID-CI-007` | Medium | A reusable workflow inherits all caller secrets. |
| GitHub Actions | `SID-CI-008` | High | A workflow pipes a remote download directly into a shell. |
| GitHub Actions | `SID-CI-009` | Medium | A Docker action image is not pinned by an immutable digest. |
| Dockerfile | `SID-DKR-001` | Medium | A base image is not pinned to an immutable SHA-256 digest. |
| Dockerfile | `SID-DKR-002` | High | The final image stage explicitly runs as root. |
| Dockerfile | `SID-DKR-003` | Medium | `ADD` downloads remote content. |
| Dockerfile | `SID-DKR-004` | High | A build step pipes a remote script into a shell. |
| Dockerfile | `SID-DKR-005` | Critical | A likely credential is hard-coded in an `ARG` or `ENV` value. |
| Dockerfile | `SID-DKR-006` | Medium | No `USER` instruction is declared. |
| Kubernetes | `SID-K8S-001` | High | A container is privileged. |
| Kubernetes | `SID-K8S-002` | High | Privilege escalation is allowed. |
| Kubernetes | `SID-K8S-003` | High | A Pod shares a host network, PID, or IPC namespace. |
| Kubernetes | `SID-K8S-004` | High | A container is configured to run as UID 0. |
| Kubernetes | `SID-K8S-005` | High | A Pod mounts a `hostPath` volume. |
| Kubernetes | `SID-K8S-006` | Medium | A container image is not pinned by an immutable digest. |
| Kubernetes | `SID-K8S-007` | Medium | A container root filesystem is explicitly writable. |
| Kubernetes | `SID-K8S-008` | Medium | A Pod explicitly enables automatic service-account token mounting. |
| Kubernetes | `SID-K8S-009` | High | A container adds all Linux capabilities. |
| Kubernetes | `SID-K8S-010` | High | A seccomp profile is set to `Unconfined`. |
| Kubernetes | `SID-K8S-011` | Medium | A container binds a host port. |
| Terraform | `SID-TF-001` | High | SSH is reachable through a public CIDR or wide port range. |
| Terraform | `SID-TF-002` | High | RDP is reachable through a public CIDR or wide port range. |
| Terraform | `SID-TF-003` | High | An S3 bucket ACL grants public or broad authenticated access. |
| Terraform | `SID-TF-004` | Medium | A database is configured as publicly accessible. |

Severity is a prioritisation aid, not proof of exploitability. Review every finding in the context of the application and deployment architecture.

## Use SID in a repository

Reference the published action by a reviewed full commit SHA:

```yaml
name: Security checks

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  sid:
    runs-on: ubuntu-latest
    steps:
      - name: Check out source
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false

      - name: Run SID
        uses: sudhanvi/SID@YOUR-REVIEWED-COMMIT-SHA
        with:
          fail-on-findings: "true"
          severity-threshold: high
          ai-triage: "false"
```

The example intentionally keeps AI triage off. The action produces `sid-report.json` and `sid-report.sarif` in the workspace and writes a Markdown report to the GitHub Actions step summary. High and critical findings are also emitted as workflow annotations.

### Optional AI triage

Enable this only when the team wants the additional prioritisation and accepts the external API cost and data-processing boundary:

```yaml
      - name: Run SID with AI triage
        uses: sudhanvi/SID@YOUR-REVIEWED-COMMIT-SHA
        with:
          fail-on-findings: "true"
          severity-threshold: high
          ai-triage: "true"
          ai-api-key: ${{ secrets.SID_AI_API_KEY }}
          ai-model: YOUR_APPROVED_MODEL
```

`ai-base-url` defaults to the OpenAI API base URL. Set it to another OpenAI-compatible endpoint when required. `ai-model` must be selected by the team and is deliberately not hard-coded. AI triage is advisory and never changes the scanner's pass/fail result.

**Cost and tiering note:** this starter implements an opt-in, bring-your-own-provider-key boundary. The API provider bills the owner of the supplied key. A commercial SID subscription, licence validation, or central usage-metering service is not implemented in this codebase yet; those should be added separately if the product needs a managed paid tier.

## Run locally

Requirements: Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\\Scripts\\activate
python -m pip install -r requirements.txt

SID_SCAN_PATH=. python -m sid.cli
```

Configuration is provided through environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `SID_SCAN_PATH` | `.` | Directory to scan. |
| `SID_FAIL_ON_FINDINGS` | `false` | Exit with status 1 when findings meet the threshold. |
| `SID_SEVERITY_THRESHOLD` | `medium` locally; `high` in the Action | Minimum severity that counts as blocking. |
| `SID_JSON_REPORT` | `sid-report.json` | JSON report path. |
| `SID_SARIF_REPORT` | `sid-report.sarif` | SARIF 2.1.0 report path. |
| `SID_AI_TRIAGE` | `false` | Enable the optional AI layer. |
| `SID_AI_API_KEY` | empty | Provider API key. |
| `SID_AI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible API base URL. |
| `SID_AI_MODEL` | empty | Provider model identifier. Required for AI triage. |
| `SID_AI_MAX_FINDINGS` | `20` | Maximum findings sent for triage, capped at 50. |

The CLI exits with status 2 for invalid scan paths or configuration, status 1 when configured to fail and blocking findings exist, and status 0 otherwise.

## Development

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m compileall -q sid tests
```

Tests use temporary directories and synthetic fixtures; they do not require GitHub credentials or an AI API key.

## Security test corpus

SID includes paired, synthetic vulnerable and hardened repositories for GitHub Actions, Dockerfiles, Kubernetes and Terraform. The corpus manifest records the exact expected rule IDs for each case. Integration tests compare those expectations against actual results and fail on both missed findings (false negatives) and unexpected findings (false positives).

See [the corpus guide](docs/SECURITY_TEST_CORPUS.md) for the layout, metrics and instructions for adding a reviewed fixture. Run the corpus with the same command as the unit suite:

```bash
python -m unittest discover -s tests -v
```

The fixture results are a regression baseline for the patterns represented, not a claim of production-wide precision or recall.

## Reports

- **JSON** is intended for downstream tools and custom dashboards.
- **SARIF 2.1.0** can be uploaded to GitHub code scanning using the GitHub SARIF upload action in a separate step. That upload requires the workflow's `security-events: write` permission. SID itself does not request that permission.
- **GitHub annotations and step summary** provide immediate feedback in the Actions UI.

## Scope and limitations

SID is a static configuration scanner, not a full SAST engine, runtime monitor, dependency vulnerability database, or cloud posture management platform. The current rules focus on GitHub Actions, Dockerfiles, Kubernetes YAML, and selected Terraform patterns. Several checks are heuristic and can produce false positives or miss context-dependent issues. Review findings before using them as a production release gate. Add new rules with fixtures and regression tests before enabling them in blocking mode.

## Repository layout

```text
SID/
├── action.yml             # Composite GitHub Action metadata
├── sid/
│   ├── scanner.py         # Deterministic rules and finding model
│   ├── reporting.py       # JSON, SARIF and Markdown reports
│   ├── ai_triage.py       # Optional advisory layer
│   └── cli.py             # CLI and GitHub Actions integration
├── tests/
│   ├── fixtures/          # Paired vulnerable and secure configurations
│   ├── test_scanner.py    # Rule-level tests
│   └── test_corpus.py     # Corpus-level FP/FN checks
├── docs/                  # Developer and test corpus documentation
├── requirements.txt
└── pyproject.toml
```

## Security

Please do not open public issues containing credentials or sensitive infrastructure details. Report suspected vulnerabilities privately to the repository maintainers through GitHub's private vulnerability reporting once enabled.

## License

MIT. See [LICENSE](LICENSE).