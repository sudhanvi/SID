# SID — Systems Intelligence Daemon

**A security hygiene scanner for secrets and configuration drift that ordinary CI often misses.**

SID's primary job is to catch credentials committed in application source, environment files accidentally added to Git, and application environment variables that are missing from the example template or deployment configuration. Deterministic rules establish every finding. GitHub Actions, Docker, Kubernetes and Terraform hardening checks remain available as a bonus pack.

## Product focus

1. Secrets and config consistency first. Find hard-coded credentials, committed .env files, missing ignore rules and environment-variable contract drift.
2. Deterministic by default. Findings are rule-based, reproducible, testable and available without an AI key.
3. Infrastructure is a bonus pack. Enable or disable the GitHub Actions, Docker, Kubernetes and Terraform checks independently of the core pack.
4. Claude reviews, not decides. Optional AI triage reviews findings and short redacted code context for likely false positives. It cannot create, remove or change deterministic findings.
5. Clear CI feedback. SID reports Green, Yellow or Red status, emits annotations, writes a step summary and can maintain one updatable PR comment.

## Core checks

| Area | Rule | Severity | Check |
|---|---|---:|---|
| Source code | SID-SEC-001 | Critical | Secret-like literal assignments and known credential-shaped tokens in application source. Secret values are never included in finding messages. |
| Environment files | SID-SEC-002 | Critical | An actual .env or environment-specific file is present in Git's index. Sanitized templates are excluded. |
| Environment files | SID-SEC-003 | Medium | .gitignore does not protect both .env and .env.* patterns. |
| Environment contract | SID-ENV-001 | Medium | A variable read by application code is absent from .env.example or another configured sanitized template. |
| Environment contract | SID-ENV-002 | High | A variable read by application code is absent from supported deployment declarations such as Kubernetes/Compose YAML or Docker ENV. |
| Container image | SID-CORE-001 | Medium | A Dockerfile `FROM` line or a Compose `image:` value explicitly uses the mutable `:latest` tag, including Compose variable fallbacks such as `${TAG:-latest}`. Digest-pinned references are exempt. |

Source secret checks currently cover Python, JavaScript, TypeScript, Go, Ruby and PHP source files. They ignore comments and common tests, fixtures, documentation and generated-code directories to reduce false positives. This is a heuristic scanner, not a replacement for a dedicated secret-history scanner. The committed `.env` check reads Git's index. It flags an `.env` or `.env.production` only when Git tracks it. A folder copied outside a Git repository does not provide enough information to establish whether a file was committed, and an ignored but untracked `.env` is not reported as committed. The unit and corpus tests cover committed, untracked and non-Git cases. Rotate a credential if it was ever committed, even after deleting the file.

The environment contract checks recognise Python environment reads such as os.getenv and os.environ, Node and TypeScript process.env, Vite import.meta.env, and common getenv calls. The deployment cross-check recognises environment examples, Dockerfile ENV declarations, Kubernetes workload/ConfigMap YAML, Compose YAML and YAML under common deployment directories. It checks the example-template and deployment contracts separately, so a variable documented in one but missing from the other is still reported.

## Infrastructure bonus pack

| Area | Rule family | What it checks |
|---|---|---|
| GitHub Actions | SID-CI-000 to SID-CI-009 | Invalid workflow YAML, unpinned actions, missing least-privilege permissions, write-all, checkout credentials, unsafe pull_request_target checkout, untrusted shell interpolation, inherited secrets, remote script execution and unpinned Docker actions. |
| Dockerfile | SID-DKR-001 to SID-DKR-006 | Mutable base images, root runtime, remote ADD, downloaded scripts, hard-coded ARG/ENV secrets and missing USER. |
| Kubernetes | SID-K8S-001 to SID-K8S-011 | Privileged containers, privilege escalation, host namespaces, root UID, hostPath, mutable images, writable root filesystem, service-account token automount, all capabilities, unconfined seccomp and host ports. |
| Terraform | SID-TF-001 to SID-TF-004 | Public SSH/RDP ingress, broad S3 ACLs and publicly accessible databases. |

The starter .sid.yml enables only core. This includes the explicit `:latest` check for Dockerfile `FROM` lines and Compose `image:` values, so `FROM node:latest` and `image: redis:latest` are visible on a first run. Compose filenames include `compose.yml`, `compose.yaml`, their named variants such as `compose.override.yaml`, and `docker-compose.yml` with named variants such as `docker-compose.override.yml`. Compose fallback expressions such as `${TAG:-latest}` are checked; unresolved variables without a literal default are not guessed. Add infrastructure to `rules.enabled_packs` when you want the additional GitHub Actions, Docker, Kubernetes and Terraform hardening checks.

Severity is a prioritisation aid, not proof of exploitability. Review findings in the context of the application and deployment architecture.

## Use SID in a repository

Reference the published action by a reviewed full commit SHA:

~~~yaml
name: Security checks

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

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
          comment-on-pr: "true"
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on-findings: "true"
~~~

The action reads the repository's .sid.yml by default. For the immediate PR experience, use `fail-on-findings: "true"` and `comment-on-pr: "true"` in the Action's `with` block, with `pull-requests: write` permission and the `github-token` input. The example above turns on both behaviours. It writes sid-report.json and sid-report.sarif, adds a Markdown step summary and emits GitHub annotations. PR comments are opt-in; the action creates or updates one comment identified by a hidden marker. The token needs pull-requests: write permission. A Yellow/Red status is informational unless the configured severity threshold and fail_on_findings policy make it blocking.

### Gate colours

- GREEN: no medium, high or critical findings.
- YELLOW: one or more medium findings and no high/critical findings.
- RED: one or more high or critical findings.

The severity threshold in .sid.yml controls whether the action exits with status 1. It is independent from the colour label.

## Configuration

SID reads .sid.yml from the repository root. Environment variables and explicit action inputs override values from the config file.

~~~yaml
version: 1

scan:
  path: .

rules:
  enabled_packs:
    - core

policy:
  fail_on_findings: false
  severity_threshold: medium

reports:
  json: sid-report.json
  sarif: sid-report.sarif

github:
  comment_on_pr: false

ai:
  enabled: false
  provider: anthropic
  model: claude-sonnet-5-5
  base_url: https://api.anthropic.com/v1
  max_findings: 20
~~~

The default pack is core, covering secrets and environment consistency. Add infrastructure to enable the GitHub Actions, Docker, Kubernetes and Terraform bonus checks. Supported packs are core and infrastructure. Invalid pack names or config versions fail with a configuration error.

The .gitignore should include:

~~~gitignore
.env
.env.*
!.env.example
!.env.sample
~~~

## Optional Claude triage

AI triage is disabled by default. When enabled, Claude receives deterministic finding metadata and up to five lines of surrounding source context. Secret-like assignments and known token formats are redacted before the request. Claude returns an advisory priority, confidence, possible-false-positive flag, explanation and next step. SID retains every deterministic finding and its pass/fail decision.

The default provider is Anthropic Claude. The starter configuration and Action's `ai-model` input both default to Claude Sonnet 5.5 (`claude-sonnet-5-5`). The direct Messages API request pins Anthropic API version `2026-10-21`. The API key can be supplied through the ai-api-key input or the ANTHROPIC_API_KEY environment variable. A team can explicitly select provider openai-compatible and configure its base URL/model when needed.

~~~yaml
      - name: Run SID with Claude review
        uses: sudhanvi/SID@YOUR-REVIEWED-COMMIT-SHA
        with:
          ai-triage: "true"
          ai-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
~~~

AI triage sends code context outside the repository, even though secret-like values are redacted. Enable it only when your team approves that data-processing boundary and accepts the provider's API costs. It is not a substitute for human review.

Commercial status: Pro/Team subscriptions, licence validation, central usage metering, hosted dashboard and audit log are not implemented. The current AI boundary is bring-your-own-provider-key.

## Language and runtime choice

Python is the deliberate implementation choice for this version. It keeps the scanner and rule tests in one runtime and uses PyYAML for configuration parsing. The composite GitHub Action sets up Python and installs the pinned runtime dependency. A TypeScript rewrite is not part of this milestone.

## Run locally

Requirements: Python 3.10+.

~~~bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m sid.cli
~~~

Useful environment overrides include SID_CONFIG_FILE, SID_SCAN_PATH, SID_FAIL_ON_FINDINGS, SID_SEVERITY_THRESHOLD, SID_AI_TRIAGE, SID_AI_PROVIDER, SID_AI_API_KEY, SID_AI_MODEL, SID_AI_BASE_URL, SID_COMMENT_ON_PR and SID_GITHUB_TOKEN.

The CLI exits with status 2 for invalid paths or configuration, status 1 when configured to fail and blocking findings exist, and status 0 otherwise.

## Development and corpus

~~~bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m compileall -q sid tests
~~~

The synthetic corpus contains paired vulnerable and secure cases for core secrets/configuration, GitHub Actions, Docker, Kubernetes and Terraform. It reports true positives, false positives, false negatives, precision and recall. This is a regression baseline, not a representative estimate of production-wide accuracy. See docs/SECURITY_TEST_CORPUS.md for the process to add reviewed fixtures.

## Scope and roadmap

SID is a static configuration and hygiene scanner. It is not a full SAST engine, runtime monitor, dependency vulnerability database, cloud posture manager or live cloud-drift detector. Cloud-state drift, stale-secret discovery and secret-rotation checks are not implemented yet; these remain proposed Pro-tier roadmap capabilities, not current scanner guarantees. Some rules are heuristic and can miss context or produce false positives. Add reviewed fixtures before moving rules into blocking policies.

The next product milestones are broader reviewed secret patterns, richer deployment framework coverage, rule suppression with reason/expiry, improved PR review UX, and real-world corpus measurement. Managed Pro/Team tiers and hosted services should follow a stable core and published release contract.

## Repository layout

~~~text
SID/
├── action.yml
├── .sid.yml
├── .github/ISSUE_TEMPLATE/
├── sid/
│   ├── scanner.py
│   ├── rules/
│   │   ├── registry.py
│   │   ├── secret_hygiene.py
│   │   ├── env_contracts.py
│   │   ├── image_tags.py
│   │   └── infrastructure.py
│   ├── reporting.py
│   ├── ai_triage.py
│   └── cli.py
├── tests/
│   ├── fixtures/
│   ├── test_core_rules.py
│   ├── test_scanner.py
│   └── test_corpus.py
└── docs/
~~~

## Security

Do not open public issues containing credentials or sensitive infrastructure details. Rotate credentials that were committed. Report suspected vulnerabilities privately to the repository maintainers through GitHub's private vulnerability reporting once enabled.

## License

MIT. See LICENSE.
