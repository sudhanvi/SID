# Changelog

## 0.1.0 - initial public release

- Core pack: hard-coded source secrets (SID-SEC-001), committed environment files (SID-SEC-002), missing `.gitignore` coverage (SID-SEC-003), environment variables missing from `.env.example` (SID-ENV-001) and deployment declarations (SID-ENV-002), and explicit `:latest` images in Dockerfiles and Compose files (SID-CORE-001).
- Optional infrastructure pack: GitHub Actions, Dockerfile, Kubernetes and Terraform hardening checks.
- JSON and SARIF 2.1.0 reports, step summary, workflow annotations and an updating pull-request comment.
- Optional Claude triage is disabled by default and uses a bring-your-own API key; only redacted metadata and short snippets are sent.
- Not included: cloud drift detection, stale-secret discovery, secret rotation checks and managed paid tiers.
