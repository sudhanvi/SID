# Changelog

## 0.1.0 - first public release

- Core pack: hardcoded source secrets (SID-SEC-001), committed environment files (SID-SEC-002), missing `.gitignore` coverage (SID-SEC-003), env vars missing from `.env.example` (SID-ENV-001) and deployment config (SID-ENV-002), explicit `:latest` images in Dockerfiles and Compose files (SID-CORE-001).
- Optional infrastructure pack: GitHub Actions, Dockerfile, Kubernetes and Terraform hardening checks.
- JSON and SARIF 2.1.0 reports, step summary, workflow annotations, updating PR comment.
- Optional Claude triage (off by default); only redacted metadata and short snippets are sent.
- Not included yet: cloud drift detection, stale-secret and rotation checks, managed paid tiers.
