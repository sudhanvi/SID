"""CLI and GitHub Actions integration."""
from __future__ import annotations
import json, os, sys, uuid, urllib.error, urllib.request
from pathlib import Path
import yaml
from .ai_triage import DEFAULT_MODEL, triage_findings
from .reporting import markdown_summary, write_json, write_sarif
from .scanner import SEVERITY_ORDER, scan_path


def _bool_value(value, default=False):
    if value is None: return default
    if isinstance(value, bool): return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _config_value(config, section, key, env_name, default):
    value = os.environ.get(env_name, "")
    if value != "": return value
    selected = config.get(section, {})
    return selected.get(key, default) if isinstance(selected, dict) else default


def _load_config(path: Path) -> dict:
    if not path.is_file(): return {}
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not read SID config {path}: {exc}") from exc
    if value is None: return {}
    if not isinstance(value, dict): raise ValueError("SID config must contain a YAML mapping.")
    if value.get("version", 1) != 1: raise ValueError("Unsupported SID config version; expected version: 1.")
    return value


def _github_output(values: dict[str, str]) -> None:
    target = os.getenv("GITHUB_OUTPUT")
    if not target: return
    with open(target, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                marker = "sid_" + uuid.uuid4().hex
                handle.write(f"{key}<<{marker}\n{value}\n{marker}\n")
            else:
                handle.write(f"{key}={value}\n")


def _github_api(method: str, url: str, token: str, payload: dict | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(url, data=data, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
    }, method=method)
    with urllib.request.urlopen(request, timeout=12) as response:
        body = response.read()
        return json.loads(body.decode("utf-8")) if body else {}


def _pr_number_from_event() -> int | None:
    event_path = os.getenv("GITHUB_EVENT_PATH")
    if not event_path: return None
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
        value = payload.get("pull_request", {}).get("number")
        return int(value) if value is not None else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _status(findings: list[dict]) -> str:
    severities = {item.get("severity") for item in findings}
    if severities & {"high", "critical"}: return "RED"
    if "medium" in severities: return "YELLOW"
    return "GREEN"


def _upsert_pr_comment(findings: list[dict], summary: str) -> str | None:
    token = os.getenv("SID_GITHUB_TOKEN", "").strip()
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    number = _pr_number_from_event()
    if not token:
        return "PR comment skipped: provide SID_GITHUB_TOKEN (the action input github-token) and grant pull-requests: write."
    if not repository or number is None:
        return "PR comment skipped: this run was not triggered by a pull-request event."
    api_base = os.getenv("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    comments_url = f"{api_base}/repos/{repository}/issues/{number}/comments?per_page=100"
    marker = "<!-- SID-SECURITY-REPORT -->"
    status = _status(findings)
    emoji = {"RED": "🟥", "YELLOW": "🟨", "GREEN": "🟩"}[status]
    body = f"{marker}\n## SID security review — {emoji} {status}\n\n{summary}\n\n_SID updates this comment on each run._"
    try:
        comments = _github_api("GET", comments_url, token)
        existing = next((item for item in comments if marker in item.get("body", "")), None)
        if existing:
            _github_api("PATCH", f"{api_base}/repos/{repository}/issues/comments/{existing['id']}", token, {"body": body})
        else:
            _github_api("POST", comments_url.split("?", 1)[0], token, {"body": body})
        return None
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError) as exc:
        return f"PR comment could not be published ({str(exc).splitlines()[0][:180]})."


def main() -> int:
    config_path = Path(os.getenv("SID_CONFIG_FILE", ".sid.yml")).expanduser()
    try:
        config = _load_config(config_path)
        root = Path(str(_config_value(config, "scan", "path", "SID_SCAN_PATH", "."))).expanduser()
        threshold = str(_config_value(config, "policy", "severity_threshold", "SID_SEVERITY_THRESHOLD", "medium")).strip().lower()
        fail_on_findings = _bool_value(_config_value(config, "policy", "fail_on_findings", "SID_FAIL_ON_FINDINGS", False))
        rules = config.get("rules", {})
        packs = rules.get("enabled_packs") if isinstance(rules, dict) else None
        if packs is not None and (not isinstance(packs, list) or not all(isinstance(x, str) for x in packs)):
            raise ValueError("rules.enabled_packs must be a list of rule-pack names.")
        json_path = Path(str(_config_value(config, "reports", "json", "SID_JSON_REPORT", "sid-report.json")))
        sarif_path = Path(str(_config_value(config, "reports", "sarif", "SID_SARIF_REPORT", "sid-report.sarif")))
        comment_on_pr = _bool_value(_config_value(config, "github", "comment_on_pr", "SID_COMMENT_ON_PR", False))
        provider = str(_config_value(config, "ai", "provider", "SID_AI_PROVIDER", "anthropic")).strip().lower()
        ai_model = str(_config_value(config, "ai", "model", "SID_AI_MODEL", DEFAULT_MODEL)).strip()
        default_base = "https://api.anthropic.com/v1" if provider == "anthropic" else "https://api.openai.com/v1"
        ai_base_url = str(_config_value(config, "ai", "base_url", "SID_AI_BASE_URL", default_base)).strip()
        ai_enabled = _bool_value(_config_value(config, "ai", "enabled", "SID_AI_TRIAGE", False))
        ai_max_findings = int(_config_value(config, "ai", "max_findings", "SID_AI_MAX_FINDINGS", 20))
        if not 1 <= ai_max_findings <= 50: raise ValueError("ai.max_findings must be an integer from 1 to 50.")
    except (OSError, ValueError, TypeError) as exc:
        print(f"SID: {exc}", file=sys.stderr)
        return 2

    if threshold not in SEVERITY_ORDER:
        print("SID: invalid severity threshold; use info, low, medium, high, or critical.", file=sys.stderr)
        return 2
    try:
        findings = [item.to_dict() for item in scan_path(root, enabled_packs=packs)]
    except (OSError, ValueError) as exc:
        print(f"SID: {exc}", file=sys.stderr)
        return 2

    if ai_enabled and findings:
        api_key = os.getenv("SID_AI_API_KEY", "").strip()
        if not api_key and provider == "anthropic": api_key = os.getenv("ANTHROPIC_API_KEY", "")
        if not api_key and provider == "openai-compatible": api_key = os.getenv("OPENAI_API_KEY", "")
        findings, warning = triage_findings(
            findings, api_key=api_key, model=ai_model, provider=provider,
            base_url=ai_base_url, root=root, max_findings=ai_max_findings,
        )
        if warning: print(f"SID: {warning}", file=sys.stderr)

    json_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    write_json(findings, json_path)
    write_sarif(findings, sarif_path)
    summary = markdown_summary(findings)
    status = _status(findings)
    rendered_summary = f"**SID gate status: {status}**\n\n{summary}"
    print(rendered_summary)
    summary_file = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle: handle.write(rendered_summary + "\n")

    for item in findings:
        level = "error" if item["severity"] in {"high", "critical"} else "warning"
        message = item["message"].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
        file = item["file"].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
        print(f"::{level} file={file},line={item['line']},title={item['rule_id']}::{message}")

    if comment_on_pr:
        warning = _upsert_pr_comment(findings, summary)
        if warning: print(f"SID: {warning}", file=sys.stderr)

    blocking = [item for item in findings if SEVERITY_ORDER[item["severity"]] >= SEVERITY_ORDER[threshold]]
    _github_output({
        "findings-count": str(len(findings)),
        "blocking-findings-count": str(len(blocking)),
        "gate-status": status.lower(),
        "json-report": str(json_path),
        "sarif-report": str(sarif_path),
    })
    if fail_on_findings and blocking:
        print(f"SID: failing because {len(blocking)} finding(s) meet the {threshold} threshold.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
