"""CLI and GitHub Actions integration."""
from __future__ import annotations
import os
from pathlib import Path
import sys
import uuid
from .ai_triage import triage_findings
from .reporting import markdown_summary, write_json, write_sarif
from .scanner import SEVERITY_ORDER, scan_path


def _bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}


def _github_output(values: dict[str, str]) -> None:
    target = os.getenv("GITHUB_OUTPUT")
    if not target:
        return
    with open(target, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                marker = "sid_" + uuid.uuid4().hex
                handle.write(f"{key}<<{marker}\n{value}\n{marker}\n")
            else:
                handle.write(f"{key}={value}\n")


def main() -> int:
    root = Path(os.getenv("SID_SCAN_PATH", ".")).expanduser()
    json_path = Path(os.getenv("SID_JSON_REPORT", "sid-report.json"))
    sarif_path = Path(os.getenv("SID_SARIF_REPORT", "sid-report.sarif"))
    threshold = os.getenv("SID_SEVERITY_THRESHOLD", "medium").strip().lower()
    if threshold not in SEVERITY_ORDER:
        print("SID: invalid severity threshold; use info, low, medium, high, or critical.", file=sys.stderr)
        return 2
    try:
        findings = [x.to_dict() for x in scan_path(root)]
    except (OSError, ValueError) as exc:
        print(f"SID: {exc}", file=sys.stderr)
        return 2
    if _bool("SID_AI_TRIAGE") and findings:
        try:
            maximum = int(os.getenv("SID_AI_MAX_FINDINGS", "20"))
            if not 1 <= maximum <= 50:
                raise ValueError
        except ValueError:
            print("SID: SID_AI_MAX_FINDINGS must be an integer from 1 to 50.", file=sys.stderr)
            return 2
        findings, warning = triage_findings(findings, api_key=os.getenv("SID_AI_API_KEY", ""),
            model=os.getenv("SID_AI_MODEL", ""), base_url=os.getenv("SID_AI_BASE_URL", "https://api.openai.com/v1"),
            max_findings=maximum)
        if warning:
            print(f"SID: {warning}", file=sys.stderr)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    write_json(findings, json_path)
    write_sarif(findings, sarif_path)
    summary = markdown_summary(findings)
    print(summary)
    summary_file = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(summary + "\n")
    for f in findings:
        level = "error" if f["severity"] in {"high", "critical"} else "warning"
        message = f["message"].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
        file = f["file"].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")
        print(f"::{level} file={file},line={f['line']},title={f['rule_id']}::{message}")
    blocking = [f for f in findings if SEVERITY_ORDER[f["severity"]] >= SEVERITY_ORDER[threshold]]
    _github_output({"findings-count": str(len(findings)), "blocking-findings-count": str(len(blocking)),
                    "json-report": str(json_path), "sarif-report": str(sarif_path)})
    if _bool("SID_FAIL_ON_FINDINGS") and blocking:
        print(f"SID: failing because {len(blocking)} finding(s) meet the {threshold} threshold.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
