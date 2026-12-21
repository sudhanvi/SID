"""JSON, SARIF 2.1.0 and Markdown report helpers."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any

LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}


def write_json(findings: list[dict[str, Any]], path: str | Path) -> None:
    Path(path).write_text(json.dumps({"tool": "SID", "version": "0.1.0", "findings": findings}, indent=2) + "\n", encoding="utf-8")


def write_sarif(findings: list[dict[str, Any]], path: str | Path) -> None:
    rules, results = {}, []
    for f in findings:
        rules.setdefault(f["rule_id"], {"id": f["rule_id"], "name": f["title"], "shortDescription": {"text": f["title"]}})
        results.append({"ruleId": f["rule_id"], "level": LEVEL.get(f["severity"], "warning"),
            "message": {"text": f["message"]}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]}, "region": {"startLine": max(1, int(f.get("line", 1)))}}}],
            "properties": {"severity": f["severity"], "recommendation": f["recommendation"]}})
    report = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
              "runs": [{"tool": {"driver": {"name": "SID", "rules": list(rules.values())}}, "results": results}]}
    Path(path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def markdown_summary(findings: list[dict[str, Any]]) -> str:
    counts = {level: sum(x["severity"] == level for x in findings) for level in ("critical", "high", "medium", "low", "info")}
    lines = ["## SID — Systems Intelligence Daemon", "",
             f"**{len(findings)} deterministic finding(s)** · " +
             " · ".join(f"{name.title()}: {count}" for name, count in counts.items()), ""]
    if not findings:
        return "\n".join(lines + ["No findings detected by the enabled SID rules."])
    lines += ["| Severity | Rule | Finding | Location |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f['severity'].upper()} | {f['rule_id']} | {f['title']} | {f['file']}:{f['line']} |")
    for f in findings:
        lines += ["", f"### {f['severity'].upper()} — {f['rule_id']}: {f['title']}", "", f["message"], "",
                  f"**Recommended action:** {f['recommendation']}"]
        if f.get("ai_triage"):
            note = f["ai_triage"]
            false_positive = "possible false positive" if note.get("possible_false_positive") else "no false-positive flag"
            lines += ["", f"**AI triage (advisory):** {note.get('priority', '—')} · {note.get('confidence', '—')} confidence · {false_positive}. {note.get('rationale', '')}",
                      f"**Suggested next step:** {note.get('next_step', '')}"]
    lines += ["", "---", "*SID detection is deterministic. AI triage, when enabled, is advisory and does not alter scan results.*"]
    return "\n".join(lines)
