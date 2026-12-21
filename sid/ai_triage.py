"""Claude-first advisory analysis of deterministic SID findings."""
from __future__ import annotations
import json
from pathlib import Path
import re
import urllib.error
import urllib.request
from typing import Any

DEFAULT_MODEL = "claude-sonnet-5-5"
API_VERSION = "2026-10-21"
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?P<key>\b(?:[A-Za-z_][A-Za-z0-9]*[_-])?(?:api[_-]?key|client[_-]?secret|secret(?:[_-]?key)?|token|password|passwd|private[_-]?key|access[_-]?key|auth[_-]?token)\b)(?P<sep>\s*[:=]\s*)(?P<quote>['\"])(?P<value>[^'\"]*)(?P=quote)"
)
TOKEN_PATTERNS = [
    re.compile(r"\bsk_live_[A-Za-z0-9]{8,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
]


def _redact(text: str) -> str:
    def replace(match):
        return match.group("key") + match.group("sep") + match.group("quote") + "[REDACTED]" + match.group("quote")
    text = SECRET_ASSIGNMENT.sub(replace, text)
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub("[REDACTED_TOKEN]", text)
    return re.sub(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]", text)


def _snippet(root, finding):
    if root is None:
        return None
    try:
        base = Path(root).expanduser().resolve()
        path = (base / str(finding.get("file", ""))).resolve()
        if not path.is_relative_to(base) or path.suffix.lower() not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb"}:
            return None
        if not path.is_file() or path.stat().st_size > 1_000_000:
            return None
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        line = max(1, int(finding.get("line", 1)))
        start, end = max(1, line - 2), min(len(lines), line + 2)
        return _redact("\n".join(f"{n}: {lines[n - 1]}" for n in range(start, end + 1)))
    except (OSError, ValueError, TypeError):
        return None


def _parse_json(value):
    value = value.strip()
    fence = chr(96) * 3
    if value.startswith(fence):
        value = re.sub(r"^" + re.escape(fence) + r"(?:json)?\s*|\s*" + re.escape(fence) + r"$", "", value, flags=re.I)
    result = json.loads(value)
    if not isinstance(result, dict):
        raise ValueError("AI response was not a JSON object.")
    return result


def _call_claude(api_key, model, base_url, system, user_data, timeout):
    body = {
        "model": model or DEFAULT_MODEL,
        "max_tokens": 4096,
        "temperature": 0,
        "system": system,
        "messages": [{"role": "user", "content": json.dumps(user_data)}],
    }
    request = urllib.request.Request(
        base_url.rstrip("/") + "/messages",
        data=json.dumps(body).encode("utf-8"),
        headers={"x-api-key": api_key, "anthropic-version": API_VERSION, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        result = json.loads(response.read().decode("utf-8"))
    text = "\n".join(block.get("text", "") for block in result.get("content", []) if isinstance(block, dict) and block.get("type") == "text")
    return _parse_json(text)


def _call_openai(api_key, model, base_url, system, user_data, timeout):
    body = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(user_data)}],
    }
    request = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": "Bearer " + api_key, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        result = json.loads(response.read().decode("utf-8"))
    return _parse_json(result["choices"][0]["message"]["content"])


def triage_findings(
    findings: list[dict[str, Any]], *, api_key: str, model: str = DEFAULT_MODEL,
    provider: str = "anthropic", base_url: str = "https://api.anthropic.com/v1",
    root=None, max_findings: int = 20, timeout_seconds: int = 25,
):
    if not findings:
        return findings, None
    if not api_key.strip():
        return findings, "AI triage needs a provider API key; deterministic findings are unchanged."

    chosen = findings[:max(1, min(max_findings, 50))]
    items = []
    for index, finding in enumerate(chosen):
        item = {"index": index}
        for key in ("rule_id", "severity", "title", "message", "file", "line", "recommendation"):
            item[key] = finding.get(key)
        item["redacted_code_context"] = _snippet(root, finding)
        items.append(item)

    system = (
        "You are SID's security finding reviewer. Assess only the supplied deterministic findings. "
        "Never invent, delete, or rewrite findings. Return only JSON with an items array. Each item must include "
        "index (integer), possible_false_positive (boolean), confidence (low|medium|high), priority (P1|P2|P3), "
        "rationale (short string), and next_step (short string). Use the short redacted code context to identify "
        "comments, tests, examples, generated code, and other likely false positives. Never reproduce secrets."
    )
    provider = provider.strip().lower()
    try:
        data = {"findings": items}
        if provider == "anthropic":
            result = _call_claude(api_key, model, base_url, system, data, timeout_seconds)
        elif provider == "openai-compatible":
            result = _call_openai(api_key, model, base_url, system, data, timeout_seconds)
        else:
            return findings, "Unsupported SID AI provider. Use anthropic or openai-compatible."

        by_index = {
            item.get("index"): item for item in result.get("items", [])
            if isinstance(item, dict) and isinstance(item.get("index"), int)
        }
        for index, finding in enumerate(chosen):
            note = by_index.get(index)
            if note is not None:
                finding["ai_triage"] = {
                    "priority": note.get("priority"),
                    "confidence": note.get("confidence"),
                    "possible_false_positive": bool(note.get("possible_false_positive", False)),
                    "rationale": note.get("rationale"),
                    "next_step": note.get("next_step"),
                    "advisory_only": True,
                }
        return findings, None
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError) as exc:
        return findings, f"AI triage failed ({str(exc).splitlines()[0][:200]}); deterministic findings are unchanged."
