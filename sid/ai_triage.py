"""Optional AI triage. Adds advisory notes to deterministic findings only."""
from __future__ import annotations
import json
import urllib.error
import urllib.request
from typing import Any


def triage_findings(findings: list[dict[str, Any]], *, api_key: str, model: str,
                    base_url: str = "https://api.openai.com/v1", max_findings: int = 20,
                    timeout_seconds: int = 25) -> tuple[list[dict[str, Any]], str | None]:
    """Send finding metadata only and preserve results on every AI error."""
    if not findings:
        return findings, None
    if not api_key.strip() or not model.strip():
        return findings, "AI triage needs an API key and model; deterministic findings are unchanged."
    chosen = findings[:max(1, min(max_findings, 50))]
    metadata = [{"index": i, **{k: f.get(k) for k in
                 ("rule_id", "severity", "title", "message", "file", "line", "recommendation")}}
                for i, f in enumerate(chosen)]
    body = {"model": model, "temperature": 0, "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": 'Triage only supplied deterministic findings. Never invent, remove, or alter findings. Return JSON {"items":[{"index":0,"priority":"P1|P2|P3","confidence":"low|medium|high","rationale":"...","next_step":"..."}]}.'},
                {"role": "user", "content": json.dumps({"findings": metadata})}]}
    request = urllib.request.Request(base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(body).encode(), headers={"Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            result = json.loads(response.read().decode())
        content = json.loads(result["choices"][0]["message"]["content"])
        items = content.get("items", []) if isinstance(content, dict) else []
        by_index = {x.get("index"): x for x in items if isinstance(x, dict)}
        for i, finding in enumerate(chosen):
            note = by_index.get(i)
            if note:
                finding["ai_triage"] = {k: note.get(k) for k in ("priority", "confidence", "rationale", "next_step")}
                finding["ai_triage"]["advisory_only"] = True
        return findings, None
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError) as exc:
        return findings, f"AI triage failed ({str(exc).splitlines()[0][:200]}); deterministic findings are unchanged."
