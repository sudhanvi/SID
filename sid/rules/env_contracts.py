"""Cross-check application environment reads against example and deployment configuration."""
from __future__ import annotations
from pathlib import Path
import re
from typing import Any
import yaml
from .infrastructure import Finding
from .secret_hygiene import SKIP_PARTS, strip_source_comments

SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb"}
ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
BUILTIN_ENV = {
    "PATH", "HOME", "USER", "SHELL", "PWD", "TMP", "TEMP", "CI", "LANG", "TERM",
    "NODE_ENV", "PORT", "HOSTNAME", "GITHUB_ACTIONS", "GITHUB_WORKSPACE",
}
READ_PATTERNS = (
    re.compile(r"\bos\.getenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ(?:\.get)?\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\.get\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\bprocess\.env\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\bgetenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
)
ENV_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", re.M)
DOCKER_ENV = re.compile(r"^\s*ENV\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s)", re.I | re.M)
WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
CONFIG_MAP_KINDS = {"ConfigMap"}


def _skip(relative: Path) -> bool:
    return any(part.lower() in SKIP_PARTS for part in relative.parts)


def _collect_yaml_env(value: Any, declarations: set[str], parent_key: str = "") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            name = str(key)
            if parent_key.lower() in {"env", "environment", "data", "stringdata"}:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                    declarations.add(name)
            if name.lower() in {"env", "environment", "data", "stringdata"} and isinstance(child, dict):
                declarations.update(
                    str(item) for item in child
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(item))
                )
            if name.lower() in {"env", "environment"} and isinstance(child, list):
                for item in child:
                    if isinstance(item, dict) and isinstance(item.get("name"), str):
                        declarations.add(item["name"])
                    elif isinstance(item, str) and "=" in item:
                        declarations.add(item.split("=", 1)[0])
            _collect_yaml_env(child, declarations, name)
    elif isinstance(value, list):
        for child in value:
            _collect_yaml_env(child, declarations, parent_key)


def _declared_environment(root: Path) -> tuple[set[str], set[str]]:
    example_vars: set[str] = set()
    deploy_vars: set[str] = set()
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or _skip(relative):
            continue
        name, suffix = path.name.lower(), path.suffix.lower()
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if name in ENV_EXAMPLES:
            example_vars.update(ENV_ASSIGNMENT.findall(text))
        elif name == "dockerfile" or name.startswith("dockerfile."):
            deploy_vars.update(DOCKER_ENV.findall(text))
        elif suffix in {".yml", ".yaml"} and ".github" not in {part.lower() for part in relative.parts}:
            try:
                documents = list(yaml.safe_load_all(text))
            except yaml.YAMLError:
                continue
            is_deploy_file = (
                bool({part.lower() for part in relative.parts} & {"deploy", "deployment", "k8s", "kubernetes", "helm", "charts"})
                or "docker-compose" in name
                or name in {"compose.yml", "compose.yaml"}
                or any(
                    isinstance(doc, dict) and doc.get("kind") in WORKLOAD_KINDS | CONFIG_MAP_KINDS
                    for doc in documents
                )
            )
            if is_deploy_file:
                for document in documents:
                    _collect_yaml_env(document, deploy_vars)
    return example_vars, deploy_vars


def scan_env_contracts(root: Path) -> list[Finding]:
    example_vars, deploy_vars = _declared_environment(root)
    references: dict[tuple[str, str], int] = {}

    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or _skip(relative):
            continue
        if path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        source = strip_source_comments(text, path.suffix)
        for pattern in READ_PATTERNS:
            for match in pattern.finditer(source):
                variable = match.group(1)
                if variable.upper() in BUILTIN_ENV or variable.upper().startswith(("GITHUB_", "SID_")):
                    continue
                line = source.count("\n", 0, match.start()) + 1
                references[(variable, relative.as_posix())] = min(
                    line, references.get((variable, relative.as_posix()), line)
                )

    findings = []
    for (variable, relative), line in sorted(references.items()):
        if variable not in example_vars:
            findings.append(Finding(
                "SID-ENV-001",
                "Application environment variable is missing from .env.example",
                "medium",
                f"{variable} is read by application code but is not documented in a sanitized environment template.",
                relative, line,
                f"Add {variable}= with an empty or safe placeholder value to .env.example.",
                "configuration-consistency",
            ))
        if variable not in deploy_vars:
            findings.append(Finding(
                "SID-ENV-002",
                "Application environment variable is missing from deployment configuration",
                "high",
                f"{variable} is read by application code but was not found in the supported deployment declarations.",
                relative, line,
                f"Declare {variable} in the deployment manifest, ConfigMap, Compose environment, or Docker ENV as appropriate.",
                "configuration-consistency",
            ))
    return findings
