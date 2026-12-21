"""Deterministic security checks for CI/CD and infrastructure configuration."""
from __future__ import annotations
from dataclasses import asdict, dataclass
from pathlib import Path
import re
from typing import Any, Iterable
import yaml

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"}
SHA_PIN = re.compile(r"^[0-9a-fA-F]{40}$")
UNTRUSTED = re.compile(r"\$\{\{\s*(?:github\.(?:head_ref|ref_name)|github\.event\.(?:pull_request\.(?:title|body|head\.(?:ref|label))|issue\.(?:title|body)|comment\.body|review\.body))\s*\}\}", re.I)
PIPE_SHELL = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh)\b", re.I)
SECRET = re.compile(r"(?:ARG|ENV)\s+([A-Z0-9_]*(?:TOKEN|PASSWORD|PASSWD|SECRET|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s\\]+)", re.I)


class _GitHubLoader(yaml.SafeLoader):
    """Safe loader preserving the GitHub workflow event key."""


_GitHubLoader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in values if tag != "tag:yaml.org,2002:bool"]
    for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_GitHubLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.I), list("tTfF"))


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    message: str
    file: str
    line: int
    recommendation: str
    category: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _line(text: str, pattern: str, default: int = 1) -> int:
    match = re.search(pattern, text, re.I | re.M)
    return text.count("\n", 0, match.start()) + 1 if match else default


def _walk(value: Any, seen: set[int] | None = None) -> Iterable[tuple[Any, Any]]:
    if not isinstance(value, (dict, list)):
        return
    seen = set() if seen is None else seen
    if id(value) in seen:
        return
    seen.add(id(value))
    if isinstance(value, dict):
        for key, child in value.items():
            yield key, child
            yield from _walk(child, seen)
    else:
        for child in value:
            yield from _walk(child, seen)


def _add(out, rule, title, severity, message, rel, line, recommendation, category):
    out.append(Finding(rule, title, severity, message, rel, max(1, line), recommendation, category))


def _scan_workflow(path: Path, text: str, out: list[Finding]) -> None:
    rel = path.as_posix()
    try:
        docs = [d for d in yaml.load_all(text, Loader=_GitHubLoader) if d is not None]
    except yaml.YAMLError as exc:
        _add(out, "SID-CI-000", "Workflow YAML could not be parsed", "high",
             f"Workflow YAML is invalid: {str(exc).splitlines()[0]}", rel, _line(text, r"^\s*[^#\s]"),
             "Fix YAML syntax so workflow security checks can run.", "ci")
        return
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        trigger = doc.get("on", {})
        pr_target = trigger == "pull_request_target" or (isinstance(trigger, (list, dict)) and "pull_request_target" in trigger)
        top_permissions = doc.get("permissions")
        jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
        if top_permissions is None:
            for job_name, job in jobs.items():
                if isinstance(job, dict) and job.get("permissions") is None:
                    _add(out, "SID-CI-002", "Job permissions are not explicitly restricted", "medium",
                         f"Job {job_name} has no explicit token permission policy.", rel,
                         _line(text, rf"^\s*{re.escape(str(job_name))}\s*:\s*$"),
                         "Set least-privilege permissions at workflow or job level.", "ci")
        if isinstance(top_permissions, str) and top_permissions.lower() == "write-all":
            _add(out, "SID-CI-003", "Workflow grants write-all token permissions", "high",
                 "The workflow grants write access across all GITHUB_TOKEN scopes.", rel,
                 _line(text, r"^\s*permissions\s*:\s*write-all"),
                 "Replace write-all with the minimum explicit permission set.", "ci")
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            permissions = job.get("permissions")
            if isinstance(permissions, str) and permissions.lower() == "write-all":
                _add(out, "SID-CI-003", "Job grants write-all token permissions", "high",
                     f"Job {job_name} grants write access across all token scopes.", rel,
                     _line(text, rf"^\s*{re.escape(str(job_name))}\s*:\s*$"),
                     "Replace write-all with the minimum explicit permission set.", "ci")
            steps = job.get("steps", [])
            uses_values = [job["uses"]] if isinstance(job.get("uses"), str) else []
            if isinstance(steps, list):
                uses_values.extend(s["uses"] for s in steps if isinstance(s, dict) and isinstance(s.get("uses"), str))
            for uses in uses_values:
                if not uses.startswith(("./", "docker://")):
                    ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
                    if not SHA_PIN.fullmatch(ref):
                        _add(out, "SID-CI-001", "Action or reusable workflow is not SHA-pinned", "high",
                             f"{uses} uses a mutable tag or branch.", rel,
                             _line(text, rf"uses\s*:\s*['\"]?{re.escape(uses)}"),
                             "Pin actions and reusable workflows to a verified full 40-character commit SHA.", "supply-chain")
            for step in steps if isinstance(steps, list) else []:
                if not isinstance(step, dict):
                    continue
                uses, run = step.get("uses", ""), step.get("run")
                if isinstance(uses, str) and "actions/checkout" in uses.lower():
                    config = step.get("with", {})
                    if not isinstance(config, dict) or str(config.get("persist-credentials", "true")).lower() not in {"false", "0", "no"}:
                        _add(out, "SID-CI-004", "Checkout persists its GitHub token", "medium",
                             "Checkout retains its token in local Git configuration.", rel,
                             _line(text, r"persist-credentials\s*:\s*true"),
                             "Set persist-credentials: false unless later Git operations require the token.", "ci")
                if isinstance(run, str) and UNTRUSTED.search(run):
                    _add(out, "SID-CI-006", "Untrusted GitHub context is interpolated into a shell script", "high",
                         "Untrusted event text is expanded directly inside a run script.", rel,
                         _line(text, r"^\s*run\s*:"),
                         "Pass untrusted values through an environment variable and quote them in the script.", "ci")
                if isinstance(run, str) and PIPE_SHELL.search(run):
                    _add(out, "SID-CI-008", "Workflow executes a downloaded script", "high",
                         "A workflow pipes remote content directly into a shell.", rel,
                         _line(text, r"^\s*run\s*:"),
                         "Download, verify integrity, and pin scripts before execution.", "supply-chain")
            if pr_target and isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict) and str(step.get("uses", "")).lower().startswith("actions/checkout"):
                        config = step.get("with", {})
                        if isinstance(config, dict) and "pull_request.head" in str(config.get("ref", "")):
                            _add(out, "SID-CI-005", "Privileged workflow checks out pull-request code", "critical",
                                 "A pull_request_target workflow checks out the untrusted pull-request head.", rel,
                                 _line(text, r"^\s*ref\s*:"),
                                 "Do not execute pull-request code in a privileged pull_request_target context.", "ci")


def _scan_docker(path: Path, text: str, out: list[Finding]) -> None:
    lines, has_user = text.splitlines(), False
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if re.match(r"FROM\s+", line, re.I):
            from_parts = line.split()[1:]
            if from_parts and from_parts[0].startswith("--platform="):
                from_parts = from_parts[1:]
            image = from_parts[0] if from_parts else ""
            if image.lower() != "scratch" and "@sha256:" not in image:
                _add(out, "SID-DKR-001", "Base image is not immutably pinned", "medium",
                     f"Base image {image} has no immutable digest.", path.as_posix(), number,
                     "Pin production images by digest and update them through a controlled process.", "supply-chain")
        if re.match(r"USER\s+", line, re.I):
            has_user = True
            if re.match(r"USER\s+(root|0)\b", line, re.I):
                _add(out, "SID-DKR-002", "Container explicitly runs as root", "high",
                     "The Dockerfile selects root as its runtime user.", path.as_posix(), number,
                     "Create and select a dedicated non-root runtime user.", "container-hardening")
        match = SECRET.search(line)
        if match and match.group(2).lower() not in {"", "changeme", "example", "placeholder"} and not re.fullmatch(r"\$\{?[A-Za-z_]\w*\}?", match.group(2)):
            _add(out, "SID-DKR-005", "Potential secret is hard-coded in Dockerfile", "critical",
                 f"{match.group(1)} appears to have a literal value.", path.as_posix(), number,
                 "Remove credentials from build arguments and image layers; use a secret manager.", "secrets")
        if PIPE_SHELL.search(line):
            _add(out, "SID-DKR-004", "Docker build executes a downloaded script", "high",
                 "A build instruction pipes remote content directly into a shell.", path.as_posix(), number,
                 "Verify and pin remote scripts before execution.", "supply-chain")
    if not has_user:
        _add(out, "SID-DKR-006", "Dockerfile does not declare a runtime user", "medium",
             "No USER instruction was found; the image may run as root.", path.as_posix(), len(lines),
             "Declare and select a dedicated non-root user in the final stage.", "container-hardening")


def _scan_kubernetes(path: Path, text: str, out: list[Finding]) -> None:
    try:
        for doc in yaml.safe_load_all(text):
            if not isinstance(doc, dict) or "apiVersion" not in doc or doc.get("kind") not in {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}:
                continue
            for key, value in _walk(doc):
                key = str(key)
                line = _line(text, rf"^\s*{re.escape(key)}\s*:")
                if key == "privileged" and value is True:
                    rule, title, message, rec = "SID-K8S-001", "Container runs in privileged mode", "Kubernetes sets privileged: true.", "Disable privileged mode unless there is a documented requirement."
                elif key == "allowPrivilegeEscalation" and value is True:
                    rule, title, message, rec = "SID-K8S-002", "Privilege escalation is allowed", "Kubernetes permits container privilege escalation.", "Set allowPrivilegeEscalation: false."
                elif key in {"hostNetwork", "hostPID", "hostIPC"} and value is True:
                    rule, title, message, rec = "SID-K8S-003", "Pod shares a host namespace", f"Kubernetes sets {key}: true.", "Disable host namespace sharing unless operationally essential."
                elif key == "runAsUser" and str(value) == "0":
                    rule, title, message, rec = "SID-K8S-004", "Container runs as UID 0", "The workload configures its runtime user as root.", "Use a non-zero runAsUser and enforce runAsNonRoot."
                elif key == "hostPath":
                    rule, title, message, rec = "SID-K8S-005", "Pod mounts a hostPath volume", "A volume exposes a node filesystem path to the container.", "Prefer managed volumes; restrict unavoidable hostPath mounts."
                elif key == "image" and isinstance(value, str) and "@sha256:" not in value:
                    rule, title, message, rec = "SID-K8S-006", "Container image uses latest tag", f"Image {value} uses a mutable tag.", "Use an explicit version and pin the image digest."
                else:
                    continue
                _add(out, rule, title, "medium" if rule == "SID-K8S-006" else "high",
                     message, path.as_posix(), line, rec, "kubernetes-hardening")
    except yaml.YAMLError:
        return


def _scan_terraform(path: Path, text: str, out: list[Finding]) -> None:
    for block in re.finditer(r"(?ims)^\s*ingress\s*\{(.*?)^\s*\}", text):
        body = block.group(1)
        port = re.search(r"\bfrom_port\s*=\s*(22|3389)\b", body)
        public = re.search(r"(?:0\.0\.0\.0/0|::/0)", body)
        if port and public:
            ssh = port.group(1) == "22"
            _add(out, "SID-TF-001" if ssh else "SID-TF-002",
                 "Security group exposes SSH to the internet" if ssh else "Security group exposes RDP to the internet",
                 "high", f"Terraform opens port {port.group(1)} to a public CIDR.", path.as_posix(),
                 text.count("\n", 0, block.start()) + 1,
                 "Restrict ingress to approved administrative networks.", "infrastructure-as-code")
    for rule, title, pattern, rec in [
        ("SID-TF-003", "S3 bucket ACL is public", r"\bacl\s*=\s*[\"']public-read[\"']",
         "Remove public-read ACLs and enable S3 Block Public Access."),
        ("SID-TF-004", "Database is publicly accessible", r"\bpublicly_accessible\s*=\s*true\b",
         "Keep databases on private network paths."),
    ]:
        match = re.search(pattern, text, re.I)
        if match:
            _add(out, rule, title, "high" if rule.endswith("003") else "medium",
                 "Terraform configuration matches a risky exposure pattern.", path.as_posix(),
                 text.count("\n", 0, match.start()) + 1, rec, "infrastructure-as-code")


def scan_path(root: str | Path) -> list[Finding]:
    """Scan a repository tree and return stable, sorted findings."""
    base = Path(root).expanduser().resolve()
    if not base.exists():
        raise FileNotFoundError(f"Scan path does not exist: {base}")
    if not base.is_dir():
        raise NotADirectoryError(f"Scan path is not a directory: {base}")
    findings: list[Finding] = []
    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not path.is_file() or any(p in SKIP_DIRS for p in path.relative_to(base).parts):
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel, name, suffix = path.relative_to(base), path.name.lower(), path.suffix.lower()
        if len(rel.parts) >= 3 and [p.lower() for p in rel.parts[-3:-1]] == [".github", "workflows"] and suffix in {".yml", ".yaml"}:
            _scan_workflow(rel, text, findings)
        elif name == "dockerfile" or name.startswith("dockerfile."):
            _scan_docker(rel, text, findings)
        elif suffix in {".yml", ".yaml"}:
            _scan_kubernetes(rel, text, findings)
        elif suffix == ".tf":
            _scan_terraform(rel, text, findings)
    unique = {(f.rule_id, f.file, f.line, f.title): f for f in findings}
    return sorted(unique.values(), key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id))
