"""Deterministic security checks for CI/CD and infrastructure configuration."""
from __future__ import annotations
from dataclasses import asdict, dataclass
from pathlib import Path
import json
import re
import shlex
from typing import Any, Iterable
import yaml

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", "tests", "test", "fixtures", "examples", "docs"}
SHA_PIN = re.compile(r"^[0-9a-fA-F]{40}$")
UNTRUSTED = re.compile(
    r"\$\{\{\s*(?:github\.(?:head_ref|ref_name)|github\.event\."
    r"(?:pull_request\.(?:title|body|head\.(?:ref|label))|issue\.(?:title|body)|"
    r"comment\.body|review\.body|head_commit\.message|discussion\.(?:title|body)))\s*\}\}",
    re.I,
)
PIPE_SHELL = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh)\b", re.I)
SECRET_NAME = re.compile(r"(?:TOKEN|PASSWORD|PASSWD|SECRET|API_KEY|PRIVATE_KEY|ACCESS_KEY)", re.I)
PLACEHOLDERS = {"", "changeme", "example", "placeholder", "none", "null", "your_value", "your-secret"}


class _GitHubLoader(yaml.SafeLoader):
    """Safe loader preserving the GitHub workflow event key."""


_GitHubLoader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in values if tag != "tag:yaml.org,2002:bool"]
    for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_GitHubLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.I), list("tTfF")
)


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
        docs = [doc for doc in yaml.load_all(text, Loader=_GitHubLoader) if doc is not None]
    except yaml.YAMLError as exc:
        _add(out, "SID-CI-000", "Workflow YAML could not be parsed", "high",
             f"Workflow YAML is invalid: {str(exc).splitlines()[0]}", rel,
             _line(text, r"^\s*[^#\s]"), "Fix YAML syntax so workflow security checks can run.", "ci")
        return

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        trigger = doc.get("on", {})
        pr_target = trigger == "pull_request_target" or (
            isinstance(trigger, (list, dict)) and "pull_request_target" in trigger
        )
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

            job_uses = job.get("uses")
            secrets = job.get("secrets")
            if isinstance(job_uses, str) and isinstance(secrets, str) and secrets.lower() == "inherit":
                _add(out, "SID-CI-007", "Reusable workflow inherits all caller secrets", "medium",
                     f"Job {job_name} passes every available caller secret to a reusable workflow.",
                     rel, _line(text, r"^\s*secrets\s*:\s*inherit"),
                     "Pass only the named secrets the reusable workflow requires.", "secrets")

            steps = job.get("steps", [])
            uses_values = [job_uses] if isinstance(job_uses, str) else []
            if isinstance(steps, list):
                uses_values.extend(
                    step["uses"] for step in steps
                    if isinstance(step, dict) and isinstance(step.get("uses"), str)
                )

            for uses in uses_values:
                if uses.startswith("./"):
                    continue
                if uses.startswith("docker://"):
                    image = uses[len("docker://"):].split("@", 1)[0]
                    last = image.rsplit("/", 1)[-1]
                    has_tag = ":" in last
                    has_digest = "@sha256:" in uses
                    if not has_digest:
                        _add(out, "SID-CI-009", "Docker action image is not pinned by digest", "medium",
                             f"Docker action {uses} references a mutable image tag.",
                             rel, _line(text, rf"uses\s*:\s*['\"]?{re.escape(uses)}"),
                             "Pin Docker action images using a verified immutable sha256 digest.", "supply-chain")
                    continue
                ref = uses.rsplit("@", 1)[-1] if "@" in uses else ""
                if not SHA_PIN.fullmatch(ref):
                    _add(out, "SID-CI-001", "Action or reusable workflow is not SHA-pinned", "high",
                         f"{uses} uses a mutable tag or branch.", rel,
                         _line(text, rf"uses\s*:\s*['\"]?{re.escape(uses)}"),
                         "Pin actions and reusable workflows to a verified full 40-character commit SHA.",
                         "supply-chain")

            for step in steps if isinstance(steps, list) else []:
                if not isinstance(step, dict):
                    continue
                uses, run = step.get("uses", ""), step.get("run")
                if isinstance(uses, str) and "actions/checkout" in uses.lower():
                    config = step.get("with", {})
                    if not isinstance(config, dict) or str(
                        config.get("persist-credentials", "true")
                    ).lower() not in {"false", "0", "no"}:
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
                    if not isinstance(step, dict) or not str(step.get("uses", "")).lower().startswith("actions/checkout"):
                        continue
                    config = step.get("with", {})
                    if isinstance(config, dict) and re.search(
                        r"github\.event\.pull_request\.head\.(?:sha|ref)", str(config.get("ref", "")), re.I
                    ):
                        _add(out, "SID-CI-005", "Privileged workflow checks out pull-request code", "critical",
                             "A pull_request_target workflow checks out the untrusted pull-request head.",
                             rel, _line(text, r"^\s*ref\s*:"),
                             "Do not execute pull-request code in a privileged pull_request_target context.", "ci")


def _secret_value_is_literal(value: str) -> bool:
    value = value.strip().strip("\"'").rstrip(",")
    if value.lower() in PLACEHOLDERS:
        return False
    if value.startswith("$") or value.startswith("$" + "{"):
        return False
    return bool(value)


def _docker_env_assignments(line: str) -> list[tuple[str, str]]:
    """Read ENV/ARG assignments in both Dockerfile syntaxes."""
    instruction = re.match(r"^(ENV|ARG)\s+(.*)$", line.strip(), re.I)
    if not instruction:
        return []
    rest = instruction.group(2).strip()
    if rest.startswith("["):
        try:
            values = json.loads(rest)
            return [(str(values[i]), str(values[i + 1])) for i in range(0, len(values) - 1, 2)]
        except (ValueError, TypeError, IndexError):
            return []
    try:
        tokens = shlex.split(rest, posix=True)
    except ValueError:
        tokens = rest.split()
    assignments = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if "=" in token:
            key, value = token.split("=", 1)
            assignments.append((key, value))
            index += 1
        elif index + 1 < len(tokens):
            assignments.append((token, " ".join(tokens[index + 1:])))
            break
        else:
            index += 1
    return assignments


def _scan_docker(path: Path, text: str, out: list[Finding]) -> None:
    lines = text.splitlines()
    final_stage_has_user = False
    final_stage_root_line: int | None = None
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"FROM\s+", line, re.I):
            final_stage_has_user = False
            final_stage_root_line = None
            from_parts = line.split()[1:]
            if from_parts and from_parts[0].startswith("--platform="):
                from_parts = from_parts[1:]
            image = from_parts[0] if from_parts else ""
            image_ref = image.split("@", 1)[0]
            image_tag = image_ref.rsplit(":", 1)[-1] if ":" in image_ref.rsplit("/", 1)[-1] else ""
            if image_tag.lower() == "latest":
                _add(out, "SID-DKR-007", "Docker base image explicitly uses the latest tag", "medium",
                     f"Base image {image} uses the mutable latest tag.",
                     path.as_posix(), number,
                     "Use an explicit version and pin the approved image by digest.", "supply-chain")
            if image.lower() != "scratch" and "@sha256:" not in image:
                _add(out, "SID-DKR-001", "Base image is not immutably pinned", "medium",
                     f"Base image {image} has no immutable digest.", path.as_posix(), number,
                     "Pin production images by digest and update them through a controlled process.", "supply-chain")
        if re.match(r"ADD\s+", line, re.I) and re.search(r"\bhttps?://", line, re.I):
            _add(out, "SID-DKR-003", "Docker ADD downloads remote content", "medium",
                 "ADD retrieves a remote URL during the image build.", path.as_posix(), number,
                 "Use a verified download step with an integrity check, then COPY the validated artifact.", "supply-chain")
        user_match = re.match(r"USER\s+(.+)", line, re.I)
        if user_match:
            final_stage_has_user = True
            final_stage_root_line = number if re.match(r"(?:root(?::root)?|0(?::0)?)(?:\s|$)", user_match.group(1).strip(), re.I) else None
        for key, value in _docker_env_assignments(line):
            if SECRET_NAME.search(key) and _secret_value_is_literal(value):
                _add(out, "SID-DKR-005", "Potential secret is hard-coded in Dockerfile", "critical",
                     f"{key} appears to have a literal value.", path.as_posix(), number,
                     "Remove credentials from build arguments and image layers; use a secret manager.", "secrets")
        if PIPE_SHELL.search(line):
            _add(out, "SID-DKR-004", "Docker build executes a downloaded script", "high",
                 "A build instruction pipes remote content directly into a shell.", path.as_posix(), number,
                 "Verify and pin remote scripts before execution.", "supply-chain")
    if final_stage_root_line is not None:
        _add(out, "SID-DKR-002", "Final container stage explicitly runs as root", "high",
             "The final Docker image selects root as its runtime user.", path.as_posix(), final_stage_root_line,
             "Create and select a dedicated non-root runtime user in the final stage.", "container-hardening")
    if not final_stage_has_user:
        _add(out, "SID-DKR-006", "Final Docker stage does not declare a runtime user", "medium",
             "The final image stage has no USER instruction and may run as root.", path.as_posix(), len(lines),
             "Declare and select a dedicated non-root user in the final stage.", "container-hardening")


def _scan_kubernetes(path: Path, text: str, out: list[Finding]) -> None:
    workload_kinds = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
    try:
        for doc in yaml.safe_load_all(text):
            if not isinstance(doc, dict) or "apiVersion" not in doc or doc.get("kind") not in workload_kinds:
                continue
            for key, value in _walk(doc):
                key = str(key)
                line = _line(text, rf"^\s*{re.escape(key)}\s*:")
                finding = None
                if key == "privileged" and value is True:
                    finding = ("SID-K8S-001", "Container runs in privileged mode", "high", "Kubernetes sets privileged: true.", "Disable privileged mode unless there is a documented requirement.", "kubernetes-hardening")
                elif key == "allowPrivilegeEscalation" and value is True:
                    finding = ("SID-K8S-002", "Privilege escalation is allowed", "high", "Kubernetes permits container privilege escalation.", "Set allowPrivilegeEscalation: false.", "kubernetes-hardening")
                elif key in {"hostNetwork", "hostPID", "hostIPC"} and value is True:
                    finding = ("SID-K8S-003", "Pod shares a host namespace", "high", f"Kubernetes sets {key}: true.", "Disable host namespace sharing unless operationally essential.", "kubernetes-hardening")
                elif key == "runAsUser" and value == 0:
                    finding = ("SID-K8S-004", "Container runs as UID 0", "high", "The workload configures its runtime user as root.", "Use a non-zero runAsUser and enforce runAsNonRoot.", "kubernetes-hardening")
                elif key == "hostPath":
                    finding = ("SID-K8S-005", "Pod mounts a hostPath volume", "high", "A volume exposes a node filesystem path to the container.", "Prefer managed volumes; restrict unavoidable hostPath mounts.", "kubernetes-hardening")
                elif key == "image" and isinstance(value, str) and "@sha256:" not in value:
                    finding = ("SID-K8S-006", "Container image tag is mutable or missing", "medium", f"Image {value} is not pinned to an explicit immutable digest.", "Use an explicit version and pin the image digest.", "supply-chain")
                elif key == "readOnlyRootFilesystem" and value is False:
                    finding = ("SID-K8S-007", "Container root filesystem is writable", "medium", "The container explicitly allows writes to its root filesystem.", "Set readOnlyRootFilesystem: true and mount writable paths explicitly.", "kubernetes-hardening")
                elif key == "automountServiceAccountToken" and value is True:
                    finding = ("SID-K8S-008", "Pod automatically mounts a service account token", "medium", "The Pod explicitly enables automatic service account token mounting.", "Disable token automounting unless the workload needs Kubernetes API access.", "identity")
                elif key == "add" and isinstance(value, list) and any(str(cap).upper() == "ALL" for cap in value):
                    finding = ("SID-K8S-009", "Container adds all Linux capabilities", "high", "The container security context adds the ALL capability set.", "Drop all capabilities by default and add back only narrowly required capabilities.", "kubernetes-hardening")
                elif key == "type" and isinstance(value, str) and value.lower() == "unconfined":
                    finding = ("SID-K8S-010", "Seccomp profile is unconfined", "high", "The workload disables seccomp syscall filtering for a container or Pod.", "Use RuntimeDefault or a reviewed custom seccomp profile.", "kubernetes-hardening")
                elif key == "hostPort" and isinstance(value, int) and value > 0:
                    finding = ("SID-K8S-011", "Container binds a host port", "medium", f"The workload requests hostPort {value}, exposing a port on the node network.", "Prefer a Service or ingress controller unless a host port is required.", "network")
                if finding:
                    _add(out, finding[0], finding[1], finding[2], finding[3], path.as_posix(), line, finding[4], finding[5])
    except yaml.YAMLError:
        return


def _scan_terraform(path: Path, text: str, out: list[Finding]) -> None:
    for block in re.finditer(r"(?ims)^\s*ingress\s*\{(.*?)^\s*\}", text):
        body = block.group(1)
        from_match = re.search(r"\bfrom_port\s*=\s*(-?\d+)", body)
        to_match = re.search(r"\bto_port\s*=\s*(-?\d+)", body)
        protocol = re.search(r"\bprotocol\s*=\s*[\"']([^\"']+)[\"']", body, re.I)
        public = re.search(r"(?:0\.0\.0\.0/0|::/0)", body)
        if not (from_match and to_match and public):
            continue
        start, end = sorted((int(from_match.group(1)), int(to_match.group(1))))
        proto = protocol.group(1).lower() if protocol else "tcp"
        all_ports = proto in {"-1", "all"}
        for port, rule, title in (
            (22, "SID-TF-001", "Security group exposes SSH to the internet"),
            (3389, "SID-TF-002", "Security group exposes RDP to the internet"),
        ):
            if all_ports or (proto in {"tcp", "6"} and start <= port <= end):
                _add(out, rule, title, "high", f"Terraform exposes port {port} to a public CIDR.",
                     path.as_posix(), text.count("\n", 0, block.start()) + 1,
                     "Restrict ingress to approved administrative networks.", "infrastructure-as-code")

    acl = re.search(r"\bacl\s*=\s*[\"'](public-read|public-read-write|authenticated-read)[\"']", text, re.I)
    if acl:
        _add(out, "SID-TF-003", "S3 bucket ACL is public or broadly accessible", "high",
             f"S3 ACL is set to {acl.group(1)}.", path.as_posix(), text.count("\n", 0, acl.start()) + 1,
             "Remove public or authenticated-user ACLs and enable S3 Block Public Access.", "storage")
    database = re.search(r"\bpublicly_accessible\s*=\s*true\b", text, re.I)
    if database:
        _add(out, "SID-TF-004", "Database is publicly accessible", "medium",
             "Terraform enables public network accessibility for a database resource.", path.as_posix(),
             text.count("\n", 0, database.start()) + 1,
             "Keep databases on private network paths and restrict access with security groups.", "database")


def scan_infrastructure(root: str | Path) -> list[Finding]:
    """Scan a repository tree and return stable, sorted findings."""
    base = Path(root).expanduser().resolve()
    if not base.exists():
        raise FileNotFoundError(f"Scan path does not exist: {base}")
    if not base.is_dir():
        raise NotADirectoryError(f"Scan path is not a directory: {base}")
    findings: list[Finding] = []
    for path in sorted(base.rglob("*")):
        relative = path.relative_to(base)
        if path.is_symlink() or not path.is_file() or any(part in SKIP_DIRS for part in relative.parts):
            continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        name, suffix = path.name.lower(), path.suffix.lower()
        rel = Path(relative.as_posix())
        if len(rel.parts) >= 3 and [part.lower() for part in rel.parts[-3:-1]] == [".github", "workflows"] and suffix in {".yml", ".yaml"}:
            _scan_workflow(rel, text, findings)
        elif name == "dockerfile" or name.startswith("dockerfile."):
            _scan_docker(rel, text, findings)
        elif suffix in {".yml", ".yaml"}:
            _scan_kubernetes(rel, text, findings)
        elif suffix == ".tf":
            _scan_terraform(rel, text, findings)
    unique = {(item.rule_id, item.file, item.line, item.title): item for item in findings}
    return sorted(unique.values(), key=lambda item: (-SEVERITY_ORDER[item.severity], item.file, item.line, item.rule_id))
