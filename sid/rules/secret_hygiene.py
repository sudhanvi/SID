"""Source secret and environment-file hygiene rules."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import tokenize
from io import StringIO

from .infrastructure import Finding

SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".php"}
SKIP_PARTS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    "tests", "test", "fixtures", "examples", "docs", "vendor", "dist", "build",
}
ENV_EXAMPLES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
SECRET_KEY = re.compile(
    r"\b(?P<key>(?:[A-Za-z_][A-Za-z0-9]*[_-])?(?:api[_-]?key|client[_-]?secret|secret(?:[_-]?key)?|token|password|passwd|private[_-]?key|access[_-]?key|auth[_-]?token))\b\s*(?:=|:)\s*"
    r"(?P<quote>['\"])(?P<value>[^'\"\r\n]{8,})(?P=quote)",
    re.IGNORECASE,
)
TOKEN_PATTERNS = (
    re.compile(r"\bsk_live_[A-Za-z0-9]{8,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)
PLACEHOLDER = re.compile(
    r"^(?:example|placeholder|changeme|change_me|replace_me|your[_ -]?.*|dummy|fake|"
    r"not[_ -]?a[_ -]?secret|none|null|xxx+|12345678?)$",
    re.IGNORECASE,
)


def _skip_path(relative: Path) -> bool:
    return any(part.lower() in SKIP_PARTS for part in relative.parts)


def strip_source_comments(text: str, suffix: str) -> str:
    """Remove comments while preserving line numbers and source offsets."""
    suffix = suffix.lower()
    if suffix == ".py":
        chars = list(text)
        lines = text.splitlines(keepends=True)
        offsets = []
        total = 0
        for line in lines:
            offsets.append(total)
            total += len(line)
        try:
            for token in tokenize.generate_tokens(StringIO(text).readline):
                if token.type != tokenize.COMMENT:
                    continue
                (start_line, start_col), (end_line, end_col) = token.start, token.end
                for row in range(start_line - 1, end_line):
                    begin = start_col if row == start_line - 1 else 0
                    finish = end_col if row == end_line - 1 else len(lines[row].rstrip("\r\n"))
                    for col in range(begin, finish):
                        index = offsets[row] + col
                        if index < len(chars) and chars[index] not in "\r\n":
                            chars[index] = " "
            return "".join(chars)
        except (tokenize.TokenError, IndentationError):
            return re.sub(r"(?m)^\s*#.*$", "", text)
    if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        text = re.sub(
            r"/\*.*?\*/",
            lambda match: re.sub(r"[^\r\n]", " ", match.group(0)),
            text,
            flags=re.DOTALL,
        )
        return re.sub(r"(?m)^\s*//.*$", "", text)
    if suffix in {".go", ".php"}:
        text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\r\n]", " ", m.group(0)), text, flags=re.DOTALL)
        return re.sub(r"(?m)^\s*(?://|#).*?$", "", text)
    if suffix == ".rb":
        return re.sub(r"(?m)^\s*#.*$", "", text)
    return text


def _is_example_env(path: Path) -> bool:
    return path.name.lower() in ENV_EXAMPLES


def _is_env_file(path: Path) -> bool:
    name = path.name.lower()
    return (name == ".env" or name.startswith(".env.")) and not _is_example_env(path)


def _is_tracked(root: Path, relative: Path) -> bool:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--error-unmatch", "--", relative.as_posix()],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=5,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _gitignore_protects_env(root: Path) -> bool:
    patterns: list[str] = []
    for ignore_file in root.rglob(".gitignore"):
        relative = ignore_file.relative_to(root)
        if _skip_path(relative):
            continue
        try:
            patterns.extend(ignore_file.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue

    normalized = []
    for raw in patterns:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        line = line.lstrip("/").removeprefix("**/")
        normalized.append(line)

    protects_root_env = any(pattern in {".env", ".env*"} for pattern in normalized)
    protects_variant_env = any(pattern in {".env.*", ".env*"} for pattern in normalized)
    return protects_root_env and protects_variant_env


def scan_secret_hygiene(root: Path) -> list[Finding]:
    findings: list[Finding] = []

    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or _skip_path(relative):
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
        for match in SECRET_KEY.finditer(source):
            value = match.group("value").strip()
            if value.startswith(("$", "%")) or value.startswith("$" + "{") or PLACEHOLDER.fullmatch(value):
                continue
            line = source.count("\n", 0, match.start()) + 1
            findings.append(Finding(
                "SID-SEC-001",
                "Potential hard-coded secret in source code",
                "critical",
                f"A literal value is assigned to secret-like variable '{match.group('key')}'. The value is intentionally omitted.",
                relative.as_posix(),
                line,
                "Move the credential to a secret manager or protected runtime environment variable. Rotate it if it was committed.",
                "secrets",
            ))

        for pattern in TOKEN_PATTERNS:
            for match in pattern.finditer(source):
                line = source.count("\n", 0, match.start()) + 1
                findings.append(Finding(
                    "SID-SEC-001",
                    "Potential hard-coded secret in source code",
                    "critical",
                    "A credential-shaped token or private-key marker appears in application source. The value is intentionally omitted.",
                    relative.as_posix(),
                    line,
                    "Remove the credential from source history, rotate it, and load it from a secret manager.",
                    "secrets",
                ))

    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or _skip_path(relative) or not _is_env_file(path):
            continue
        if _is_tracked(root, relative):
            findings.append(Finding(
                "SID-SEC-002",
                "Environment file is committed to the repository",
                "critical",
                f"{relative.as_posix()} is present in Git's index. Environment files often contain production credentials.",
                relative.as_posix(),
                1,
                "Remove the file from version control, purge exposed credentials from history where needed, rotate them, and keep only a sanitized example file.",
                "secrets",
            ))

    if not _gitignore_protects_env(root):
        findings.append(Finding(
            "SID-SEC-003",
            "Environment files are not protected by .gitignore",
            "medium",
            "The repository ignore rules do not cover both .env and variant environment files such as .env.production.",
            ".gitignore",
            1,
            "Add .env and .env.* to .gitignore. Re-include only sanitized templates such as !.env.example.",
            "secrets",
        ))

    return findings
