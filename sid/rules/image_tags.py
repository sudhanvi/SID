"""Core container image tag hygiene checks."""
from __future__ import annotations

from pathlib import Path
import re
import shlex

from .infrastructure import Finding

SKIP_PARTS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    "tests", "test", "fixtures", "examples", "docs", "vendor", "dist", "build",
}


def _image_reference_from_from(line: str) -> str | None:
    try:
        tokens = shlex.split(line, comments=True, posix=True)
    except ValueError:
        tokens = line.split()
    if not tokens or tokens[0].upper() != "FROM":
        return None
    parts = tokens[1:]
    while parts and parts[0].startswith("--"):
        parts.pop(0)
    return parts[0] if parts else None


def _explicit_latest(image: str) -> bool:
    image_ref = image.split("@", 1)[0]
    last_component = image_ref.rsplit("/", 1)[-1]
    if ":" not in last_component:
        return False
    return last_component.rsplit(":", 1)[-1].lower() == "latest" and "@sha256:" not in image


COMPOSE_IMAGE = re.compile(r"^\s*image\s*:\s*[\'\"]?(?P<image>[^\s\'\"#]+)")


def _is_compose_file(name: str) -> bool:
    return name in {"compose.yml", "compose.yaml"} or (
        name.startswith("docker-compose") and name.endswith((".yml", ".yaml"))
    )


def _image_reference(name: str, line: str) -> str | None:
    if name == "dockerfile" or name.startswith("dockerfile."):
        return _image_reference_from_from(line.strip())
    if _is_compose_file(name):
        match = COMPOSE_IMAGE.match(line)
        return match.group("image") if match else None
    return None


def scan_latest_tags(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file():
            continue
        if any(part.lower() in SKIP_PARTS for part in relative.parts):
            continue
        name = path.name.lower()
        if not (name == "dockerfile" or name.startswith("dockerfile.") or _is_compose_file(name)):
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for number, line in enumerate(lines, 1):
            image = _image_reference(name, line)
            if not image or image.lower() == "scratch" or not _explicit_latest(image):
                continue
            findings.append(Finding(
                "SID-CORE-001",
                "Container image explicitly uses the latest tag",
                "medium",
                f"Image {image} uses the mutable latest tag.",
                relative.as_posix(),
                number,
                "Replace :latest with a reviewed version tag and pin the approved image by digest.",
                "supply-chain",
            ))
    return findings
