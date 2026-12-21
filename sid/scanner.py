"""Stable public scanner API; individual checks live in sid.rules."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .rules.infrastructure import Finding, SEVERITY_ORDER
from .rules.registry import REGISTRY, scan_repository


def scan_path(root: str | Path, enabled_packs: Iterable[str] | None = None) -> list[Finding]:
    """Scan using the selected rule packs.

    Both core hygiene and infrastructure packs are enabled by default.
    Pass enabled_packs=['core'] for the focused core scanner.
    """
    return scan_repository(root, enabled_packs=enabled_packs)


__all__ = ["Finding", "REGISTRY", "SEVERITY_ORDER", "scan_path", "scan_repository"]
