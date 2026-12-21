"""Rule-pack registry for SID's deterministic scanner."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable

from .infrastructure import Finding, SEVERITY_ORDER, scan_infrastructure
from .secret_hygiene import scan_secret_hygiene
from .env_contracts import scan_env_contracts
from .image_tags import scan_latest_tags

RuleFunction = Callable[[Path], list[Finding]]


class RuleRegistry:
    """Rule packs are independently selectable and new packs can be registered."""

    def __init__(self) -> None:
        self._packs: dict[str, list[RuleFunction]] = {}

    def register(self, pack_name: str, *rules: RuleFunction) -> None:
        key = pack_name.strip().lower()
        if not key or not rules:
            raise ValueError("A rule pack needs a name and at least one rule function.")
        self._packs.setdefault(key, []).extend(rules)

    @property
    def pack_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._packs))

    def scan(self, root: str | Path, enabled_packs: Iterable[str] | None = None) -> list[Finding]:
        base = Path(root).expanduser().resolve()
        if not base.exists():
            raise FileNotFoundError(f"Scan path does not exist: {base}")
        if not base.is_dir():
            raise NotADirectoryError(f"Scan path is not a directory: {base}")

        selected = list(enabled_packs) if enabled_packs is not None else ["core"]
        unknown = sorted(set(selected) - set(self._packs))
        if unknown:
            raise ValueError(f"Unknown SID rule pack(s): {', '.join(unknown)}")

        findings: list[Finding] = []
        for pack_name in selected:
            for rule in self._packs[pack_name]:
                findings.extend(rule(base))

        unique = {(item.rule_id, item.file, item.line, item.title): item for item in findings}
        return sorted(
            unique.values(),
            key=lambda item: (-SEVERITY_ORDER[item.severity], item.file, item.line, item.rule_id),
        )


REGISTRY = RuleRegistry()
REGISTRY.register("core", scan_secret_hygiene, scan_env_contracts, scan_latest_tags)
REGISTRY.register("infrastructure", scan_infrastructure)


def scan_repository(root: str | Path, enabled_packs: Iterable[str] | None = None) -> list[Finding]:
    return REGISTRY.scan(root, enabled_packs=enabled_packs)
