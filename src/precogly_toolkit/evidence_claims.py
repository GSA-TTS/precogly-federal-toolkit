"""Reject control-response and narrative wording that conflates declarations with runtime evidence.

Engine only: no repository paths. The repository root, and therefore the files scanned by default,
is supplied by the caller.

Controlled evidence-tier vocabulary:
- ``declared``: configuration, IaC, or schema definitions committed in source control.
- ``CI-validated``: static/unit/contract tests executed in CI against source declarations.
- ``runtime-verified``: live control-plane, audit-log, or deployed-environment evidence.
"""

from __future__ import annotations

import re
from pathlib import Path

CONTROLLED_EVIDENCE_TIERS = ("declared", "CI-validated", "runtime-verified")

PROHIBITED = (
    re.compile(r"declared model is verifiably the deployed model", re.IGNORECASE),
    re.compile(r"source(?:-level)? tests? (?:prove|verify) (?:the )?deployed", re.IGNORECASE),
    re.compile(r"CI (?:proves|verifies) (?:the )?(?:live|runtime|deployed)", re.IGNORECASE),
    re.compile(
        r"(?:unit|static|regression) tests? (?:prove|verify|confirm) (?:the )?(?:live|runtime|deployed)",
        re.IGNORECASE,
    ),
    re.compile(
        r"verifiably deployed (?:by|via|through) (?:unit|static|source|CI) tests?",
        re.IGNORECASE,
    ),
)


def display_path(path: Path, root: Path | None = None) -> str:
    if root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def _normalized_content(content: str) -> tuple[str, list[int]]:
    """Collapse whitespace and retain each normalized character's source offset."""
    characters: list[str] = []
    source_offsets: list[int] = []
    for word in re.finditer(r"\S+", content):
        if characters:
            characters.append(" ")
            source_offsets.append(word.start())
        characters.extend(word.group())
        source_offsets.extend(range(word.start(), word.end()))
    return "".join(characters), source_offsets


def find_claims(path: Path, root: Path | None = None) -> list[str]:
    content = path.read_text(encoding="utf-8")
    normalized, source_offsets = _normalized_content(content)
    lines = content.splitlines()
    findings: list[str] = []
    for pattern in PROHIBITED:
        for match in pattern.finditer(normalized):
            offset = source_offsets[match.start()]
            number = content.count("\n", 0, offset) + 1
            findings.append(f"{display_path(path, root)}:{number}: {lines[number - 1].strip()}")
    return findings


def default_paths(root: Path) -> list[Path]:
    systems_dir = root / "data" / "systems"
    analyses_dir = root / "docs" / "analyses"
    paths = sorted(systems_dir.glob("*/responses.yaml"))
    paths.extend(sorted(systems_dir.glob("*/countermeasures.yaml")))
    if analyses_dir.is_dir():
        paths.extend(sorted(analyses_dir.glob("*.md")))
    return paths
