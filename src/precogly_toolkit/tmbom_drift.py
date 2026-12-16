"""Drift detection for version-controlled CRM threat-model CycloneDX artifacts.

Engine only: no repository paths, no subprocesses, and no CLI.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

VOLATILE_TOP = {"serialNumber", "version"}


def load(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def generated_view(doc: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    """Extract only the generator-owned entities, normalized for comparison."""

    def index(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {it["bom-ref"]: it for it in items}

    th = doc.get("threats", {}) or {}
    return {
        "threats": index(th.get("threats", []) or []),
        "scenarios": index(th.get("scenarios", []) or []),
        "controls": index(doc.get("controls", []) or []),
    }


def diff_section(
    name: str,
    current: dict[str, dict[str, Any]],
    fresh: dict[str, dict[str, Any]],
) -> list[str]:
    """Return a list of human-readable drift lines for one entity section."""
    lines: list[str] = []
    cur_keys, fresh_keys = set(current), set(fresh)
    for ref in sorted(fresh_keys - cur_keys):
        lines.append(f"  [{name}] MISSING in artifact (generator adds): {ref}")
    for ref in sorted(cur_keys - fresh_keys):
        lines.append(f"  [{name}] EXTRA in artifact (not produced by generator): {ref}")
    for ref in sorted(cur_keys & fresh_keys):
        if current[ref] != fresh[ref]:
            lines.append(f"  [{name}] MODIFIED vs generator source: {ref}")
    return lines


def compare_documents(
    current_doc: dict[str, Any], fresh_doc: dict[str, Any]
) -> list[str]:
    """Compare two CycloneDX documents across threats, scenarios, and controls."""
    current = generated_view(current_doc)
    fresh = generated_view(fresh_doc)
    drift: list[str] = []
    for section in ("threats", "scenarios", "controls"):
        drift += diff_section(section, current[section], fresh[section])
    return drift


__all__ = [
    "VOLATILE_TOP",
    "compare_documents",
    "diff_section",
    "generated_view",
    "load",
]
