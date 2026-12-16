"""Diff a gap-tracking CRM CycloneDX model against its ideal-state projection.

Engine only: no repository paths and no CLI.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any


def prop(props: list[dict[str, Any]] | None, name: str) -> Any:
    return next((p.get("value") for p in props or [] if p.get("name") == name), None)


def has_evidence(c: dict[str, Any]) -> bool:
    if c.get("externalReferences"):
        return True
    return prop(c.get("properties", []), "evidence:url") is not None


def summary_doc(d: dict[str, Any], path: str = "") -> dict[str, Any]:
    controls = d.get("controls", []) or []
    scenarios = (d.get("threats", {}) or {}).get("scenarios", []) or []
    threats = (d.get("threats", {}) or {}).get("threats", []) or []
    risks_block = d.get("risks", {})
    risks = (
        risks_block.get("risks", [])
        if isinstance(risks_block, dict)
        else (risks_block or [])
    )
    status = Counter(c.get("status") for c in controls)
    with_ctrl_id = sum(1 for c in controls if prop(c.get("properties", []), "ctrl:id"))
    with_evi = sum(1 for c in controls if has_evidence(c))
    scen_scored = sum(
        1 for s in scenarios if s.get("inherentSeverity") and s.get("residualSeverity")
    )
    op_threats = [
        t
        for t in threats
        if (t.get("name") or "").strip().lower() == "object poisoning"
    ]
    op_mit = sum(len(t.get("mitigations", [])) for t in op_threats)
    return {
        "path": str(path),
        "controls_total": len(controls),
        "controls_by_status": dict(status),
        "controls_with_ctrl_id": with_ctrl_id,
        "controls_with_evidence": with_evi,
        "scenarios_total": len(scenarios),
        "scenarios_scored": scen_scored,
        "risks_total": len(risks),
        "object_poisoning_threats": len(op_threats),
        "object_poisoning_mitigations": op_mit,
    }


def summary(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as f:
        d = json.load(f)
    return summary_doc(d, str(path))


def diff_controls_docs(
    a: dict[str, Any], b: dict[str, Any]
) -> list[dict[str, Any]]:
    a_by_ref = {c["bom-ref"]: c for c in a.get("controls", []) or []}
    changes: list[dict[str, Any]] = []
    for c in b.get("controls", []) or []:
        ref = c["bom-ref"]
        prev = a_by_ref.get(ref)
        if prev is None:
            changes.append({"bom_ref": ref, "kind": "added", "name": c.get("name")})
            continue
        row: dict[str, Any] = {"bom_ref": ref, "name": c.get("name")}
        if prev.get("status") != c.get("status"):
            row["status_change"] = f"{prev.get('status')} -> {c.get('status')}"
        if has_evidence(c) and not has_evidence(prev):
            row["gained_evidence"] = True
        if len(row) > 2:
            changes.append(row)
    return changes


def diff_controls(a_path: str | Path, b_path: str | Path) -> list[dict[str, Any]]:
    """Return the list of controls whose status changed or which gained evidence."""
    with Path(a_path).open(encoding="utf-8") as f:
        a = json.load(f)
    with Path(b_path).open(encoding="utf-8") as f:
        b = json.load(f)
    return diff_controls_docs(a, b)


def format_report(
    a: dict[str, Any],
    b: dict[str, Any],
    *,
    a_path: str,
    b_path: str,
    root: str | Path | None = None,
    changes: list[dict[str, Any]] | None = None,
) -> str:
    lines: list[str] = []

    def line(label: str, av: Any, bv: Any) -> None:
        lines.append(f"  {label:40s} {av!s:>12}  ->  {bv!s:<12}")

    rel_a = os.path.relpath(a_path, root) if root else a_path
    rel_b = os.path.relpath(b_path, root) if root else b_path
    lines.append(f"Baseline: {rel_a}")
    lines.append(f"Ideal:    {rel_b}")
    lines.append("")
    line("controls total", a["controls_total"], b["controls_total"])
    line(
        "  implemented",
        a["controls_by_status"].get("implemented", 0),
        b["controls_by_status"].get("implemented", 0),
    )
    line(
        "  recommended (gap)",
        a["controls_by_status"].get("recommended", 0),
        b["controls_by_status"].get("recommended", 0),
    )
    line(
        "  verified",
        a["controls_by_status"].get("verified", 0),
        b["controls_by_status"].get("verified", 0),
    )
    line(
        "controls w/ ctrl:id",
        a["controls_with_ctrl_id"],
        b["controls_with_ctrl_id"],
    )
    line(
        "controls w/ evidence",
        a["controls_with_evidence"],
        b["controls_with_evidence"],
    )
    lines.append("")
    line("scenarios total", a["scenarios_total"], b["scenarios_total"])
    line("scenarios scored (both sev)", a["scenarios_scored"], b["scenarios_scored"])
    lines.append("")
    line("risks total", a["risks_total"], b["risks_total"])
    lines.append("")
    line(
        "Object Poisoning threats",
        a["object_poisoning_threats"],
        b["object_poisoning_threats"],
    )
    line(
        "Object Poisoning mitigations",
        a["object_poisoning_mitigations"],
        b["object_poisoning_mitigations"],
    )

    if changes is not None:
        lines.append(f"\nPer-control changes ({len(changes)}):")
        for ch in changes[:30]:
            lines.append(f"  {ch}")
        if len(changes) > 30:
            lines.append(f"  ... ({len(changes) - 30} more)")
    return "\n".join(lines)


__all__ = [
    "diff_controls",
    "diff_controls_docs",
    "format_report",
    "has_evidence",
    "prop",
    "summary",
    "summary_doc",
]
