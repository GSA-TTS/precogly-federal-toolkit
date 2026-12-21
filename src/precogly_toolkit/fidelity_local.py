"""Offline per-system fidelity report from local CycloneDX files.

Engine only: no repository paths or system slugs are hardcoded.
Everything a consumer owns (repository root, build/systems directory, minimum
fill-rate thresholds, deterministic date stamp callable, and optional primary
CDX metadata) is supplied through a required :class:`FidelityLocalContract`.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "FidelityLocalContract",
    "_props",
    "analyze",
    "build_report",
    "check_thresholds",
    "main",
    "print_table",
]


@dataclass(frozen=True)
class FidelityLocalContract:
    """Consumer-supplied paths, thresholds, and date stamp for local CDX fidelity reports."""

    repo_root: Path
    systems_dir: Path
    thresholds: Mapping[str, int]
    timestamp: Callable[[], str]
    primary_cdx: Path | None = None
    primary_slug: str = ""
    default_out: Path | None = None
    corpus_baseline_prose_pct: float = 66.9


def _props(control: dict[str, Any]) -> dict[str, str]:
    return {p["name"]: p.get("value", "") for p in (control.get("properties") or [])}


def analyze(cdx_path: Path) -> dict[str, Any]:
    data = json.loads(cdx_path.read_text(encoding="utf-8"))
    controls = data.get("controls", [])

    threats_block = data.get("threats", {})
    if isinstance(threats_block, dict):
        threats = threats_block.get("threats", [])
        scenarios = threats_block.get("scenarios", [])
    else:
        threats = list(threats_block)
        scenarios = []

    n = len(controls)
    nist = prose = evidence_link = 0
    orig_counts: dict[str, int] = {}
    for c in controls:
        p = _props(c)
        if p.get("ctrl:id"):
            nist += 1
        if (c.get("description") or "").strip():
            prose += 1
        if p.get("resp:evidence-link"):
            evidence_link += 1
        tier = p.get("vault:origination", "").lower() or "unset"
        orig_counts[tier] = orig_counts.get(tier, 0) + 1

    inherited = orig_counts.get("inherited", 0)

    def pct(x: int) -> int | None:
        return (100 * x // n) if n else None

    return {
        "system": cdx_path.parent.name,
        "controls": n,
        "nist_pct": pct(nist),
        "prose_pct": pct(prose),
        "evidence_link_pct": pct(evidence_link),
        "inherited_pct": pct(inherited),
        "origination": dict(sorted(orig_counts.items())),
        "threats": len(threats),
        "scenarios": len(scenarios),
        "gaps": {
            "nist_missing": n - nist,
            "prose_missing": n - prose,
            "evidence_link_missing": n - evidence_link,
        },
    }


def print_table(rows: list[dict[str, Any]]) -> None:
    header = (
        f"{'System':<42} {'Ctrl':>5} {'NIST%':>6} {'Prose%':>7} "
        f"{'EvidURL%':>9} {'Inh%':>5} {'Threats':>7} {'Scen':>5}"
    )
    sep = "-" * len(header)
    print(header)
    print(sep)
    for r in rows:

        def fmt(v: Any) -> str:
            return f"{v}%" if v is not None else " n/a"

        print(
            f"{r['system']:<42} {r['controls']:>5} "
            f"{fmt(r['nist_pct']):>6} {fmt(r['prose_pct']):>7} "
            f"{fmt(r['evidence_link_pct']):>9} {fmt(r['inherited_pct']):>5} "
            f"{r['threats']:>7} {r['scenarios']:>5}"
        )

    total_ctrl = sum(r["controls"] for r in rows)
    total_threats = sum(r["threats"] for r in rows)
    total_scen = sum(r["scenarios"] for r in rows)

    def total_pct(field: str) -> str:
        num = sum(r["controls"] * (r[field] or 0) // 100 for r in rows if r["controls"])
        return f"{100 * num // total_ctrl}%" if total_ctrl else "n/a"

    print(sep)
    print(
        f"{'TOTAL':<42} {total_ctrl:>5} "
        f"{total_pct('nist_pct'):>6} {total_pct('prose_pct'):>7} "
        f"{total_pct('evidence_link_pct'):>9} {total_pct('inherited_pct'):>5} "
        f"{total_threats:>7} {total_scen:>5}"
    )


def check_thresholds(
    rows: list[dict[str, Any]],
    thresholds: Mapping[str, int],
) -> list[str]:
    violations: list[str] = []
    for r in rows:
        if r["controls"] == 0:
            continue
        for field, minimum in thresholds.items():
            if minimum == 0:
                continue
            val = r.get(field)
            if val is not None and val < minimum:
                violations.append(f"{r['system']}: {field} {val}% < {minimum}%")
    return violations


def build_report(
    rows: list[dict[str, Any]],
    contract: FidelityLocalContract,
    violations: list[str] | None = None,
    *,
    message: str | None = None,
) -> dict[str, Any]:
    if not rows:
        msg = message or (
            f"No CDX files found under {contract.systems_dir} — run make vault-import-all first."
        )
        return {
            "generated_date": contract.timestamp(),
            "import_coverage": {
                "total_systems": 0,
                "total_controls": 0,
                "ctrl_id_pct": None,
                "evidence_link_pct": None,
                "prose_pct": None,
            },
            "systems": [],
            "thresholds": dict(contract.thresholds),
            "violations": [],
            "status": "no-cdx-files",
            "message": msg,
        }

    checked = violations if violations is not None else check_thresholds(rows, contract.thresholds)
    total_controls = sum(r["controls"] for r in rows)
    prose_pct = (
        100 * sum(r["controls"] * (r["prose_pct"] or 0) // 100 for r in rows) // total_controls
        if any(r["controls"] for r in rows)
        else None
    )
    return {
        "generated_date": contract.timestamp(),
        "import_coverage": {
            "total_systems": len(rows),
            "total_controls": total_controls,
            "ctrl_id_pct": (
                100
                * sum(r["controls"] * (r["nist_pct"] or 0) // 100 for r in rows)
                // total_controls
                if any(r["controls"] for r in rows)
                else None
            ),
            "evidence_link_pct": (
                100
                * sum(r["controls"] * (r["evidence_link_pct"] or 0) // 100 for r in rows)
                // total_controls
                if any(r["controls"] for r in rows)
                else None
            ),
            "prose_pct": prose_pct,
            "corpus_baseline_prose_pct": contract.corpus_baseline_prose_pct,
            "prose_delta_vs_corpus_pct": (
                round(prose_pct - contract.corpus_baseline_prose_pct, 1)
                if prose_pct is not None
                else None
            ),
        },
        "systems": rows,
        "thresholds": dict(contract.thresholds),
        "violations": checked,
    }


def main(
    contract: FidelityLocalContract,
    argv: list[str] | None = None,
) -> None:
    default_out = (
        contract.default_out
        if contract.default_out is not None
        else contract.repo_root / "build" / "fidelity-report.yaml"
    )
    parser = argparse.ArgumentParser(description="Offline fidelity report from local CDX files")
    parser.add_argument(
        "--out",
        default=str(default_out),
        help="Write YAML report to this path",
    )
    parser.add_argument("--ci", action="store_true", help="Exit non-zero on threshold violations")
    parser.add_argument("--no-output-file", action="store_true")
    args = parser.parse_args(argv)

    rows: list[dict[str, Any]] = []
    if contract.systems_dir.exists():
        for d in sorted(contract.systems_dir.iterdir()):
            cdx_path = d / (d.name + ".cdx.json")
            if not cdx_path.exists():
                continue
            rows.append(analyze(cdx_path))

    if not rows:
        message = (
            f"No CDX files found under {contract.systems_dir} — run make vault-import-all first."
        )
        print(message)
        if not args.no_output_file:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                yaml.dump(
                    build_report([], contract, message=message),
                    sort_keys=False,
                    allow_unicode=True,
                ),
                encoding="utf-8",
            )
        return

    print()
    print_table(rows)
    print()

    violations = check_thresholds(rows, contract.thresholds)
    if violations:
        print("Threshold violations:")
        for v in violations:
            print(f"  FAIL: {v}")
        print()

    lowest = sorted(
        (r for r in rows if r["controls"] > 0),
        key=lambda r: r["evidence_link_pct"] or 0,
    )[:5]
    print("Lowest evidence_link fill rates:")
    for r in lowest:
        missing = r["gaps"]["evidence_link_missing"]
        print(
            f"  {r['system']}: {r['evidence_link_pct']}%  "
            f"({missing} controls without evidence link)"
        )
    print()

    zero_threat = [r for r in rows if r["threats"] == 0 and r["controls"] > 5]
    if zero_threat:
        print("Systems with 0 threats (possible stubs):")
        for r in zero_threat:
            print(f"  {r['system']}: {r['controls']} controls, 0 threats")
        print()

    if not args.no_output_file:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        report = build_report(rows, contract, violations)
        out_path.write_text(
            yaml.dump(report, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
        try:
            display = out_path.relative_to(contract.repo_root)
        except ValueError:
            display = out_path
        print(f"Report written to {display}")

    if args.ci and violations:
        sys.exit(1)
