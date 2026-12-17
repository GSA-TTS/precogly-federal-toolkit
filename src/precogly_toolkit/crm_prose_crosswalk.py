"""Emit a per-control side-by-side of full CRM prose crosswalked to NIST SP 800-53 Rev 5.

Engine only: consumers supply tier paths, metadata, scope notes, and NIST prose
callbacks through a required :class:`CrmProseCrosswalkContract`.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "CrmProseCrosswalkContract",
    "_base_ctrl",
    "_cell",
    "_sort_key",
    "base_ctrl",
    "cell",
    "emit_markdown",
    "load_baseline",
    "load_tier",
    "run_cli",
    "sort_key",
]

_PIPE_RE = re.compile(r"\|")
_NL_RE = re.compile(r"\r?\n")


@dataclass(frozen=True)
class CrmProseCrosswalkContract:
    """Consumer contract for CRM prose side-by-side crosswalk generation."""

    baseline_path: Path
    baseline_label: str
    tiers_dir: Path
    tier_meta: Mapping[str, Mapping[str, str]]
    shared_component_note: str
    load_prose: Callable[[], Mapping[str, Any]]
    normalise_id: Callable[[str], str]
    workload_label: str = "website hosting"
    baseline_display_path: str = "data/tiers/gsa-pages.yaml"
    tier_display_path_template: str = "data/tiers/{tier}.yaml"
    baseline_column_label: str = "GSA Pages tenant (cloud.gov Pages)"
    empty_cell_placeholder: str = "*(no tenant obligation defined in this CRM)*"
    default_out_dir: Path | None = None
    repo_root: Path | None = None
    default_tier: str = ""


def _base_ctrl(cid: str) -> str:
    """Normalise 'AC-02 (a)' → 'AC-2', 'AC-2(1)' → 'AC-2(1)'."""
    if not cid:
        return ""
    s = cid.strip()
    m = re.match(r"([A-Z]+)-?0*([0-9]+)(?:\s*\(\s*([0-9A-Za-z]+)\s*\))?", s)
    if not m:
        return s.replace(" ", "")
    fam, num, enh = m.group(1), int(m.group(2)), m.group(3)
    base = f"{fam}-{num}"
    if enh and enh.isdigit():
        return f"{base}({int(enh)})"
    if enh:
        return base
    return base


base_ctrl = _base_ctrl


def load_baseline(contract: CrmProseCrosswalkContract) -> dict[str, dict[str, Any]]:
    data = yaml.safe_load(contract.baseline_path.read_text()) or {}
    out: dict[str, dict[str, Any]] = {}
    for row in data.get("controls", []):
        key = _base_ctrl(row.get("control_id", ""))
        if not key:
            continue
        prose = (row.get("customer_responsibility") or "").strip()
        existing = out.get(key)
        if existing is None or len(prose) > len(existing.get("prose", "")):
            out[key] = {
                "name": row.get("name", ""),
                "prose": prose,
                "origination": ", ".join(row.get("control_origination") or []),
                "status": row.get("implementation_status") or "",
            }
    return out


def load_tier(
    contract: CrmProseCrosswalkContract,
    tier: str,
) -> dict[str, dict[str, Any]]:
    meta = contract.tier_meta[tier]
    path = contract.tiers_dir / f"{tier}.yaml"
    data = yaml.safe_load(path.read_text()) or {}
    resp_key = meta["responsibility_key"]
    match_key = meta["match_key"]
    out: dict[str, dict[str, Any]] = {}
    for row in data.get("controls", []):
        prose = (row.get(resp_key) or "").strip()
        if not prose:
            continue
        cid_source = row.get(match_key) or row.get("control_id") or ""
        cid = _base_ctrl(cid_source)
        if not cid:
            continue
        existing = out.get(cid)
        if existing is None or len(prose) > len(existing.get("prose", "")):
            out[cid] = {
                "name": row.get("name", ""),
                "prose": prose,
                "low": "X" if str(row.get("gsa_low_baseline", "")).upper() == "X" else "",
                "mod": "X" if str(row.get("gsa_moderate_baseline", "")).upper() == "X" else "",
                "privacy": (row.get("privacy_related") or "").strip(),
            }
    return out


def _cell(
    text: str,
    empty_placeholder: str = "*(no tenant obligation defined in this CRM)*",
) -> str:
    if not text:
        return empty_placeholder
    esc = _PIPE_RE.sub(r"\\|", text)
    esc = _NL_RE.sub("<br>", esc)
    return esc


cell = _cell


def _sort_key(cid: str) -> tuple[str, int, int]:
    m = re.match(r"([A-Z]+)-([0-9]+)(?:\(([0-9]+)\))?", cid)
    if not m:
        return (cid, 0, 0)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0))


sort_key = _sort_key


def emit_markdown(
    gp: Mapping[str, Mapping[str, Any]],
    mc: Mapping[str, Mapping[str, Any]],
    tier: str,
    contract: CrmProseCrosswalkContract,
) -> str:
    tier_label = contract.tier_meta[tier]["label"]
    resp_key = contract.tier_meta[tier]["responsibility_key"]
    base_label = contract.baseline_label
    base_disp = contract.baseline_display_path
    tier_disp = contract.tier_display_path_template.format(tier=tier)
    nist = contract.load_prose()
    normalise_id = contract.normalise_id
    all_keys = sorted(set(gp) | set(mc), key=_sort_key)
    only_gp = sorted(set(gp) - set(mc), key=_sort_key)
    only_mc = sorted(set(mc) - set(gp), key=_sort_key)
    both = sorted(set(gp) & set(mc), key=_sort_key)

    out: list[str] = []
    out.append(
        f"# CRM prose side-by-side - {contract.workload_label}: {base_label} vs. {tier_label}"
    )
    out.append("")
    out.append(
        "One section per control. Each section starts with the **NIST SP 800-53 "
        "Rev 5** control title and statement (from the pinned "
        "`oscal-vault-core` NIST data), then compares the "
        f"**{base_label} tenant** obligation as authored in "
        f"[`{base_disp}`](../../{base_disp}) "
        "(`customer_responsibility`) with the "
        f"**{tier_label}** obligation from "
        f"[`{tier_disp}`](../../{tier_disp}) "
        f"(`{resp_key}`). Both YAMLs are the canonical source; the raw CSV "
        "under `data/raw/` is provenance only."
    )
    out.append("")
    out.append(contract.shared_component_note)
    out.append("")
    out.append("## Counts")
    out.append("")
    out.append(f"- In both CRMs: **{len(both)}**")
    out.append(f"- Only in {base_label} CRM: **{len(only_gp)}**")
    out.append(f"- Only in {tier_label} CRM (net-new tenant obligations): **{len(only_mc)}**")
    out.append("")
    out.append(
        "> Note: the tier YAML only carries prose for controls that require "
        f"**tenant action** (~60 rows out of 341 total in the {tier_label} "
        "inheritance model). Controls with no prose are either fully-inherited "
        "or handled entirely at the platform level."
    )
    out.append("")
    out.append("## Table of contents")
    out.append("")
    for k in all_keys:
        anchor = k.lower().replace("(", "").replace(")", "")
        nist_title = nist.get(normalise_id(k), {}).get("title", "")
        title_suffix = f" — {nist_title}" if nist_title else ""
        out.append(f"- [{k}{title_suffix}](#{anchor})")
    out.append("")

    out.append("## Per-control side-by-side")
    out.append("")
    for k in all_keys:
        gp_row = gp.get(k)
        mc_row = mc.get(k)
        nist_entry = nist.get(normalise_id(k), {})
        nist_title = nist_entry.get("title", "")
        nist_statement = nist_entry.get("statement", "")
        name = nist_title or (mc_row or gp_row or {}).get("name") or ""
        out.append(f"### {k}")
        out.append("")
        if name:
            out.append(f"**{name}**")
            out.append("")
        if nist_statement:
            out.append("> **NIST SP 800-53 Rev 5 control statement**")
            for line in nist_statement.splitlines():
                out.append(f"> {line}" if line.strip() else ">")
            out.append("")
        meta_left = []
        if gp_row:
            if gp_row.get("origination"):
                meta_left.append(f"Origination: {gp_row['origination']}")
            if gp_row.get("status"):
                meta_left.append(f"Status: {gp_row['status']}")
        meta_right = []
        if mc_row:
            baselines = []
            if mc_row.get("low"):
                baselines.append("Low")
            if mc_row.get("mod"):
                baselines.append("Moderate")
            if baselines:
                meta_right.append("Baseline: " + ", ".join(baselines))
            if mc_row.get("privacy") and mc_row["privacy"] not in {"NA", "N/A"}:
                meta_right.append(f"Privacy: {mc_row['privacy']}")
        if meta_left or meta_right:
            out.append(f"_{base_label}: {'; '.join(meta_left) or '—'}_ • ")
            out.append(f"_{tier_label}: {'; '.join(meta_right) or '—'}_")
            out.append("")
        out.append(f"| {contract.baseline_column_label} | {tier_label} |")
        out.append("|---|---|")
        left = _cell((gp_row or {}).get("prose", ""), contract.empty_cell_placeholder)
        right = _cell((mc_row or {}).get("prose", ""), contract.empty_cell_placeholder)
        out.append(f"| {left} | {right} |")
        out.append("")
    return "\n".join(out) + "\n"


def run_cli(
    contract: CrmProseCrosswalkContract,
    argv: Sequence[str] | None = None,
    *,
    description: str | None = None,
) -> int:
    choices = list(contract.tier_meta)
    default_tier = contract.default_tier or (choices[0] if choices else "")
    ap = argparse.ArgumentParser(description=description or __doc__)
    ap.add_argument(
        "--tier",
        choices=choices,
        default=default_tier,
        help=f"Which tier YAML to compare against (default: {default_tier})",
    )
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    tier_yaml = contract.tiers_dir / f"{args.tier}.yaml"
    if not tier_yaml.exists():
        print(f"tier YAML not found: {tier_yaml}", file=sys.stderr)
        return 1

    gp = load_baseline(contract)
    mc = load_tier(contract, args.tier)
    md = emit_markdown(gp, mc, args.tier, contract)

    out_dir = contract.default_out_dir or (contract.tiers_dir.parent.parent / "docs" / "analyses")
    out_path = (
        Path(args.out) if args.out else out_dir / contract.tier_meta[args.tier]["default_out"]
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md)
    repo_root = contract.repo_root or contract.tiers_dir.parent.parent
    try:
        display: Path | str = out_path.resolve().relative_to(repo_root)
    except ValueError:
        display = out_path
    print(
        f"wrote {display}  ({len(gp)} {contract.baseline_label}, {len(mc)} {args.tier}, "
        f"{len(set(gp) & set(mc))} shared)"
    )
    return 0
