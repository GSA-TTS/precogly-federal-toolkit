"""Control-delta analysis between a baseline hosting tier CRM and candidate tenant tier CRMs.

Engine only: consumers supply tier paths, labels, and scope notes through a
required :class:`ControlDeltaTiersContract`.
"""

from __future__ import annotations

import argparse
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "ControlDeltaTiersContract",
    "baseline_responsibility",
    "build_baseline",
    "build_gp",
    "build_mc",
    "build_tier",
    "family",
    "gp_responsibility",
    "mc_responsibility",
    "norm",
    "render",
    "run_cli",
    "tier_display",
    "tier_responsibility",
]


@dataclass(frozen=True)
class ControlDeltaTiersContract:
    """Consumer contract for baseline-vs-tier CRM control delta analysis."""

    baseline_path: Path
    baseline_label: str
    tier_paths: Mapping[str, Path]
    tier_labels: Mapping[str, str]
    shared_component_note: str
    workload_label: str = "website hosting"
    baseline_slug: str = "gsa-pages"
    baseline_display_path: str = "data/tiers/gsa-pages.yaml"
    tier_display_path_template: str = "data/tiers/{tier}.yaml"
    source_provenance_note: str = "tier CRM"
    candidate_vendor_prefix: str = "FCS "
    candidate_vendor_short: str = "FCS"
    candidate_crm_label: str = "tier CRM"
    cloud_type_field: str = "fcs_cloud_control_type"
    default_tier: str = ""


def tier_display(tier: str, contract: ControlDeltaTiersContract | None = None) -> str:
    if contract is not None and tier in contract.tier_labels:
        return contract.tier_labels[tier]
    return tier.upper()


def norm(cid: str | None) -> str | None:
    if not cid or cid in {"-", "", "NA"}:
        return None
    s = str(cid).strip()
    s = re.sub(r"([A-Z]{2})-0?(\d+)", lambda m: f"{m.group(1)}-{int(m.group(2))}", s)
    s = re.sub(r"\(0?(\d+)\)", lambda m: f"({int(m.group(1))})", s)
    return s


def baseline_responsibility(row: Mapping[str, Any]) -> str:
    orig = " ".join(row.get("control_origination") or []).lower()
    inh = str(row.get("can_be_inherited", "")).strip().lower()
    if inh == "yes":
        return "inherited"
    if "system specific" in orig:
        return "tenant-system-specific"
    return "other"


gp_responsibility = baseline_responsibility


def tier_responsibility(row: Mapping[str, Any], tier: str) -> str:
    prefix = tier
    tenant_inh = str(row.get(f"{prefix}_tenant_inheritance_source", "")).strip()
    if tenant_inh.startswith("Fully Inherited"):
        return "inherited"
    if tenant_inh.startswith("Hybrid"):
        return "hybrid-tenant"
    if "System Specific" in tenant_inh:
        return "tenant-system-specific"
    return "other"


mc_responsibility = tier_responsibility


def build_baseline(contract: ControlDeltaTiersContract) -> dict[str, dict[str, Any]]:
    data = yaml.safe_load(contract.baseline_path.read_text()) or {}
    out: dict[str, dict[str, Any]] = {}
    for c in data.get("controls", []):
        cid = norm(c.get("control_id"))
        if not cid:
            continue
        out[cid] = {
            "name": c.get("name", ""),
            "status": c.get("implementation_status", ""),
            "responsibility": baseline_responsibility(c),
            "origination_raw": " | ".join(c.get("control_origination") or []),
        }
    return out


build_gp = build_baseline


def build_tier(
    contract: ControlDeltaTiersContract,
    tier: str,
) -> dict[str, dict[str, Any]]:
    path = contract.tier_paths[tier]
    data = yaml.safe_load(path.read_text()) or {}
    prefix = tier
    out: dict[str, dict[str, Any]] = {}
    for c in data.get("controls", []):
        cid = norm(c.get(f"{prefix}_tenant") or c.get("control_id"))
        if not cid or cid in out:
            continue
        out[cid] = {
            "name": c.get("name", ""),
            "baseline": c.get("baseline", ""),
            "cloud_type": c.get(contract.cloud_type_field, ""),
            "status": c.get("implementation_status", ""),
            "service_inh": c.get(f"{prefix}_inheritance_source", ""),
            "tenant_inh": c.get(f"{prefix}_tenant_inheritance_source", ""),
            "responsibility": tier_responsibility(c, tier),
        }
    return out


build_mc = build_tier


def family(cid: str) -> str:
    return cid.split("-", 1)[0]


def render(
    gp: Mapping[str, Mapping[str, Any]],
    mc: Mapping[str, Mapping[str, Any]],
    tier: str,
    markdown: bool,
    contract: ControlDeltaTiersContract | None = None,
) -> str:
    tier_name = tier_display(tier, contract)
    base_label = contract.baseline_label if contract is not None else "GSA Pages"
    base_slug = contract.baseline_slug if contract is not None else "gsa-pages"
    workload = contract.workload_label if contract is not None else "website hosting"
    vendor_prefix = contract.candidate_vendor_prefix if contract is not None else "FCS "
    vendor_short = contract.candidate_vendor_short if contract is not None else "FCS"
    cand_crm_label = contract.candidate_crm_label if contract is not None else "tier CRM"
    base_disp_path = (
        contract.baseline_display_path if contract is not None else "data/tiers/gsa-pages.yaml"
    )
    tier_disp_path = (
        contract.tier_display_path_template.format(tier=tier)
        if contract is not None
        else f"data/tiers/{tier}.yaml"
    )
    prov_note = contract.source_provenance_note if contract is not None else "tier CRM"
    shared_note = contract.shared_component_note if contract is not None else ""

    only_gp = sorted(set(gp) - set(mc))
    only_mc = sorted(set(mc) - set(gp))
    both = sorted(set(gp) & set(mc))

    flips = []
    kept = []
    for cid in both:
        g_resp = gp[cid]["responsibility"]
        m_resp = mc[cid]["responsibility"]
        if g_resp != m_resp:
            flips.append((cid, g_resp, m_resp, gp[cid]["name"]))
        else:
            kept.append((cid, g_resp, gp[cid]["name"]))

    fam_new = Counter(family(c) for c in only_mc)
    fam_flip = Counter(family(c) for c, *_ in flips)

    lines: list[str] = []
    add = lines.append

    if markdown:
        add(f"# Control delta - {workload}: {base_label} vs. {vendor_prefix}{tier_name} tenant")
        add("")
        add(f"Source data: `{base_disp_path}`, `{tier_disp_path}` (derived from {prov_note}).")
        add("")
        add(shared_note)
        add("")
        add("## 1. Inventory")
        add("")
        add(f"| Metric | {base_label} | {vendor_prefix}{tier_name} |")
        add("|---|---:|---:|")
        add(f"| Unique controls in tier CRM | {len(gp)} | {len(mc)} |")
        add(f"| Controls in both | {len(both)} | {len(both)} |")
        add(f"| Only in {base_label} (would disappear) | {len(only_gp)} | - |")
        add(f"| Only in {vendor_prefix}{tier_name} (new tenant scope) | - | {len(only_mc)} |")
        add(f"| Responsibility flips on shared controls | {len(flips)} | |")
        add("")
        add(f"## 2. New hosting-tier obligations if {workload} moves to {vendor_prefix}{tier_name}")
        add("")
        add(
            f"**{len(only_mc)} controls** are present in the {vendor_prefix}{tier_name} tenant CRM "
            f"but not in the {base_label} CRM. Grouped by family:"
        )
        add("")
        add("| Family | New controls |")
        add("|---|---:|")
        for fam, n in fam_new.most_common():
            add(f"| {fam} | {n} |")
        add("")
        add("### Full list of new-scope controls")
        add("")
        add("| Control | Name | Cloud type | Tenant inheritance model |")
        add("|---|---|---|---|")
        for cid in only_mc:
            m = mc[cid]
            add(f"| {cid} | {m['name']} | {m['cloud_type']} | {m['tenant_inh']} |")
        add("")
        add("## 3. Responsibility flips on shared controls")
        add("")
        add("These controls exist in both CRMs, but the responsibility model changes.")
        add(
            f"On {base_label} every control is *Service Provider System Specific (cloud.gov)* "
            "with `can_be_inherited=No` — the tenant is fully accountable for the site's "
            "implementation of the control. On "
            f"{vendor_prefix}{tier_name} "
            "the same control is "
            f"either fully inherited from {vendor_short} or hybrid with tenant duties defined in the "
            f"{cand_crm_label}."
        )
        add("")
        add(f"| Control | Name | {base_label} | {vendor_prefix}{tier_name} |")
        add("|---|---|---|---|")
        for cid, g, m, name in flips:
            add(f"| {cid} | {name} | {g} | {m} |")
        add("")
        add("### Flip summary by family")
        add("")
        add("| Family | Flips |")
        add("|---|---:|")
        for fam, n in fam_flip.most_common():
            add(f"| {fam} | {n} |")
        add("")
        add("## 4. Kept-as-is (both platforms agree on responsibility model)")
        add("")
        add(f"{len(kept)} shared controls carry the same responsibility model on both sides.")
        if kept:
            add("")
            add("| Control | Name | Responsibility |")
            add("|---|---|---|")
            for cid, r, name in kept:
                add(f"| {cid} | {name} | {r} |")
    else:
        add(f"=== Delta: {workload}, {base_label} vs {vendor_prefix}{tier_name} ===")
        add(f"{base_slug} unique controls : {len(gp)}")
        add(f"{tier} tenant unique       : {len(mc)}")
        add(f"in both                    : {len(both)}")
        add(f"only in {base_slug}          : {len(only_gp)}")
        add(f"only in {tier} tenant      : {len(only_mc)}")
        add(f"responsibility flips       : {len(flips)}")
        add("")
        add(shared_note)
        add("")
        add("New tenant obligations by family:")
        for fam, n in fam_new.most_common():
            add(f"  {fam:4} {n:3}")
        add("")
        add("Flip summary by family:")
        for fam, n in fam_flip.most_common():
            add(f"  {fam:4} {n:3}")

    return "\n".join(lines) + "\n"


def run_cli(
    contract: ControlDeltaTiersContract,
    argv: Sequence[str] | None = None,
    *,
    description: str | None = None,
) -> int:
    choices = list(contract.tier_paths)
    default_tier = contract.default_tier or (choices[0] if choices else "")
    ap = argparse.ArgumentParser(description=description or __doc__)
    ap.add_argument(
        "--tier",
        choices=choices,
        default=default_tier,
        help=f"Which tier CRM to compare against (default {default_tier})",
    )
    ap.add_argument("--markdown", action="store_true", help="Emit Markdown instead of plain text")
    ap.add_argument("--out", type=Path, default=None, help="Optional output file (default: stdout)")
    args = ap.parse_args(argv)

    gp = build_baseline(contract)
    mc = build_tier(contract, args.tier)
    text = render(gp, mc, args.tier, args.markdown, contract)
    if args.out:
        args.out.write_text(text)
        print(f"Wrote {args.out}")
    else:
        print(text)
    return 0
