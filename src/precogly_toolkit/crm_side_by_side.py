"""Side-by-side CRM comparison between a baseline hosting tier and candidate tenant tiers.

Engine only: consumers supply tier paths, labels, and scope notes through a
required :class:`CrmSideBySideContract`.
"""

from __future__ import annotations

import argparse
import csv
import io
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "CrmSideBySideContract",
    "baseline_resp",
    "build_rows",
    "classify",
    "gp_resp",
    "load_baseline",
    "load_gp",
    "load_mc",
    "load_tier",
    "mc_resp",
    "norm",
    "render_csv",
    "render_markdown",
    "run_cli",
    "sort_key",
    "tier_display",
    "tier_resp",
]


@dataclass(frozen=True)
class CrmSideBySideContract:
    """Consumer contract for side-by-side CRM comparison."""

    baseline_path: Path
    baseline_label: str
    crm_dir: Path
    tier_labels: Mapping[str, str]
    shared_component_note: str
    workload_label: str = "website hosting"
    baseline_display_path: str = "data/tiers/gsa-pages.yaml"
    tier_display_path_template: str = "data/tiers/{tier}.yaml"
    candidate_vendor_prefix: str = "FCS "
    cloud_type_field: str = "fcs_cloud_control_type"
    new_in_tier_class: str = "new-in-tier"
    dropped_from_baseline_class: str = "dropped-from-pages"
    default_tier: str = ""


def tier_display(tier: str, contract: CrmSideBySideContract | None = None) -> str:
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


def baseline_resp(row: Mapping[str, Any]) -> str:
    """Collapse baseline tier origination into a single label."""
    inh = str(row.get("can_be_inherited", "")).strip().lower()
    if inh == "yes":
        return "inherited"
    orig = " ".join(row.get("control_origination") or []).lower()
    if "system specific" in orig:
        return "tenant-system-specific"
    return "other"


gp_resp = baseline_resp


def tier_resp(tenant_inh: str) -> str:
    t = (tenant_inh or "").strip()
    if t.startswith("Fully Inherited"):
        return "inherited"
    if t.startswith("Hybrid"):
        return "hybrid-tenant"
    if "System Specific" in t:
        return "tenant-system-specific"
    return "-"


mc_resp = tier_resp


def load_baseline(contract: CrmSideBySideContract) -> dict[str, dict[str, Any]]:
    data = yaml.safe_load(contract.baseline_path.read_text()) or {}
    out: dict[str, dict[str, Any]] = {}
    for c in data.get("controls", []):
        cid = norm(c.get("control_id"))
        if not cid:
            continue
        out[cid] = {
            "name": c.get("name", ""),
            "status": c.get("implementation_status", ""),
            "origination": " | ".join(c.get("control_origination") or []),
            "can_be_inherited": c.get("can_be_inherited", ""),
            "resp": baseline_resp(c),
        }
    return out


load_gp = load_baseline


def load_tier(contract: CrmSideBySideContract, tier: str) -> dict[str, dict[str, Any]]:
    path = contract.crm_dir / f"{tier}.yaml"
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
            "resp": tier_resp(c.get(f"{prefix}_tenant_inheritance_source", "")),
        }
    return out


load_mc = load_tier


def classify(
    cid: str,
    gp: Mapping[str, Mapping[str, Any]],
    mc: Mapping[str, Mapping[str, Any]],
    contract: CrmSideBySideContract | None = None,
) -> str:
    in_gp = cid in gp
    in_mc = cid in mc
    if in_gp and in_mc:
        return "identical" if gp[cid]["resp"] == mc[cid]["resp"] else "flip"
    if in_mc:
        return contract.new_in_tier_class if contract is not None else "new-in-tier"
    return contract.dropped_from_baseline_class if contract is not None else "dropped-from-pages"


def sort_key(cid: str) -> tuple[Any, ...]:
    m = re.match(r"([A-Z]{2})-(\d+)(?:\((\d+)\))?", cid)
    if not m:
        return (cid,)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0))


def build_rows(
    gp: Mapping[str, Mapping[str, Any]],
    mc: Mapping[str, Mapping[str, Any]],
    tier: str,
    contract: CrmSideBySideContract | None = None,
) -> list[dict[str, Any]]:
    all_ids = sorted(set(gp) | set(mc), key=sort_key)
    rows: list[dict[str, Any]] = []
    for cid in all_ids:
        g = gp.get(cid) or {}
        m = mc.get(cid) or {}
        rows.append(
            {
                "control": cid,
                "name": g.get("name") or m.get("name", ""),
                "delta_class": classify(cid, gp, mc, contract),
                "gp_status": g.get("status", "—"),
                "gp_can_inherit": g.get("can_be_inherited", "—"),
                "gp_origination": g.get("origination", "—"),
                "gp_resp": g.get("resp", "—"),
                f"{tier}_status": m.get("status", "—"),
                f"{tier}_cloud_type": m.get("cloud_type", "—"),
                f"{tier}_service_inh": m.get("service_inh", "—"),
                f"{tier}_tenant_inh": m.get("tenant_inh", "—"),
                f"{tier}_resp": m.get("resp", "—"),
            }
        )
    return rows


def render_markdown(
    rows: Sequence[Mapping[str, Any]],
    tier: str,
    only_diff: bool,
    contract: CrmSideBySideContract | None = None,
) -> str:
    tier_up = tier.upper()
    tier_name = tier_display(tier, contract)
    base_label = contract.baseline_label if contract is not None else "GSA Pages"
    workload = contract.workload_label if contract is not None else "website hosting"
    vendor_prefix = contract.candidate_vendor_prefix if contract is not None else "FCS "
    base_disp = (
        contract.baseline_display_path if contract is not None else "data/tiers/gsa-pages.yaml"
    )
    tier_disp = (
        contract.tier_display_path_template.format(tier=tier)
        if contract is not None
        else f"data/tiers/{tier}.yaml"
    )
    shared_note = contract.shared_component_note if contract is not None else ""
    new_class = contract.new_in_tier_class if contract is not None else "new-in-tier"
    dropped_class = (
        contract.dropped_from_baseline_class if contract is not None else "dropped-from-pages"
    )

    buf: list[str] = []
    buf.append(
        f"# CRM side-by-side - {workload}: {base_label} vs. {vendor_prefix}{tier_name} tenant"
    )
    buf.append("")
    buf.append(
        f"Rows: one per control that appears in either CRM. Sources: `{base_disp}`, `{tier_disp}`."
    )
    buf.append("")
    buf.append(shared_note)
    buf.append("")
    buf.append("**Legend — `delta_class`:**")
    buf.append("- `identical` — same responsibility model on both platforms")
    buf.append("- `flip` — control exists in both CRMs but responsibility model differs")
    buf.append(f"- `{new_class}` — only in {vendor_prefix}{tier_name} tenant CRM (new obligation)")
    buf.append(f"- `{dropped_class}` — only in {base_label} CRM (falls out of scope)")
    buf.append("")

    klass = Counter(r["delta_class"] for r in rows)
    buf.append(
        f"**Totals:** {len(rows)} controls total — "
        f"identical={klass['identical']}, flip={klass['flip']}, "
        f"{new_class}={klass[new_class]}, "
        f"{dropped_class}={klass[dropped_class]}"
    )
    buf.append("")

    header = (
        "| Control | Name | Δ | "
        "GP status | GP inherit? | GP origination | GP resp | "
        f"{tier_up} status | {tier_up} type | {tier_up} service inheritance | "
        f"{tier_up} tenant inheritance | {tier_up} resp |"
    )
    align = "|---|---|---|---|---|---|---|---|---|---|---|---|"
    buf.append(header)
    buf.append(align)

    def esc(s: Any) -> str:
        return str(s).replace("|", "\\|").replace("\n", " ").strip()

    for r in rows:
        if only_diff and r["delta_class"] == "identical":
            continue
        buf.append(
            "| {ctrl} | {name} | {d} | "
            "{gs} | {gi} | {go} | {gr} | "
            "{ms} | {mt} | {msi} | {mti} | {mr} |".format(
                ctrl=r["control"],
                name=esc(r["name"]),
                d=r["delta_class"],
                gs=esc(r["gp_status"]),
                gi=esc(r["gp_can_inherit"]),
                go=esc(r["gp_origination"]),
                gr=esc(r["gp_resp"]),
                ms=esc(r[f"{tier}_status"]),
                mt=esc(r[f"{tier}_cloud_type"]),
                msi=esc(r[f"{tier}_service_inh"]),
                mti=esc(r[f"{tier}_tenant_inh"]),
                mr=esc(r[f"{tier}_resp"]),
            )
        )
    return "\n".join(buf) + "\n"


def render_csv(
    rows: Sequence[Mapping[str, Any]],
    tier: str,
    only_diff: bool,
) -> str:
    buf = io.StringIO()
    if not rows:
        return ""
    fields = [
        "control",
        "name",
        "delta_class",
        "gp_status",
        "gp_can_inherit",
        "gp_origination",
        "gp_resp",
        f"{tier}_status",
        f"{tier}_cloud_type",
        f"{tier}_service_inh",
        f"{tier}_tenant_inh",
        f"{tier}_resp",
    ]
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    for r in rows:
        if only_diff and r["delta_class"] == "identical":
            continue
        w.writerow({k: r.get(k, "") for k in fields})
    return buf.getvalue()


def run_cli(
    contract: CrmSideBySideContract,
    argv: Sequence[str] | None = None,
    *,
    description: str | None = None,
) -> int:
    choices = list(contract.tier_labels)
    default_tier = contract.default_tier or (choices[0] if choices else "")
    ap = argparse.ArgumentParser(description=description or __doc__)
    ap.add_argument("--tier", choices=choices, default=default_tier)
    fmt = ap.add_mutually_exclusive_group()
    fmt.add_argument("--markdown", action="store_true")
    fmt.add_argument("--csv", action="store_true")
    ap.add_argument("--out", type=Path)
    ap.add_argument(
        "--only-diff", action="store_true", help="Suppress rows classified as identical"
    )
    args = ap.parse_args(argv)

    gp = load_baseline(contract)
    mc = load_tier(contract, args.tier)
    rows = build_rows(gp, mc, args.tier, contract)

    if args.csv:
        text = render_csv(rows, args.tier, args.only_diff)
    else:
        text = render_markdown(rows, args.tier, args.only_diff, contract)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text)
        print(f"Wrote {args.out} ({len(rows)} rows)")
    else:
        print(text)
    return 0
