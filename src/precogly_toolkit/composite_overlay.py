"""Multi-tier composite control overlay and platforming delta engine.

Engine only: consumers supply tier CRM paths, column names, labels, and prose
lookup through a required :class:`CompositeOverlayContract`.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "CompositeOverlayContract",
    "ControlRecord",
    "OverlayComparison",
    "compute_overlay",
    "family",
    "load_baseline_tier",
    "load_candidate_tier",
    "load_core_crm",
    "norm",
    "norm_control_id",
    "to_csv_data",
    "to_dict",
    "to_json",
    "to_markdown_summary",
]


@dataclass(frozen=True)
class CompositeOverlayContract:
    """Consumer contract for multi-tier composite control overlay analysis."""

    core_crm_path: Path
    core_tier_label: str
    baseline_tier_path: Path
    candidate_tier_path: Path
    foundation_tier_path: Path
    load_prose: Callable[[], Mapping[str, Any]]
    system_label: str = "System"
    core_source_label: str = "Core Platform"
    core_scope_description: str = "core analytics and data services"
    baseline_tier_label: str = "GSA Pages"
    baseline_warn_tag: str = "load_gsa_pages"
    candidate_tier_label: str = "Candidate Platform"
    candidate_source_label: str = "Candidate K8s"
    candidate_short_label: str = "Candidate"
    foundation_short_label: str = "Foundation"
    candidate_id_field: str = "candidate_tenant"
    candidate_inheritance_field: str = "candidate_tenant_inheritance_source"
    candidate_prose_field: str = "candidate_tenant_responsibility"
    candidate_warn_tag: str = "load_candidate"
    core_constant_column: str = "in_core_constant"
    core_count_field: str = "core_control_count"


def norm_control_id(cid: str | None) -> str | None:
    """Canonicalize a NIST control ID."""
    if not cid or cid in {"-", "", "NA"}:
        return None
    s = str(cid).strip()
    s = re.sub(r"([A-Z]{2})-0?(\d+)", lambda m: f"{m.group(1)}-{int(m.group(2))}", s)
    s = re.sub(r"\(\s*0?\s*(\d+)\s*\)", lambda m: f"({int(m.group(1))})", s)
    s = re.sub(r"\s+\(", "(", s)
    return s


norm = norm_control_id


def family(cid: str) -> str:
    """Return the two-letter NIST family prefix of a control id."""
    return cid.split("-", 1)[0]


@dataclass
class ControlRecord:
    control_id: str
    name: str
    status: str
    responsibility: str  # fully-inherited | hybrid-tenant | tenant-system-specific | other
    raw_inheritance: str
    source_tier: str
    prose: str


def load_core_crm(contract: CompositeOverlayContract) -> dict[str, ControlRecord]:
    data = yaml.safe_load(contract.core_crm_path.read_text()) or {}
    out: dict[str, ControlRecord] = {}
    for c in data.get("controls", []):
        cid = norm_control_id(c.get("control_id"))
        if not cid:
            continue
        inh = str(c.get("inheritance", "")).strip()
        if "Fully Inherited" in inh:
            resp = "fully-inherited"
        elif "Hybrid" in inh or "Shared" in inh:
            resp = "hybrid-tenant"
        else:
            resp = "tenant-system-specific"

        out[cid] = ControlRecord(
            control_id=cid,
            name=c.get("name", ""),
            status=c.get("implementation_status", "Implemented"),
            responsibility=resp,
            raw_inheritance=inh,
            source_tier=contract.core_tier_label,
            prose=c.get("how", "") or c.get("why", ""),
        )
    return out


def load_baseline_tier(
    contract: CompositeOverlayContract,
    *,
    warn: bool = False,
) -> dict[str, ControlRecord]:
    """Load baseline hosting tier CRM with first-wins deduplication."""
    data = yaml.safe_load(contract.baseline_tier_path.read_text()) or {}
    out: dict[str, ControlRecord] = {}
    dupes: list[str] = []
    for c in data.get("controls", []):
        cid = norm_control_id(c.get("control_id"))
        if not cid:
            continue
        if cid in out:
            dupes.append(cid)
            continue
        inh = str(c.get("can_be_inherited", "")).strip().lower()
        orig = " ".join(c.get("control_origination") or []).lower()
        if inh == "yes" or "fully inherited" in orig:
            resp = "fully-inherited"
        elif "hybrid" in orig or "shared" in orig:
            resp = "hybrid-tenant"
        else:
            resp = "tenant-system-specific"

        out[cid] = ControlRecord(
            control_id=cid,
            name=c.get("name", ""),
            status=(c.get("implementation_status") or "Implemented").strip() or "Implemented",
            responsibility=resp,
            raw_inheritance=" | ".join(c.get("control_origination") or []),
            source_tier=contract.baseline_tier_label,
            prose=c.get("customer_responsibility", ""),
        )
    if warn and dupes:
        print(
            f"[{contract.baseline_warn_tag}] warning: {len(dupes)} duplicate control rows skipped: {sorted(set(dupes))}",
            file=sys.stderr,
        )
    return out


def load_candidate_tier(
    contract: CompositeOverlayContract,
    *,
    warn: bool = False,
) -> dict[str, ControlRecord]:
    """Load candidate hosting tier CRM with first-wins deduplication."""
    data = yaml.safe_load(contract.candidate_tier_path.read_text()) or {}
    out: dict[str, ControlRecord] = {}
    dupes: list[str] = []
    for c in data.get("controls", []):
        cid = norm_control_id(c.get(contract.candidate_id_field) or c.get("control_id"))
        if not cid:
            continue
        if cid in out:
            dupes.append(cid)
            continue
        inh_src = str(c.get(contract.candidate_inheritance_field, "")).strip()
        if inh_src.startswith("Fully Inherited"):
            resp = "fully-inherited"
        elif inh_src.startswith("Hybrid"):
            resp = "hybrid-tenant"
        else:
            resp = "tenant-system-specific"

        out[cid] = ControlRecord(
            control_id=cid,
            name=c.get("name", ""),
            status=(c.get("implementation_status") or "Planned").strip() or "Planned",
            responsibility=resp,
            raw_inheritance=inh_src,
            source_tier=contract.candidate_tier_label,
            prose=c.get(contract.candidate_prose_field, ""),
        )
    if warn and dupes:
        print(
            f"[{contract.candidate_warn_tag}] warning: {len(dupes)} duplicate control rows skipped: {sorted(set(dupes))}",
            file=sys.stderr,
        )
    return out


@dataclass
class OverlayComparison:
    baseline_unique_controls: int
    candidate_unique_controls: int
    net_control_delta: int
    shared_controls_count: int
    net_new_k8s_controls_count: int
    core_control_count: int
    baseline_hosting_only_count: int
    candidate_hosting_only_count: int
    baseline_responsibility_breakdown: dict[str, int]
    candidate_responsibility_breakdown: dict[str, int]
    new_controls_by_family: dict[str, int]
    rows: list[dict[str, Any]]


def compute_overlay(
    contract: CompositeOverlayContract,
    *,
    warn_dupes: bool = False,
) -> OverlayComparison:
    core = load_core_crm(contract)
    gp = load_baseline_tier(contract, warn=warn_dupes)
    cand = load_candidate_tier(contract, warn=warn_dupes)
    prose_map = contract.load_prose()

    baseline_cids = set(core.keys()) | set(gp.keys())
    candidate_cids = set(core.keys()) | set(cand.keys())
    all_cids = sorted(baseline_cids | candidate_cids, key=lambda x: (family(x), len(x), x))

    new_in_candidate = candidate_cids - baseline_cids
    fam_counts = Counter(family(c) for c in new_in_candidate)

    base_resp_counts: Counter[str] = Counter()
    cand_resp_counts: Counter[str] = Counter()

    rows: list[dict[str, Any]] = []

    for cid in all_cids:
        core_ctrl = core.get(cid)
        gp_ctrl = gp.get(cid)
        cand_ctrl = cand.get(cid)

        if gp_ctrl:
            base_resp = gp_ctrl.responsibility
            base_status = gp_ctrl.status
            base_source = contract.baseline_tier_label
        elif core_ctrl:
            base_resp = core_ctrl.responsibility
            base_status = core_ctrl.status
            base_source = contract.core_source_label
        else:
            base_resp = "not-in-scope"
            base_status = "-"
            base_source = "-"

        if base_resp != "not-in-scope":
            base_resp_counts[base_resp] += 1

        if cand_ctrl:
            cand_resp = cand_ctrl.responsibility
            cand_status = cand_ctrl.status
            cand_source = contract.candidate_source_label
        elif core_ctrl:
            cand_resp = core_ctrl.responsibility
            cand_status = core_ctrl.status
            cand_source = contract.core_source_label
        else:
            cand_resp = "not-in-scope"
            cand_status = "-"
            cand_source = "-"

        if cand_resp != "not-in-scope":
            cand_resp_counts[cand_resp] += 1

        if cid in new_in_candidate:
            change_type = "net-new-k8s-obligation"
        elif base_resp != cand_resp:
            change_type = "responsibility-flip"
        else:
            change_type = "held-constant"

        name = (core_ctrl or gp_ctrl or cand_ctrl).name  # type: ignore[union-attr]

        rows.append(
            {
                "control_id": cid,
                "family": family(cid),
                "name": name,
                "change_type": change_type,
                contract.core_constant_column: core_ctrl is not None,
                "baseline_source": base_source,
                "baseline_responsibility": base_resp,
                "baseline_status": base_status,
                "candidate_source": cand_source,
                "candidate_responsibility": cand_resp,
                "candidate_status": cand_status,
                "action_required": (
                    "Author K8s tenant container statement"
                    if change_type == "net-new-k8s-obligation"
                    else (
                        "Update responsibility mapping to Hybrid/Inherited"
                        if change_type == "responsibility-flip"
                        else "Maintain existing posture"
                    )
                ),
                "nist_control_statement": prose_map.get(cid, {}).get("statement", ""),
            }
        )

    comparison = OverlayComparison(
        baseline_unique_controls=len(baseline_cids),
        candidate_unique_controls=len(candidate_cids),
        net_control_delta=len(candidate_cids) - len(baseline_cids),
        shared_controls_count=len(baseline_cids & candidate_cids),
        net_new_k8s_controls_count=len(new_in_candidate),
        core_control_count=len(core),
        baseline_hosting_only_count=len(gp),
        candidate_hosting_only_count=len(cand),
        baseline_responsibility_breakdown=dict(base_resp_counts),
        candidate_responsibility_breakdown=dict(cand_resp_counts),
        new_controls_by_family=dict(sorted(fam_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        rows=rows,
    )
    if contract.core_count_field != "core_control_count":
        setattr(comparison, contract.core_count_field, len(core))
    return comparison


def to_markdown_summary(
    res: OverlayComparison,
    contract: CompositeOverlayContract | None = None,
) -> str:
    sys_label = contract.system_label if contract is not None else "System"
    core_label = contract.core_tier_label if contract is not None else "Core"
    core_scope = (
        contract.core_scope_description
        if contract is not None
        else "core analytics and data services"
    )
    base_label = contract.baseline_tier_label if contract is not None else "GSA Pages"
    cand_label = contract.candidate_tier_label if contract is not None else "Candidate Platform"
    cand_src_label = contract.candidate_source_label if contract is not None else "Candidate K8s"
    cand_short = contract.candidate_short_label if contract is not None else "Candidate"
    found_short = contract.foundation_short_label if contract is not None else "Foundation"

    lines = [
        f"# {sys_label} Composite Control Overlay & Platforming Delta Summary",
        "",
        "## Executive Summary",
        "",
        f"This report provides an audit-grade comparison of the **{sys_label} Composite Architecture**",
        f"holding the **{sys_label} {core_label} analytics core constant** while substituting the website hosting tier:",
        "",
        f"- **Scenario A (Baseline):** {sys_label} {core_label} + {base_label} (cloud.gov Pages static site).",
        f"- **Scenario B (Candidate):** {sys_label} {core_label} + {cand_label} (AWS EKS Kubernetes container platform).",
        "",
        "### Key Quantitative Metrics",
        "",
        f"| Metric                                | Scenario A ({base_label} Baseline) | Scenario B ({cand_src_label} Candidate) | Delta / Impact                            |",
        "| ------------------------------------- | ------------------------------: | -----------------------------------: | ----------------------------------------- |",
        f"| **Total Unique Composite Controls**   |                         **{res.baseline_unique_controls}** |                              **{res.candidate_unique_controls}** | {f'**+{res.net_control_delta} controls** (~{res.candidate_unique_controls / res.baseline_unique_controls:.1f}x total scope)':<41} |",
        f"| **Controls in Both Models**           |                             {res.shared_controls_count} |                                  {res.shared_controls_count} | Full baseline coverage retained           |",
        f"| **Net-New K8s Tenant Obligations**    |                               0 |                              **{res.net_new_k8s_controls_count}** | New container & cluster management duties |",
        f"| **Fully Inherited Platform Controls** |                               {res.baseline_responsibility_breakdown.get('fully-inherited', 0)} |                                  {res.candidate_responsibility_breakdown.get('fully-inherited', 0)} | Increased platform inheritance            |",
        f"| **Hybrid Tenant Responsibilities**    |                               {res.baseline_responsibility_breakdown.get('hybrid-tenant', 0)} |                                  {res.candidate_responsibility_breakdown.get('hybrid-tenant', 0)} | Substantial expansion in shared duties    |",
        f"| **Tenant System-Specific Duties**     |                              {res.baseline_responsibility_breakdown.get('tenant-system-specific', 0)} |                                   {res.candidate_responsibility_breakdown.get('tenant-system-specific', 0)} | Direct tenant implementation duties       |",
        "",
        "### Largest Net-New Control Families Introduced by Kubernetes",
        "",
        "| NIST Family | Net-New Controls | Architectural & Operational Driver                                         |",
        "| ----------- | ---------------: | -------------------------------------------------------------------------- |",
    ]

    family_descriptions = {
        "AC": "Account Management, RBAC, Least Privilege, Remote Access for Pods/Cluster",
        "SI": "Flaw Remediation, Container Vulnerability Scanning, Runtime Integrity",
        "CM": "Configuration Management, Container Image Baselines, Admission Control",
        "SC": "System & Comm Protection, Network Policies, Service Mesh TLS, VPC Egress",
        "IA": "Identification & Authentication, Service Account Tokens, Workload Identity",
        "CP": "Contingency Planning, Multi-AZ Pod Resiliency, State Backup/Restore",
        "IR": "Incident Response, Pod Forensic Logging, Security Event Coordination",
        "PT": "Privacy Controls, Data Processing Logs, Minimization on Public Forms",
        "SA": "System Acquisition, Supply Chain, Base Image Provenance, SBOMs",
        "AU": "Audit & Accountability, K8s API Server Logs, Fluentbit/CloudWatch",
        "PE": "Expanded platform security duties",
        "PS": "Expanded platform security duties",
        "SR": "Expanded platform security duties",
        "RA": "Risk Assessment, Vulnerability Monitoring, Container Threat Modeling",
        "CA": "Security Assessment, Continuous Monitoring, Cluster Penetration Tests",
        "MA": "Expanded platform security duties",
        "AT": "Expanded platform security duties",
        "MP": "Expanded platform security duties",
        "PL": "Expanded platform security duties",
    }

    for fam, cnt in res.new_controls_by_family.items():
        desc = family_descriptions.get(fam, "Expanded platform security duties")
        lines.append(f"| **{fam}**      | {f'**{cnt}**':>16} | {desc:<74} |")

    lines.extend(
        [
            "",
            "## Architectural Interpretation",
            "",
            f"1. **Scope Expansion (+{res.net_control_delta} Composite / hosting tier grows from {res.baseline_hosting_only_count} to {res.candidate_hosting_only_count}, delta +{res.candidate_hosting_only_count - res.baseline_hosting_only_count}):**",
            f"   Moving from {base_label} to Kubernetes is not merely a compute swap; it brings the full breadth",
            "   of container runtime, cluster networking, image vulnerability scanning, and admission control into FISMA scope.",
            "2. **Responsibility Model Shift:**",
            f"   While {base_label} places full static-site responsibility on the tenant without platform inheritance,",
            f"   {cand_short} introduces extensive **Hybrid** obligations (tenant must document configuration/coordination) and",
            f"   **Inherited** controls ({found_short} carries cluster infrastructure).",
            f"3. **Zero Impact on {core_label} Baseline:**",
            f"   The {res.core_control_count} controls governing {core_scope} remain identical in both options.",
            f"   > **Note:** A subset of {core_label}-sourced controls may show a `responsibility-flip` change type where the",
            "   > hosting tier re-sources the same control ID with a different responsibility model (e.g., AC-5 shifts from",
            f"   > {core_label} `hybrid-tenant` to {cand_short} `tenant-system-specific`). The {core_label} CRM itself is unchanged;",
            "   > the composite view resolves to the hosting tier when both tiers cover the same control.",
            "",
            "## Methodology Notes",
            "",
            f"- **Tier precedence:** When a control appears in both the {core_label} core and the hosting tier, the hosting tier",
            "  responsibility classification takes precedence in the composite view. This reflects the operational reality",
            "  that the hosting platform's inheritance model governs the tenant's documentation obligations.",
            f"- **Deduplication:** {base_label} and {cand_short} tier YAMLs contain enhancement rows that share a base control ID.",
            "  First-occurrence wins; subsequent rows for the same normalized control ID are skipped.",
            f"- **Blank implementation status:** {cand_short} controls with no `implementation_status` value are treated as `Planned`.",
            "",
        ]
    )
    return "\n".join(lines)


def to_csv_data(
    res: OverlayComparison,
    contract: CompositeOverlayContract | None = None,
) -> str:
    core_col = contract.core_constant_column if contract is not None else "in_core_constant"
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=[
            "control_id",
            "family",
            "name",
            "change_type",
            core_col,
            "baseline_source",
            "baseline_responsibility",
            "baseline_status",
            "candidate_source",
            "candidate_responsibility",
            "candidate_status",
            "action_required",
            "nist_control_statement",
        ],
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(res.rows)
    return buf.getvalue()


def to_dict(
    res: OverlayComparison,
    contract: CompositeOverlayContract | None = None,
) -> dict[str, Any]:
    raw = asdict(res)
    count_key = contract.core_count_field if contract is not None else "core_control_count"
    return {(count_key if k == "core_control_count" else k): v for k, v in raw.items()}


def to_json(
    res: OverlayComparison,
    contract: CompositeOverlayContract | None = None,
) -> str:
    return json.dumps(to_dict(res, contract), indent=2)
