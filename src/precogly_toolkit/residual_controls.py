"""Residual-control summary engine across IaaS/PaaS/SaaS inheritance models.

Engine only: no repository paths or provider catalogs are hardcoded. Consumers
supply the tier directory and tier metadata through a required
:class:`ResidualControlsContract`.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "ResidualControlsContract",
    "TierControl",
    "TierSummary",
    "_classify",
    "_load_yaml",
    "_resp_prose",
    "_row_to_control",
    "_sm_order",
    "always_residual",
    "family",
    "load_all_tiers",
    "norm",
    "norm_control_id",
    "summarise",
    "to_csv",
    "to_json",
    "to_markdown",
]

_DEFAULT_ORIGINATION_TIERS: frozenset[str] = frozenset(
    {
        "gsa-pages",
        "cloud-gov",
        "cloud-gov-paas",
        "cloud-gov-workshop",
        "gsa-common-controls",
    }
)


@dataclass(frozen=True)
class ResidualControlsContract:
    """Consumer contract for tier CRM residual-control evaluation."""

    tiers_dir: Path
    tier_meta: Mapping[str, Mapping[str, str]]
    origination_tiers: frozenset[str] = _DEFAULT_ORIGINATION_TIERS
    inheritance_type_tiers: frozenset[str] = frozenset({"fcs-core"})
    prose_keys: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    classification_note: str = (
        "- **Classification heuristics** live in `_classify()`. GSA Pages / cloud.gov "
        "read `can_be_inherited` + `control_origination[]`. Foundation / SaaS tiers read "
        "`inheritance_type`. Managed service tiers read their `<tier>_tenant_inheritance_source` "
        "column."
    )


def norm_control_id(cid: str | None) -> str | None:
    """Canonicalize a NIST control ID.

    Handles:
      - Leading zeros in family index: ``AC-02`` -> ``AC-2``
      - Leading zeros in enhancement: ``AC-2(01)`` -> ``AC-2(1)``
      - Whitespace/typos inside parens: ``MA-3(0 2)`` -> ``MA-3(2)``
      - Space before paren: ``SC-12 (1)`` -> ``SC-12(1)``

    Returns ``None`` for empty / sentinel values (``-``, ``NA``).
    """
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
class TierControl:
    tier: str
    service_model: str
    control_id: str
    name: str
    responsibility: str  # inherited | hybrid | system-specific | not-covered
    status: str
    raw_inheritance: str
    rationale: str


def _classify(raw: str) -> str:
    """Normalize a free-text inheritance/origination label to one bucket."""
    if not raw:
        return "system-specific"
    r = str(raw).strip().lower()
    if "fully inherited" in r or r in {"yes", "y", "inherited", "fully-inherited"}:
        return "inherited"
    if "common" in r and "hybrid" not in r and "tenant" not in r:
        return "inherited"
    if "hybrid" in r or "shared" in r:
        return "hybrid"
    if "system specific" in r or "system-specific" in r or "tenant" in r:
        return "system-specific"
    return "system-specific"


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text()) or {}


def _resp_prose(
    row: dict[str, Any],
    tier: str,
    prose_keys: Mapping[str, tuple[str, ...]] | None = None,
) -> str:
    """Pick the most useful one-line rationale for a row, tier-specific."""
    if prose_keys and tier in prose_keys:
        keys = prose_keys[tier]
    elif tier in {
        "gsa-pages",
        "cloud-gov",
        "cloud-gov-paas",
        "gsa-common-controls",
    }:
        keys = ("customer_responsibility",)
    elif tier == "cloud-gov-workshop":
        keys = ()
    else:
        slug = tier.replace("-", "_")
        if "inheritance_type" in row or tier == "fcs-core":
            keys = (
                f"{slug}_tenant_responsibility",
                "fcs_core_tenant_responsibility",
                f"{slug}_responsibility",
            )
        else:
            keys = (f"{slug}_tenant_responsibility", f"{slug}_responsibility")
    for key in keys:
        val = row.get(key)
        if val:
            return " ".join(str(val).split())[:400].rstrip()
    return ""


def _row_to_control(
    tier: str,
    service_model: str,
    row: dict[str, Any],
    *,
    contract: ResidualControlsContract | None = None,
) -> TierControl | None:
    cid = norm_control_id(row.get("control_id"))
    if not cid:
        return None

    origination_tiers = (
        contract.origination_tiers if contract is not None else _DEFAULT_ORIGINATION_TIERS
    )
    inheritance_type_tiers = (
        contract.inheritance_type_tiers if contract is not None else frozenset({"fcs-core"})
    )
    prose_keys = contract.prose_keys if contract is not None else None

    if tier in origination_tiers:
        can_inh = str(row.get("can_be_inherited", "")).strip().lower()
        orig_raw = row.get("control_origination") or []
        orig_list = orig_raw if isinstance(orig_raw, list) else [str(orig_raw)]
        orig_l = " | ".join(o.lower() for o in orig_list)
        orig_display = " | ".join(orig_list)
        has_provider = (
            "service provider system specific" in orig_l
            or "inherited from pre-existing" in orig_l
            or "service provider corporate" in orig_l
            or "fully inherited" in orig_l
        )
        has_hybrid = "hybrid" in orig_l or "shared" in orig_l
        has_customer = (
            "provided by customer" in orig_l
            or "configured by customer" in orig_l
            or "customer system specific" in orig_l
        )
        if has_hybrid or (has_provider and has_customer):
            resp = "hybrid"
        elif has_customer:
            resp = "system-specific"
        elif has_provider or can_inh == "yes":
            resp = "inherited"
        else:
            resp = "system-specific"
        raw = f"can_be_inherited={can_inh}; control_origination=[{orig_display}]"
    elif (
        tier in inheritance_type_tiers or "inheritance_type" in row or "responsible_program" in row
    ):
        inh = str(row.get("inheritance_type", "")).strip()
        resp = _classify(inh)
        raw = f"inheritance_type={inh}; responsible_program={row.get('responsible_program', '')}"
    else:
        tenant_src = str(row.get(f"{tier}_tenant_inheritance_source", "")).strip()
        resp = _classify(tenant_src)
        raw = f"{tier}_tenant_inheritance_source={tenant_src}"

    return TierControl(
        tier=tier,
        service_model=service_model,
        control_id=cid,
        name=str(row.get("name", "")),
        responsibility=resp,
        status=str(row.get("implementation_status") or "").strip() or "-",
        raw_inheritance=raw,
        rationale=_resp_prose(row, tier, prose_keys),
    )


def load_all_tiers(contract: ResidualControlsContract) -> dict[str, list[TierControl]]:
    out: dict[str, list[TierControl]] = {}
    for tier, meta in contract.tier_meta.items():
        path = contract.tiers_dir / f"{tier}.yaml"
        if not path.exists():
            print(f"[residual] skip: {path} missing", file=sys.stderr)
            continue
        data = _load_yaml(path)
        rows = data.get("controls") or []
        seen: set[str] = set()
        controls: list[TierControl] = []
        for row in rows:
            tc = _row_to_control(tier, meta["service_model"], row, contract=contract)
            if tc is None or tc.control_id in seen:
                continue
            seen.add(tc.control_id)
            controls.append(tc)
        out[tier] = controls
    return out


@dataclass
class TierSummary:
    tier: str
    service_model: str
    label: str
    total: int
    inherited: int
    hybrid: int
    system_specific: int
    residual_by_family: dict[str, int] = field(default_factory=dict)

    @property
    def residual_total(self) -> int:
        return self.hybrid + self.system_specific

    @property
    def inherited_pct(self) -> float:
        return (self.inherited / self.total * 100.0) if self.total else 0.0


def summarise(
    all_tiers: dict[str, list[TierControl]],
    contract: ResidualControlsContract,
) -> list[TierSummary]:
    summaries: list[TierSummary] = []
    for tier, controls in all_tiers.items():
        meta = contract.tier_meta[tier]
        counts: Counter[str] = Counter(c.responsibility for c in controls)
        fam_counter: Counter[str] = Counter()
        for c in controls:
            if c.responsibility in {"hybrid", "system-specific"}:
                fam_counter[family(c.control_id)] += 1
        summaries.append(
            TierSummary(
                tier=tier,
                service_model=meta["service_model"],
                label=meta["label"],
                total=len(controls),
                inherited=counts.get("inherited", 0),
                hybrid=counts.get("hybrid", 0),
                system_specific=counts.get("system-specific", 0),
                residual_by_family=dict(
                    sorted(fam_counter.items(), key=lambda kv: (-kv[1], kv[0]))
                ),
            )
        )
    return summaries


def always_residual(all_tiers: dict[str, list[TierControl]]) -> list[str]:
    """Controls that are residual (hybrid or system-specific) under EVERY tier that covers them."""
    covered_by: dict[str, list[str]] = defaultdict(list)
    residual_by: dict[str, list[str]] = defaultdict(list)
    for tier, controls in all_tiers.items():
        for c in controls:
            covered_by[c.control_id].append(tier)
            if c.responsibility in {"hybrid", "system-specific"}:
                residual_by[c.control_id].append(tier)
    return sorted(
        cid
        for cid, tiers in covered_by.items()
        if len(tiers) >= 3 and set(tiers) == set(residual_by.get(cid, []))
    )


def _sm_order(sm: str) -> int:
    return {"IaaS": 0, "CaaS": 1, "PaaS": 2, "SaaS": 3, "Common": 4}.get(sm, 9)


def to_markdown(
    summaries: list[TierSummary],
    all_tiers: dict[str, list[TierControl]],
    always: list[str],
    contract: ResidualControlsContract | None = None,
) -> str:
    summaries_sorted = sorted(summaries, key=lambda s: (_sm_order(s.service_model), s.tier))
    classification_note = (
        contract.classification_note
        if contract is not None
        else ResidualControlsContract.classification_note
    )

    lines: list[str] = [
        "# Residual Controls by Inheritance Model",
        "",
        "One-shot cross-tier view: for every GSA/FCS inheritance-model tier this repo",
        "tracks, how many NIST 800-53r5 controls remain the **tenant's** responsibility",
        "(hybrid + system-specific), grouped by service model (IaaS / CaaS / PaaS /",
        "SaaS / Common).",
        "",
        "**Residual** = anything not `fully-inherited` by the tenant. Matches the",
        "classifier used by `scripts/analysis/composite_control_overlay.py`.",
        "",
        "Generated by `scripts/analysis/residual_controls_by_tier.py`.",
        "",
        "## Per-tier residual footprint",
        "",
        "| Service Model | Tier | Controls covered | Fully inherited | Hybrid (residual) | System-specific (residual) | Residual total | % Inherited |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in summaries_sorted:
        lines.append(
            f"| {s.service_model} | `{s.tier}` — {s.label} | {s.total} | "
            f"{s.inherited} | {s.hybrid} | {s.system_specific} | "
            f"**{s.residual_total}** | {s.inherited_pct:0.1f}% |"
        )
    lines.append("")

    lines.append("## Residual controls by NIST family (per tier)")
    lines.append("")
    lines.append(
        "Family counts include both `hybrid` and `system-specific` rows. Only the "
        "top 8 families are listed per tier."
    )
    lines.append("")
    for s in summaries_sorted:
        top = list(s.residual_by_family.items())[:8]
        if not top:
            continue
        lines.append(f"### `{s.tier}` — {s.label}  ({s.service_model})")
        lines.append("")
        lines.append("| Family | Residual controls |")
        lines.append("| --- | ---: |")
        for fam, cnt in top:
            lines.append(f"| {fam} | {cnt} |")
        lines.append("")

    lines.append("## Controls that stay residual under every tier that covers them")
    lines.append("")
    if always:
        lines.append(
            f"{len(always)} control IDs never appear as fully-inherited on any of "
            "the tracked providers (coverage in ≥3 tiers required). Assessors should "
            "treat these as **irreducible tenant obligations** regardless of hosting "
            "choice:"
        )
        lines.append("")
        by_family: dict[str, list[str]] = defaultdict(list)
        for cid in always:
            by_family[family(cid)].append(cid)
        for fam in sorted(by_family):
            lines.append(f"- **{fam}**: " + ", ".join(by_family[fam]))
        lines.append("")
    else:
        lines.append("_None — every control is fully inherited by at least one provider._")
        lines.append("")

    lines.append("## Methodology notes")
    lines.append("")
    lines.append(
        "- **Deduplication:** enhancement rows sharing a base control ID collapse "
        "first-occurrence-wins per tier (same rule the composite overlay uses)."
    )
    lines.append(classification_note)
    lines.append(
        "- **Service model labels** in the header come from the `service_type` values "
        "declared in `data/systems/*.leverage.yaml` and the tier CRM descriptions. They "
        "are informational — the residual totals are computed from the CRM columns, "
        "not from the label."
    )
    lines.append("- **Blank statuses** are rendered as `-` and do not affect the residual count.")
    lines.append("")
    return "\n".join(lines)


def to_csv(
    all_tiers: dict[str, list[TierControl]],
    contract: ResidualControlsContract,
) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "tier",
            "service_model",
            "control_id",
            "family",
            "name",
            "responsibility",
            "is_residual",
            "status",
            "raw_inheritance",
            "rationale",
        ]
    )
    for tier in sorted(
        all_tiers,
        key=lambda t: (_sm_order(contract.tier_meta[t]["service_model"]), t),
    ):
        for c in sorted(all_tiers[tier], key=lambda x: (family(x.control_id), x.control_id)):
            writer.writerow(
                [
                    c.tier,
                    c.service_model,
                    c.control_id,
                    family(c.control_id),
                    c.name,
                    c.responsibility,
                    "true" if c.responsibility in {"hybrid", "system-specific"} else "false",
                    c.status,
                    c.raw_inheritance,
                    c.rationale,
                ]
            )
    return buf.getvalue()


def to_json(
    summaries: list[TierSummary],
    all_tiers: dict[str, list[TierControl]],
    always: list[str],
) -> str:
    return json.dumps(
        {
            "summaries": [asdict(s) for s in summaries],
            "always_residual": always,
            "controls": {tier: [asdict(c) for c in ctrls] for tier, ctrls in all_tiers.items()},
        },
        indent=2,
    )
