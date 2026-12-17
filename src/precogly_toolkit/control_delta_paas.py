"""Compare two platform CRMs on one parent-control universe.

Engine only: consumers supply tier paths, labels, and field names through a
required :class:`ControlDeltaPaasContract`.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "ControlDeltaPaasContract",
    "RANK",
    "classify_baseline",
    "classify_candidate",
    "classify_cloud_gov",
    "compute",
    "family",
    "norm",
    "norm_control_id",
    "parent_control_id",
    "run_cli",
    "to_csv",
]

RANK = {"inherited": 0, "hybrid": 1, "system-specific": 2}


@dataclass(frozen=True)
class ControlDeltaPaasContract:
    """Consumer contract for parent-control universe delta analysis."""

    baseline_path: Path
    candidate_path: Path
    baseline_label: str
    candidate_label: str
    candidate_source_key: str
    baseline_id_key: str = "control_id"
    candidate_id_key: str = "candidate_tenant"
    baseline_direction_slug: str = ""
    candidate_direction_slug: str = ""


def norm_control_id(cid: str | None) -> str | None:
    if not cid or cid in {"-", "", "NA"}:
        return None
    s = str(cid).strip()
    s = re.sub(r"([A-Z]{2})-0?(\d+)", lambda m: f"{m.group(1)}-{int(m.group(2))}", s)
    s = re.sub(r"\(\s*0?\s*(\d+)\s*\)", lambda m: f"({int(m.group(1))})", s)
    s = re.sub(r"\s+\(", "(", s)
    return s


norm = norm_control_id


def family(cid: str) -> str:
    return cid.split("-", 1)[0]


def parent_control_id(raw: str | None) -> str | None:
    """Roll statement parts and enhancements up to the parent NIST control."""
    control_id = norm(raw)
    if not control_id:
        return None
    match = re.match(r"^([A-Z]{2}-\d+)", control_id)
    return match.group(1) if match else control_id


def classify_baseline(row: Mapping[str, Any]) -> str:
    can_inherit = str(row.get("can_be_inherited", "")).strip().lower()
    origin = row.get("control_origination") or []
    origins = origin if isinstance(origin, list) else [str(origin)]
    text = " | ".join(origins).lower()
    provider = any(
        value in text
        for value in (
            "service provider system specific",
            "inherited from pre-existing",
            "service provider corporate",
            "fully inherited",
        )
    )
    hybrid = "hybrid" in text or "shared" in text
    customer = any(
        value in text
        for value in (
            "provided by customer",
            "configured by customer",
            "customer system specific",
        )
    )
    if hybrid or (provider and customer):
        return "hybrid"
    if customer:
        return "system-specific"
    if provider or can_inherit == "yes":
        return "inherited"
    return "system-specific"


classify_cloud_gov = classify_baseline


def classify_candidate(
    row: Mapping[str, Any],
    source_key: str = "candidate_tenant_inheritance_source",
) -> str:
    source = str(row.get(source_key, "")).strip().lower()
    if source.startswith("fully inherited"):
        return "inherited"
    if source.startswith("hybrid"):
        return "hybrid"
    return "system-specific"


def _load(
    path: Path,
    id_key: str,
    classifier: Callable[[Mapping[str, Any]], str],
) -> tuple[int, int, dict[str, str]]:
    rows = (yaml.safe_load(path.read_text()) or {}).get("controls") or []
    detailed: set[str] = set()
    controls: dict[str, str] = {}
    for row in rows:
        detailed_id = norm(row.get(id_key) or row.get("control_id"))
        control_id = parent_control_id(detailed_id)
        if not detailed_id or not control_id:
            continue
        detailed.add(detailed_id)
        responsibility = classifier(row)
        current = controls.get(control_id)
        if current is None or RANK[responsibility] > RANK[current]:
            controls[control_id] = responsibility
    return len(rows), len(detailed), controls


def compute(contract: ControlDeltaPaasContract) -> dict[str, Any]:
    base_label = contract.baseline_label
    cand_label = contract.candidate_label
    base_slug = contract.baseline_direction_slug or base_label.replace("_", "-")
    cand_slug = contract.candidate_direction_slug or cand_label.replace("_", "-")

    base_rows, base_detailed, base = _load(
        contract.baseline_path,
        contract.baseline_id_key,
        classify_baseline,
    )
    cand_rows, cand_detailed, cand = _load(
        contract.candidate_path,
        contract.candidate_id_key,
        lambda row: classify_candidate(row, contract.candidate_source_key),
    )
    shared = set(base) & set(cand)
    base_only = set(base) - set(cand)
    cand_only = set(cand) - set(base)
    rows = []
    for control_id in sorted(set(base) | set(cand), key=lambda value: (family(value), value)):
        base_resp = base.get(control_id, "not-covered")
        cand_resp = cand.get(control_id, "not-covered")
        if base_resp == "not-covered":
            direction = f"{cand_slug}-only"
        elif cand_resp == "not-covered":
            direction = f"{base_slug}-only"
        elif RANK[base_resp] < RANK[cand_resp]:
            direction = f"lower-on-{base_slug}"
        elif RANK[cand_resp] < RANK[base_resp]:
            direction = f"lower-on-{cand_slug}"
        else:
            direction = "same"
        rows.append(
            {
                "control_id": control_id,
                "family": family(control_id),
                f"{base_label}_responsibility": base_resp,
                f"{cand_label}_responsibility": cand_resp,
                "direction": direction,
            }
        )

    def summary(source: dict[str, str], source_rows: int, detailed: int) -> dict[str, int]:
        counts = Counter(source.values())
        return {
            "source_rows": source_rows,
            "detailed_unique_ids": detailed,
            "parent_controls": len(source),
            "inherited": counts["inherited"],
            "hybrid": counts["hybrid"],
            "system_specific": counts["system-specific"],
            "residual": counts["hybrid"] + counts["system-specific"],
        }

    return {
        "method": (
            "Statement parts and enhancements roll up to the parent control; the "
            "highest tenant burden wins within each platform."
        ),
        base_label: summary(base, base_rows, base_detailed),
        cand_label: summary(cand, cand_rows, cand_detailed),
        "crosswalk": {
            "shared": len(shared),
            f"{base_label}_only": len(base_only),
            f"{cand_label}_only": len(cand_only),
            f"shared_lower_on_{base_label}": sum(
                RANK[base[item]] < RANK[cand[item]] for item in shared
            ),
            f"shared_lower_on_{cand_label}": sum(
                RANK[cand[item]] < RANK[base[item]] for item in shared
            ),
            "shared_same": sum(base[item] == cand[item] for item in shared),
            "responsibility_flips": sum(base[item] != cand[item] for item in shared),
            f"{base_label}_only_by_family": dict(
                sorted(Counter(family(item) for item in base_only).items())
            ),
            f"{cand_label}_only_by_family": dict(
                sorted(Counter(family(item) for item in cand_only).items())
            ),
        },
        "rows": rows,
    }


def to_csv(
    result: Mapping[str, Any],
    contract: ControlDeltaPaasContract | None = None,
) -> str:
    output = io.StringIO()
    rows = result.get("rows") or []
    if contract is not None:
        fieldnames: tuple[str, ...] = (
            "control_id",
            "family",
            f"{contract.baseline_label}_responsibility",
            f"{contract.candidate_label}_responsibility",
            "direction",
        )
    elif rows:
        fieldnames = tuple(rows[0].keys())
    else:
        tier_keys = [k for k in result.keys() if k not in {"method", "crosswalk", "rows"}]
        fieldnames = (
            "control_id",
            "family",
            *(f"{k}_responsibility" for k in tier_keys),
            "direction",
        )
    writer = csv.DictWriter(
        output,
        lineterminator="\n",
        fieldnames=fieldnames,
    )
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def run_cli(
    contract: ControlDeltaPaasContract,
    argv: Sequence[str] | None = None,
    *,
    description: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=description or __doc__)
    parser.add_argument("--csv", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    result = compute(contract)
    output = to_csv(result, contract) if args.csv else json.dumps(result, indent=2)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(output)
        print(f"Wrote {path}")
    else:
        print(output)
    return 0
