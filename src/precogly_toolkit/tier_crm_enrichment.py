"""Enrich tier CRM seed YAMLs with tenant-responsibility prose from a raw CSV.

Engine only: consumers supply the source CSV path and target tier metadata
through a required :class:`TierCrmEnrichmentContract`.
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "TierCrmEnrichmentContract",
    "_LiteralStr",
    "_enrich_row",
    "_literal_representer",
    "_load_prose",
    "_norm_ctrl",
    "_to_literal_strs",
    "enrich_row",
    "enrich_tier",
    "load_prose",
    "norm_ctrl",
    "run_cli",
]


@dataclass(frozen=True)
class TierCrmEnrichmentContract:
    """Consumer contract for enriching tier CRM seed YAMLs from a raw CSV."""

    raw_csv: Path
    tier_targets: Mapping[str, Mapping[str, Any]]
    repo_root: Path | None = None
    csv_help: str = "Source Tenant Responsible Controls CSV"


def _norm_ctrl(raw: str) -> str:
    """Normalise 'AC-02(1)' or 'AC-2(01)' → 'AC-2(1)'."""
    if not raw:
        return ""
    m = re.match(r"^([A-Z]{2})-?0*(\d+)(?:\((\d+)\))?", raw.strip().upper())
    if not m:
        return raw.strip().upper()
    fam, num, enh = m.group(1), int(m.group(2)), m.group(3)
    if enh is not None:
        return f"{fam}-{num}({int(enh)})"
    return f"{fam}-{num}"


norm_ctrl = _norm_ctrl


def _load_prose(csv_path: Path) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    with csv_path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            key = _norm_ctrl(r.get("Control_ID_2") or r.get("Control_ID") or "")
            if not key:
                continue
            prose = (r.get("Description ") or r.get("Description") or "").strip()
            rows[key] = {
                "prose": prose,
                "description": (
                    r.get("Control Name - all controls listed apply to Tenant") or ""
                ).strip(),
                "low": (r.get("GSA Low Impact Baseline") or "").strip(),
                "mod": (r.get("GSA Moderate Impact Baseline") or "").strip(),
                "privacy": (r.get("Privacy Related") or "").strip(),
            }
    return rows


load_prose = _load_prose


class _LiteralStr(str):
    pass


def _literal_representer(dumper: Any, data: str) -> Any:
    if "\n" in data or len(data) > 80:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


yaml.add_representer(_LiteralStr, _literal_representer)


def _to_literal_strs(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _to_literal_strs(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_literal_strs(v) for v in obj]
    if isinstance(obj, str) and ("\n" in obj or len(obj) > 100):
        return _LiteralStr(obj)
    return obj


def _enrich_row(row: dict[str, Any], prose: Mapping[str, Any], key: str) -> bool:
    """Insert prose fields into `row` in a stable position. Return True if changed."""
    changed = False
    updates: dict[str, str] = {}
    if prose["prose"]:
        updates[key] = prose["prose"]
    if prose["low"]:
        updates["gsa_low_baseline"] = "X" if prose["low"].upper() == "X" else prose["low"]
    if prose["mod"]:
        updates["gsa_moderate_baseline"] = "X" if prose["mod"].upper() == "X" else prose["mod"]
    if prose["privacy"] and prose["privacy"].upper() not in {"NA", "N/A", ""}:
        updates["privacy_related"] = prose["privacy"]

    for k, v in updates.items():
        if row.get(k) != v:
            row[k] = v
            changed = True
    return changed


enrich_row = _enrich_row


def _display_path(path: Path, repo_root: Path | None) -> Path:
    if repo_root is not None:
        try:
            return path.relative_to(repo_root)
        except ValueError:
            return path
    return path


def enrich_tier(
    target: Mapping[str, Any],
    prose_by_ctrl: Mapping[str, Mapping[str, Any]],
    *,
    repo_root: Path | None = None,
) -> tuple[int, int]:
    """Return (rows_changed, rows_matched)."""
    path: Path = target["path"]
    key = target["responsibility_key"]
    match_key = target["match_key"]

    if not path.exists():
        print(f"skip: {path} does not exist", file=sys.stderr)
        return 0, 0

    with path.open() as f:
        data = yaml.safe_load(f) or {}

    controls = data.get("controls") or []
    changed = 0
    matched = 0

    for row in controls:
        cid_source = row.get(match_key) or row.get("control_id") or ""
        cid = _norm_ctrl(cid_source)
        prose = prose_by_ctrl.get(cid)
        if not prose:
            cid = _norm_ctrl(row.get("control_id") or "")
            prose = prose_by_ctrl.get(cid)
            if not prose:
                continue
        matched += 1
        if _enrich_row(row, prose, key):
            changed += 1

    disp = _display_path(path, repo_root)
    if changed == 0:
        print(f"unchanged: {disp} ({matched} matched)")
        return 0, matched

    payload = _to_literal_strs(data)
    with path.open("w", encoding="utf-8") as f:
        yaml.dump(
            payload,
            f,
            default_flow_style=False,
            allow_unicode=True,
            width=120,
            sort_keys=False,
        )
    print(f"wrote {disp} — {changed} rows updated / {matched} matched")
    return changed, matched


def run_cli(
    contract: TierCrmEnrichmentContract,
    argv: Sequence[str] | None = None,
    *,
    description: str | None = None,
) -> int:
    ap = argparse.ArgumentParser(description=description or __doc__)
    ap.add_argument(
        "--csv",
        default=str(contract.raw_csv),
        help=contract.csv_help,
    )
    ap.add_argument(
        "--tier",
        choices=list(contract.tier_targets) + ["all"],
        default="all",
        help="Which tier YAML(s) to enrich",
    )
    args = ap.parse_args(argv)

    csv_path = Path(args.csv)
    if not csv_path.exists():
        print(f"CSV not found: {csv_path}", file=sys.stderr)
        return 1

    prose = _load_prose(csv_path)
    print(f"loaded {len(prose)} tenant-responsibility rows from {csv_path.name}")

    tiers = [args.tier] if args.tier != "all" else list(contract.tier_targets)
    total_changed = 0
    for t in tiers:
        c, _ = enrich_tier(
            contract.tier_targets[t],
            prose,
            repo_root=contract.repo_root,
        )
        total_changed += c
    if total_changed == 0:
        print("no changes needed")
    return 0
