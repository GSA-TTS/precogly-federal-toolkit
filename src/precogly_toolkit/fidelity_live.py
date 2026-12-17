"""Live Precogly API fidelity report engine.

Queries a running Precogly API via an injected ``requests``-compatible session
and summarizes per-system coverage metrics against configurable thresholds.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

COLUMNS = [
    "system",
    "tm_id",
    "controls",
    "nist_id",
    "prose",
    "inherited",
    "evidence_url",
    "scenarios",
    "dfds",
    "flows",
]


@dataclass(frozen=True)
class FidelityLiveContract:
    repo_root: Path
    systems_dir: Path
    default_api_url: str
    default_thresholds: Mapping[str, int]
    load_token: Callable[[], str]
    make_session: Callable[[str], Any]


def get_sidecar_tm_ids(contract: FidelityLiveContract) -> dict[str, int]:
    """Read sidecar.yaml files to build system_name -> TM ID map."""
    result: dict[str, int] = {}
    for sidecar in contract.systems_dir.glob("*/sidecar.yaml"):
        data = yaml.safe_load(sidecar.read_text(encoding="utf-8")) or {}
        tm_id = data.get("threat_model", {}).get("id")
        if tm_id is not None:
            result[sidecar.parent.name] = int(tm_id)
    return result


def fetch_paginated(session: Any, url: str) -> list[dict]:
    results: list[dict] = []
    next_url: str | None = url
    while next_url:
        resp = session.get(next_url)
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, list):
            return data
        results.extend(data.get("results", []))
        next_url = data.get("next")
    return results


def _foreign_props(control: dict) -> dict[str, str]:
    cdx = (control.get("formatMetadata") or {}).get("cyclonedx") or {}
    props = cdx.get("foreignProperties") or cdx.get("foreign_properties") or []
    return {
        str(p.get("name")): str(p.get("value"))
        for p in props
        if isinstance(p, dict) and p.get("name")
    }


def _has_nist_id(control: dict) -> bool:
    cdx = (control.get("formatMetadata") or {}).get("cyclonedx") or {}
    if cdx.get("ctrlId") or cdx.get("ctrl_id"):
        return True
    fp = _foreign_props(control)
    if fp.get("ctrl:id"):
        return True
    bom_ref = str(cdx.get("bomRef") or cdx.get("bom_ref") or "")
    return bom_ref.startswith("control-")


def _is_inherited(control: dict) -> bool:
    if control.get("isInherited"):
        return True
    cdx = (control.get("formatMetadata") or {}).get("cyclonedx") or {}
    if cdx.get("isInherited"):
        return True
    fp = _foreign_props(control)
    return fp.get("vault:origination") in ("inherited", "shared") or fp.get(
        "crm:responsibility-source"
    ) in ("platform-inherited", "shared")


def analyze_system(session: Any, api_url: str, name: str, tm_id: int) -> dict:
    row: dict[str, Any] = {"system": name, "tm_id": tm_id}

    try:
        controls = fetch_paginated(session, f"{api_url}/api/countermeasures/?threat_model={tm_id}")
    except Exception as exc:
        row.update(
            {
                "controls": 0,
                "nist_id": 0,
                "prose": 0,
                "inherited": 0,
                "evidence_url": 0,
                "error": str(exc),
            }
        )
        return row

    row["controls"] = len(controls)
    row["nist_id"] = sum(1 for c in controls if _has_nist_id(c))
    row["prose"] = sum(1 for c in controls if c.get("countermeasureNameDisplay", "").strip())
    row["inherited"] = sum(1 for c in controls if _is_inherited(c))
    row["evidence_url"] = sum(1 for c in controls if c.get("evidenceUrl", "").strip())

    try:
        threats_resp = session.get(f"{api_url}/api/threat-models/{tm_id}/threats/")
        threats_resp.raise_for_status()
        row["scenarios"] = threats_resp.json().get("totalCount", 0)
    except Exception:
        row["scenarios"] = -1

    try:
        tm_resp = session.get(f"{api_url}/api/threat-models/{tm_id}/")
        tm_resp.raise_for_status()
        tm_json = tm_resp.json()
        dfds_list = tm_json.get("dfds") or []
        row["dfds"] = len(dfds_list)
    except Exception:
        row["dfds"] = -1
    try:
        flows = fetch_paginated(session, f"{api_url}/api/flows/?threat_model={tm_id}")
        row["flows"] = len(flows)
    except Exception:
        try:
            flows = fetch_paginated(session, f"{api_url}/api/data-flows/?threat_model={tm_id}")
            row["flows"] = len(flows)
        except Exception:
            row["flows"] = -1

    return row


def pct(n: int, total: int) -> str:
    if total == 0:
        return "n/a"
    return f"{100 * n // total}%"


def print_table(rows: list[dict]) -> None:
    header = f"{'System':<40} {'TM':>4} {'Ctrl':>5} {'NIST':>5} {'Prose':>6} {'Inh':>5} {'EvidURL':>8} {'Scen':>5} {'DFDs':>4} {'Flows':>5}"
    print(header)
    print("-" * len(header))
    for r in rows:
        ctrl = r.get("controls", 0)
        print(
            f"{r['system']:<40} {r['tm_id']:>4} "
            f"{ctrl:>5} "
            f"{pct(r.get('nist_id', 0), ctrl):>5} "
            f"{pct(r.get('prose', 0), ctrl):>6} "
            f"{pct(r.get('inherited', 0), ctrl):>5} "
            f"{pct(r.get('evidence_url', 0), ctrl):>8} "
            f"{r.get('scenarios', -1):>5} "
            f"{r.get('dfds', -1):>4} "
            f"{r.get('flows', -1):>5}"
        )


def check_thresholds(rows: list[dict], thresholds: Mapping[str, int]) -> list[str]:
    violations: list[str] = []
    for r in rows:
        ctrl = r.get("controls", 0)
        if ctrl == 0:
            continue
        nist_pct = 100 * r.get("nist_id", 0) // ctrl
        prose_pct = 100 * r.get("prose", 0) // ctrl
        if nist_pct < thresholds["nist_id_pct"]:
            violations.append(f"{r['system']}: nist_id {nist_pct}% < {thresholds['nist_id_pct']}%")
        if prose_pct < thresholds["prose_pct"]:
            violations.append(f"{r['system']}: prose {prose_pct}% < {thresholds['prose_pct']}%")
    return violations


def main(contract: FidelityLiveContract, argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Precogly import fidelity report")
    parser.add_argument("--api-url", default=contract.default_api_url)
    parser.add_argument(
        "--threshold-nist-pct",
        type=int,
        default=contract.default_thresholds["nist_id_pct"],
    )
    parser.add_argument(
        "--threshold-prose-pct",
        type=int,
        default=contract.default_thresholds["prose_pct"],
    )
    parser.add_argument(
        "--no-thresholds",
        action="store_true",
        help="Print report but never exit non-zero",
    )
    parser.add_argument("--system", help="Report only this system (by slug)")
    args = parser.parse_args(argv)

    token = contract.load_token()
    session = contract.make_session(token)

    sidecar_ids = get_sidecar_tm_ids(contract)
    if not sidecar_ids:
        sys.exit("No sidecar.yaml files found — run bulk_import_to_precogly.py first.")

    systems = (
        {args.system: sidecar_ids[args.system]}
        if args.system and args.system in sidecar_ids
        else sidecar_ids
    )

    rows = []
    for name, tm_id in sorted(systems.items()):
        sys.stderr.write(f"  analyzing {name} (TM {tm_id})…\n")
        row = analyze_system(session, args.api_url, name, tm_id)
        rows.append(row)

    print()
    print_table(rows)

    total_ctrl = sum(r.get("controls", 0) for r in rows)
    total_nist = sum(r.get("nist_id", 0) for r in rows)
    total_prose = sum(r.get("prose", 0) for r in rows)
    total_inh = sum(r.get("inherited", 0) for r in rows)
    total_ev = sum(r.get("evidence_url", 0) for r in rows)
    total_sc = sum(r.get("scenarios", 0) for r in rows)
    total_dfds = sum(max(r.get("dfds", 0), 0) for r in rows)
    total_flows = sum(max(r.get("flows", 0), 0) for r in rows)
    print("-" * 89)
    print(
        f"{'TOTAL':<40} {'':>4} "
        f"{total_ctrl:>5} "
        f"{pct(total_nist, total_ctrl):>5} "
        f"{pct(total_prose, total_ctrl):>6} "
        f"{pct(total_inh, total_ctrl):>5} "
        f"{pct(total_ev, total_ctrl):>8} "
        f"{total_sc:>5} "
        f"{total_dfds:>4} "
        f"{total_flows:>5}"
    )

    if not args.no_thresholds:
        thresholds = {
            "nist_id_pct": args.threshold_nist_pct,
            "prose_pct": args.threshold_prose_pct,
        }
        violations = check_thresholds(rows, thresholds)
        if violations:
            print("\nThreshold violations:")
            for v in violations:
                print(f"  FAIL: {v}")
            sys.exit(1)
