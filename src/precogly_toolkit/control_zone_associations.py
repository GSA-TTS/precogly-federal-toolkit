"""Report indirect control-to-zone associations from Precogly CDX.

Controls are associated to zones through the existing graph:
control -> mitigated threat -> affected assets/flows -> asset zones.

Engine only: consumers supply default paths through a required
:class:`ControlZoneAssociationsContract`.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "ControlZoneAssociation",
    "ControlZoneAssociationsContract",
    "build_associations",
    "run_cli",
    "to_csv",
    "to_markdown",
]


@dataclass(frozen=True)
class ControlZoneAssociationsContract:
    """Consumer contract for control-to-zone association reporting."""

    default_cdx: Path


@dataclass(frozen=True)
class ControlZoneAssociation:
    control_ref: str
    control_name: str
    control_ids: list[str]
    threat_refs: list[str]
    asset_refs: list[str]
    flow_refs: list[str]
    zone_refs: list[str]
    unresolved_refs: list[str]


def _prop_values(item: dict[str, Any], name: str) -> list[str]:
    return [
        str(p.get("value"))
        for p in item.get("properties", [])
        if p.get("name") == name and p.get("value")
    ]


def _asset_zones(bp: dict[str, Any]) -> dict[str, str]:
    return {
        asset["bom-ref"]: asset.get("zone", "")
        for asset in bp.get("assets", [])
        if asset.get("bom-ref")
    }


def _flow_index(bp: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {flow["bom-ref"]: flow for flow in bp.get("flows", []) if flow.get("bom-ref")}


def _refs_for_threat(threat: dict[str, Any]) -> tuple[set[str], set[str]]:
    assets = set(threat.get("affectedAssets", []) or [])
    flows = set(threat.get("affectedFlows", []) or [])
    return assets, flows


def build_associations(cdx: dict[str, Any]) -> list[ControlZoneAssociation]:
    bp = cdx["blueprints"][0]
    asset_zones = _asset_zones(bp)
    zone_refs = {str(zone["bom-ref"]) for zone in bp.get("zones", []) if zone.get("bom-ref")}
    flows = _flow_index(bp)
    threats = {
        threat["bom-ref"]: threat
        for threat in (cdx.get("threats", {}) or {}).get("threats", [])
        if threat.get("bom-ref")
    }
    rows: list[ControlZoneAssociation] = []
    for control in cdx.get("controls", []) or []:
        threat_refs = sorted(ref for ref in control.get("mitigations", []) if ref in threats)
        assets: set[str] = set(control.get("appliesTo", []) or [])
        flow_refs: set[str] = set()
        unresolved: set[str] = set()
        zones: set[str] = set()
        for threat_ref in threat_refs:
            threat_assets, threat_flows = _refs_for_threat(threats[threat_ref])
            assets.update(threat_assets)
            flow_refs.update(threat_flows)
        for ref in list(assets):
            if ref in flows:
                flow_refs.add(ref)
                assets.remove(ref)
        for flow_ref in flow_refs:
            flow = flows.get(flow_ref)
            if not flow:
                unresolved.add(flow_ref)
                continue
            for endpoint in (flow.get("source"), flow.get("destination")):
                if endpoint in zone_refs:
                    zones.add(endpoint)
                elif endpoint:
                    assets.add(endpoint)
        zones.update(asset_zones[asset] for asset in assets if asset_zones.get(asset))
        unresolved.update(asset for asset in assets if asset and asset not in asset_zones)
        rows.append(
            ControlZoneAssociation(
                control_ref=str(control.get("bom-ref", "")),
                control_name=str(control.get("name", "")),
                control_ids=sorted(set(_prop_values(control, "ctrl:id"))),
                threat_refs=threat_refs,
                asset_refs=sorted(assets),
                flow_refs=sorted(flow_refs),
                zone_refs=sorted(zones),
                unresolved_refs=sorted(unresolved),
            )
        )
    return rows


def to_markdown(rows: list[ControlZoneAssociation]) -> str:
    lines = [
        "# Control To Zone Association Report",
        "",
        "| Control | NIST IDs | Zones | Assets | Flows | Unresolved |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{row.control_ref}` {row.control_name}",
                    ", ".join(row.control_ids) or "-",
                    ", ".join(row.zone_refs) or "-",
                    ", ".join(row.asset_refs) or "-",
                    ", ".join(row.flow_refs) or "-",
                    ", ".join(row.unresolved_refs) or "-",
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def to_csv(rows: list[ControlZoneAssociation]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=[
            "control_ref",
            "control_name",
            "control_ids",
            "threat_refs",
            "asset_refs",
            "flow_refs",
            "zone_refs",
            "unresolved_refs",
        ],
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        data = asdict(row)
        writer.writerow({k: ";".join(v) if isinstance(v, list) else v for k, v in data.items()})
    return buf.getvalue()


def run_cli(
    contract: ControlZoneAssociationsContract,
    argv: Sequence[str] | None = None,
    *,
    description: str | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=description or __doc__)
    parser.add_argument("--cdx", default=str(contract.default_cdx))
    parser.add_argument("--out", help="Markdown output path")
    parser.add_argument("--csv", dest="csv_out", help="CSV output path")
    args = parser.parse_args(argv)

    cdx = json.loads(Path(args.cdx).read_text())
    rows = build_associations(cdx)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(to_markdown(rows))
        print(f"Wrote {out}")
    else:
        print(to_markdown(rows), end="")
    if args.csv_out:
        csv_out = Path(args.csv_out)
        csv_out.parent.mkdir(parents=True, exist_ok=True)
        csv_out.write_text(to_csv(rows))
        print(f"Wrote {csv_out}")
    return 0
