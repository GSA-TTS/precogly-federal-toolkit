"""Generate a Precogly-native CycloneDX threat-model skeleton from leveraged tiers.

Engine only: consumers supply tier directories, column mappings, and serial
stamping through a required :class:`LeverageCdxContract`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "CDX_SPEC_VERSION",
    "LeverageCdxContract",
    "_classify_inheritance",
    "_control_family",
    "_extract_control_flows",
    "_load_yaml",
    "_slugify",
    "build_cdx",
    "render_cdx",
]

CDX_SPEC_VERSION = "2.0"


@dataclass(frozen=True)
class LeverageCdxContract:
    """Consumer contract for leverage-config CycloneDX skeleton generation."""

    systems_dir: Path
    tiers_dir: Path
    build_systems: Path
    structured_columns: Mapping[str, tuple[str, str]]
    legacy_origination: frozenset[str]
    stamp_metadata: Callable[..., None]


def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "system"


def _classify_inheritance(label: str) -> str:
    if not label:
        return "system-specific"
    low = label.lower()
    if "fully inherited" in low:
        return "fully-inherited"
    if "hybrid" in low or "shared" in low:
        return "hybrid"
    return "system-specific"


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text()) or {}


def _extract_control_flows(
    tier_data: dict[str, Any],
    column_prefix: str,
    contract: LeverageCdxContract,
) -> list[tuple[str, str, str]]:
    """Return list of (control_id, control_name, inheritance-mode) tuples."""
    rows = tier_data.get("controls", [])
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    if column_prefix in contract.structured_columns:
        _, src_key = contract.structured_columns[column_prefix]
        for row in rows:
            ctrl_id = row.get("control_id")
            name = row.get("name", "")
            src = row.get(src_key, "")
            if not ctrl_id or ctrl_id in seen:
                continue
            seen.add(ctrl_id)
            out.append((ctrl_id, name, _classify_inheritance(src)))
        return out

    if column_prefix in contract.legacy_origination:
        for row in rows:
            ctrl_id = row.get("control_id")
            name = row.get("name", "")
            if not ctrl_id or ctrl_id in seen:
                continue
            seen.add(ctrl_id)
            origination = row.get("control_origination") or []
            joined = " ".join(str(x) for x in origination).lower()
            if "fully inherited" in joined:
                mode = "fully-inherited"
            elif "hybrid" in joined or "shared" in joined:
                mode = "hybrid"
            else:
                mode = "system-specific"
            out.append((ctrl_id, name, mode))
        return out

    known = sorted(list(contract.structured_columns) + list(contract.legacy_origination))
    raise SystemExit(f"Unsupported column_prefix '{column_prefix}'. Known: {known}")


def _control_family(ctrl_id: str) -> str:
    m = re.match(r"([A-Z]+)-", ctrl_id)
    return m.group(1) if m else ""


def build_cdx(cfg: dict[str, Any], contract: LeverageCdxContract) -> dict[str, Any]:
    system = cfg.get("system") or {}
    slug = system.get("slug")
    if not slug:
        raise SystemExit("Config missing required key: system.slug")
    name = system.get("name") or slug
    short = system.get("short_name") or slug

    sys_zone = f"zone-{short}"
    sys_asset = f"asset-{short}"

    zones: list[dict[str, Any]] = [
        {
            "bom-ref": sys_zone,
            "name": name,
            "type": "trust",
            "trustLevel": 40,
        }
    ]
    assets: list[dict[str, Any]] = [
        {
            "bom-ref": sys_asset,
            "name": name,
            "type": "system",
            "zone": sys_zone,
        }
    ]
    flows: list[dict[str, Any]] = []

    leverages = cfg.get("leverages") or []
    if not leverages:
        raise SystemExit("Config has no `leverages:` entries.")

    for lev in leverages:
        tier = lev.get("tier")
        role = lev.get("role") or tier
        column_prefix = lev.get("column_prefix")
        max_flows = lev.get("max_flows")

        if not tier or not column_prefix:
            raise SystemExit(
                f"Each `leverages` entry needs `tier` and `column_prefix` (got {lev!r})"
            )

        tier_path = contract.tiers_dir / f"{tier}.yaml"
        if not tier_path.exists():
            raise SystemExit(f"Tier CRM not found: {tier_path}")

        tier_data = _load_yaml(tier_path)
        prov_slug = _slugify(role)
        prov_zone = f"zone-ext-{prov_slug}"
        prov_asset = f"asset-ext-{prov_slug}"

        zones.append(
            {
                "bom-ref": prov_zone,
                "name": role,
                "type": "trust",
                "trustLevel": 10,
            }
        )
        assets.append(
            {
                "bom-ref": prov_asset,
                "name": role,
                "type": "service",
                "zone": prov_zone,
            }
        )

        rows = _extract_control_flows(tier_data, column_prefix, contract)
        if max_flows:
            rows = rows[: int(max_flows)]

        for ctrl_id, ctrl_name, mode in rows:
            flow_ref = f"flow-{prov_slug}-{_slugify(ctrl_id)}"
            flows.append(
                {
                    "bom-ref": flow_ref,
                    "name": f"{ctrl_id} ({mode})",
                    "source": prov_asset,
                    "destination": sys_asset,
                    "crosses_trust_zone": True,
                    "authenticated": True,
                    "properties": [
                        {"name": "ctrl:id", "value": ctrl_id},
                        {"name": "ctrl:name", "value": ctrl_name},
                        {"name": "ctrl:family", "value": _control_family(ctrl_id)},
                        {"name": "vault:inheritance-mode", "value": mode},
                        {"name": "vault:leveraged-from", "value": role},
                        {"name": "vault:tier", "value": tier},
                    ],
                }
            )

    cdx: dict[str, Any] = {
        "specFormat": "CycloneDX",
        "specVersion": CDX_SPEC_VERSION,
        "serialNumber": "",
        "version": 1,
        "metadata": {
            "timestamp": "1970-01-01T00:00:00Z",
            "properties": [
                {"name": "vault:system-slug", "value": slug},
                {"name": "vault:source", "value": "leverage-config"},
                {
                    "name": "vault:service-model",
                    "value": str(system.get("service_model") or ""),
                },
                {
                    "name": "vault:fips-impact",
                    "value": str(system.get("fips_impact") or ""),
                },
            ],
        },
        "blueprints": [
            {
                "bom-ref": f"blueprint-{slug}",
                "name": name,
                "modelTypes": ["data-flow"],
                "zones": zones,
                "assets": assets,
                "flows": flows,
            }
        ],
    }
    contract.stamp_metadata(slug, cdx)
    return cdx


def render_cdx(cdx: dict[str, Any]) -> str:
    return json.dumps(cdx, indent=2) + "\n"
