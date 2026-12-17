"""Synthetic engine tests for leverage_cdx."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import leverage_cdx as lc


def _contract(tmp_path: Path) -> lc.LeverageCdxContract:
    systems_dir = tmp_path / "systems"
    tiers_dir = tmp_path / "tiers"
    build_systems = tmp_path / "build"
    systems_dir.mkdir(parents=True, exist_ok=True)
    tiers_dir.mkdir(parents=True, exist_ok=True)

    (tiers_dir / "paas-tier.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "name": "Policy",
                        "paas_tenant_inheritance_source": "Fully Inherited",
                    },
                    {
                        "control_id": "AC-2",
                        "name": "Accounts",
                        "paas_tenant_inheritance_source": "Hybrid",
                    },
                ]
            }
        )
    )
    (tiers_dir / "gsa-pages.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "SC-8",
                        "name": "Transmission Confidentiality",
                        "control_origination": ["Fully Inherited"],
                    }
                ]
            }
        )
    )

    def _stamp(slug: str, cdx: dict[str, Any]) -> None:
        cdx["serialNumber"] = f"urn:uuid:synthetic-{slug}"

    return lc.LeverageCdxContract(
        systems_dir=systems_dir,
        tiers_dir=tiers_dir,
        build_systems=build_systems,
        structured_columns={"paas_tenant": ("paas_tenant", "paas_tenant_inheritance_source")},
        legacy_origination=frozenset({"gsa_pages"}),
        stamp_metadata=_stamp,
    )


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        lc.LeverageCdxContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.tiers_dir = tmp_path / "other"  # type: ignore[misc]


def test_build_cdx_structured_and_legacy_tiers(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    cfg = {
        "system": {
            "slug": "demo-app",
            "name": "Demo Application",
            "short_name": "demo",
            "service_model": "PaaS",
            "fips_impact": "Moderate",
        },
        "leverages": [
            {
                "tier": "paas-tier",
                "role": "Managed PaaS",
                "column_prefix": "paas_tenant",
                "max_flows": 1,
            },
            {
                "tier": "gsa-pages",
                "role": "Static Hosting",
                "column_prefix": "gsa_pages",
            },
        ],
    }
    cdx = lc.build_cdx(cfg, contract)
    assert cdx["serialNumber"] == "urn:uuid:synthetic-demo-app"
    bp = cdx["blueprints"][0]
    assert bp["name"] == "Demo Application"
    assert len(bp["zones"]) == 3
    assert len(bp["assets"]) == 3
    assert len(bp["flows"]) == 2
    assert bp["flows"][0]["name"] == "AC-1 (fully-inherited)"
    assert bp["flows"][1]["name"] == "SC-8 (fully-inherited)"

    rendered = json.loads(lc.render_cdx(cdx))
    assert rendered["serialNumber"] == "urn:uuid:synthetic-demo-app"


def test_build_cdx_rejects_invalid_configs(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    with pytest.raises(SystemExit, match="system.slug"):
        lc.build_cdx({}, contract)
    with pytest.raises(SystemExit, match="no `leverages:`"):
        lc.build_cdx({"system": {"slug": "demo"}}, contract)
    with pytest.raises(SystemExit, match="Unsupported column_prefix"):
        lc.build_cdx(
            {
                "system": {"slug": "demo"},
                "leverages": [{"tier": "paas-tier", "column_prefix": "unknown"}],
            },
            contract,
        )
