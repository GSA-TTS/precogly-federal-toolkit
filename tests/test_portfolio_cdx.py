"""Engine tests for portfolio-level CycloneDX BOM generation (synthetic fixtures)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import portfolio_cdx as pc


def _contract(tmp_path: Path, **overrides: Any) -> pc.PortfolioCdxContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_catalog": tmp_path / "catalog" / "index.yaml",
        "default_out": tmp_path / "build" / "catalog.cdx.json",
        "serial": lambda ns, _payload: f"urn:uuid:synthetic-{ns}",
        "timestamp": lambda millis=False: (
            "2026-01-01T00:00:00.000Z" if millis else "2026-01-01T00:00:00Z"
        ),
    }
    values.update(overrides)
    return pc.PortfolioCdxContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        pc.PortfolioCdxContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pc.build_portfolio_cdx({})  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pc.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.default_out = tmp_path / "other.json"  # type: ignore[misc]


def test_target_slug_resolution_is_deterministic() -> None:
    slugs = {
        "agency-pages-ssp-2026",
        "agency-pages-hosting-baseline",
        "cloud-platform-v1",
    }
    assert pc._target_slug("AGY", slugs, "agency-pages-ssp-2026") == "external:agy"
    assert pc._target_slug("Agency Pages", slugs, "cloud-platform-v1") == "agency-pages-ssp-2026"
    assert (
        pc._target_slug("agency-pages-ssp-2026", slugs, "agency-pages-ssp-2026")
        != "agency-pages-ssp-2026"
    )


def test_build_portfolio_cdx_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    contract = _contract(tmp_path)

    assert pc.main(contract, []) == 2
    assert "FAIL: catalog not found" in capsys.readouterr().err

    catalog_data = {
        "catalog": {
            "metadata_source": "data/catalog/archive-system-metadata.yaml",
            "systems": [
                {
                    "slug": "sys-alpha",
                    "name": "Alpha System",
                    "data_sensitivity": "Moderate",
                    "status": "operational",
                    "organization": "org-a",
                    "system_id": "SYS-001",
                    "stats": {
                        "threats": 5,
                        "countermeasures": 12,
                        "inheritance_entries": 2,
                    },
                    "artifacts": {
                        "cdx": "build/systems/sys-alpha/sys-alpha.cdx.json",
                        "pack": "build/systems/sys-alpha/pack",
                    },
                    "relationships": [
                        {"type": "depends_on", "target": "sys-beta", "mode": "inherited"},
                        {"type": "depends_on", "target": "ExtIdP", "mode": "shared"},
                    ],
                },
                {
                    "slug": "sys-beta",
                    "name": "Beta System",
                    "stats": {},
                    "artifacts": {},
                    "relationships": [],
                },
            ],
            "skipped": [
                {
                    "system": "sys-skipped",
                    "reason": "empty",
                    "vault_path": "archive://oscal-vault/examples/vault/sys-skipped",
                }
            ],
        }
    }
    contract.default_catalog.parent.mkdir(parents=True, exist_ok=True)
    contract.default_catalog.write_text(yaml.safe_dump(catalog_data), encoding="utf-8")

    rc = pc.main(contract, [])
    assert rc == 0
    assert (
        "Wrote build/catalog.cdx.json (2 blueprints, 1 dependency edges)" in capsys.readouterr().out
    )

    bom = json.loads(contract.default_out.read_text(encoding="utf-8"))
    assert bom["serialNumber"] == "urn:uuid:synthetic-portfolio-cdx"
    assert bom["metadata"]["timestamp"] == "2026-01-01T00:00:00.000Z"
    assert len(bom["blueprints"]) == 2
    assert bom["dependencies"] == [
        {
            "ref": "system:sys-alpha",
            "dependsOn": ["external:extidp", "system:sys-beta"],
        }
    ]
