"""Engine tests for portable Precogly seed manifest generation (synthetic fixtures)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import catalog_seed as cs


def _contract(tmp_path: Path, **overrides: Any) -> cs.CatalogSeedContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_catalog": tmp_path / "catalog" / "index.yaml",
        "default_out": tmp_path / "build" / "precogly-seed.yaml",
        "shared_packs": (
            "libraries/packs/standards/nist-800-53-r5",
            "libraries/packs/threat-libraries/synthetic-crm",
        ),
        "timestamp": lambda: "2026-01-01T00:00:00Z",
    }
    values.update(overrides)
    return cs.CatalogSeedContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        cs.CatalogSeedContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        cs.build_manifest({})  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        cs.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.default_out = tmp_path / "other.yaml"  # type: ignore[misc]


def test_criticality_and_target_resolution() -> None:
    assert cs._criticality("Low") == "low"
    assert cs._criticality("Moderate") == "medium"
    assert cs._criticality("High") == "high"
    assert cs._criticality(None) == "medium"

    slugs = [
        "agency-pages-ssp-2026",
        "agency-pages-hosting-baseline",
        "cloud-platform-v1",
    ]
    assert cs._resolve_target_slug("AGY", "agency-pages-ssp-2026", slugs) is None
    assert (
        cs._resolve_target_slug("Agency Pages", "cloud-platform-v1", slugs)
        == "agency-pages-ssp-2026"
    )
    assert (
        cs._resolve_target_slug("agency-pages-ssp-2026", "agency-pages-ssp-2026", slugs)
        != "agency-pages-ssp-2026"
    )


def test_build_manifest_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    contract = _contract(tmp_path)

    assert cs.main(contract, []) == 2
    assert "FAIL: catalog not found" in capsys.readouterr().err

    catalog_data = {
        "catalog": {
            "systems": [
                {
                    "slug": "sys-alpha",
                    "name": "Alpha System",
                    "acronym": "ALPHA",
                    "data_sensitivity": "High",
                    "status": "operational",
                    "organization": "org-a",
                    "system_id": "SYS-001",
                    "tags": ["tier1"],
                    "compliance_frameworks": ["nist-800-53-r5"],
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
                    "relationships": [],
                },
            ]
        }
    }
    contract.default_catalog.parent.mkdir(parents=True, exist_ok=True)
    contract.default_catalog.write_text(yaml.safe_dump(catalog_data), encoding="utf-8")

    rc = cs.main(contract, [])
    assert rc == 0
    assert (
        "Wrote build/precogly-seed.yaml (orgsystems=2, threat_models=2, relationships=2, unresolved-targets=1)"
        in capsys.readouterr().out
    )

    manifest = yaml.safe_load(contract.default_out.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 1
    assert manifest["generated_at"] == "2026-01-01T00:00:00Z"
    assert manifest["orgsystems"][0]["criticality"] == "high"
    assert manifest["relationships"] == [
        {
            "type": "depends_on",
            "source": "sys-alpha",
            "target": "sys-beta",
            "mode": "inherited",
            "resolved": True,
        },
        {
            "type": "depends_on",
            "source": "sys-alpha",
            "target": "external:ExtIdP",
            "mode": "shared",
            "resolved": False,
        },
    ]
