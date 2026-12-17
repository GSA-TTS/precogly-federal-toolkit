from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from precogly_toolkit.owasp_tm_export import (
    DEFAULT_SCHEMA,
    OwaspExportContract,
    effective_trust_level,
    load_export_config,
    project_owasp_model,
    run_cli,
    validate_owasp_projection,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        OwaspExportContract()  # type: ignore[call-arg]
    contract = OwaspExportContract(
        default_in=Path("in.json"),
        default_out=Path("out.json"),
        default_schema=DEFAULT_SCHEMA,
        default_schema_config=Path("cfg.yaml"),
    )
    with pytest.raises(FrozenInstanceError):
        contract.default_schema = "other"  # type: ignore[misc]


def test_project_validate_and_cli(tmp_path: Path) -> None:
    cdx = {
        "version": 1,
        "blueprints": [
            {
                "name": "Synthetic System",
                "zones": [
                    {"bom-ref": "zone-root", "name": "Root", "trustLevel": 30},
                    {
                        "bom-ref": "zone-app",
                        "name": "App",
                        "trustLevel": 80,
                        "parentZone": "zone-root",
                    },
                ],
                "assets": [
                    {"bom-ref": "asset-a", "name": "Service A", "zone": "zone-app"},
                    {"bom-ref": "asset-b", "name": "Service B", "zone": "zone-app"},
                ],
                "flows": [
                    {
                        "bom-ref": "flow-ab",
                        "source": "asset-a",
                        "destination": "asset-b",
                        "authMechanism": "mtls",
                    }
                ],
            }
        ],
        "threats": {
            "threats": [
                {
                    "bom-ref": "threat-1",
                    "name": "Spoofing",
                    "affectedAssets": ["asset-a"],
                    "affectedFlows": ["flow-ab"],
                    "mitigations": ["ctrl-1"],
                }
            ]
        },
        "controls": [
            {
                "bom-ref": "ctrl-1",
                "name": "AC-2",
                "status": "implemented",
                "mitigations": ["threat-1"],
            }
        ],
    }

    zones = {z["bom-ref"]: z for z in cdx["blueprints"][0]["zones"]}
    assert effective_trust_level("zone-app", zones) == 30

    model = project_owasp_model(cdx, schema="urn:synthetic:schema")
    assert validate_owasp_projection(model) == []
    assert model["data_flows"][0]["auth_mechanism"] == "mtls"

    in_path = tmp_path / "model.cdx.json"
    out_path = tmp_path / "owasp.json"
    cfg_path = tmp_path / "owasp-export.yaml"
    in_path.write_text(json.dumps(cdx), encoding="utf-8")
    cfg_path.write_text(
        "schema_uri: urn:synthetic:schema\nstrict_local_validation: false\n",
        encoding="utf-8",
    )
    assert load_export_config(cfg_path)["schema_uri"] == "urn:synthetic:schema"

    contract = OwaspExportContract(
        default_in=in_path,
        default_out=out_path,
        default_schema=DEFAULT_SCHEMA,
        default_schema_config=cfg_path,
        repo_root=tmp_path,
    )
    run_cli(contract, [])
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written["$schema"] == "urn:synthetic:schema"
    assert written["name"] == "Synthetic System"
