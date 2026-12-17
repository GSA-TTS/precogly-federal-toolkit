from __future__ import annotations

import json
from pathlib import Path

import pytest

from precogly_toolkit.control_zone_associations import (
    ControlZoneAssociationsContract,
    build_associations,
    run_cli,
    to_csv,
    to_markdown,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        ControlZoneAssociationsContract()  # type: ignore[call-arg]


def _cdx() -> dict:
    return {
        "blueprints": [
            {
                "zones": [
                    {"bom-ref": "zone-public", "name": "Public"},
                    {"bom-ref": "zone-app", "name": "Application"},
                ],
                "assets": [
                    {"bom-ref": "asset-user", "zone": "zone-public"},
                    {"bom-ref": "asset-app", "zone": "zone-app"},
                ],
                "flows": [
                    {
                        "bom-ref": "flow-user-app",
                        "source": "asset-user",
                        "destination": "asset-app",
                    }
                ],
            }
        ],
        "threats": {
            "threats": [
                {
                    "bom-ref": "threat-auth",
                    "affectedAssets": ["asset-app"],
                    "affectedFlows": ["flow-user-app"],
                }
            ]
        },
        "controls": [
            {
                "bom-ref": "control-ac-2",
                "name": "Account Management",
                "mitigations": ["threat-auth"],
                "properties": [{"name": "ctrl:id", "value": "AC-2"}],
            }
        ],
    }


def test_build_associations_and_cli(tmp_path: Path) -> None:
    cdx_path = tmp_path / "model.cdx.json"
    cdx_path.write_text(json.dumps(_cdx()), encoding="utf-8")
    contract = ControlZoneAssociationsContract(default_cdx=cdx_path)

    rows = build_associations(_cdx())
    assert len(rows) == 1
    row = rows[0]
    assert row.control_ids == ["AC-2"]
    assert row.threat_refs == ["threat-auth"]
    assert row.flow_refs == ["flow-user-app"]
    assert row.asset_refs == ["asset-app", "asset-user"]
    assert row.zone_refs == ["zone-app", "zone-public"]
    assert row.unresolved_refs == []

    md_out = tmp_path / "out.md"
    csv_out = tmp_path / "out.csv"
    assert run_cli(contract, ["--out", str(md_out), "--csv", str(csv_out)]) == 0
    assert md_out.read_text(encoding="utf-8") == to_markdown(rows)
    assert csv_out.read_text(encoding="utf-8") == to_csv(rows)
