from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit.control_identity import canonical_control_id
from precogly_toolkit.system_crm_validation import (
    SystemCrmValidationContract,
    is_legacy_canonical_index,
    run_cli,
    validate_index,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "system-crm.schema.json"


def _contract(tmp_path: Path) -> SystemCrmValidationContract:
    return SystemCrmValidationContract(
        repo_root=tmp_path,
        default_system="alpha-sync",
        schema_path=SCHEMA_PATH,
        canonical_control_id=canonical_control_id,
    )


def test_contract_requires_consumer_values(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        SystemCrmValidationContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.default_system = "other"  # type: ignore[misc]


def test_validate_index_and_legacy_detection(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    assert is_legacy_canonical_index(
        {"controls": [{"control_id": "AC-1", "sources": ["provider-a"]}]}
    )
    assert not is_legacy_canonical_index({})

    crm_dir = tmp_path / "data" / "systems" / "alpha-sync" / "crm"
    crm_dir.mkdir(parents=True)
    (crm_dir / "provider-a.yaml").write_text(
        yaml.safe_dump(
            {"controls": [{"control_id": "AC-2", "name": "Account Management"}]},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    index_path = crm_dir / "index.yaml"
    index_data = {
        "schema_version": 1,
        "system": "alpha-sync",
        "reviewed_at": "2026-01-01",
        "sources": {"sspp": {"file": "synthetic.docx"}},
        "providers": {
            "provider-a": {
                "name": "Provider A",
                "crm_status": "tenant-crm-only",
                "crm_source": "provider-a.yaml",
                "crm_version": "v1",
                "authorization_id": None,
                "note": "Synthetic provider extract.",
            }
        },
        "acceptance_rule": "No inheritance is accepted without a current provider CRM.",
        "count": 1,
        "controls": [
            {
                "control_id": "AC-2",
                "name": "Account Management",
                "classification": "hybrid",
                "implementation_state": "implemented",
                "provider_inheritance": "pending-provider-evidence",
                "tenant_obligation": "confirmed-by-crm",
                "providers": ["provider-a"],
                "crm_sources": ["provider-a"],
                "sspp_stated": {
                    "inheritance_type": "Hybrid",
                    "providing_service": "Provider A",
                    "details_below": True,
                },
                "evidence_refs": ["data/systems/alpha-sync/system.yaml"],
            }
        ],
    }
    index_path.write_text(yaml.safe_dump(index_data, sort_keys=False), encoding="utf-8")
    assert validate_index(index_path, contract) == []
    assert run_cli(contract, []) == 0
