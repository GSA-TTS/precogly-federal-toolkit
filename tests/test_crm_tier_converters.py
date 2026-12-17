from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit.control_identity import canonical_control_id
from precogly_toolkit.crm_tier_converters import (
    CrmTierConvertersContract,
    ManagedServiceTierSpec,
    build_vpcaas_tier,
    convert_file,
    extract_cloned_tier,
    extract_managed_service_tier,
    normalize_for_lookup,
    normalize_ods_control_id,
    normalize_oscal_control_id,
    redact,
    reject_duplicate_controls,
)


def _contract(tmp_path: Path) -> CrmTierConvertersContract:
    spec = ManagedServiceTierSpec(
        tier_slug="managed-cloud-service",
        tier_name="Managed Cloud Service",
        tier_description="Synthetic managed cloud service responsibilities",
        source_sheet_label="Managed Cloud Service",
        service_column="Managed Service",
        tenant_column="Managed Tenant",
        service_inheritance_column="Managed Inheritance Source",
        tenant_inheritance_column="Managed Tenant Inheritance Source",
        cloned_tiers=(("caas", "CaaS", "Container as a Service"),),
    )
    return CrmTierConvertersContract(
        repo_root=tmp_path,
        tiers_dir=tmp_path / "data" / "tiers",
        names_json=tmp_path / "names.json",
        canonical_control_id=canonical_control_id,
        comp_def_dir=tmp_path / "comp-defs",
        managed_tier_spec=spec,
    )


def test_contract_requires_consumer_values(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        CrmTierConvertersContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.repo_root = tmp_path / "other"  # type: ignore[misc]


def test_normalizers_and_duplicate_rejection() -> None:
    assert normalize_for_lookup("AC-02 (1)") == "ac-2.1"
    assert normalize_ods_control_id("AC-02-01") == "AC-2(1)"
    assert normalize_ods_control_id("AC-02-00") == "AC-2"
    assert normalize_oscal_control_id("ac-02.01", canonical_control_id) == "AC-2(1)"
    assert redact("See https://example.org/doc and user@example.org") == (
        "See <REDACTED_URL> and <REDACTED_EMAIL>"
    )
    with pytest.raises(ValueError, match=r"duplicate canonical control ID: AC-2\(1\)"):
        reject_duplicate_controls([{"control_id": "AC-2(1)"}, {"control_id": "AC-2(1)"}])


def test_managed_and_cloned_tiers_and_oscal_conversion(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    assert contract.managed_tier_spec is not None
    col_idx = {
        "Managed Service": 7,
        "Managed Inheritance Source": 8,
        "Managed Tenant": 9,
        "Managed Tenant Inheritance Source": 10,
    }
    raw_controls = [
        (
            "AC-2",
            [
                "AC-02-00",
                "Account Management",
                "Moderate",
                "",
                "",
                "Hybrid",
                "Implemented",
                "Provider handles base IAM",
                "Core Platform",
                "Tenant manages application roles",
                "System Specific",
            ],
        )
    ]
    managed = extract_managed_service_tier(raw_controls, col_idx, contract.managed_tier_spec)
    assert managed["tier"] == "managed-cloud-service"
    assert managed["control_count"] == 1
    assert (
        managed["controls"][0]["managed-cloud-service_tenant"] == "Tenant manages application roles"
    )

    cloned = extract_cloned_tier(
        managed,
        "caas",
        "CaaS",
        "Container as a Service",
        base_slug="managed-cloud-service",
        source_label="Managed Cloud Service",
    )
    assert cloned["tier"] == "caas"
    assert cloned["controls"][0]["caas_tenant"] == "Tenant manages application roles"

    vpcaas = build_vpcaas_tier(raw_controls, col_idx)
    assert vpcaas["tier"] == "vpcaas"
    assert vpcaas["controls"][0]["vpcaas_tenant"] == "Tenant manages application roles"

    contract.names_json.write_text(json.dumps({"ac-2": "Account Management"}), encoding="utf-8")
    comp_path = tmp_path / "comp-defs" / "cloud_gov" / "component-definition.json"
    comp_path.parent.mkdir(parents=True)
    comp_path.write_text(
        json.dumps(
            {
                "component-definition": {
                    "metadata": {"title": "Cloud.gov"},
                    "components": [
                        {
                            "title": "Cloud.gov",
                            "description": "Synthetic component definition",
                            "control-implementations": [
                                {
                                    "implemented-requirements": [
                                        {
                                            "control-id": "ac-02",
                                            "description": "Customer configures org roles.",
                                            "props": [
                                                {
                                                    "name": "implementation-status",
                                                    "value": "implemented",
                                                },
                                                {
                                                    "name": "control-origination",
                                                    "value": "shared",
                                                },
                                            ],
                                        }
                                    ]
                                }
                            ],
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    out = convert_file(comp_path, {"ac-2": "Account Management"}, contract)
    assert out is not None and out.is_file()
    loaded = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert loaded["tier"] == "cloud-gov"
    assert loaded["controls"][0]["control_id"] == "AC-2"
    assert loaded["controls"][0]["can_be_inherited"] == "Partial"
