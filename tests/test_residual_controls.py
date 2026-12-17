"""Synthetic engine tests for residual_controls."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit import residual_controls as rc


def _contract(tmp_path: Path) -> rc.ResidualControlsContract:
    return rc.ResidualControlsContract(
        tiers_dir=tmp_path,
        tier_meta={
            "gsa-pages": {"service_model": "PaaS", "label": "GSA Pages"},
            "fcs-core": {"service_model": "Common", "label": "FCS Core"},
            "caas": {"service_model": "CaaS", "label": "FCS CaaS"},
        },
    )


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        rc.ResidualControlsContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.tiers_dir = tmp_path / "other"  # type: ignore[misc]


def test_norm_control_id_and_family() -> None:
    assert rc.norm_control_id(None) is None
    assert rc.norm_control_id("-") is None
    assert rc.norm_control_id("AC-02") == "AC-2"
    assert rc.norm_control_id("AC-2(01)") == "AC-2(1)"
    assert rc.norm_control_id("MA-3(0 2)") == "MA-3(2)"
    assert rc.norm_control_id("SC-12 (1)") == "SC-12(1)"
    assert rc.family("AC-2(1)") == "AC"


def test_row_to_control_origination_and_tenant_buckets() -> None:
    inh = rc._row_to_control(
        "gsa-pages",
        "PaaS",
        {
            "control_id": "AC-02",
            "name": "Account Management",
            "can_be_inherited": "No",
            "control_origination": ["Service Provider System Specific (cloud.gov)"],
            "customer_responsibility": "Provider managed.",
        },
    )
    assert inh is not None
    assert inh.responsibility == "inherited"
    assert inh.rationale == "Provider managed."

    hyb = rc._row_to_control(
        "gsa-pages",
        "PaaS",
        {
            "control_id": "AC-22",
            "control_origination": [
                "Service Provider System Specific",
                "Provided by Customer",
            ],
        },
    )
    assert hyb is not None
    assert hyb.responsibility == "hybrid"


def test_load_summarise_always_residual_and_renderers(tmp_path: Path) -> None:
    (tmp_path / "gsa-pages.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "name": "Policy",
                        "can_be_inherited": "No",
                        "control_origination": ["Provided by Customer"],
                        "customer_responsibility": "Write policy.",
                    },
                    {
                        "control_id": "PE-1",
                        "name": "Physical",
                        "can_be_inherited": "Yes",
                        "control_origination": ["Fully Inherited"],
                    },
                ]
            }
        )
    )
    (tmp_path / "fcs-core.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "name": "Policy",
                        "inheritance_type": "System Specific",
                        "fcs_core_tenant_responsibility": "Tenant policy.",
                    }
                ]
            }
        )
    )
    (tmp_path / "caas.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "name": "Policy",
                        "caas_tenant_inheritance_source": "Hybrid",
                        "caas_tenant_responsibility": "Shared policy.",
                    }
                ]
            }
        )
    )

    contract = _contract(tmp_path)
    all_tiers = rc.load_all_tiers(contract)
    summaries = rc.summarise(all_tiers, contract)
    always = rc.always_residual(all_tiers)

    assert always == ["AC-1"]
    by_tier = {s.tier: s for s in summaries}
    assert by_tier["gsa-pages"].residual_total == 1
    assert by_tier["gsa-pages"].inherited == 1
    assert by_tier["caas"].hybrid == 1

    md = rc.to_markdown(summaries, all_tiers, always, contract)
    assert "# Residual Controls by Inheritance Model" in md
    assert "- **AC**: AC-1" in md

    csv_text = rc.to_csv(all_tiers, contract)
    assert "gsa-pages,PaaS,AC-1,AC,Policy,system-specific,true" in csv_text

    payload = json.loads(rc.to_json(summaries, all_tiers, always))
    assert payload["always_residual"] == ["AC-1"]
