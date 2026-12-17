"""Synthetic engine tests for composite_overlay."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit import composite_overlay as co


def _contract(tmp_path: Path) -> co.CompositeOverlayContract:
    core_path = tmp_path / "core.yaml"
    base_path = tmp_path / "baseline.yaml"
    cand_path = tmp_path / "candidate.yaml"
    found_path = tmp_path / "foundation.yaml"

    core_path.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-2",
                        "name": "Account Management",
                        "inheritance": "Hybrid",
                        "implementation_status": "Implemented",
                        "how": "Managed via SSO.",
                    },
                    {
                        "control_id": "AC-4",
                        "name": "Information Flow Enforcement",
                        "inheritance": "Hybrid",
                        "implementation_status": "Implemented",
                    },
                ]
            }
        )
    )
    base_path.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-2",
                        "name": "Account Management",
                        "can_be_inherited": "No",
                        "control_origination": ["Provided by Customer"],
                        "customer_responsibility": "Configure repo access.",
                    },
                    {
                        "control_id": "AC-02",
                        "name": "Account Management Dup",
                        "can_be_inherited": "Yes",
                    },
                ]
            }
        )
    )
    cand_path.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "candidate_tenant": "AC-2",
                        "name": "Account Management",
                        "candidate_tenant_inheritance_source": "Hybrid",
                        "candidate_tenant_responsibility": "Configure RBAC.",
                        "implementation_status": "Implemented",
                    },
                    {
                        "candidate_tenant": "AC-4",
                        "name": "Information Flow Enforcement",
                        "candidate_tenant_inheritance_source": "Hybrid",
                    },
                    {
                        "candidate_tenant": "PT-1",
                        "name": "Privacy Policy",
                        "candidate_tenant_inheritance_source": "System Specific",
                    },
                ]
            }
        )
    )
    found_path.write_text(yaml.safe_dump({"controls": []}))

    return co.CompositeOverlayContract(
        core_crm_path=core_path,
        core_tier_label="AnalyticsCore",
        baseline_tier_path=base_path,
        candidate_tier_path=cand_path,
        foundation_tier_path=found_path,
        load_prose=lambda: {"PT-1": {"statement": "Develop privacy policy."}},
        system_label="DemoSystem",
        core_source_label="AnalyticsCore",
        baseline_tier_label="StaticPages",
        candidate_tier_label="ContainerPlatform",
        candidate_source_label="ContainerPlatform K8s",
        candidate_short_label="ContainerPlatform",
        foundation_short_label="Foundation",
    )


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        co.CompositeOverlayContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.core_tier_label = "Other"  # type: ignore[misc]


def test_compute_overlay_and_renderers(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    res = co.compute_overlay(contract, warn_dupes=True)

    assert res.baseline_unique_controls == 2
    assert res.candidate_unique_controls == 3
    assert res.net_control_delta == 1
    assert res.net_new_k8s_controls_count == 1
    assert res.core_control_count == 2

    rows_by_id = {r["control_id"]: r for r in res.rows}
    assert rows_by_id["AC-2"]["change_type"] == "responsibility-flip"
    assert rows_by_id["AC-4"]["change_type"] == "held-constant"
    assert rows_by_id["PT-1"]["change_type"] == "net-new-k8s-obligation"
    assert rows_by_id["PT-1"]["candidate_status"] == "Planned"
    assert rows_by_id["PT-1"]["nist_control_statement"] == "Develop privacy policy."

    md = co.to_markdown_summary(res, contract)
    assert "# DemoSystem Composite Control Overlay & Platforming Delta Summary" in md
    assert "AnalyticsCore" in md
    assert "ContainerPlatform" in md

    csv_str = co.to_csv_data(res, contract)
    assert "in_core_constant" in csv_str
    assert "PT-1,PT,Privacy Policy,net-new-k8s-obligation,False" in csv_str

    payload = json.loads(co.to_json(res, contract))
    assert payload["core_control_count"] == 2
