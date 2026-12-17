from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from precogly_toolkit.control_delta_tiers import (
    ControlDeltaTiersContract,
    build_baseline,
    build_tier,
    render,
    run_cli,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        ControlDeltaTiersContract()  # type: ignore[call-arg]


def _make_contract(tmp_path: Path) -> ControlDeltaTiersContract:
    baseline = tmp_path / "baseline.yaml"
    baseline.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-01",
                        "name": "Policy and Procedures",
                        "implementation_status": "Implemented",
                        "can_be_inherited": "No",
                        "control_origination": ["Service Provider System Specific (cloud.gov)"],
                    },
                    {
                        "control_id": "AC-02",
                        "name": "Account Management",
                        "implementation_status": "Implemented",
                        "can_be_inherited": "Yes",
                        "control_origination": ["Inherited"],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    tier_path = tmp_path / "alpha.yaml"
    tier_path.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "alpha_tenant": "AC-01",
                        "name": "Policy and Procedures",
                        "baseline": "Moderate",
                        "fcs_cloud_control_type": "Hybrid",
                        "implementation_status": "Implemented",
                        "alpha_inheritance_source": "Platform",
                        "alpha_tenant_inheritance_source": "Hybrid (Tenant/Provider)",
                    },
                    {
                        "control_id": "AC-2",
                        "alpha_tenant": "AC-02",
                        "name": "Account Management",
                        "baseline": "Moderate",
                        "fcs_cloud_control_type": "Inherited",
                        "implementation_status": "Implemented",
                        "alpha_inheritance_source": "Platform",
                        "alpha_tenant_inheritance_source": "Fully Inherited from Platform",
                    },
                    {
                        "control_id": "SC-7",
                        "alpha_tenant": "SC-07",
                        "name": "Boundary Protection",
                        "baseline": "Moderate",
                        "fcs_cloud_control_type": "System Specific",
                        "implementation_status": "Planned",
                        "alpha_inheritance_source": "Tenant",
                        "alpha_tenant_inheritance_source": "Tenant System Specific",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    return ControlDeltaTiersContract(
        baseline_path=baseline,
        baseline_label="Baseline Pages",
        tier_paths={"alpha": tier_path},
        tier_labels={"alpha": "Alpha Tier"},
        shared_component_note="Scope note: synthetic test fixture.",
        default_tier="alpha",
    )


def test_build_and_render_control_delta_tiers(tmp_path: Path) -> None:
    contract = _make_contract(tmp_path)
    gp = build_baseline(contract)
    tier = build_tier(contract, "alpha")

    assert set(gp) == {"AC-1", "AC-2"}
    assert set(tier) == {"AC-1", "AC-2", "SC-7"}
    assert gp["AC-1"]["responsibility"] == "tenant-system-specific"
    assert tier["AC-1"]["responsibility"] == "hybrid-tenant"
    assert gp["AC-2"]["responsibility"] == "inherited"
    assert tier["AC-2"]["responsibility"] == "inherited"

    md = render(gp, tier, "alpha", True, contract)
    assert "# Control delta - website hosting: Baseline Pages vs. FCS Alpha Tier tenant" in md
    assert "| SC-7 | Boundary Protection | System Specific | Tenant System Specific |" in md
    assert "| AC-1 | Policy and Procedures | tenant-system-specific | hybrid-tenant |" in md
    assert "| AC-2 | Account Management | inherited |" in md

    txt = render(gp, tier, "alpha", False, contract)
    assert "only in alpha tenant      : 1" in txt
    assert "responsibility flips       : 1" in txt

    out_file = tmp_path / "out.md"
    assert run_cli(contract, ["--tier", "alpha", "--markdown", "--out", str(out_file)]) == 0
    assert out_file.read_text(encoding="utf-8") == md
