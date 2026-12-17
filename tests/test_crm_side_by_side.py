from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from precogly_toolkit.crm_side_by_side import (
    CrmSideBySideContract,
    build_rows,
    load_baseline,
    load_tier,
    render_csv,
    render_markdown,
    run_cli,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        CrmSideBySideContract()  # type: ignore[call-arg]


def test_side_by_side_rows_and_renderers(tmp_path: Path) -> None:
    crm_dir = tmp_path / "tiers"
    crm_dir.mkdir()
    baseline = crm_dir / "gsa-pages.yaml"
    baseline.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-01",
                        "name": "Policy and Procedures",
                        "implementation_status": "Implemented",
                        "can_be_inherited": "No",
                        "control_origination": ["System Specific"],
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
    (crm_dir / "alpha.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "alpha_tenant": "AC-01",
                        "name": "Policy and Procedures",
                        "fcs_cloud_control_type": "Hybrid",
                        "implementation_status": "Implemented",
                        "alpha_inheritance_source": "Platform",
                        "alpha_tenant_inheritance_source": "Hybrid (Tenant/Provider)",
                    },
                    {
                        "control_id": "AC-2",
                        "alpha_tenant": "AC-02",
                        "name": "Account Management",
                        "fcs_cloud_control_type": "Inherited",
                        "implementation_status": "Implemented",
                        "alpha_inheritance_source": "Platform",
                        "alpha_tenant_inheritance_source": "Fully Inherited from Platform",
                    },
                    {
                        "control_id": "SC-7",
                        "alpha_tenant": "SC-07",
                        "name": "Boundary Protection",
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

    contract = CrmSideBySideContract(
        baseline_path=baseline,
        baseline_label="GSA Pages",
        crm_dir=crm_dir,
        tier_labels={"alpha": "Alpha Tier"},
        shared_component_note="Scope note: synthetic fixture.",
        new_in_tier_class="new-in-alpha",
        default_tier="alpha",
    )

    gp = load_baseline(contract)
    tier = load_tier(contract, "alpha")
    rows = build_rows(gp, tier, "alpha", contract)

    assert [r["delta_class"] for r in rows] == ["flip", "identical", "new-in-alpha"]

    md_all = render_markdown(rows, "alpha", False, contract)
    assert "identical=1, flip=1, new-in-alpha=1, dropped-from-pages=0" in md_all
    assert "| AC-2 |" in md_all

    md_diff = render_markdown(rows, "alpha", True, contract)
    assert "| AC-2 |" not in md_diff
    assert "| AC-1 |" in md_diff

    csv_diff = render_csv(rows, "alpha", True)
    assert "AC-2" not in csv_diff
    assert "AC-1" in csv_diff

    out_path = tmp_path / "out.md"
    assert run_cli(contract, ["--tier", "alpha", "--markdown", "--out", str(out_path)]) == 0
    assert out_path.read_text(encoding="utf-8") == md_all
