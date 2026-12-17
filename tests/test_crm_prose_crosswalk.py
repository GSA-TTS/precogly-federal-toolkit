from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from precogly_toolkit.crm_prose_crosswalk import (
    CrmProseCrosswalkContract,
    _base_ctrl,
    emit_markdown,
    load_baseline,
    load_tier,
    run_cli,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        CrmProseCrosswalkContract()  # type: ignore[call-arg]


def test_prose_crosswalk_generation(tmp_path: Path) -> None:
    assert _base_ctrl("AC-02 (a)") == "AC-2"
    assert _base_ctrl("AC-02(01)") == "AC-2(1)"

    tiers_dir = tmp_path / "tiers"
    tiers_dir.mkdir()
    baseline = tiers_dir / "gsa-pages.yaml"
    baseline.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-02 (a)",
                        "name": "Account Management",
                        "customer_responsibility": "Short note.",
                        "control_origination": ["System Specific"],
                        "implementation_status": "Implemented",
                    },
                    {
                        "control_id": "AC-02 (b)",
                        "name": "Account Management",
                        "customer_responsibility": "Longer baseline tenant responsibility statement.",
                        "control_origination": ["System Specific"],
                        "implementation_status": "Implemented",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (tiers_dir / "alpha.yaml").write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-2",
                        "alpha_tenant": "AC-02",
                        "name": "Account Management",
                        "alpha_tenant_responsibility": "Alpha tenant account duty | with pipe.",
                        "gsa_low_baseline": "X",
                        "gsa_moderate_baseline": "X",
                        "privacy_related": "No",
                    },
                    {
                        "control_id": "SC-7",
                        "alpha_tenant": "SC-07",
                        "name": "Boundary Protection",
                        "alpha_tenant_responsibility": "Alpha boundary duty.",
                        "gsa_moderate_baseline": "X",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    contract = CrmProseCrosswalkContract(
        baseline_path=baseline,
        baseline_label="GSA Pages",
        tiers_dir=tiers_dir,
        tier_meta={
            "alpha": {
                "label": "Alpha tenant",
                "responsibility_key": "alpha_tenant_responsibility",
                "match_key": "alpha_tenant",
                "default_out": "crosswalk-alpha.md",
            }
        },
        shared_component_note="Scope note: synthetic fixture.",
        load_prose=lambda: {
            "AC-2": {
                "title": "Account Management",
                "statement": "Manage system accounts.",
            }
        },
        normalise_id=lambda cid: cid,
        default_out_dir=tmp_path / "out",
        repo_root=tmp_path,
        default_tier="alpha",
    )

    gp = load_baseline(contract)
    tier = load_tier(contract, "alpha")
    assert gp["AC-2"]["prose"] == "Longer baseline tenant responsibility statement."
    assert set(tier) == {"AC-2", "SC-7"}

    md = emit_markdown(gp, tier, "alpha", contract)
    assert "### AC-2" in md
    assert "> Manage system accounts." in md
    assert r"Alpha tenant account duty \| with pipe." in md
    assert "*(no tenant obligation defined in this CRM)*" in md

    out_file = tmp_path / "out" / "crosswalk-alpha.md"
    assert run_cli(contract, ["--tier", "alpha", "--out", str(out_file)]) == 0
    assert out_file.read_text(encoding="utf-8") == md
