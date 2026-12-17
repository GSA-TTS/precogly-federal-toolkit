from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from precogly_toolkit.tier_crm_enrichment import (
    TierCrmEnrichmentContract,
    _load_prose,
    _norm_ctrl,
    enrich_tier,
    run_cli,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        TierCrmEnrichmentContract()  # type: ignore[call-arg]


def test_norm_load_and_enrich_tier_yaml(tmp_path: Path) -> None:
    assert _norm_ctrl("AC-02(01)") == "AC-2(1)"
    assert _norm_ctrl("AC-02") == "AC-2"

    raw_csv = tmp_path / "tenant_controls.csv"
    raw_csv.write_text(
        "Control_ID,Control_ID_2,Control Name - all controls listed apply to Tenant,"
        "Description,GSA Low Impact Baseline,GSA Moderate Impact Baseline,Privacy Related\n"
        "AC-02,AC-02(01),Account Management,Tenant must manage accounts.,x,X,Yes\n",
        encoding="utf-8",
    )

    tier_yaml = tmp_path / "alpha.yaml"
    tier_yaml.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-2",
                        "alpha_tenant": "AC-02(01)",
                        "name": "Account Management",
                    },
                    {
                        "control_id": "SC-7",
                        "alpha_tenant": "SC-07",
                        "name": "Boundary Protection",
                    },
                ]
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    prose = _load_prose(raw_csv)
    assert prose["AC-2(1)"]["prose"] == "Tenant must manage accounts."

    target = {
        "path": tier_yaml,
        "responsibility_key": "alpha_tenant_responsibility",
        "match_key": "alpha_tenant",
    }
    changed, matched = enrich_tier(target, prose, repo_root=tmp_path)
    assert (changed, matched) == (1, 1)

    updated = yaml.safe_load(tier_yaml.read_text(encoding="utf-8"))
    row0 = updated["controls"][0]
    assert row0["alpha_tenant_responsibility"] == "Tenant must manage accounts."
    assert row0["gsa_low_baseline"] == "X"
    assert row0["gsa_moderate_baseline"] == "X"
    assert row0["privacy_related"] == "Yes"

    contract = TierCrmEnrichmentContract(
        raw_csv=raw_csv,
        tier_targets={"alpha": target},
        repo_root=tmp_path,
    )
    assert run_cli(contract, ["--tier", "alpha"]) == 0
