from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from precogly_toolkit.control_delta_paas import (
    ControlDeltaPaasContract,
    compute,
    parent_control_id,
    run_cli,
    to_csv,
)


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        ControlDeltaPaasContract()  # type: ignore[call-arg]


def test_parent_control_rollup_and_delta(tmp_path: Path) -> None:
    assert parent_control_id("AC-01 (a)") == "AC-1"
    assert parent_control_id("AC-02(01)") == "AC-2"

    baseline = tmp_path / "paas.yaml"
    baseline.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-01 (a)",
                        "can_be_inherited": "Yes",
                        "control_origination": ["Inherited from pre-existing"],
                    },
                    {
                        "control_id": "AC-02(01)",
                        "can_be_inherited": "No",
                        "control_origination": [
                            "Service Provider System Specific",
                            "Configured by Customer",
                        ],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    candidate = tmp_path / "candidate.yaml"
    candidate.write_text(
        yaml.safe_dump(
            {
                "controls": [
                    {
                        "control_id": "AC-1",
                        "cand_tenant": "AC-01",
                        "cand_source": "Hybrid (Tenant/Provider)",
                    },
                    {
                        "control_id": "AC-2",
                        "cand_tenant": "AC-02(01)",
                        "cand_source": "Hybrid (Tenant/Provider)",
                    },
                    {
                        "control_id": "SC-7",
                        "cand_tenant": "SC-07",
                        "cand_source": "Tenant System Specific",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    contract = ControlDeltaPaasContract(
        baseline_path=baseline,
        candidate_path=candidate,
        baseline_label="cloud_gov",
        candidate_label="cand_platform",
        candidate_source_key="cand_source",
        candidate_id_key="cand_tenant",
        baseline_direction_slug="cloud-gov",
        candidate_direction_slug="cand-platform",
    )

    result = compute(contract)
    assert result["cloud_gov"]["parent_controls"] == 2
    assert result["cand_platform"]["parent_controls"] == 3
    assert result["crosswalk"]["shared"] == 2
    assert result["crosswalk"]["cand_platform_only"] == 1
    assert result["crosswalk"]["shared_lower_on_cloud_gov"] == 1
    assert result["crosswalk"]["shared_same"] == 1

    csv_text = to_csv(result)
    assert (
        "control_id,family,cloud_gov_responsibility,cand_platform_responsibility,direction"
        in csv_text
    )
    assert "AC-1,AC,inherited,hybrid,lower-on-cloud-gov" in csv_text
    assert "SC-7,SC,not-covered,system-specific,cand-platform-only" in csv_text

    out_path = tmp_path / "out.csv"
    assert run_cli(contract, ["--csv", "--out", str(out_path)]) == 0
    assert out_path.read_text(encoding="utf-8") == csv_text
