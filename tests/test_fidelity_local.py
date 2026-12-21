"""Engine tests for offline per-system CycloneDX fidelity reporting (synthetic fixtures)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import fidelity_local as fl


def _contract(tmp_path: Path, **overrides: Any) -> fl.FidelityLocalContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "systems_dir": tmp_path / "build" / "systems",
        "thresholds": {"nist_pct": 100, "prose_pct": 80, "evidence_link_pct": 0},
        "timestamp": lambda: "2026-01-01",
        "primary_cdx": tmp_path / "build" / "synthetic-primary.cdx.json",
        "primary_slug": "synthetic-primary",
    }
    values.update(overrides)
    return fl.FidelityLocalContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        fl.FidelityLocalContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        fl.build_report([])  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        fl.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.primary_slug = "mutated"  # type: ignore[misc]


def test_analyze_and_thresholds_and_main(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = _contract(tmp_path)
    out = tmp_path / "build" / "fidelity-report.yaml"

    # Empty systems_dir writes status: no-cdx-files
    fl.main(contract, ["--out", str(out), "--ci"])
    empty_report = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert empty_report["status"] == "no-cdx-files"
    assert empty_report["import_coverage"]["total_systems"] == 0
    assert "No CDX files found" in capsys.readouterr().out

    # Create two synthetic systems: one passing, one failing prose_pct
    sys_ok = contract.systems_dir / "sys-ok"
    sys_fail = contract.systems_dir / "sys-fail"
    sys_ok.mkdir(parents=True)
    sys_fail.mkdir(parents=True)

    (sys_ok / "sys-ok.cdx.json").write_text(
        json.dumps(
            {
                "controls": [
                    {
                        "description": "Implemented control prose",
                        "properties": [
                            {"name": "ctrl:id", "value": "AC-2"},
                            {"name": "vault:origination", "value": "inherited"},
                            {"name": "resp:evidence-link", "value": "vault://ev-1"},
                        ],
                    }
                ],
                "threats": {"threats": [{"bom-ref": "t-1"}], "scenarios": [{"bom-ref": "s-1"}]},
            }
        ),
        encoding="utf-8",
    )
    (sys_fail / "sys-fail.cdx.json").write_text(
        json.dumps(
            {
                "controls": [
                    {
                        "description": "",
                        "properties": [
                            {"name": "ctrl:id", "value": "AC-3"},
                            {"name": "vault:origination", "value": "system-specific"},
                        ],
                    }
                ],
                "threats": [],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as excinfo:
        fl.main(contract, ["--out", str(out), "--ci"])
    assert excinfo.value.code == 1
    captured = capsys.readouterr().out
    assert "Threshold violations:" in captured
    assert "FAIL: sys-fail: prose_pct 0% < 80%" in captured

    report = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert report["generated_date"] == "2026-01-01"
    assert report["import_coverage"]["total_systems"] == 2
    assert report["import_coverage"]["total_controls"] == 2
    assert report["import_coverage"]["corpus_baseline_prose_pct"] == 66.9
    assert report["import_coverage"]["prose_delta_vs_corpus_pct"] == -16.9
    assert report["violations"] == ["sys-fail: prose_pct 0% < 80%"]
