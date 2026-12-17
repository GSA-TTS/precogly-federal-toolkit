"""Engine tests for portfolio fidelity drift reporting (synthetic fixtures)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from precogly_toolkit import portfolio_drift as pd


def _contract(tmp_path: Path, **overrides: Any) -> pd.PortfolioDriftContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_report": tmp_path / "build" / "fidelity-report.yaml",
        "report_git_path": "build/fidelity-report.yaml",
        "inheritance_git_path": "catalog/inheritance.yaml",
    }
    values.update(overrides)
    return pd.PortfolioDriftContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        pd.PortfolioDriftContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pd.git_show("HEAD")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pd.load_from_git("HEAD")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        pd.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.report_git_path = "other.yaml"  # type: ignore[misc]


def test_render_report_summarizes_system_control_and_dependency_deltas() -> None:
    old_report = {
        "generated_date": "2026-11-01",
        "import_coverage": {
            "total_systems": 2,
            "total_controls": 150,
            "ctrl_id_pct": 100,
            "evidence_link_pct": 80,
            "prose_pct": 90,
        },
        "systems": [
            {
                "system": "sys-a",
                "controls": 100,
                "nist_pct": 100,
                "prose_pct": 90,
                "evidence_link_pct": 80,
                "inherited_pct": 40,
                "threats": 10,
                "scenarios": 20,
            },
            {
                "system": "sys-removed",
                "controls": 50,
                "nist_pct": 100,
                "prose_pct": 90,
                "evidence_link_pct": 80,
                "inherited_pct": 20,
                "threats": 5,
                "scenarios": 10,
            },
        ],
    }
    new_report = {
        "generated_date": "2026-11-09",
        "import_coverage": {
            "total_systems": 2,
            "total_controls": 175,
            "ctrl_id_pct": 100,
            "evidence_link_pct": 85,
            "prose_pct": 95,
        },
        "systems": [
            {
                "system": "sys-a",
                "controls": 115,
                "nist_pct": 100,
                "prose_pct": 95,
                "evidence_link_pct": 85,
                "inherited_pct": 45,
                "threats": 12,
                "scenarios": 24,
            },
            {
                "system": "sys-added",
                "controls": 60,
                "nist_pct": 100,
                "prose_pct": 95,
                "evidence_link_pct": 90,
                "inherited_pct": 50,
                "threats": 6,
                "scenarios": 12,
            },
        ],
    }
    old_inh = {
        "inheritance": {
            "entries": [
                {"consumer": "sys-a", "provider": "platform-a", "control_id": "AC-2"},
                {
                    "consumer": "sys-removed",
                    "provider": "identity-b",
                    "control_id": "IA-2",
                },
            ]
        }
    }
    new_inh = {
        "inheritance": {
            "entries": [
                {"consumer": "sys-a", "provider": "platform-a", "control_id": "AC-2"},
                {"consumer": "sys-a", "provider": "platform-a", "control_id": "AC-3"},
                {
                    "consumer": "sys-added",
                    "provider": "platform-a",
                    "control_id": "SC-7",
                },
            ]
        }
    }

    md = pd.render_markdown(old_report, new_report, "v1", "v2", old_inh, new_inh)

    assert "## Added systems (1)" in md
    assert "**sys-added**: 60 controls" in md
    assert "## Removed systems (1)" in md
    assert "**sys-removed**: was 50 controls" in md
    assert "## Changed systems (1)" in md
    assert "**sys-a**: `controls`: 100 → 115" in md
    assert "## Provider dependency changes (3)" in md
    assert "~ sys-a → platform-a**: 1 → 2 inherited control(s)" in md
    assert "+ sys-added → platform-a** (1 inherited control(s))" in md
    assert "- sys-removed → identity-b** (was 1 inherited control(s))" in md


def test_render_report_reports_no_changes_when_identical() -> None:
    snap = {
        "generated_date": "2026-11-09",
        "import_coverage": {"total_systems": 1, "total_controls": 10},
        "systems": [{"system": "sys-a", "controls": 10}],
    }
    inh = {
        "inheritance": {
            "entries": [{"consumer": "sys-a", "provider": "platform-a", "control_id": "AC-2"}]
        }
    }

    md = pd.render_report(snap, snap, "v1", "v1", inh, inh)
    assert "*No changes detected between snapshots.*" in md


def test_git_loaders_and_main_file_and_git_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = _contract(tmp_path)
    old_file = tmp_path / "old.yaml"
    new_file = tmp_path / "new.yaml"
    out_file = tmp_path / "drift.md"
    old_data = {
        "generated_date": "2026-01-01",
        "import_coverage": {"total_systems": 1, "total_controls": 5},
        "systems": [{"system": "alpha", "controls": 5}],
    }
    new_data = {
        "generated_date": "2026-01-02",
        "import_coverage": {"total_systems": 1, "total_controls": 8},
        "systems": [{"system": "alpha", "controls": 8}],
    }
    old_file.write_text(yaml.safe_dump(old_data), encoding="utf-8")
    new_file.write_text(yaml.safe_dump(new_data), encoding="utf-8")

    pd.main(
        contract,
        [
            "--from-file",
            str(old_file),
            "--to-file",
            str(new_file),
            "--out",
            str(out_file),
        ],
    )
    written = out_file.read_text(encoding="utf-8")
    assert "**alpha**: `controls`: 5 → 8" in written
    assert f"Wrote {out_file}" in capsys.readouterr().err

    # Git mode via fake run_cmd
    def _fake_git(cmd: list[str], **_kw: Any) -> SimpleNamespace:
        if cmd[:2] == ["git", "log"]:
            return SimpleNamespace(
                returncode=0, stdout="bbb2222 second\naaa1111 first\n", stderr=""
            )
        if cmd[:2] == ["git", "show"]:
            spec = cmd[2]
            if spec.endswith(contract.inheritance_git_path):
                return SimpleNamespace(returncode=1, stdout="", stderr="missing")
            if spec.startswith("aaa1111:"):
                return SimpleNamespace(returncode=0, stdout=yaml.safe_dump(old_data), stderr="")
            return SimpleNamespace(returncode=0, stdout=yaml.safe_dump(new_data), stderr="")
        raise AssertionError(cmd)

    pd.main(contract, [], run_cmd=_fake_git)
    stdout = capsys.readouterr().out
    assert "**From:** `aaa1111`" in stdout
    assert "**To:** `HEAD`" in stdout
