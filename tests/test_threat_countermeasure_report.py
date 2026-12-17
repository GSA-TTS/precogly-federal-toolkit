"""Engine tests for the portfolio threat-countermeasure report (synthetic fixtures)."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from precogly_toolkit import threat_countermeasure_report as report

ORIGINAL_COLUMNS = [
    "system",
    "ctrl_id",
    "threat_name",
    "implementation_status",
    "origination",
    "control_name",
    "control_status",
    "evidence_url",
    "control_description",
    "stub",
]
LONG = "word " * 200


def _contract(tmp_path: Path, **overrides: Any) -> report.ThreatCountermeasureReportContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_catalog": tmp_path / "catalog" / "index.yaml",
        "default_csv": tmp_path / "build" / "threat-countermeasure-report.csv",
        "default_md": tmp_path / "build" / "threat-countermeasure-report.md",
        "default_systems_dir": tmp_path / "build" / "systems",
        "extra_cdx": (tmp_path / "build" / "standalone-crm.cdx.json",),
    }
    values.update(overrides)
    return report.ThreatCountermeasureReportContract(**values)


def _cdx(tmp_path: Path, *, with_control: bool = True) -> Path:
    system_dir = tmp_path / "build" / "systems" / "demo"
    system_dir.mkdir(parents=True, exist_ok=True)
    controls = [
        {
            "bom-ref": "c1",
            "name": "AC-2 implementation - Demo",
            "status": "recommended",
            "description": f"Fulfills AC-2. [Add Implementation Details here]\n\n\n\n{LONG}",
            "externalReferences": [
                {"type": "evidence", "url": "https://evidence.example.org/ac-2"}
            ],
            "properties": [
                {"name": "ctrl:id", "value": "AC-2"},
                {"name": "vault:control-type", "value": "procedural"},
                {"name": "vault:providing-system", "value": "Example Platform"},
                {"name": "vault:inheritance-mode", "value": "hybrid"},
                {"name": "resp:statement", "value": f"Tenant does X. {LONG}"},
            ],
        }
    ]
    threat: dict[str, Any] = {
        "bom-ref": "t1",
        "name": "CRM: AC-2 residual risk",
        "properties": [
            {"name": "ctrl:id", "value": "AC-2"},
            {"name": "vault:implementation-status", "value": "not-implemented"},
            {"name": "vault:origination", "value": "shared"},
            {"name": "resp:writeup", "value": f"Writeup. {LONG}"},
        ],
    }
    if with_control:
        threat["mitigations"] = ["c1"]
    path = system_dir / "demo.cdx.json"
    path.write_text(
        json.dumps({"controls": controls, "threats": {"threats": [threat]}}),
        encoding="utf-8",
    )
    return path


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        report.ThreatCountermeasureReportContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        report.discover_cdx_paths()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        report.collect_rows()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        report.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.default_systems_dir = tmp_path  # type: ignore[misc]


def test_original_columns_keep_their_position() -> None:
    assert report.COLUMNS[:10] == ORIGINAL_COLUMNS
    assert report.COLUMNS[10:] == [
        "control_type",
        "providing_system",
        "inheritance_mode",
        "implementation_statement",
        "responsibility_writeup",
    ]


def test_new_columns_are_populated_from_current_cdx_properties(tmp_path: Path) -> None:
    row = report.extract_rows(_cdx(tmp_path))[0]

    assert row["control_type"] == "procedural"
    assert row["providing_system"] == "Example Platform"
    assert row["inheritance_mode"] == "hybrid"
    assert row["implementation_statement"].startswith("Tenant does X.")
    assert row["responsibility_writeup"].startswith("Writeup.")


def test_text_is_cut_at_300_characters_unless_full(tmp_path: Path) -> None:
    path = _cdx(tmp_path)

    short = report.extract_rows(path)[0]
    full = report.extract_rows(path, full=True)[0]

    for column in (
        "control_description",
        "implementation_statement",
        "responsibility_writeup",
    ):
        assert len(short[column]) <= 300
        assert len(full[column]) > 300


def test_template_placeholders_and_blank_runs_are_removed(tmp_path: Path) -> None:
    row = report.extract_rows(_cdx(tmp_path), full=True)[0]

    assert "[Add Implementation" not in row["control_description"]
    assert "\n\n\n" not in row["control_description"]


def test_threat_without_mitigation_still_gets_a_complete_row(tmp_path: Path) -> None:
    row = report.extract_rows(_cdx(tmp_path, with_control=False))[0]

    assert set(report.COLUMNS) <= set(row)
    assert row["control_name"] == "" and row["control_type"] == ""
    assert row["responsibility_writeup"].startswith("Writeup.")


def test_csv_and_write_csv_contain_every_column_with_lf_endings(tmp_path: Path) -> None:
    rows = report.extract_rows(_cdx(tmp_path))
    csv_out = tmp_path / "out.csv"
    content = report.write_csv(rows, csv_out)

    assert "\r\n" not in content
    assert csv_out.read_text(encoding="utf-8") == content
    parsed = list(csv.reader(io.StringIO(content)))
    assert parsed[0] == report.COLUMNS
    assert len(parsed[1]) == len(report.COLUMNS)


def test_markdown_and_per_system_markdown_rendering(tmp_path: Path) -> None:
    rows = report.extract_rows(_cdx(tmp_path), full=True)

    table_md = report.render_markdown(rows)
    assert "## demo" in table_md
    assert "**recommended**" in table_md
    assert "[link](https://evidence.example.org/ac-2)" in table_md

    document = report.render_system_markdown("demo", rows)
    assert document.startswith("# Threat and countermeasure report: demo")
    assert "## AC-2: AC-2 implementation - Demo" in document
    assert "Provider: Example Platform (hybrid)" in document
    assert "**Control statement**" in document
    assert "**Implementation / tenant guidance**" in document
    assert LONG.strip() in document


@pytest.mark.parametrize("status", ["recommended", "gap", "not-implemented"])
def test_open_statuses_are_emphasised_in_system_markdown(status: str) -> None:
    row = dict.fromkeys(report.COLUMNS, "")
    row.update(system="demo", ctrl_id="AC-2", threat_name="t", control_status=status)

    assert f"**{status}**" in report.to_system_markdown("demo", [row])


def test_collect_rows_and_main_outputs_files(tmp_path: Path) -> None:
    _cdx(tmp_path)
    contract = _contract(tmp_path)

    rows = report.collect_rows(contract, slugs={"demo"}, statuses={"recommended"})
    assert len(rows) == 1
    assert report.collect_rows(contract, statuses={"implemented"}) == []

    out_dir = tmp_path / "out"
    per_dir = tmp_path / "per-sys"
    report.main(
        contract,
        [
            "--format",
            "both",
            "--out",
            str(out_dir),
            "--per-system",
            str(per_dir),
            "--slug",
            "demo",
        ],
    )
    assert (out_dir / "threat-countermeasure-report.csv").is_file()
    assert (out_dir / "threat-countermeasure-report.md").is_file()
    assert (per_dir / "demo.md").is_file()
