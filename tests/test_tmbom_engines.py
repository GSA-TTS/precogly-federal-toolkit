"""Engine tests for build stamps, ideal-state projection, diff and validation (synthetic data)."""

from __future__ import annotations

import re
import uuid

import pytest

from precogly_toolkit import build_stamp, ideal_diff, ideal_generation, ideal_validation
from precogly_toolkit.tmbom_drift import compare_documents


def test_build_stamp_is_reproducible(monkeypatch):
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    assert build_stamp.timestamp(millis=True) == "1970-01-01T00:00:00.000Z"
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "86400")
    assert build_stamp.date_stamp() == "1970-01-02"
    root = uuid.UUID("00000000-0000-4000-8000-000000000001")
    other = uuid.UUID("00000000-0000-4000-8000-000000000002")
    first = build_stamp.serial("ns", {"a": 1}, root_namespace=root)
    assert first == build_stamp.serial("ns", {"a": 1}, root_namespace=root)
    assert first != build_stamp.serial("ns", {"a": 2}, root_namespace=root)
    assert first != build_stamp.serial("ns", {"a": 1}, root_namespace=other)
    with pytest.raises(TypeError):
        build_stamp.serial("ns", {"a": 1})  # type: ignore[call-arg]


def _overlay():
    priorities = {
        "P0": {"slug": "baseline", "title": "Baseline"},
        "P8": {"slug": "supply", "title": "Supply chain"},
    }
    return {
        "evidence_root": "https://localhost:8443/evidence/",
        "priorities": priorities,
        "control_priority_map": {"AC-2": "P0"},
        "risks": [
            {
                "id": f"risk-{n}",
                "name": f"Risk {n}",
                "description": "d",
                "inherent_level": "high",
                "residual_level": "low",
                "target_level": "low",
                "priority": "P0",
            }
            for n in range(7)
        ],
        "object_poisoning_countermeasure": {"name": "OP", "description": "d"},
    }


def _cdx():
    return {
        "blueprints": [{"name": "bp"}],
        "controls": [
            {
                "bom-ref": "control-1",
                "name": "c",
                "status": "recommended",
                "properties": [{"name": "ctrl:id", "value": "AC-2"}],
                "mitigations": ["threat-1"],
            }
        ],
        "threats": {
            "threats": [{"bom-ref": "threat-1", "name": "Object Poisoning"}],
            "scenarios": [{"bom-ref": "s-1", "threat": "threat-1", "riskScore": {"level": "high"}}],
        },
    }


def _ideal():
    return ideal_generation.generate_ideal_document(
        _cdx(), _overlay(), blueprint_name="Ideal", notice_text="MOCK"
    )


def test_ideal_generation_promotes_scores_and_does_not_mutate_source():
    source = _cdx()
    ideal, stats = ideal_generation.generate_ideal_document(
        source, _overlay(), blueprint_name="Ideal", notice_text="MOCK"
    )
    assert source["controls"][0]["status"] == "recommended"
    assert stats["promoted"] == 1 and stats["risks_count"] == 7
    assert ideal["blueprints"][0]["name"] == "Ideal"
    assert {c["status"] for c in ideal["controls"]} == {"verified"}
    assert ideal["threats"]["scenarios"][0]["residualSeverity"] == "low"
    again, _ = _ideal()
    assert again["serialNumber"] == _ideal()[0]["serialNumber"]


def test_ideal_validation_accepts_generated_and_rejects_leaks_and_bad_status():
    ideal, _ = _ideal()
    message = ideal_validation.validate_ideal_document(ideal, forbidden_patterns=[])
    assert message.startswith("OK")
    with pytest.raises(ideal_validation.IdealValidationError, match="unredacted leak"):
        ideal_validation.validate_ideal_document(
            ideal, forbidden_patterns=[(re.compile("localhost"), "leak")]
        )
    ideal["controls"][0]["status"] = "recommended"
    with pytest.raises(ideal_validation.IdealValidationError, match="not in"):
        ideal_validation.validate_ideal_document(ideal, forbidden_patterns=[])
    with pytest.raises(TypeError):
        ideal_validation.validate_ideal_document(ideal, forbidden_patterns=None)


def test_ideal_diff_reports_status_changes_and_gained_evidence():
    ideal, _ = _ideal()
    changes = ideal_diff.diff_controls_docs(_cdx(), ideal)
    assert changes[0]["status_change"] == "recommended -> verified"
    assert changes[0]["gained_evidence"] is True
    a, b = ideal_diff.summary_doc(_cdx()), ideal_diff.summary_doc(ideal)
    assert b["risks_total"] == 7
    assert "controls total" in ideal_diff.format_report(a, b, a_path="a", b_path="b")


def test_tmbom_drift_reports_missing_extra_and_modified():
    current, fresh = _cdx(), _cdx()
    assert compare_documents(current, fresh) == []
    fresh["controls"][0]["status"] = "verified"
    fresh["controls"].append({"bom-ref": "control-2"})
    current["threats"]["threats"].append({"bom-ref": "threat-2"})
    lines = compare_documents(current, fresh)
    assert any("MODIFIED" in line and "control-1" in line for line in lines)
    assert any("MISSING" in line and "control-2" in line for line in lines)
    assert any("EXTRA" in line and "threat-2" in line for line in lines)


def _validation_inputs():
    from pathlib import Path

    from precogly_toolkit import tmbom_standards, tmbom_topology

    catalog = Path(__file__).resolve().parents[1] / "data/catalog/flow-auth-mechanisms.yaml"
    base = {
        "blueprints": [
            {
                "zones": [{"bom-ref": "z1"}, {"bom-ref": "z2"}],
                "assets": [
                    {"bom-ref": "a1", "zone": "z1"},
                    {"bom-ref": "a2", "zone": "z1"},
                ],
                "flows": [{"bom-ref": "f1", "source": "a1", "destination": "a2"}],
            }
        ]
    }
    import copy

    doc = copy.deepcopy(base)
    doc["threats"] = {
        "threats": [
            {
                "bom-ref": "t1",
                "name": "AC-2 Accounts",
                "properties": [{"name": "ctrl:id", "value": "AC-2"}],
                "affectedAssets": ["a1"],
                "mitigations": ["c1"],
            }
        ],
        "scenarios": [{"bom-ref": "s1", "threat": "t1", "affectedAssets": ["a1"]}],
    }
    doc["controls"] = [
        {
            "bom-ref": "c1",
            "category": "preventive",
            "status": "verified",
            "properties": [{"name": "ctrl:id", "value": "AC-2"}],
            "mitigations": ["t1"],
        }
    ]
    tmbom_standards.project_nist_standard(doc)
    return doc, base, {"assets": {}}, {"controls": [{"control_id": "AC-2"}]}, catalog


def test_tmbom_validation_accepts_clean_document_and_fails_closed():
    from precogly_toolkit import tmbom_validation as tv

    doc, base, arch, idx, catalog = _validation_inputs()
    kwargs = dict(base=base, arch=arch, idx=idx, auth_catalog_path=catalog)
    summary, warnings = tv.validate_document(doc, forbidden_patterns=[], **kwargs)
    assert summary.startswith("OK") and warnings == []

    with pytest.raises(tv.TmbomValidationError, match="unredacted leak"):
        tv.validate_document(
            doc, forbidden_patterns=[(re.compile("AC-2"), "leak")], **kwargs
        )
    idx["controls"].append({"control_id": "AC-3"})
    with pytest.raises(tv.TmbomValidationError, match="missing from output"):
        tv.validate_document(doc, forbidden_patterns=[], **kwargs)
    with pytest.raises(TypeError):
        tv.validate_document(doc, forbidden_patterns=None, **kwargs)
