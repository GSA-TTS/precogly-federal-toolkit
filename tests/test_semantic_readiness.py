from __future__ import annotations

import json
from pathlib import Path

from precogly_toolkit.semantic_readiness import build_manifest, compare_manifests, validate_cdx

FIXTURES = Path(__file__).parent / "fixtures" / "semantic-roundtrip"


def _control(**overrides):
    control = {
        "bom-ref": "control-ac-2-1",
        "category": "preventive",
        "appliesTo": ["asset-tenant"],
        "satisfies": [{"reference": "AC-2(1)", "framework": "nist-800-53-r5"}],
        "properties": [
            {"name": "ctrl:id", "value": "AC-02(01)"},
            {"name": "resp:source", "value": "crm"},
            {"name": "sspp:is-placeholder", "value": "false"},
        ],
    }
    control.update(overrides)
    return control


def _document(controls):
    return {
        "blueprints": [{"assets": [{"bom-ref": "asset-tenant"}]}],
        "controls": controls,
    }


def test_ready_projection_preserves_identity_destination_type_and_provenance():
    report = validate_cdx(_document([_control()]))
    assert report["ready"] is True
    assert report["failures"] == []


def test_readiness_reports_all_semantic_failures():
    control = _control(
        appliesTo=[],
        category="unknown",
        satisfies=[],
        properties=[
            {"name": "ctrl:id", "value": "AC-2(1)"},
            {"name": "sspp:is-placeholder", "value": "true"},
        ],
    )
    report = validate_cdx(_document([control]))
    assert report["ready"] is False
    assert {failure["code"] for failure in report["failures"]} == {
        "identity-not-preserved",
        "missing-destination",
        "missing-or-invalid-type",
        "missing-provenance",
        "placeholder-control",
    }


def test_readiness_allows_multiple_mechanisms_for_one_control():
    report = validate_cdx(
        _document([_control(), {**_control(), "bom-ref": "control-ac-2-01"}])
    )
    assert report["ready"] is True
    assert report["canonical_control_count"] == 1


def test_manifest_is_sorted_and_digest_is_deterministic():
    first = _control()
    second = {
        **_control(),
        "bom-ref": "control-ac-2",
        "properties": [
            {"name": "ctrl:id", "value": "AC-2"},
            {"name": "resp:evidence-key", "value": "account"},
        ],
    }
    document = _document([first, second])

    manifest = build_manifest(document)
    assert [record["control_id"] for record in manifest["controls"]] == [
        "AC-2",
        "AC-2(1)",
    ]
    assert len(manifest["sha256"]) == 64
    assert manifest["sha256"] == build_manifest(document)["sha256"]


def test_manifest_resolves_destinations_from_linked_threats():
    document = _document([_control(appliesTo=[], mitigations=["threat-1"])])
    document["threats"] = {
        "threats": [{"bom-ref": "threat-1", "affectedAssets": ["asset-tenant"]}]
    }
    manifest = build_manifest(document)
    assert manifest["controls"][0]["destination_refs"] == ["asset-tenant"]


def test_manifest_comparison_ignores_bom_ref_and_order():
    expected = build_manifest(_document([_control()]))
    actual = build_manifest(_document([{**_control(), "bom-ref": "editor-control-1"}]))
    actual["controls"].reverse()
    comparison = compare_manifests(expected, actual)
    assert comparison["equal"] is True
    assert comparison["missing_count"] == 0
    assert comparison["extra_count"] == 0


def test_manifest_normalizes_native_requirement_refs_to_compact_identity():
    compact = _document([_control()])
    native = _document([_control(satisfies=["req-ac-2-1"])])
    native["definitions"] = {
        "requirements": [
            {
                "bom-ref": "req-ac-2-1",
                "identifier": "AC-2(1)",
                "source": {"bom-ref": "nist-800-53-r5"},
            }
        ]
    }

    comparison = compare_manifests(build_manifest(compact), build_manifest(native))

    assert comparison["equal"] is True


def test_manifest_normalizes_standard_requirement_refs_to_compact_identity():
    compact = _document([_control()])
    native = _document([_control(satisfies=["req-ac-2-1"])])
    native["definitions"] = {
        "standards": [
            {
                "bom-ref": "standard-nist-800-53-r5",
                "name": "nist-800-53-r5",
                "requirements": [
                    {
                        "bom-ref": "req-ac-2-1",
                        "identifier": "AC-2(1)",
                    }
                ],
            }
        ]
    }

    comparison = compare_manifests(build_manifest(compact), build_manifest(native))

    assert comparison["equal"] is True
    assert validate_cdx(native)["ready"] is True


def test_manifest_preserves_unresolved_requirement_refs_as_drift():
    expected = build_manifest(_document([_control()]))
    actual = build_manifest(_document([_control(satisfies=["missing-requirement"])]))

    comparison = compare_manifests(expected, actual)

    assert comparison["equal"] is False
    assert comparison["extra"][0]["satisfies"] == [
        ["unresolved-bom-ref", "missing-requirement"]
    ]


def test_manifest_comparison_reports_semantic_mutation():
    expected = build_manifest(_document([_control()]))
    actual = build_manifest(_document([_control(category="detective")]))
    comparison = compare_manifests(expected, actual)
    assert comparison["equal"] is False
    assert comparison["missing_count"] == 1
    assert comparison["extra_count"] == 1
    assert comparison["missing"][0]["category"] == "preventive"
    assert comparison["extra"][0]["category"] == "detective"


def test_editor_fixture_round_trip_preserves_semantic_records():
    source = json.loads((FIXTURES / "source.cdx.json").read_text())
    adapted = json.loads((FIXTURES / "adapter-output.cdx.json").read_text())
    comparison = compare_manifests(build_manifest(source), build_manifest(adapted))
    assert comparison["equal"] is True


def test_editor_fixture_reports_dropped_enhancement():
    source = json.loads((FIXTURES / "source.cdx.json").read_text())
    adapted = json.loads((FIXTURES / "adapter-output.cdx.json").read_text())
    adapted["controls"] = [adapted["controls"][1]]
    comparison = compare_manifests(build_manifest(source), build_manifest(adapted))
    assert comparison["equal"] is False
    assert comparison["missing_count"] == 1
    assert comparison["missing"][0]["control_id"] == "AC-2(1)"


def test_manifest_comparison_detects_evidence_parameter_mutation():
    source = json.loads((FIXTURES / "source.cdx.json").read_text())
    adapted = json.loads((FIXTURES / "adapter-output.cdx.json").read_text())
    for prop in adapted["controls"][1]["properties"]:
        if prop["name"] == "evidence:review":
            prop["value"] = "annual"
    comparison = compare_manifests(build_manifest(source), build_manifest(adapted))
    assert comparison["equal"] is False
    assert (
        comparison["missing"][0]["semantic_properties"]["evidence:review"]
        == "quarterly"
    )


def test_manifest_comparison_detects_scenario_mutation():
    source = json.loads((FIXTURES / "source.cdx.json").read_text())
    adapted = json.loads((FIXTURES / "adapter-output.cdx.json").read_text())
    adapted["threats"]["scenarios"][0]["residualSeverity"] = "low"
    comparison = compare_manifests(build_manifest(source), build_manifest(adapted))
    assert comparison["equal"] is False
    assert comparison["missing"][0]["scenario"]["residual_severity"] == "medium"


def test_manifest_preserves_vault_parameter_properties():
    document = _document(
        [
            _control(
                properties=[
                    {"name": "ctrl:id", "value": "AC-2"},
                    {"name": "vault:param:review_period", "value": "monthly"},
                    {"name": "odp:review_period", "value": "monthly"},
                ]
            )
        ]
    )
    record = build_manifest(document)["controls"][0]
    assert record["semantic_properties"] == {
        "odp:review_period": "monthly",
        "vault:param:review_period": "monthly",
    }
