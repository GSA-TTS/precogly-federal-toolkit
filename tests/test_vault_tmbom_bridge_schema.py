"""Contract tests for the OSCAL-vault to TM-BOM bridge projection schema."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas" / "oscal-vault-tmbom-bridge.schema.json").read_text()
)
DIGEST = "a" * 64


def _bridge() -> dict:
    return {
        "schema_version": 1,
        "system": "example-system",
        "generated_at": "2026-01-01T00:00:00Z",
        "canonical_inputs": {
            "vault_root": "vault/example-system",
            "vault_system_dir": "vault/example-system/example",
            "vault_digest": DIGEST,
            "oscal_ssp_path": "build/oscal/example-system.ssp.json",
            "oscal_ssp_digest": f"sha256:{DIGEST}",
            "matrix_source": None,
        },
        "status_governance": {
            "fail_closed": True,
            "allow_unsupported_promotion": False,
            "status_caps": {"planned": "planned"},
            "human_review": {"required": True, "status": "pending"},
        },
        "counts": {
            "controls_total": 1,
            "by_status": {"planned": 1},
            "responses_count": 1,
            "countermeasures_count": 0,
        },
        "projections": {
            "responses": [
                {
                    "control_id": "AC-2(1)",
                    "implementation_status": "planned",
                    "origination": ["inherited"],
                    "parts": [{"part": None, "implementation": "Pending."}],
                }
            ],
            "crm": [],
            "countermeasures": [],
            "threat_bindings": [],
            "dfd_bindings": {"assets": {}, "flows": []},
        },
        "checksums": {"oscal_ssp": DIGEST},
    }


def _errors(document: dict) -> list[str]:
    return [e.message for e in Draft202012Validator(SCHEMA).iter_errors(document)]


def test_schema_is_valid_draft_2020_12_and_carries_no_system_content():
    Draft202012Validator.check_schema(SCHEMA)
    text = json.dumps(SCHEMA).lower()
    private_markers = ("fp" + "df", "data" + "bricks", "mc" + "aas")
    assert not any(marker in text for marker in private_markers)


def test_minimal_synthetic_bridge_validates():
    assert _errors(_bridge()) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["status_governance"].update(allow_unsupported_promotion=True),
        lambda d: d["status_governance"].update(fail_closed=False),
        lambda d: d["status_governance"]["human_review"].update(required=False),
        lambda d: d["projections"]["responses"][0].update(implementation_status="done"),
        lambda d: d["projections"]["responses"][0].update(control_id="ac-2"),
        lambda d: d["canonical_inputs"].update(vault_digest="not-a-digest"),
        lambda d: d.update(schema_version=2),
        lambda d: d.update(unexpected=True),
        lambda d: d.pop("checksums"),
    ],
)
def test_governance_and_shape_violations_are_rejected(mutate):
    document = copy.deepcopy(_bridge())
    mutate(document)
    assert _errors(document)
