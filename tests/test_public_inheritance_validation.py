from __future__ import annotations

import json
import re
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from precogly_toolkit.public_inheritance_validation import (
    PublicInheritanceValidationContract,
    run_profiles_cli,
    run_redaction_cli,
    scan,
    validate_profile,
)

ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIR = ROOT / "data" / "catalog" / "public-inheritance-profiles"
SCHEMA_PATH = ROOT / "schemas" / "public-inheritance-profile.schema.json"
EXPECTED = frozenset(
    {
        "public-ccc-low-starter.yaml",
        "public-ccc-moderate-starter.yaml",
        "public-ccc-high-starter.yaml",
    }
)


def _contract(tmp_path: Path) -> PublicInheritanceValidationContract:
    return PublicInheritanceValidationContract(
        profile_dir=PROFILE_DIR,
        schema_path=SCHEMA_PATH,
        expected_filenames=EXPECTED,
        public_artifacts=(PROFILE_DIR,),
        forbidden_patterns=((re.compile(r"https://example\.invalid\S*"), "URL/URI"),),
    )


def test_contract_requires_consumer_values(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        PublicInheritanceValidationContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.profile_dir = tmp_path  # type: ignore[misc]


def test_validate_profiles_and_redaction(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    for path in sorted(PROFILE_DIR.glob("public-ccc-*-starter.yaml")):
        assert validate_profile(path, schema) == []

    assert run_profiles_cli(contract, []) == 0
    assert run_redaction_cli(contract) == 0

    bad = tmp_path / "public-profile.md"
    bad.write_text("https://example.invalid/profile\n", encoding="utf-8")
    findings = scan(bad, contract.forbidden_patterns)
    assert findings and "URL/URI" in findings[0]
