"""Validate committed public CCC inheritance starter profiles and universal redaction rules.

Engine only: no repository paths, schema locations, or forbidden-pattern lists
are hardcoded. Everything a consumer owns (profile directory, schema path,
expected starter filenames, public artifact paths, and universal redaction
patterns) is supplied through a required
:class:`PublicInheritanceValidationContract`.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

__all__ = [
    "PublicInheritanceValidationContract",
    "_semantic_errors",
    "main",
    "run_profiles_cli",
    "run_redaction_cli",
    "scan",
    "validate_profile",
]


@dataclass(frozen=True)
class PublicInheritanceValidationContract:
    """Consumer-supplied paths, expected profile filenames, and universal redaction policy."""

    profile_dir: Path
    schema_path: Path
    expected_filenames: frozenset[str]
    public_artifacts: tuple[Path, ...]
    forbidden_patterns: Sequence[tuple[Any, str]]


def _semantic_errors(data: dict[str, Any], path: Path) -> list[str]:
    """Validate cross-field invariants that JSON Schema cannot express."""
    errors: list[str] = []
    level = str(data.get("baseline", "")).lower()
    expected_name = f"public-ccc-{level}-starter"
    if path.name != f"{expected_name}.yaml":
        errors.append(f"{path}: filename must be {expected_name}.yaml")
    if data.get("profile") != expected_name:
        errors.append(f"{path}: profile must be {expected_name}")
    if not data.get("source_fedramp_baselines"):
        errors.append(f"{path}: source_fedramp_baselines is required")

    controls = data.get("controls") or []
    control_ids = [control.get("control_id") for control in controls if isinstance(control, dict)]
    if control_ids != sorted(control_ids):
        errors.append(f"{path}: controls must be sorted by control_id")
    if len(control_ids) != len(set(control_ids)):
        errors.append(f"{path}: controls must not contain duplicate control_id values")
    if data.get("control_count") != len(controls):
        errors.append(f"{path}: control_count must equal controls length")
    if data.get("ccc_designated_control_count") != len(controls):
        errors.append(f"{path}: ccc_designated_control_count must equal controls length")

    undesignated = data.get("baseline_controls_without_ccc_designation") or []
    if undesignated != sorted(undesignated):
        errors.append(f"{path}: baseline_controls_without_ccc_designation must be sorted")
    if len(undesignated) != len(set(undesignated)):
        errors.append(
            f"{path}: baseline_controls_without_ccc_designation must not contain duplicates"
        )
    if set(control_ids) & set(undesignated):
        errors.append(f"{path}: designated and undesignated control sets must be disjoint")
    if data.get("fedramp_baseline_control_count") != len(controls) + len(undesignated):
        errors.append(
            f"{path}: fedramp_baseline_control_count must equal designated plus "
            "undesignated controls"
        )
    return errors


def validate_profile(path: Path, schema: dict[str, Any]) -> list[str]:
    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    validator = Draft202012Validator(schema)
    errors = [
        f"{path}: schema: {error.message}"
        for error in sorted(validator.iter_errors(data), key=lambda error: list(error.path))
    ]
    return errors + _semantic_errors(data, path)


def run_profiles_cli(
    contract: PublicInheritanceValidationContract,
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path, help="Specific profile YAML files")
    args = parser.parse_args(argv)
    schema = json.loads(Path(contract.schema_path).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    profile_dir = Path(contract.profile_dir)
    paths = args.paths or sorted(profile_dir.glob("*.yaml"))
    errors = [error for path in paths for error in validate_profile(path, schema)]
    if not args.paths:
        actual_filenames = {path.name for path in paths}
        expected = set(contract.expected_filenames)
        missing = expected - actual_filenames
        unexpected = actual_filenames - expected
        if missing:
            errors.append(
                f"{profile_dir}: missing required profile(s): {', '.join(sorted(missing))}"
            )
        if unexpected:
            errors.append(f"{profile_dir}: unexpected profile(s): {', '.join(sorted(unexpected))}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"OK - {len(paths)} public inheritance profile(s) conform to schema")
    return 0


def scan(
    path: Path,
    forbidden_patterns: Sequence[tuple[Any, str]],
) -> list[str]:
    """Return universal redaction-policy findings for one public artifact."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    return [
        f"{path}: unredacted {label}: {match.group(0)!r}"
        for pattern, label in forbidden_patterns
        for match in pattern.finditer(text)
    ]


def run_redaction_cli(contract: PublicInheritanceValidationContract) -> int:
    paths = [
        path
        for artifact in contract.public_artifacts
        for path in (
            sorted(Path(artifact).glob("*.yaml")) if Path(artifact).is_dir() else [Path(artifact)]
        )
    ]
    findings = [finding for path in paths for finding in scan(path, contract.forbidden_patterns)]
    if findings:
        print("\n".join(findings), file=sys.stderr)
        return 1
    print(f"OK - {len(paths)} public inheritance artifact(s) pass universal redaction")
    return 0


main = run_profiles_cli
