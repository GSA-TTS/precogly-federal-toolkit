"""Validate FedRAMP CR26 export artifacts against the FedRAMP schemas.

Engine only: no repository paths. Uses ``referencing`` to resolve the cross-schema ``$ref`` values
offline by mapping them to local schema files. The schemas directory, the data-systems directory used
for the submission-exemption lookup and the repository root used for display are supplied through a
required :class:`FedrampValidationContract`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

SENTINEL_RE = re.compile(r"\bTBD\b|tbd\.example\.gov|555-555-5555", re.IGNORECASE)

# Map filename stem prefix -> FedRAMP schema filename in the schemas directory.
DISPATCH = {
    "fedramp-cpo": "fedramp-certification-package-overview-schema-2026-06-24.json",
    "fedramp-sdr": "fedramp-security-decision-record-schema-2026-06-24.json",
    "fedramp-ocr": "fedramp-ongoing-certification-report-schema-2026-06-24.json",
    "fedramp-incident": "fedramp-incident-report-schema-2026-06-24.json",
    "fedramp-scn": "fedramp-significant-change-notifications-schema-2026-06-24.json",
    "fedramp-vdr": "fedramp-vulnerability-detail-report-schema-2026-06-24.json",
    "fedramp-avi": "fedramp-accepted-vulnerability-info-schema-2026-06-24.json",
    "fedramp-mrh": "fedramp-historical-ver-activity-schema-2026-06-24.json",
}


@dataclass(frozen=True)
class FedrampValidationContract:
    """Everything the FedRAMP artifact validator needs from its consumer."""

    repository: Path
    schemas_dir: Path
    build_systems: Path
    data_systems: Path


def build_registry(schemas_dir: Path) -> Registry:
    resources = []
    for path in sorted(Path(schemas_dir).glob("fedramp-*.json")):
        with path.open() as fh:
            schema = json.load(fh)
        uri = schema.get("$id") or f"https://fedramp.gov/schemas/{path.name}"
        resources.append((uri, Resource(contents=schema, specification=DRAFT202012)))
    return Registry().with_resources(resources)


def dispatch(path: Path) -> str | None:
    for prefix, schema_file in DISPATCH.items():
        if path.name.startswith(prefix):
            return schema_file
    return None


def _walk_strings(node, path):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk_strings(v, [*path, str(k)])
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_strings(v, [*path, str(i)])
    elif isinstance(node, str):
        yield "/".join(path), node


def find_sentinels(instance) -> list[str]:
    hits = []
    for loc, s in _walk_strings(instance, []):
        m = SENTINEL_RE.search(s)
        if m:
            hits.append(f"  {loc}: sentinel {m.group(0)!r} in {s!r}")
    return hits


def is_submission_exempt(system_slug: str, data_systems: Path) -> bool:
    """Return True when the system sidecar carries ``submission_ready: false``.

    Scaffold and template sidecars are exempt from the strict sentinel gate so ``--strict`` only
    flags systems intended for FedRAMP submission.
    """
    for candidate in (
        Path(data_systems) / system_slug / "sidecar.yaml",
        Path(data_systems) / f"{system_slug}.yaml",
    ):
        if candidate.exists():
            with candidate.open() as fh:
                sc = yaml.safe_load(fh) or {}
            return sc.get("submission_ready") is False
    return False


def validate_one(
    artifact_path: Path, registry: Registry, strict: bool, contract: FedrampValidationContract
) -> list[str]:
    schema_file = dispatch(artifact_path)
    if schema_file is None:
        return ["unrecognized artifact filename (expected fedramp-<kind>-*.json)"]
    schema_path = Path(contract.schemas_dir) / schema_file
    if not schema_path.exists():
        try:
            shown = schema_path.relative_to(contract.repository)
        except ValueError:
            shown = schema_path
        return [f"schema not found: {shown}"]
    with schema_path.open() as fh:
        schema = json.load(fh)
    with artifact_path.open() as fh:
        instance = json.load(fh)
    validator = Draft202012Validator(schema, registry=registry)
    errors = []
    for err in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path)):
        loc = "/".join(str(x) for x in err.absolute_path) or "<root>"
        errors.append(f"  {loc}: {err.message}")
    if strict:
        system_slug = artifact_path.parent.name
        if not is_submission_exempt(system_slug, contract.data_systems):
            errors.extend(find_sentinels(instance))
    return errors


def validate_all(contract: FedrampValidationContract, strict: bool) -> tuple[list[str], int, int]:
    """Validate every ``<build_systems>/*/fedramp-*.json``; return (report lines, total, failed)."""
    registry = build_registry(contract.schemas_dir)
    lines: list[str] = []
    total = failed = 0
    for path in sorted(Path(contract.build_systems).glob("*/fedramp-*.json")):
        total += 1
        errors = validate_one(path, registry, strict, contract)
        rel = path.relative_to(contract.repository)
        if errors:
            failed += 1
            lines.append(f"FAIL {rel}")
            lines.extend(errors)
        else:
            lines.append(f"ok   {rel}")
    return lines, total, failed
