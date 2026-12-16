"""Validate forge-neutral reconciliation proposals, decision evidence and the evidence chain.

Engine only: no repository paths and no remote writes. The proposal and evidence schemas and the
publication policy are supplied through a required :class:`ReconciliationContract`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from precogly_toolkit.publication_contracts import PublicationContract, validate_manifest

_PROPOSAL_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_DIRECTIONS = {"outbound-publication", "inbound-improvement"}
_TARGETS = {"github-enterprise-pull-request", "workshop-gitlab-merge-request"}
_DECISIONS = {"approved", "rejected", "blocked"}
_CONFLICTS = {"none", "manual-review-required", "rejected"}
_BREAK_GLASS = {"not-used", "required", "completed"}


@dataclass(frozen=True)
class ReconciliationContract:
    """Everything the reconciliation validators need from their consumer."""

    publication: PublicationContract
    proposal_schema_path: Path
    evidence_schema_path: Path


def load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text()) or {}


def _schema_errors(data: dict[str, Any], path: Path, schema_path: Path) -> list[str]:
    schema = json.loads(Path(schema_path).read_text())
    validator = Draft202012Validator(schema)
    return [f"{path}: schema: {error.message}" for error in validator.iter_errors(data)]


def validate_proposal(
    path: Path, contract: ReconciliationContract, *, repository: Path
) -> list[str]:
    data = load_yaml(path)
    errors = _schema_errors(data, path, contract.proposal_schema_path)
    if data.get("schema_version") != 1:
        errors.append(f"{path}: schema_version must be 1")
    if not isinstance(data.get("proposal_id"), str) or not _PROPOSAL_ID.match(data["proposal_id"]):
        errors.append(f"{path}: proposal_id is invalid")
    if data.get("direction") not in _DIRECTIONS:
        errors.append(f"{path}: direction is invalid")
    if data.get("target_kind") not in _TARGETS:
        errors.append(f"{path}: target_kind is invalid")
    if data.get("status") != "proposed":
        errors.append(f"{path}: status must be proposed")
    manifest_ref = data.get("publication_manifest")
    if (
        not isinstance(manifest_ref, str)
        or manifest_ref != f"data/systems/{path.parent.name}/publication.yaml"
    ):
        errors.append(f"{path}: publication_manifest must be a repository-relative manifest path")
        return errors
    manifest_path = (repository / manifest_ref).resolve()
    if not manifest_path.is_relative_to(repository.resolve()):
        return [f"{path}: publication_manifest must remain within the repository"]
    if not manifest_path.is_file():
        errors.append(f"{path}: publication manifest is missing")
        return errors
    errors.extend(validate_manifest(manifest_path, contract.publication, repository=repository))
    manifest = load_yaml(manifest_path)
    for key in ("source_sha256", "canonical_sha256"):
        value = data.get(key)
        if not isinstance(value, str) or not _SHA256.match(value):
            errors.append(f"{path}: {key} must be a SHA-256 digest")
        elif value != manifest.get(key):
            errors.append(f"{path}: {key} must match the publication manifest")
    return errors


def validate_evidence(
    path: Path, contract: ReconciliationContract, *, repository: Path
) -> list[str]:
    data = load_yaml(path)
    errors = _schema_errors(data, path, contract.evidence_schema_path)
    if data.get("schema_version") != 1:
        errors.append(f"{path}: schema_version must be 1")
    proposal_ref = data.get("proposal")
    expected_ref = f"data/systems/{path.parent.parent.name}/reconciliation-proposal.yaml"
    if not isinstance(proposal_ref, str) or proposal_ref != expected_ref:
        return [f"{path}: proposal must be a repository-relative proposal path"]
    proposal_path = (repository / proposal_ref).resolve()
    if not proposal_path.is_relative_to(repository.resolve()):
        return [f"{path}: proposal must remain within the repository"]
    if not proposal_path.is_file():
        return [f"{path}: referenced proposal is missing"]
    errors.extend(validate_proposal(proposal_path, contract, repository=repository))
    proposal = load_yaml(proposal_path)
    for key in ("proposal_id", "source_sha256", "canonical_sha256"):
        if data.get(key) != proposal.get(key):
            errors.append(f"{path}: {key} must match the proposal")
    if data.get("validation_status") != "passed":
        errors.append(f"{path}: validation_status must be passed")
    if data.get("decision") not in _DECISIONS:
        errors.append(f"{path}: decision is invalid")
    if data.get("conflict_disposition") not in _CONFLICTS:
        errors.append(f"{path}: conflict_disposition is invalid")
    if data.get("break_glass_backport") not in _BREAK_GLASS:
        errors.append(f"{path}: break_glass_backport is invalid")
    if data.get("decision") == "approved" and data.get("conflict_disposition") != "none":
        errors.append(f"{path}: approved evidence cannot carry an unresolved conflict")
    if data.get("break_glass_backport") == "completed" and data.get("decision") != "approved":
        errors.append(f"{path}: completed break-glass backport requires approval")
    return errors


def missing_evidence(proposal_ids: set[str], evidence_ids: set[str]) -> set[str]:
    """Return validated proposal IDs that lack a recorded decision."""
    return proposal_ids - evidence_ids


def validate_chain(
    systems_dir: Path, contract: ReconciliationContract, *, repository: Path
) -> list[str]:
    errors: list[str] = []
    proposal_paths: dict[str, Path] = {}
    evidence_paths: dict[str, Path] = {}
    for system_dir in sorted(systems_dir.iterdir()):
        if not system_dir.is_dir():
            continue
        publication = system_dir / "publication.yaml"
        proposal = system_dir / "reconciliation-proposal.yaml"
        if publication.exists():
            errors.extend(
                validate_manifest(publication, contract.publication, repository=repository)
            )
        if proposal.exists():
            errors.extend(validate_proposal(proposal, contract, repository=repository))
            proposal_id = load_yaml(proposal).get("proposal_id")
            if isinstance(proposal_id, str):
                if proposal_id in proposal_paths:
                    errors.append(f"{proposal}: duplicate proposal ID {proposal_id}")
                proposal_paths[proposal_id] = proposal
        for evidence in sorted((system_dir / "reconciliation-evidence").glob("*.yaml")):
            errors.extend(validate_evidence(evidence, contract, repository=repository))
            proposal_id = load_yaml(evidence).get("proposal_id")
            if isinstance(proposal_id, str):
                if proposal_id in evidence_paths:
                    errors.append(f"{evidence}: duplicate decision evidence for {proposal_id}")
                elif proposal_id not in proposal_paths:
                    errors.append(
                        f"{evidence}: decision evidence references unknown proposal {proposal_id}"
                    )
                evidence_paths[proposal_id] = evidence
    for proposal_id in sorted(missing_evidence(set(proposal_paths), set(evidence_paths))):
        errors.append(f"reconciliation proposal {proposal_id}: decision evidence is missing")
    return errors
