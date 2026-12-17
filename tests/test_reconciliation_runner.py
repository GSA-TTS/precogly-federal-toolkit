from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from precogly_toolkit.reconciliation_runner import (
    ReconciliationRunnerContract,
    run_cli,
    validate_repository,
)


def _contract(repo_root: Path) -> ReconciliationRunnerContract:
    return ReconciliationRunnerContract(
        repo_root=repo_root,
        validate_systems=lambda systems_dir, require_all=False: [],
        validate_manifest=lambda path, repository=repo_root: [],
        validate_proposal=lambda path, repository=repo_root: [],
        validate_evidence=lambda path, repository=repo_root: [],
        validate_chain=lambda systems_dir, repository=repo_root: [],
    )


def test_contract_requires_consumer_values(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        ReconciliationRunnerContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.repo_root = tmp_path / "other"  # type: ignore[misc]


def test_validate_repository_and_overlay_handling(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    assert validate_repository(tmp_path, contract) == [
        f"missing system data directory: {tmp_path.resolve() / 'data/systems'}"
    ]

    system_dir = tmp_path / "data" / "systems" / "alpha"
    (system_dir / "reconciliation-evidence").mkdir(parents=True)
    (system_dir / "publication.yaml").write_text("schema_version: 1\n", encoding="utf-8")
    (system_dir / "reconciliation-proposal.yaml").write_text(
        "schema_version: 1\n", encoding="utf-8"
    )
    (system_dir / "reconciliation-evidence" / "decision.yaml").write_text(
        "schema_version: 1\n", encoding="utf-8"
    )
    assert validate_repository(tmp_path, contract) == []
    assert run_cli(contract, ["--repository", str(tmp_path)]) == 0

    overlay = system_dir / "reconciliation" / "automation-overlay.yaml"
    overlay.parent.mkdir(parents=True)
    overlay.write_text("schema_version: 1\n", encoding="utf-8")
    empty_core = tmp_path / "empty-core"
    empty_core.mkdir()
    errors = validate_repository(tmp_path, contract, core=empty_core)
    assert any("missing compliance/lib/reconciliation.py" in e for e in errors)
