from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from precogly_toolkit.private_repo_bootstrap import (
    PrivateRepoBootstrapContract,
    run_cli,
    validate_layout,
)


def _contract() -> PrivateRepoBootstrapContract:
    return PrivateRepoBootstrapContract(
        required_system_files=(
            "cui.yaml",
            "publication.yaml",
            "reconciliation-proposal.yaml",
        ),
        required_repo_dirs=(
            "vault",
            "evidence",
            "vendor/precogly-federal-toolkit",
        ),
    )


def test_contract_requires_consumer_values() -> None:
    with pytest.raises(TypeError):
        PrivateRepoBootstrapContract()  # type: ignore[call-arg]
    contract = _contract()
    with pytest.raises(FrozenInstanceError):
        contract.required_system_files = ()  # type: ignore[misc]


def test_validate_layout_and_cli(tmp_path: Path) -> None:
    contract = _contract()
    slug = "alpha-system"
    system_dir = tmp_path / "data" / "systems" / slug
    system_dir.mkdir(parents=True)
    for name in contract.required_system_files:
        (system_dir / name).write_text("synthetic: true\n", encoding="utf-8")
    for name in contract.required_repo_dirs:
        (tmp_path / name).mkdir(parents=True)

    assert validate_layout(tmp_path, slug, contract) == []
    assert run_cli(contract, [slug, "--repository", str(tmp_path)]) == 0

    (system_dir / "publication.yaml").unlink()
    errors = validate_layout(tmp_path, slug, contract)
    assert errors == [f"missing required system artifact: data/systems/{slug}/publication.yaml"]
    assert run_cli(contract, [slug, "--repository", str(tmp_path)]) == 1
