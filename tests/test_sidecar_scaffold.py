from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit.sidecar_scaffold import (
    SidecarScaffoldContract,
    derive_acronym,
    run_cli,
    scaffold,
    write_sidecar,
)


def _contract(tmp_path: Path) -> SidecarScaffoldContract:
    return SidecarScaffoldContract(
        repo_root=tmp_path,
        systems_dir=tmp_path / "data" / "systems",
        catalog_index=tmp_path / "catalog" / "index.yaml",
        org_to_provider={"agency": "Synthetic Agency"},
        parse_org_parties=lambda _dir: [
            SimpleNamespace(contact_type="Security", name="Synthetic ISSO")
        ],
    )


def test_contract_requires_consumer_values(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        SidecarScaffoldContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.repo_root = tmp_path / "other"  # type: ignore[misc]


def test_scaffold_and_write_sidecar(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    assert derive_acronym({"slug": "alpha-beta-portal-2026"}) == "ABP"

    entry = {
        "slug": "alpha-beta",
        "name": "Alpha Beta",
        "organization": "agency",
    }
    doc = scaffold(entry, contract, vault_root=str(tmp_path / "vault"))
    assert doc["cpo"]["provider_name"] == "Synthetic Agency"
    assert doc["cpo"]["service_acronym"] == "AB"
    assert {c["contactType"] for c in doc["contacts"]} == {"Security", "Sales"}
    sec = next(c for c in doc["contacts"] if c["contactType"] == "Security")
    assert sec["contactName"] == "Synthetic ISSO"

    contract.catalog_index.parent.mkdir(parents=True)
    contract.catalog_index.write_text(
        yaml.safe_dump({"catalog": {"systems": [entry]}}, sort_keys=False),
        encoding="utf-8",
    )
    assert run_cli(contract, ["--system", "alpha-beta"]) == 0
    path, wrote = write_sidecar("alpha-beta", entry, contract)
    assert not wrote
    assert path.is_file()
