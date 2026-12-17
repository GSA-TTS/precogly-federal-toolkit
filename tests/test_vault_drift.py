"""Engine tests for vault-catalog drift detection (synthetic fixtures)."""

from __future__ import annotations

import json
import os
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import vault_drift as vd


def _contract(tmp_path: Path, **overrides: Any) -> vd.VaultDriftContract:
    def _default_convert(_vault_root: str, slug: str, tmp_dir: str) -> bool:
        out_dir = Path(tmp_dir) / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{slug}.cdx.json").write_text(
            json.dumps(
                {
                    "serialNumber": "urn:uuid:new",
                    "version": 2,
                    "metadata": {"timestamp": "2026-12-01T00:00:00Z", "name": slug},
                    "controls": [],
                }
            ),
            encoding="utf-8",
        )
        return True

    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_systems": tmp_path / "build" / "systems",
        "default_vault": tmp_path / "vault",
        "colocated_artifacts": frozenset({"fedramp-cpo.json", "fedramp-sdr.json"}),
        "convert_system": _default_convert,
    }
    values.update(overrides)
    return vd.VaultDriftContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        vd.VaultDriftContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vd.check_system("v", "s", "t", "tmp")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vd.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.repo_root = tmp_path / "other"  # type: ignore[misc]


def test_normalisation_and_diff_system_helpers(tmp_path: Path) -> None:
    stripped = vd._strip_volatile_cdx(
        {
            "serialNumber": "urn:uuid:1",
            "version": 1,
            "metadata": {"timestamp": "2026-01-01T00:00:00Z", "keep": "yes"},
            "controls": [],
        }
    )
    assert "serialNumber" not in stripped
    assert "version" not in stripped
    assert stripped["metadata"] == {"keep": "yes"}

    assert vd._normalise_index(
        {"generated_at": "ts", "catalog_generated_at": "ts2", "systems": []}
    ) == {"systems": []}

    tracked = tmp_path / "tracked"
    fresh = tmp_path / "fresh"
    tracked.mkdir()
    fresh.mkdir()
    for colocated in ("fedramp-cpo.json", "fedramp-sdr.json", "sidecar.yaml"):
        (tracked / colocated).write_text("{}\n", encoding="utf-8")
    assert vd._diff_system("example", str(tracked), str(fresh)) == []

    (tracked / "unexpected.json").write_text("{}\n", encoding="utf-8")
    assert vd._diff_system("example", str(tracked), str(fresh)) == [
        "  EXTRA in tracked (generator no longer emits): unexpected.json"
    ]


def test_check_all_and_cli_drift_and_clean_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = _contract(tmp_path)
    contract.default_vault.mkdir(parents=True)
    sys_dir = contract.default_systems / "sys-alpha"
    sys_dir.mkdir(parents=True)

    (contract.default_systems / "index.yaml").write_text(
        yaml.safe_dump({"systems": [{"system": "sys-alpha"}]}),
        encoding="utf-8",
    )
    # Write matching CDX with different volatile fields -> should compare equal
    (sys_dir / "sys-alpha.cdx.json").write_text(
        json.dumps(
            {
                "serialNumber": "urn:uuid:old",
                "version": 1,
                "metadata": {"timestamp": "2025-01-01T00:00:00Z", "name": "sys-alpha"},
                "controls": [],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as excinfo:
        vd.main(contract, ["--no-catalog"])
    assert excinfo.value.code == 0
    assert "vault-drift: OK — 1 system(s) up to date." in capsys.readouterr().out

    # Introduce drift in tracked CDX
    (sys_dir / "sys-alpha.cdx.json").write_text(
        json.dumps(
            {
                "metadata": {"name": "modified"},
                "controls": [{"id": "new"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as excinfo_drift:
        vd.main(contract, ["--no-catalog"])
    assert excinfo_drift.value.code == 1
    err = capsys.readouterr().err
    assert "vault-drift: DRIFT DETECTED" in err
    assert "MODIFIED (tracked ≠ fresh generator output): sys-alpha.cdx.json" in err
    assert os.path.isdir(str(sys_dir))
