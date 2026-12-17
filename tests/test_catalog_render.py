"""Engine tests for portfolio catalog Markdown rendering (synthetic fixtures)."""

from __future__ import annotations

import subprocess
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import catalog_render as cr


def _contract(tmp_path: Path, **overrides: Any) -> cr.CatalogRenderContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_catalog": tmp_path / "catalog" / "index.yaml",
        "default_out": tmp_path / "docs" / "catalog" / "index.md",
        "header": "---\ntitle: 'Synthetic Catalog'\n---\n\n# Synthetic Catalog",
    }
    values.update(overrides)
    return cr.CatalogRenderContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        cr.CatalogRenderContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        cr.render({})  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        cr.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.header = "mutated"  # type: ignore[misc]


def test_render_formats_systems_skipped_inheritance_and_artifact_links(
    tmp_path: Path,
) -> None:
    contract = _contract(tmp_path)
    # Create only the CDX artifact on disk so pack is omitted
    cdx_rel = "build/systems/sys-alpha/sys-alpha.cdx.json"
    cdx_file = tmp_path / cdx_rel
    cdx_file.parent.mkdir(parents=True, exist_ok=True)
    cdx_file.write_text("{}", encoding="utf-8")

    catalog = {
        "catalog": {
            "catalog_generated_at": "2026-12-01T00:00:00Z",
            "systems": [
                {
                    "slug": "sys-alpha",
                    "name": "Alpha System",
                    "data_sensitivity": "Moderate",
                    "source_last_updated": "2026-11-15",
                    "owner": "Team A",
                    "isso": "ISSO A",
                    "ao": "AO A",
                    "status": "operational",
                    "stats": {"threats": 12, "countermeasures": 24},
                    "artifacts": {
                        "cdx": cdx_rel,
                        "pack": "build/systems/sys-alpha/pack/pack.yaml",
                    },
                    "inheritance": [
                        {"provider": "platform-one", "mode": "inherited"},
                        {"provider": "platform-one", "mode": "shared"},
                        {"provider": "identity-svc", "mode": "inherited"},
                    ],
                },
                {
                    "slug": "sys-beta",
                    "name": "",
                    "stats": {},
                    "artifacts": {},
                    "inheritance": [],
                },
            ],
            "skipped": [
                {
                    "system": "sys-retired",
                    "skip_class": "decommissioned",
                    "reason": "no active boundary",
                    "vault_path": "systems/sys-retired",
                }
            ],
        }
    }

    rendered = cr.render(catalog, contract)
    assert not rendered.endswith("\n")
    assert rendered.startswith("---\ntitle: 'Synthetic Catalog'")
    assert "- **Systems imported:** 2" in rendered
    assert "- **Systems skipped:** 1" in rendered
    assert "[cdx](../../build/systems/sys-alpha/sys-alpha.cdx.json)" in rendered
    assert "[pack]" not in rendered
    assert "identity-svc, platform-one" in rendered
    assert "## Skipped" in rendered
    assert (
        "| sys-retired | decommissioned | no active boundary | `systems/sys-retired` |" in rendered
    )
    assert "| platform-one | 1 | 2 |" in rendered
    assert "| sys-alpha | platform-one | inherited | 1 |" in rendered
    assert "| sys-alpha | platform-one | shared | 1 |" in rendered


def test_main_writes_output_and_handles_formatter_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = _contract(tmp_path)

    # Missing catalog file returns 2
    assert cr.main(contract, []) == 2
    assert "FAIL: catalog not found" in capsys.readouterr().err

    contract.default_catalog.parent.mkdir(parents=True, exist_ok=True)
    contract.default_catalog.write_text(
        yaml.safe_dump(
            {
                "catalog": {
                    "systems": [],
                    "skipped": [],
                    "catalog_generated_at": "2026-12-01T00:00:00Z",
                }
            }
        ),
        encoding="utf-8",
    )

    # Missing dprint binary returns 2
    rc_missing = cr.main(
        contract,
        [],
        which=lambda _cmd: None,
        run_cmd=lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError()),
    )
    assert rc_missing == 2
    assert "FAIL: dprint is required" in capsys.readouterr().err

    # CalledProcessError propagates returncode and stderr
    def _fail_cmd(*_a: Any, **_kw: Any) -> Any:
        raise subprocess.CalledProcessError(3, ["dprint"], stderr="fmt failed\n")

    rc_err = cr.main(contract, [], which=lambda _cmd: "/usr/bin/dprint", run_cmd=_fail_cmd)
    assert rc_err == 3
    assert "fmt failed" in capsys.readouterr().err

    # Successful run writes file with trailing newline and returns 0
    rc_ok = cr.main(
        contract,
        [],
        which=lambda _cmd: "/usr/bin/dprint",
        run_cmd=lambda *_a, **_kw: None,
    )
    assert rc_ok == 0
    assert contract.default_out.read_text(encoding="utf-8").endswith("\n")
    assert "Wrote docs/catalog/index.md" in capsys.readouterr().out
