"""Engine tests for portfolio catalog index generation (synthetic fixtures)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import catalog_index as ci


def _contract(tmp_path: Path, **overrides: Any) -> ci.CatalogIndexContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "default_systems": tmp_path / "build" / "systems",
        "default_out": tmp_path / "catalog" / "index.yaml",
        "default_inh_out": tmp_path / "catalog" / "inheritance.yaml",
        "ownership_sidecar": tmp_path / "data" / "catalog" / "ownership.yaml",
        "archive_metadata": tmp_path / "data" / "catalog" / "archive-system-metadata.yaml",
        "timestamp": lambda: "2026-01-01T00:00:00Z",
    }
    values.update(overrides)
    return ci.CatalogIndexContract(**values)


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        ci.CatalogIndexContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        ci.build_catalog(tmp_path)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        ci.main()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.repo_root = tmp_path / "other"  # type: ignore[misc]


def test_artifact_ref_and_frontmatter_and_wiki_helpers(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    ext_artifact = "/tmp/other-worktree/build/systems/sys-alpha/sys-alpha.cdx.json"
    assert ci._artifact_ref(ext_artifact, contract) == "build/systems/sys-alpha/sys-alpha.cdx.json"
    local_file = tmp_path / "custom" / "file.yaml"
    assert ci._artifact_ref(str(local_file), contract) == "custom/file.yaml"

    assert ci.split_frontmatter("no frontmatter") == {}
    assert ci.split_frontmatter("---\nunclosed") == {}
    assert ci.split_frontmatter("---\n: bad: yaml:\n---\n") == {}
    assert ci.split_frontmatter("---\ntitle: Synthetic\n---\nBody") == {"title": "Synthetic"}

    assert ci._wiki_target(None) is None
    assert ci._wiki_target("[[Folder/Target|Label]]") == "Target"
    assert ci._wiki_target("[[SimpleTarget]]") == "SimpleTarget"
    assert ci._wiki_target("plain-value") == "plain-value"


def test_build_catalog_and_inheritance_index_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = _contract(tmp_path)

    # Missing systems root returns 2
    assert ci.main(contract, []) == 2
    assert "FAIL: systems root missing" in capsys.readouterr().err

    systems_dir = contract.default_systems
    alpha_dir = systems_dir / "sys-alpha"
    beta_dir = systems_dir / "sys-beta"
    (alpha_dir / "pack" / "joins").mkdir(parents=True)
    beta_dir.mkdir(parents=True)

    (systems_dir / "index.yaml").write_text(
        yaml.safe_dump(
            {
                "systems": [
                    {
                        "system": "sys-alpha",
                        "controls_parsed": 10,
                        "threats": 2,
                        "countermeasures": 10,
                        "inheritance_entries": 2,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (systems_dir / "skipped.yaml").write_text(
        yaml.safe_dump({"skipped": [{"system": "sys-skipped", "reason": "empty"}]}),
        encoding="utf-8",
    )
    (alpha_dir / "sys-alpha.cdx.json").write_text(
        json.dumps(
            {
                "blueprints": [{"assets": [{}], "flows": [{}, {}], "zones": [{}]}],
                "threats": {"threats": [{}, {}, {}], "scenarios": [{}]},
                "controls": [{}, {}],
            }
        ),
        encoding="utf-8",
    )
    (alpha_dir / "pack" / "joins" / "inheritance.yaml").write_text(
        yaml.safe_dump(
            {
                "consumer_system": "sys-alpha",
                "entries": [
                    {
                        "control_id": "AC-2",
                        "provider_system": "identity-svc",
                        "provider_owner": "Identity Team",
                        "mode": "inherited",
                        "direction": "receives",
                    },
                    {
                        "control_id": "AC-3",
                        "provider_system": "identity-svc",
                        "provider_owner": "Identity Team",
                        "mode": "inherited",
                        "direction": "receives",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    (beta_dir / "import-summary.yaml").write_text(
        yaml.safe_dump({"stats": {"controls": 4, "threats": 1}}),
        encoding="utf-8",
    )

    contract.ownership_sidecar.parent.mkdir(parents=True, exist_ok=True)
    contract.ownership_sidecar.write_text(
        yaml.safe_dump(
            {
                "systems": {
                    "sys-alpha": {
                        "ao": "Synthetic AO",
                        "source_doc": "docs/alpha.docx",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    contract.archive_metadata.write_text(
        yaml.safe_dump(
            {
                "systems": {
                    "sys-alpha": {
                        "name": "Alpha Platform",
                        "acronym": "ALPHA",
                        "status": "operational",
                        "owner": "Owner A",
                        "isso": "ISSO A",
                        "fips_199": "Moderate",
                        "source_last_updated": "2026-10-15",
                        "tags": ["core"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    rc = ci.main(contract, [], which=lambda _cmd: None)
    assert rc == 0
    out = capsys.readouterr().out
    assert "Wrote catalog/index.yaml (2 systems, 1 skipped)" in out
    assert "Wrote catalog/inheritance.yaml (2 inheritance entries)" in out

    written_catalog = yaml.safe_load(contract.default_out.read_text(encoding="utf-8"))
    systems = {s["slug"]: s for s in written_catalog["catalog"]["systems"]}
    assert set(systems) == {"sys-alpha", "sys-beta"}
    alpha = systems["sys-alpha"]
    assert alpha["name"] == "Alpha Platform"
    assert alpha["ao"] == "Synthetic AO"
    assert alpha["data_sensitivity"] == "Moderate"
    assert alpha["source_last_updated"] == "2026-10-15"
    assert alpha["stats"]["threats"] == 3
    assert alpha["relationships"] == [
        {"type": "depends_on", "target": "identity-svc", "mode": "inherited"}
    ]

    inh_data = yaml.safe_load(contract.default_inh_out.read_text(encoding="utf-8"))
    assert len(inh_data["inheritance"]["entries"]) == 2
