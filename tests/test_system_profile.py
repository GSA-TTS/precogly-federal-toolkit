"""Engine tests for the system profile report, against the installed package (synthetic data)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit import system_profile as sp


def _dfd() -> dict:
    return {
        "blueprints": [
            {
                "zones": [{"bom-ref": "zone-a", "name": "Tenant"}],
                "assets": [
                    {
                        "bom-ref": "asset-app-1",
                        "name": "App",
                        "type": "process",
                        "zone": "zone-a",
                    },
                    {
                        "bom-ref": "asset-db-2",
                        "name": "Db",
                        "type": "datastore",
                        "zone": "zone-a",
                        "description": "from the DFD",
                    },
                ],
                "flows": [{"name": "Query", "source": "asset-app-1", "destination": "asset-db-2"}],
            }
        ]
    }


def _arch() -> dict:
    return {
        "assets": {"app": "asset-app-1", "db": "asset-db-2"},
        "asset_descriptions": {"app": "Serves requests."},
        "family_asset_map": {"AC": ["app", "db"], "AU": ["app"]},
        "user_roles": [
            {
                "name": "End User",
                "internal_external": "External",
                "privilege_level": "NP",
                "sensitivity_level": "Low",
                "authorized_privileges": "Use the app",
                "functions_performed": "Submit",
                "mfa_authentication_method": "IdP MFA",
            }
        ],
    }


def _paths(tmp_path, dfd=None, arch=None):
    dfd_path = tmp_path / "base-dfd.cdx.json"
    arch_path = tmp_path / "architecture.yaml"
    dfd_path.write_text(json.dumps(dfd if dfd is not None else _dfd()))
    arch_path.write_text(yaml.safe_dump(arch if arch is not None else _arch()))
    return SimpleNamespace(slug="sample", model_dfd=dfd_path, model_architecture=arch_path)


def test_profile_lists_assets_flows_families_and_roles(tmp_path):
    report = sp.build_profile(_paths(tmp_path))
    assert "# sample System Profile" in report
    assert "| App | process | Tenant | app | Serves requests. | Query | AC, AU |" in report
    assert "| Db | datastore | Tenant | db | from the DFD | Query | AC |" in report
    assert "| End User | External | NP | Low |" in report


def test_description_prefers_architecture_over_dfd(tmp_path):
    arch = _arch()
    arch["asset_descriptions"]["db"] = "from architecture"
    assert "from architecture" in sp.build_profile(_paths(tmp_path, arch=arch))


def test_empty_roles_render_a_placeholder_row(tmp_path):
    arch = _arch()
    arch["user_roles"] = []
    assert "No roles defined" in sp.build_profile(_paths(tmp_path, arch=arch))


def test_pipes_and_newlines_are_escaped_in_cells(tmp_path):
    arch = _arch()
    arch["asset_descriptions"]["app"] = "a|b\nc"
    assert "a\\|b<br>c" in sp.build_profile(_paths(tmp_path, arch=arch))


@pytest.mark.parametrize("missing", ["model_dfd", "model_architecture"])
def test_missing_sources_fail_closed(tmp_path, missing):
    paths = _paths(tmp_path)
    setattr(paths, missing, None)
    with pytest.raises(FileNotFoundError):
        sp.build_profile(paths)


def test_dfd_without_blueprint_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="first blueprint"):
        sp.build_profile(_paths(tmp_path, dfd={"blueprints": []}))


def test_sync_document_replaces_only_marked_tables():
    document = (
        f"Before\n{sp.ASSETS_START}\nstale\n{sp.ASSETS_END}\n"
        f"Between\n{sp.ROLES_START}\nstale\n{sp.ROLES_END}\nAfter\n"
    )
    profile = (
        "# x\n\n## System Assets\n\nasset table\n\n## User Roles and Privileges\n\nrole table\n"
    )
    updated = sp.sync_document(document, profile)
    assert all(value in updated for value in ("Before", "Between", "After"))
    assert "stale" not in updated
    assert "asset table" in updated and "role table" in updated


def test_sync_document_requires_unique_markers():
    profile = "## System Assets\n\na\n\n## User Roles and Privileges\n\nr\n"
    with pytest.raises(ValueError, match="exactly one"):
        sp.sync_document("no markers", profile)


def test_document_check_ignores_table_alignment_whitespace():
    document = (
        f"{sp.ASSETS_START}\n| A   | B |\n| --- | --- |\n{sp.ASSETS_END}\n"
        f"{sp.ROLES_START}\n| C | D   |\n| :-: | --- |\n{sp.ROLES_END}\n"
    )
    profile = "# x\n\n## System Assets\n\n| A | B |\n| --- | --- |\n\n## User Roles and Privileges\n\n| C | D |\n| --- | --- |\n"
    assert sp.document_is_current(document, profile)


def test_sync_then_check_round_trips(tmp_path):
    profile = sp.build_profile(_paths(tmp_path))
    document = f"{sp.ASSETS_START}\nold\n{sp.ASSETS_END}\n{sp.ROLES_START}\nold\n{sp.ROLES_END}\n"
    assert not sp.document_is_current(document, profile)
    assert sp.document_is_current(sp.sync_document(document, profile), profile)


def test_legacy_cli_is_a_shim_over_the_engine():
    import importlib.util
    import sys
    from pathlib import Path

    scripts = Path(__file__).resolve().parents[1] / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        spec = importlib.util.spec_from_file_location(
            "_legacy_profile", scripts / "systems" / "profile_report.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(scripts))
    for name in ("build_profile", "sync_document", "document_is_current", "system_assets"):
        assert getattr(module, name) is getattr(sp, name)
