"""Run against an installed wheel, outside the repository import path."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

CLI = str(Path(sys.executable).parent / "precogly-toolkit")

from precogly_toolkit.flow_refs import build_flow_alias_map, resolve_flow_bindings  # noqa: E402


def test_alias_resolution_and_duplicate_rejection():
    blueprint = {"flows": [{"bom-ref": "flow-1", "source": "a", "destination": "b"}]}
    architecture = {
        "assets": {"source": "a", "destination": "b"},
        "flows": {"alias": {"source_asset": "source", "destination_asset": "destination"}},
    }
    assert build_flow_alias_map(architecture, blueprint) == ({"alias": "flow-1"}, [])
    bindings, errors = resolve_flow_bindings({"AC-1": ["alias", "flow-1"]}, architecture, blueprint)
    assert bindings == {"AC-1": ["flow-1"]}
    assert len(errors) == 1


def test_unknown_flow_fails_closed():
    assert resolve_flow_bindings({"AC-1": ["missing"]}, {}, {})[1]


def test_installed_cli_from_external_directory(tmp_path):
    architecture = tmp_path / "architecture.json"
    cdx = tmp_path / "cdx.json"
    architecture.write_text('{"flow_bindings": {"AC-1": ["flow-1"]}}')
    cdx.write_text('{"blueprints": [{"flows": [{"bom-ref": "flow-1"}]}]}')
    result = subprocess.run(
        [CLI, "flow-bindings", "--architecture", str(architecture), "--cdx", str(cdx)],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"bindings": {"AC-1": ["flow-1"]}, "errors": []}
    architecture.write_text('{"flow_bindings": {"AC-1": ["missing"]}}')
    assert subprocess.run(
        [CLI, "flow-bindings", "--architecture", str(architecture), "--cdx", str(cdx)],
        cwd=tmp_path, capture_output=True,
    ).returncode == 1


def test_installed_import_does_not_need_legacy_scripts(tmp_path):
    result = subprocess.run(
        [sys.executable, "-I", "-c", "from precogly_toolkit.flow_refs import first_blueprint; assert first_blueprint({}) == {}"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("architecture,cdx", [
    ("not json", "{}"),
    ("[]", "{}"),
    ("{}", "[]"),
    ('{"flow_bindings": []}', "{}"),
    ('{"flow_bindings": {"AC-1": "flow-1"}}', "{}"),
    ("{}", '{"blueprints": ["invalid"]}'),
])
def test_invalid_cli_inputs_fail_without_tracebacks(tmp_path, architecture, cdx):
    arch_path = tmp_path / "architecture.json"
    cdx_path = tmp_path / "cdx.json"
    arch_path.write_text(architecture)
    cdx_path.write_text(cdx)
    result = subprocess.run(
        [CLI, "flow-bindings", "--architecture", str(arch_path), "--cdx", str(cdx_path)],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "Traceback" not in result.stderr


def test_cli_missing_file_fails_closed(tmp_path):
    result = subprocess.run(
        [CLI, "flow-bindings", "--architecture", "missing.json", "--cdx", "missing.json"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 1
    assert "invalid input" in result.stderr


def test_installed_reconciliation_check_on_synthetic_repository(tmp_path):
    repository = tmp_path / "repo"
    (repository / "data" / "systems").mkdir(parents=True)
    schemas = Path(__file__).resolve().parents[1] / "schemas"
    result = subprocess.run(
        [CLI, "reconciliation-check", "--repository", str(repository), "--schemas-dir", str(schemas)],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "gates valid" in result.stdout
    missing = subprocess.run(
        [CLI, "reconciliation-check", "--repository", str(tmp_path / "none"), "--schemas-dir", str(schemas)],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert missing.returncode == 1
