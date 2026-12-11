"""Engine tests for hosting overlays, run against the installed package (synthetic data)."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from precogly_toolkit.hosting_overlay import (
    HostingCompositionError,
    HostingOverlayError,
    compose_hosting_overlay,
    discover_hosting_overlays,
    load_hosting_overlay,
)
from precogly_toolkit.system_directory import load_system

SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "hosting-overlay.schema.json"


def _base_dfd():
    return {
        "specFormat": "CycloneDX",
        "specVersion": "2.0",
        "blueprints": [
            {
                "bom-ref": "blueprint-test",
                "zones": [
                    {"bom-ref": "zone-shared", "name": "Shared"},
                    {"bom-ref": "zone-old", "name": "Old"},
                ],
                "assets": [
                    {
                        "bom-ref": "asset-client",
                        "name": "Client",
                        "zone": "zone-shared",
                    },
                    {
                        "bom-ref": "asset-old",
                        "name": "Old App",
                        "zone": "zone-old",
                    },
                ],
                "flows": [
                    {
                        "bom-ref": "flow-client-old",
                        "source": "asset-client",
                        "destination": "asset-old",
                        "description": "asset-old is prose, not a structural ref",
                    },
                    {
                        "bom-ref": "flow-zone-old",
                        "source": "zone-shared",
                        "destination": "zone-old",
                    },
                ],
            }
        ],
    }


def _overlay_document(**overrides):
    document = {
        "schema_version": 1,
        "name": "alpha",
        "parent_system": "example",
        "slug": "example-alpha",
        "title": "Example Alpha",
        "lifecycle": "planned",
        "authorization_state": "review-blocked",
        "feasibility": {
            "status": "pending",
            "evidence_ref": "docs/analysis.md",
        },
        "operations": {},
    }
    document.update(overrides)
    return document


def _system(tmp_path: Path, overlays: dict[str, dict]):
    systems = tmp_path / "data" / "systems"
    root = systems / "example"
    root.mkdir(parents=True)
    (root / "system.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "slug": "example",
                "name": "Example",
                "provides": {"hosting": True},
            }
        ),
        encoding="utf-8",
    )
    for name, document in overlays.items():
        overlay_root = root / "hosting" / name
        overlay_root.mkdir(parents=True)
        (overlay_root / "overlay.yaml").write_text(
            yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
        )
    return load_system("example", systems_dir=systems)


def test_discovery_is_sorted_and_ignores_shared(tmp_path):
    system = _system(
        tmp_path,
        {
            "zeta": _overlay_document(name="zeta", slug="example-zeta"),
            "alpha": _overlay_document(),
        },
    )
    (system.root / "hosting" / "shared").mkdir()

    assert [item.name for item in discover_hosting_overlays(system)] == [
        "alpha",
        "zeta",
    ]


def test_load_normalizes_operations_to_immutable_tuples(tmp_path):
    document = _overlay_document(operations={"remove_flow_refs": ["flow-client-old"]})
    system = _system(tmp_path, {"alpha": document})

    overlay = load_hosting_overlay(system, "alpha", schema_path=SCHEMA)

    assert overlay.operations["remove_flow_refs"] == ("flow-client-old",)
    assert overlay.operations["add_assets"] == ()


@pytest.mark.parametrize("name", ["../alpha", "/alpha", "a/b", ".", "Alpha"])
def test_unsafe_overlay_selector_is_rejected(tmp_path, name):
    system = _system(tmp_path, {"alpha": _overlay_document()})

    with pytest.raises(HostingOverlayError, match="invalid hosting overlay name"):
        load_hosting_overlay(system, name, schema_path=SCHEMA)


def test_overlay_name_and_parent_must_match(tmp_path):
    wrong_name = _overlay_document(name="other")
    system = _system(tmp_path, {"alpha": wrong_name})
    with pytest.raises(HostingOverlayError, match="does not match directory"):
        load_hosting_overlay(system, "alpha", schema_path=SCHEMA)

    wrong_parent = _overlay_document(parent_system="other")
    system = _system(tmp_path / "second", {"alpha": wrong_parent})
    with pytest.raises(HostingOverlayError, match="does not match loaded system"):
        load_hosting_overlay(system, "alpha", schema_path=SCHEMA)


def test_schema_rejects_unknown_operation_and_invalid_current_state(tmp_path):
    unknown = _overlay_document(operations={"add_controls": []})
    system = _system(tmp_path, {"alpha": unknown})
    with pytest.raises(HostingOverlayError, match="schema error"):
        load_hosting_overlay(system, "alpha", schema_path=SCHEMA)

    invalid_current = _overlay_document(
        lifecycle="planned",
        authorization_state="current",
        feasibility={"status": "pending", "evidence_ref": "pending"},
    )
    system = _system(tmp_path / "second", {"alpha": invalid_current})
    with pytest.raises(HostingOverlayError, match="schema error"):
        load_hosting_overlay(system, "alpha", schema_path=SCHEMA)


def test_schema_rejects_duplicate_remove_refs(tmp_path):
    document = _overlay_document(operations={"remove_flow_refs": ["flow-a", "flow-a"]})
    system = _system(tmp_path, {"alpha": document})

    with pytest.raises(HostingOverlayError, match="schema error"):
        load_hosting_overlay(system, "alpha", schema_path=SCHEMA)


def test_symlinked_overlay_outside_system_root_is_rejected(tmp_path):
    system = _system(tmp_path, {})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "overlay.yaml").write_text(
        yaml.safe_dump(_overlay_document(name="escaped")), encoding="utf-8"
    )
    hosting = system.root / "hosting"
    hosting.mkdir()
    (hosting / "escaped").symlink_to(outside, target_is_directory=True)

    with pytest.raises(HostingOverlayError, match="resolves outside"):
        discover_hosting_overlays(system)
    with pytest.raises(HostingOverlayError, match="resolves outside"):
        load_hosting_overlay(system, "escaped", schema_path=SCHEMA)


def test_composition_replaces_refs_preserves_position_and_sorts_additions(tmp_path):
    operations = {
        "replace_zones": [{"target_ref": "zone-old", "value": {"bom-ref": "zone-new"}}],
        "replace_assets": [
            {
                "target_ref": "asset-old",
                "value": {"bom-ref": "asset-new", "zone": "zone-new"},
            }
        ],
        "replace_flows": [
            {
                "target_ref": "flow-client-old",
                "value": {
                    "bom-ref": "flow-client-new",
                    "source": "asset-client",
                    "destination": "asset-new",
                    "description": "asset-old remains prose",
                },
            }
        ],
        "add_assets": [
            {"bom-ref": "asset-z", "zone": "zone-shared"},
            {"bom-ref": "asset-a", "zone": "zone-shared"},
        ],
    }
    system = _system(tmp_path, {"alpha": _overlay_document(operations=operations)})
    overlay = load_hosting_overlay(system, "alpha", schema_path=SCHEMA)
    source = _base_dfd()
    original = copy.deepcopy(source)

    result = compose_hosting_overlay(source, overlay).dfd
    blueprint = result["blueprints"][0]

    assert source == original
    assert [item["bom-ref"] for item in blueprint["zones"]] == [
        "zone-shared",
        "zone-new",
    ]
    assert [item["bom-ref"] for item in blueprint["assets"]] == [
        "asset-client",
        "asset-new",
        "asset-a",
        "asset-z",
    ]
    assert blueprint["flows"][1]["destination"] == "zone-new"
    assert blueprint["flows"][0]["description"] == "asset-old remains prose"


@pytest.mark.parametrize(
    ("operations", "message"),
    [
        ({"remove_asset_refs": ["missing"]}, "cannot remove missing asset"),
        (
            {
                "replace_flows": [
                    {
                        "target_ref": "missing",
                        "value": {
                            "bom-ref": "flow-new",
                            "source": "asset-client",
                            "destination": "asset-old",
                        },
                    }
                ]
            },
            "cannot replace missing flow",
        ),
        (
            {"add_assets": [{"bom-ref": "asset-old", "zone": "zone-old"}]},
            "cannot add duplicate asset",
        ),
        (
            {"add_assets": [{"bom-ref": "asset-new", "zone": "zone-missing"}]},
            "assets reference unknown zones",
        ),
        (
            {
                "add_flows": [
                    {
                        "bom-ref": "flow-new",
                        "source": "asset-client",
                        "destination": "asset-missing",
                    }
                ]
            },
            "flows reference unknown endpoints",
        ),
        (
            {"remove_asset_refs": ["asset-old"]},
            "flows reference unknown endpoints",
        ),
    ],
)
def test_composition_fails_closed(tmp_path, operations, message):
    system = _system(tmp_path, {"alpha": _overlay_document(operations=operations)})
    overlay = load_hosting_overlay(system, "alpha", schema_path=SCHEMA)

    with pytest.raises(HostingCompositionError, match=message):
        compose_hosting_overlay(_base_dfd(), overlay)


def test_composition_requires_one_blueprint(tmp_path):
    system = _system(tmp_path, {"alpha": _overlay_document()})
    overlay = load_hosting_overlay(system, "alpha", schema_path=SCHEMA)

    with pytest.raises(HostingCompositionError, match="exactly one blueprint"):
        compose_hosting_overlay({"blueprints": []}, overlay)


def test_schema_path_is_required_not_defaulted(tmp_path):
    system = _system(tmp_path, {"alpha": _overlay_document()})
    with pytest.raises(TypeError):
        load_hosting_overlay(system, "alpha")


def test_missing_schema_fails_closed(tmp_path):
    system = _system(tmp_path, {"alpha": _overlay_document()})
    with pytest.raises(FileNotFoundError):
        load_hosting_overlay(system, "alpha", schema_path=tmp_path / "missing.json")


def test_legacy_hosting_script_is_a_binding_over_the_engine():
    import importlib.util
    import sys

    from precogly_toolkit import hosting_overlay

    scripts = Path(__file__).resolve().parents[1] / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        spec = importlib.util.spec_from_file_location(
            "_legacy_hosting", scripts / "systems" / "hosting.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(scripts))
    assert module.compose_hosting_overlay is hosting_overlay.compose_hosting_overlay
    assert module.HostingOverlayError is hosting_overlay.HostingOverlayError
    assert module.SCHEMA_PATH == SCHEMA
