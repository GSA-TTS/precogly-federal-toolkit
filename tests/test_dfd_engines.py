"""Engine tests for DFD scrub and rehydrate, run against the installed package.

Synthetic data only. The engines take the forbidden-pattern policy explicitly, so
these tests supply a small universal set rather than importing any consumer policy.
"""

from __future__ import annotations

import json
import re

import pytest

from precogly_toolkit.dfd_rehydrate import (
    build_report,
    parse_merge_types,
    remap_architecture,
)
from precogly_toolkit.dfd_rehydrate import rehydrate_dfd as rehydrate
from precogly_toolkit.dfd_scrub import scrub_dfd

FORBIDDEN = [
    (re.compile(r"https?://", re.IGNORECASE), "URL/URI"),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "email / POC identifier",
    ),
]


def _editor_export() -> dict:
    return {
        "specVersion": "2.0",
        "specFormat": "CycloneDX",
        "metadata": {
            "authors": [{"name": "Editor User", "email": "editor@example.gov"}],
            "description": "See https://example.gov/internal for editor notes",
        },
        "threats": {
            "threats": [{"bom-ref": "threat-stale-1", "name": "Stale editor threat"}],
            "scenarios": [
                {"bom-ref": "scenario-stale-1", "affectedAssets": ["asset-user-2"]}
            ],
        },
        "controls": [{"bom-ref": "control-stale-1", "name": "Stale editor control"}],
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "name": "Example",
                "visualizations": [
                    {"type": "precogly-dfd", "data": {"nodes": [], "edges": []}}
                ],
                "zones": [
                    {"bom-ref": "zone-a", "name": "Tenant"},
                    {"bom-ref": "zone-b", "name": "Tenant"},
                ],
                "assets": [
                    {
                        "bom-ref": "asset-user-1",
                        "name": "User",
                        "type": "actor",
                        "zone": "zone-a",
                    },
                    {
                        "bom-ref": "asset-user-2",
                        "name": "User",
                        "type": "actor",
                        "zone": "zone-b",
                    },
                    {
                        "bom-ref": "asset-app-component",
                        "name": "App",
                        "type": "component",
                        "zone": "zone-b",
                    },
                    {
                        "bom-ref": "asset-app-system",
                        "name": "App",
                        "type": "system",
                        "zone": "zone-a",
                    },
                ],
                "flows": [
                    {
                        "bom-ref": "flow-1",
                        "name": "Request",
                        "source": "asset-user-1",
                        "destination": "asset-app-system",
                    },
                    {
                        "bom-ref": "flow-2",
                        "name": "Request",
                        "source": "asset-user-2",
                        "destination": "asset-app-component",
                        "protocols": ["HTTPS"],
                    },
                ],
                "boundaries": [
                    {
                        "bom-ref": "boundary-a",
                        "name": "Tenant Boundary",
                        "zones": ["zone-a"],
                    },
                    {
                        "bom-ref": "boundary-b",
                        "name": "Tenant Boundary",
                        "zones": ["zone-b"],
                    },
                ],
                "dataStores": [
                    {"bom-ref": "store-a", "name": "Events", "zone": "zone-a"},
                    {"bom-ref": "store-b", "name": "Events", "zone": "zone-b"},
                ],
            }
        ],
    }


def test_rehydrate_dedupes_editor_export_and_reports_remaps():
    dfd, report = rehydrate(
        _editor_export(), redaction_path=None, merge_types={"system", "component"}, forbidden_patterns=FORBIDDEN
    )
    blueprint = dfd["blueprints"][0]

    assert "authors" not in dfd["metadata"]
    assert dfd["metadata"]["description"] == "See <REDACTED_URL_URI> for editor notes"
    assert "threats" not in dfd
    assert "controls" not in dfd
    assert "visualizations" not in blueprint
    assert [zone["bom-ref"] for zone in blueprint["zones"]] == ["zone-a"]
    assert [asset["bom-ref"] for asset in blueprint["assets"]] == [
        "asset-user-1",
        "asset-app-system",
    ]
    # flow-2 duplicates flow-1's (name, source, destination) key after asset
    # remap but carries a `protocols` value flow-1 lacks; the kept flow-1
    # must absorb it rather than silently dropping the attribute.
    assert blueprint["flows"] == [
        {
            "bom-ref": "flow-1",
            "name": "Request",
            "source": "asset-user-1",
            "destination": "asset-app-system",
            "protocols": ["HTTPS"],
        }
    ]
    assert blueprint["properties"] == [{"name": "owasp:notationStyle", "value": "dfd3"}]
    assert report["summary"]["removed_counts"] == {
        "zones": 1,
        "assets": 2,
        "flows": 1,
        "boundaries": 1,
        "dataStores": 1,
    }
    assert report["summary"]["stripped_editor_fields"] == 3
    assert report["stripped"] == [
        "blueprints[].visualizations",
        "controls",
        "threats",
    ]
    assert report["remap"]["zones"] == {"zone-b": "zone-a"}
    assert report["remap"]["assets"] == {
        "asset-app-component": "asset-app-system",
        "asset-user-2": "asset-user-1",
    }
    assert report["remap"]["flows"] == {"flow-2": "flow-1"}


def test_rehydrate_remaps_raw_architecture_refs():
    arch = {
        "assets": {"user": "asset-user-2", "app": "asset-app-component"},
        "flow_overrides": {
            "flow-2": {"encrypted": True},
            "user_request": {"encrypted": True},
        },
        "flow_bindings": {"AC-2": ["flow-2", "user_request"]},
    }
    remapped = remap_architecture(
        arch,
        {
            "assets": {
                "asset-user-2": "asset-user-1",
                "asset-app-component": "asset-app-system",
            },
            "flows": {"flow-2": "flow-1"},
        },
    )

    assert remapped["assets"] == {"user": "asset-user-1", "app": "asset-app-system"}
    assert remapped["flow_overrides"] == {
        "flow-1": {"encrypted": True},
        "user_request": {"encrypted": True},
    }
    assert remapped["flow_bindings"] == {"AC-2": ["flow-1", "user_request"]}


def test_report_status_changes_when_only_notation_is_added(tmp_path):
    export = tmp_path / "export.cdx.json"
    out = tmp_path / "base-dfd.cdx.json"
    dfd = {
        "specVersion": "2.0",
        "specFormat": "CycloneDX",
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "name": "Example",
                "zones": [{"bom-ref": "zone-a", "name": "Tenant"}],
                "assets": [{"bom-ref": "asset-a", "name": "App", "type": "system"}],
                "flows": [],
            }
        ],
    }
    export.write_text(json.dumps(dfd), encoding="utf-8")

    _, details = rehydrate(
        dfd, redaction_path=None, merge_types={"system", "component"}, forbidden_patterns=FORBIDDEN
    )
    report = build_report(
        "example-system", export, out, details, arch_changed=False, repository=tmp_path
    )

    assert report["status"] == "changed"
    assert report["summary"]["notation_style_set"] is True


def test_rehydrate_drops_boundary_with_null_zone():
    """A malformed editor boundary with a `null` zone slot is dropped, not kept."""
    dfd = {
        "specVersion": "2.0",
        "specFormat": "CycloneDX",
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "name": "Example",
                "zones": [{"bom-ref": "zone-a", "name": "Tenant"}],
                "assets": [],
                "flows": [],
                "boundaries": [
                    {"name": "Real Boundary", "zones": ["zone-a", "zone-b"]},
                    {"zones": ["zone-a", None]},
                ],
            }
        ],
    }
    rehydrated, report = rehydrate(
        dfd, redaction_path=None, merge_types={"system", "component"}, forbidden_patterns=FORBIDDEN
    )
    blueprint = rehydrated["blueprints"][0]
    assert blueprint.get("boundaries", []) == [
        {"name": "Real Boundary", "zones": ["zone-a", "zone-b"]}
    ]
    assert report["summary"]["removed_counts"]["boundaries"] == 1


def test_rehydrate_merges_protocols_and_reports_scalar_flow_conflicts():
    dfd = _editor_export()
    flows = dfd["blueprints"][0]["flows"]
    flows[0]["protocols"] = ["HTTP"]
    flows[0]["description"] = "canonical"
    flows[1]["description"] = "duplicate"

    rehydrated, report = rehydrate(
        dfd, redaction_path=None, merge_types={"system", "component"}, forbidden_patterns=FORBIDDEN
    )

    flow = rehydrated["blueprints"][0]["flows"][0]
    assert flow["protocols"] == ["HTTP", "HTTPS"]
    assert flow["description"] == "canonical"
    assert report["summary"]["conflicts"] == 1
    assert report["conflicts"] == [
        {
            "section": "flows",
            "canonical_ref": "flow-1",
            "duplicate_ref": "flow-2",
            "field": "description",
            "canonical_value": "canonical",
            "duplicate_value": "duplicate",
        }
    ]


def test_engine_requires_an_explicit_policy():
    """Omitting the forbidden-pattern set must be a TypeError, never a silent no-op."""
    with pytest.raises(TypeError):
        scrub_dfd({})
    with pytest.raises(TypeError):
        rehydrate(_editor_export(), redaction_path=None, merge_types={"system"})


def test_empty_policy_is_allowed_only_when_explicit():
    dfd = {"metadata": {"description": "see https://example.gov"}}
    scrubbed, findings = scrub_dfd(dfd, forbidden_patterns=[])
    assert scrubbed == dfd
    assert findings == []


def test_scrub_applies_redaction_yaml_fields_and_patterns(tmp_path):
    redaction = tmp_path / "redaction.yaml"
    redaction.write_text(
        "scrub:\n  fields:\n    - metadata.component.name\n  patterns:\n"
        "    - pattern: 'secret-[0-9]+'\n      label: synthetic id\n"
    )
    dfd = {"metadata": {"component": {"name": "uses secret-42"}}}
    scrubbed, findings = scrub_dfd(dfd, forbidden_patterns=[], redaction_path=redaction)
    assert scrubbed["metadata"]["component"]["name"] == "uses <REDACTED_SYNTHETIC_ID>"
    assert [f.action for f in findings] == ["redacted"]
    assert dfd["metadata"]["component"]["name"] == "uses secret-42"


def test_rehydrate_is_idempotent():
    kwargs = {
        "redaction_path": None,
        "merge_types": {"system", "component"},
        "forbidden_patterns": FORBIDDEN,
    }
    once, _ = rehydrate(_editor_export(), **kwargs)
    twice, report = rehydrate(once, **kwargs)
    assert twice == once
    assert report["summary"]["remapped_refs"] == 0
    assert report["summary"]["scrubbed_fields"] == 0


def test_parse_merge_types():
    assert parse_merge_types(" system, component ,,") == {"system", "component"}


def test_report_paths_are_relative_to_the_supplied_repository(tmp_path):
    export = tmp_path / "in" / "export.json"
    out = tmp_path / "out" / "dfd.json"
    _, details = rehydrate(
        {"blueprints": [{"zones": [], "assets": [], "flows": []}]},
        redaction_path=None,
        merge_types=set(),
        forbidden_patterns=[],
    )
    report = build_report(
        "sample", export, out, details, arch_changed=False, repository=tmp_path
    )
    assert report["editor_export"] == "in/export.json"
    assert report["output_dfd"] == "out/dfd.json"


def test_legacy_scripts_use_the_packaged_engines():
    """The legacy CLIs are shims: no second implementation of the engines."""
    import importlib.util
    import sys
    from pathlib import Path

    from precogly_toolkit import dfd_rehydrate, dfd_scrub

    scripts = Path(__file__).resolve().parents[1] / "scripts"
    sys.path.insert(0, str(scripts))
    try:
        for name, engine, attrs in (
            ("scrub_base_dfd", dfd_scrub, ("DEFAULT_FIELDS", "Finding")),
            ("rehydrate_dfd", dfd_rehydrate, ("remap_architecture", "load_json", "write_json")),
        ):
            spec = importlib.util.spec_from_file_location(
                f"_legacy_{name}", scripts / "systems" / f"{name}.py"
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            for attr in attrs:
                assert getattr(module, attr) is getattr(engine, attr)
    finally:
        sys.path.remove(str(scripts))
