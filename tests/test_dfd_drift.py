"""Engine tests for editor-export DFD drift, against the installed package (synthetic data)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import yaml

from precogly_toolkit import dfd_drift


def _build_report(system, base, export):
    return dfd_drift.build_report(system, base, export, forbidden_patterns=[])


def _dfd():
    return {
        "specFormat": "CycloneDX",
        "specVersion": "2.0",
        "metadata": {},
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "zones": [{"bom-ref": "zone-public", "name": "Public"}],
                "assets": [
                    {
                        "bom-ref": "asset-user",
                        "name": "User",
                        "type": "actor",
                        "zone": "zone-public",
                    },
                    {
                        "bom-ref": "asset-app",
                        "name": "App",
                        "type": "process",
                        "zone": "zone-public",
                    },
                ],
                "flows": [
                    {
                        "bom-ref": "flow-user-app",
                        "name": "Request",
                        "source": "asset-user",
                        "destination": "asset-app",
                    }
                ],
                "boundaries": [{"zones": ["zone-public"]}],
                "dataStores": [
                    {"bom-ref": "store-events", "name": "Events", "zone": "zone-public"}
                ],
            }
        ],
    }


def _write(path: Path, payload: dict):
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_clean_export_reports_no_findings(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    _write(base, _dfd())
    _write(export, _dfd())

    report = _build_report("example-system", base, export)

    assert report["status"] == "clean"
    assert report["summary"]["findings"] == 0
    assert report["findings"] == []


def test_editor_duplicate_round_trip_normalizes_before_diff(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    exported = _dfd()
    blueprint = exported["blueprints"][0]
    blueprint["zones"].append({"bom-ref": "zone-public-copy", "name": "Public"})
    blueprint["assets"].append(
        {
            "bom-ref": "asset-user-copy",
            "name": "User",
            "type": "actor",
            "zone": "zone-public-copy",
        }
    )
    blueprint["flows"].append(
        {
            "bom-ref": "flow-user-app-copy",
            "name": "Request",
            "source": "asset-user-copy",
            "destination": "asset-app",
        }
    )
    _write(base, _dfd())
    _write(export, exported)

    report = _build_report("example-system", base, export)

    assert report["status"] == "clean"
    assert report["summary"]["raw_export_counts"]["zones"] == 2
    assert report["summary"]["export_counts"]["zones"] == 1
    assert report["summary"]["normalization"]["removed_counts"] == {
        "zones": 1,
        "assets": 1,
        "flows": 1,
        "boundaries": 0,
        "dataStores": 0,
    }


def test_editor_authors_are_reported(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    exported = _dfd()
    exported["metadata"]["authors"] = [{"name": "Editor User"}]
    _write(base, _dfd())
    _write(export, exported)

    report = _build_report("example-system", base, export)

    assert report["status"] == "drift"
    assert any(finding["kind"] == "editor-authors" for finding in report["findings"])


def test_changed_flow_ref_is_reported_as_removed_and_added(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    exported = _dfd()
    exported["blueprints"][0]["flows"][0]["bom-ref"] = "flow-renamed"
    _write(base, _dfd())
    _write(export, exported)

    report = _build_report("example-system", base, export)
    kinds = {finding["kind"] for finding in report["findings"]}

    assert {"removed", "added"} <= kinds


def test_bad_flow_endpoint_is_reported(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    exported = _dfd()
    exported["blueprints"][0]["flows"][0]["destination"] = "asset-missing"
    _write(base, _dfd())
    _write(export, exported)

    report = _build_report("example-system", base, export)

    assert any(finding["kind"] == "bad-endpoint" for finding in report["findings"])


def test_boundary_and_data_store_drift_is_reported(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    exported = _dfd()
    exported["blueprints"][0]["boundaries"][0]["zones"] = [
        "zone-public",
        "zone-extra",
    ]
    exported["blueprints"][0]["dataStores"][0]["zone"] = "zone-extra"
    _write(base, _dfd())
    _write(export, exported)

    report = _build_report("example-system", base, export)

    assert report["summary"]["base_counts"]["boundaries"] == 1
    assert report["summary"]["base_counts"]["dataStores"] == 1
    assert any(finding["section"] == "boundaries" for finding in report["findings"])
    assert any(finding["section"] == "dataStores" for finding in report["findings"])


def test_strict_exit_fails_on_findings_and_advisory_does_not(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    exported = _dfd()
    exported["blueprints"][0]["flows"][0]["bom-ref"] = "flow-renamed"
    _write(base, _dfd())
    _write(export, exported)

    report = _build_report("example-system", base, export)

    assert dfd_drift.exit_code(report, advisory=False) == 1
    assert dfd_drift.exit_code(report, advisory=True) == 0


def test_write_report_creates_yaml(tmp_path):
    report = copy.deepcopy(
        {
            "system": "example-system",
            "status": "clean",
            "summary": {"findings": 0},
            "findings": [],
        }
    )
    out = tmp_path / "build" / "example-system-dfd-drift.yaml"

    dfd_drift.write_report(report, out)

    assert yaml.safe_load(out.read_text(encoding="utf-8"))["status"] == "clean"


def test_precogly_import_shape_is_not_reported_as_drift(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    source = _dfd()
    bp = source["blueprints"][0]
    bp["zones"][0]["trustLevel"] = 25
    bp["assets"].append(
        {
            "bom-ref": "asset-bucket",
            "name": "Bucket",
            "type": "data-store",
            "zone": "zone-public",
        }
    )
    bp["boundaries"] = [{"zones": ["zone-public", "zone-public"]}]
    bp["flows"][0].pop("name")
    bp["flows"].append(
        {
            "bom-ref": "flow-app-bucket",
            "source": "asset-app",
            "destination": "asset-bucket",
        }
    )
    imported = copy.deepcopy(source)
    ibp = imported["blueprints"][0]
    zone = ibp["zones"][0]
    zone["properties"] = [
        {"name": "precogly:trust-level", "value": str(zone.pop("trustLevel"))}
    ]
    store = ibp["assets"].pop()
    store["type"] = {"name": "unspecified"}
    ibp["dataStores"].insert(0, store)
    ibp["boundaries"] = [
        {
            "bom-ref": "boundary-1",
            "name": "Public Boundary",
            "zones": ["zone-public", "zone-public"],
        }
    ]
    ibp["flows"][0]["name"] = "User to App"
    ibp["flows"][1]["name"] = "App to Bucket"
    _write(base, source)
    _write(export, imported)

    report = _build_report("example-system", base, export)

    assert report["findings"] == []


def test_related_model_nodes_match_by_name_not_import_ref(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    source = _dfd()
    node = {
        "bom-ref": "related-model-core",
        "name": "Core",
        "type": "system",
        "externalReferences": [{"type": "threat-model", "url": "urn:cdx:a/1"}],
    }
    source["blueprints"][0]["assets"].append(node)
    imported = copy.deepcopy(source)
    imported["blueprints"][0]["assets"][-1]["bom-ref"] = "asset-model-82"
    _write(base, source)
    _write(export, imported)

    assert _build_report("example-system", base, export)["findings"] == []


def test_edit_after_import_is_still_reported(tmp_path):
    base = tmp_path / "base.cdx.json"
    export = tmp_path / "export.cdx.json"
    edited = _dfd()
    edited["blueprints"][0]["assets"][1]["zone"] = "zone-other"
    _write(base, _dfd())
    _write(export, edited)

    report = _build_report("example-system", base, export)

    assert any(
        f["kind"] == "modified" and f["section"] == "assets" for f in report["findings"]
    )
