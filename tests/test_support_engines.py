"""Tests for dfd_visualization, vault_topology, heuristics, and mermaid_validation."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import pytest

from precogly_toolkit import (
    dfd_visualization,
    heuristics,
    mermaid_validation,
    vault_topology,
)


def _attachment(canvas, *, name="DFD", ref="bp"):
    encoded = base64.b64encode(json.dumps(canvas).encode("utf-8")).decode("ascii")
    return {
        "bom-ref": f"vis-{ref}",
        "name": name,
        "type": {"type": "data-flow"},
        "attachment": {
            "content": encoded,
            "mediaType": dfd_visualization.DEFAULT_MEDIA_TYPE,
        },
    }


def test_dfd_visualization_contract_requires_canvas_builder():
    with pytest.raises(TypeError):
        dfd_visualization.DfdVisualizationContract()  # type: ignore[call-arg]


def test_dfd_visualization_builds_canvas_and_replaces_existing(tmp_path):
    contract = dfd_visualization.DfdVisualizationContract(
        canvas_visualization=_attachment
    )
    doc = {
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "name": "Example",
                "zones": [{"bom-ref": "z-1", "name": "Internal", "trustLevel": 80}],
                "assets": [
                    {
                        "bom-ref": "a-1",
                        "name": "API",
                        "type": "process",
                        "zone": "z-1",
                    }
                ],
                "flows": [],
            }
        ]
    }
    out, count = dfd_visualization.add_visualization(contract, doc)
    assert count == 1
    assert len(out["blueprints"][0]["visualizations"]) == 1
    src = tmp_path / "in.json"
    dst = tmp_path / "out.json"
    src.write_text(json.dumps(doc), encoding="utf-8")
    assert dfd_visualization.main(contract, [str(src), "--out", str(dst)]) == 0
    assert dst.is_file()


def test_vault_topology_contract_and_canvas():
    with pytest.raises(TypeError):
        vault_topology.VaultTopologyContract()  # type: ignore[call-arg]

    @dataclass
    class _Row:
        source: str
        destination: str
        direction: str
        boundary_crossing: bool
        port: str
        protocol: str
        service: str
        purpose: str
        encrypted: bool
        data_sensitivity: str = "Moderate"
        sensitivity: str = "Moderate"

    contract = vault_topology.VaultTopologyContract(
        pps_row_cls=lambda **kw: kw,
        core_build_topology=lambda sid, disp, rows: (sid, disp, rows),
        to_cyclonedx_blueprint=lambda built: {
            "zones": [
                {
                    "bom-ref": f"{built[0]}-application",
                    "name": f"{built[1]} app",
                    "properties": [{"name": "precogly:trust-level", "value": "80"}],
                }
            ],
            "assets": [
                {
                    "bom-ref": "asset-a",
                    "name": "App",
                    "type": "process",
                    "zone": f"{built[0]}-application",
                },
                {
                    "bom-ref": "asset-b",
                    "name": "Worker",
                    "type": "process",
                    "zone": f"{built[0]}-application",
                },
            ],
            "dataStores": [],
            "flows": [
                {
                    "bom-ref": "flow-1",
                    "name": "HTTPS",
                    "source": "asset-a",
                    "destination": "asset-b",
                    "protocols": ["HTTPS"],
                    "encrypted": True,
                    "properties": [{"name": "precogly:port", "value": "443"}],
                }
            ],
        },
        zones={
            "application": ("application", "{system} app", 80, "internal"),
        },
    )
    topo = vault_topology.build_topology(
        contract,
        "demo",
        "Demo",
        [
            _Row(
                "App",
                "Worker",
                "Outbound",
                False,
                "443",
                "HTTPS",
                "svc",
                "call",
                True,
            )
        ],
    )
    canvas = vault_topology.build_canvas("Demo", topo, zones=contract.zones)
    assert any(n["type"] == "systemScope" for n in canvas["nodes"])
    assert canvas["edges"][0]["data"]["port"] == 443


def test_heuristics_classify_control_type():
    assert heuristics.classify_control_type("inherited", "anything") == "preventive"
    assert (
        heuristics.classify_control_type("customer-configured", "anything")
        == "corrective"
    )
    assert (
        heuristics.classify_control_type("system-specific", "TLS encryption")
        == "preventive"
    )
    assert (
        heuristics.classify_control_type("system-specific", "annual review policy")
        == "detective"
    )


def test_mermaid_validation_collects_and_checks_c4(tmp_path):
    with pytest.raises(TypeError):
        mermaid_validation.MermaidValidationContract()  # type: ignore[call-arg]

    md = tmp_path / "doc.md"
    md.write_text("```mermaid\nC4Context\n  Person(u, \"User\")\n```\n", encoding="utf-8")
    jobs = mermaid_validation.collect_blocks([md], repo_root=tmp_path)
    assert len(jobs) == 1
    assert mermaid_validation.is_c4_block(jobs[0]["text"]) is True

    class _FakeEval:
        @staticmethod
        def validate_generated_c4(_text):
            return {"syntax_errors": [], "has_title": False, "orphan_elements": ["u"]}

        @staticmethod
        def readability(_first, _text):
            return {"elements": 25, "longest_label": 10, "max_degree": 2}

    failures, warnings = mermaid_validation.validate_c4_blocks(
        jobs, topology_eval=_FakeEval()
    )
    assert any("missing title" in f["message"] for f in failures)
    assert any("orphan element u" in f["message"] for f in failures)
    assert any("element count 25" in w["message"] for w in warnings)
