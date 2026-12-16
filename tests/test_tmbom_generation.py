"""Engine tests for CRM threat-model generation, against the installed package (synthetic data)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit import tmbom_generation as gen

CATALOG = Path(__file__).resolve().parents[1] / "data/catalog/flow-auth-mechanisms.yaml"


def _contract(**overrides):
    values = {
        "auth_catalog_path": CATALOG,
        "identity_namespace": uuid.UUID("00000000-0000-4000-8000-0000000000aa"),
        "evidence_nist_ids": {"mech": "AC-6"},
        "evidence_control_names": {"mech": "Named mechanism"},
        "platform_source": "platform",
        "platform_label": "Platform",
        "tenant_source": "tenant",
        "tenant_label": "Tenant",
        "tenant_boundary_phrase": "Sample",
        "generated_by": "gen-test",
        "sources_text": "sources",
        "countermeasures_text": "countermeasures",
    }
    values.update(overrides)
    return gen.GenerationContract(**values)


def _dfd():
    return {
        "specFormat": "CycloneDX",
        "specVersion": "2.0",
        "metadata": {},
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "zones": [{"bom-ref": "z1", "name": "Z"}],
                "assets": [
                    {"bom-ref": "a1", "name": "A", "zone": "z1"},
                    {"bom-ref": "a2", "name": "B", "zone": "z1"},
                ],
                "flows": [{"bom-ref": "f1", "source": "a1", "destination": "a2"}],
            }
        ],
    }


def _system(tmp_path: Path, *, with_tenant=True):
    root = tmp_path / "sys"
    (root / "crm").mkdir(parents=True)
    arch = {
        "assets": {"app": "a1", "db": "a2"},
        "family_asset_map": {"AC": ["app", "db"]},
        "default_assets": ["app"],
        "status_risk": {"": "medium", "fully implemented": "low"},
        "flow_bindings": {"AC-2": ["f1"]},
    }
    (root / "arch.yaml").write_text(yaml.safe_dump(arch))
    (root / "evidence.yaml").write_text(
        yaml.safe_dump({"evidence": {"mech": "Mechanism text."}})
    )
    (root / "index.yaml").write_text(
        yaml.safe_dump({"controls": [{"control_id": "AC-2", "crm_sources": ["platform", "tenant"]}]})
    )
    (root / "cm.yaml").write_text(
        yaml.safe_dump(
            {
                "countermeasures": [
                    {
                        "control_id": "AC-2",
                        "strategy": "PREVENTIVE",
                        "mechanisms": [{"ref": "mech"}, {"text": "Specific."}],
                        "residual_actions": ["Do the thing."],
                    }
                ]
            }
        )
    )
    (root / "crm/platform.yaml").write_text(
        yaml.safe_dump({"controls": [{"control_id": "AC-02", "name": "Accounts", "responsibility": "R"}]})
    )
    tenant = root / "crm/tenant.yaml"
    if with_tenant:
        tenant.write_text(
            yaml.safe_dump(
                {
                    "controls": [
                        {
                            "control_id": "AC-2",
                            "implementation_status": "Fully Implemented",
                            "inheritance": "Tenant",
                            "who": "Admins",
                        }
                    ]
                }
            )
        )

    def crm_source(name):
        path = root / "crm" / f"{name}.yaml"
        return path if path.is_file() else None

    return SimpleNamespace(
        slug="sample",
        model_architecture=root / "arch.yaml",
        model_evidence=root / "evidence.yaml",
        crm_index=root / "index.yaml",
        countermeasures=root / "cm.yaml",
        crm_source=crm_source,
    ), arch


def test_contract_requires_explicit_consumer_values():
    with pytest.raises(TypeError):
        gen.GenerationContract()  # type: ignore[call-arg]


def test_build_document_links_threats_and_controls_deterministically(tmp_path):
    paths, arch = _system(tmp_path)
    contract = _contract()
    first, second = _dfd(), _dfd()
    gen.build_document(first, paths, arch, contract)
    gen.build_document(second, paths, arch, contract)
    assert first == second

    threats = first["threats"]["threats"]
    assert len(threats) == 1 and threats[0]["name"] == "AC-2 Accounts"
    assert "== Platform Tenant Responsibility ==" in threats[0]["description"]
    assert "== Tenant Tenant Implementation ==" in threats[0]["description"]
    controls = {c["bom-ref"]: c for c in first["controls"]}
    assert set(threats[0]["mitigations"]) <= set(controls)
    # The control-side link is dropped by the TM-BOM 2.0 projection; the threat side stays.
    assert all("mitigations" not in controls[r] for r in threats[0]["mitigations"])
    named = [c for c in first["controls"] if c["name"] == "Named mechanism"]
    assert named and named[0]["status"] == "verified"
    meta = {p["name"]: p["value"] for p in first["metadata"]["properties"]}
    assert meta["resp:generated-by"] == "gen-test"
    assert json.loads(meta["resp:control-rollup"])[0]["control_id"] == "AC-2"
    assert first["serialNumber"].startswith("urn:uuid:")


def test_identity_namespace_changes_the_serial(tmp_path):
    paths, arch = _system(tmp_path)
    a, b = _dfd(), _dfd()
    gen.build_document(a, paths, arch, _contract())
    gen.build_document(
        b, paths, arch, _contract(identity_namespace=uuid.UUID("00000000-0000-4000-8000-0000000000bb"))
    )
    assert a["serialNumber"] != b["serialNumber"]


def test_tenant_crm_required_only_when_the_index_references_it(tmp_path):
    paths, arch = _system(tmp_path, with_tenant=False)
    with pytest.raises(FileNotFoundError, match="tenant"):
        gen.load_data(_dfd(), paths, _contract(), arch)
    index = yaml.safe_load(paths.crm_index.read_text())
    index["controls"][0]["crm_sources"] = ["platform"]
    paths.crm_index.write_text(yaml.safe_dump(index))
    assert gen.load_data(_dfd(), paths, _contract(), arch)["tenant"] == {}


def test_unknown_evidence_key_and_bad_mechanism_fail():
    cm = {"strategy": "PREVENTIVE", "mechanisms": [{"ref": "nope"}]}
    registry = gen.ControlRegistry(0, base_evidence_ids={})
    with pytest.raises(KeyError, match="nope"):
        gen.build_controls_for_threat(
            "AC-1", cm, None, None, registry, "recommended", None, "t", "tenant", {}, _contract()
        )
    cm = {"strategy": "PREVENTIVE", "mechanisms": [{"bad": 1}]}
    with pytest.raises(ValueError, match="needs ref or text"):
        gen.build_controls_for_threat(
            "AC-1", cm, None, None, registry, "recommended", None, "t", "tenant", {}, _contract()
        )


def test_status_rollup_is_weakest_required_status():
    assert gen.aggregate_status(["verified", "planned"]) == "planned"
    assert gen.aggregate_status(["rejected", "implemented"]) == "implemented"
    assert gen.aggregate_status(["rejected"]) == "rejected"
    with pytest.raises(ValueError, match="unknown"):
        gen.aggregate_status(["mystery"])
    with pytest.raises(ValueError, match="empty"):
        gen.aggregate_status([])


def test_responsibility_source_classification():
    assert gen.responsibility_source(None) == "tenant"
    assert gen.responsibility_source("FedRAMP inherited") == "fedramp-inherited"
    assert gen.responsibility_source("Hybrid (tenant)") == "shared"
    assert gen.responsibility_source("Platform") == "platform-inherited"
