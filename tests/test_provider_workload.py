"""Engine tests for provider workloads, against the installed package (synthetic data)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit.provider_workload import (
    CrmRowKeys,
    ProviderWorkloadContract,
    ProviderWorkloadError,
    build_provider_workload,
    control_category,
    load_provider_workload,
    validate_option_membership,
    workload_control_status,
    write_provider_workload,
)

SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "provider-workload.schema.json"
CORE = "example-system-data-platform-core"  # pinned by the workload schema
NAMESPACE = uuid.UUID("11111111-2222-4333-8444-555555555555")


def _canonical(value):
    return str(value).upper()


def _contract(tmp_path, *, packages=None, overrides=None, options=None, options_schema=None):
    systems = tmp_path / "systems"

    def load_system(slug):
        root = systems / slug
        if not (root / "system.yaml").is_file():
            raise FileNotFoundError(slug)
        return SimpleNamespace(root=root, slug=slug)

    def load_manifest(slug):
        return yaml.safe_load((systems / slug / "system.yaml").read_text())

    return ProviderWorkloadContract(
        workload_schema=SCHEMA,
        tiers_dir=tmp_path / "tiers",
        built_systems_dir=tmp_path / "built",
        identity_namespace=NAMESPACE,
        crm_packages=packages or {},
        crm_row_keys=CrmRowKeys(
            control_id=("tenant", "control_id"),
            inheritance=("tenant_source", "inheritance"),
            responsibility=("tenant_text", "what", "how"),
        ),
        dependency_display_name="Synthetic Core",
        load_system=load_system,
        load_manifest=load_manifest,
        canonical_control_id=_canonical,
        project_nist_standard=lambda document: document.setdefault("nist", True),
        project_tmbom_topology=lambda document: document.setdefault("topology", True),
        add_visualization=lambda document: (document, 0),
        tier_source_overrides=overrides or {},
        options_path=options,
        options_schema=options_schema,
    )


def _write_system(tmp_path, slug="sample", tier="alpha", workload_extra=None, manifest_tiers=None):
    root = tmp_path / "systems" / slug
    root.mkdir(parents=True)
    (root / "system.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "slug": slug,
                "name": "Sample",
                "inherits_from": manifest_tiers if manifest_tiers is not None else [tier],
            }
        )
    )
    workload = {
        "schema_version": 1,
        "system": slug,
        "lifecycle": "as-built",
        "authorization_state": "approved",
        "feasibility_status": "confirmed",
        "model_role": "core",
        "option_membership": [],
        "crm_target_asset": "asset-app",
        "topology": {
            "zones": [{"bom-ref": "zone-a", "name": "Tenant"}],
            "boundaries": [
                {"bom-ref": "b-1", "name": "Tenant", "type": "trust", "zones": ["zone-a"]}
            ],
            "assets": [{"bom-ref": "asset-app", "name": "App", "zone": "zone-a"}],
            "flows": [
                {
                    "bom-ref": "flow-1",
                    "name": "Calls",
                    "source": "asset-app",
                    "destination": "asset-app",
                    "authenticated": True,
                }
            ],
        },
    }
    workload.update(workload_extra or {})
    (root / "workload.yaml").write_text(yaml.safe_dump(workload))
    return root


def _write_tier(tmp_path, tier="alpha", rows=None):
    (tmp_path / "tiers").mkdir(exist_ok=True)
    rows = (
        rows
        if rows is not None
        else [
            {
                "control_id": "ac-2",
                "name": "Accounts",
                "inheritance": "Fully inherited from provider",
                "what": "Provider manages",
                "implementation_status": "fully implemented",
            },
            {
                "control_id": "au-6",
                "name": "Review",
                "inheritance": "Hybrid",
                "how": "Shared review",
                "implementation_status": "not implemented",
            },
            {
                "control_id": "cm-6",
                "name": "Config",
                "inheritance": "Customer",
                "implementation_status": "partially implemented",
            },
        ]
    )
    (tmp_path / "tiers" / f"{tier}.yaml").write_text(yaml.safe_dump({"controls": rows}))


def test_control_category_by_family():
    assert control_category("AU-2", canonical_control_id=_canonical) == "detective"
    assert control_category("ac-2", canonical_control_id=_canonical) == "preventive"


def test_workload_control_status_fails_closed():
    assert workload_control_status("implemented", "planned", "proposal") == "planned"
    assert workload_control_status("implemented", "as-built", "approved") == "implemented"
    assert (
        workload_control_status("implemented", "as-built", "approved", ["recommended"])
        == "recommended"
    )


def test_build_from_a_tier_source(tmp_path):
    _write_system(tmp_path)
    _write_tier(tmp_path)
    contract = _contract(tmp_path)
    document = build_provider_workload("sample", contract)

    controls = {c["bom-ref"]: c for c in document["controls"]}
    assert [c["status"] for c in document["controls"]] == [
        "implemented",
        "recommended",
        "in-progress",
    ]
    assert controls["ctrl-alpha-0001"]["name"] == "AC-2 - Accounts"
    assert controls["ctrl-alpha-0002"]["description"] == "Shared review"
    assert controls["ctrl-alpha-0003"]["description"].startswith("No tenant responsibility")
    assert all(c["appliesTo"] == ["asset-app"] for c in document["controls"])
    blueprint = document["blueprints"][0]
    assert blueprint["bom-ref"] == "blueprint-sample"
    assert blueprint["boundaries"][0]["name"] == "Tenant Boundary"
    assert blueprint["flows"][0]["name"] == "App to App - Calls"
    assert {"name": "resp:authenticated", "value": "true"} in blueprint["flows"][0]["properties"]
    assert document["serialNumber"] == f"urn:uuid:{uuid.uuid5(NAMESPACE, 'sample')}"
    assert document["nist"] is True and document["topology"] is True


def test_build_is_deterministic(tmp_path):
    _write_system(tmp_path)
    _write_tier(tmp_path)
    contract = _contract(tmp_path)
    assert build_provider_workload("sample", contract) == build_provider_workload(
        "sample", contract
    )


def test_row_keys_are_read_in_priority_order(tmp_path):
    _write_system(tmp_path)
    _write_tier(
        tmp_path,
        rows=[
            {
                "tenant": "sc-7",
                "control_id": "ignored",
                "tenant_text": "primary",
                "what": "secondary",
            }
        ],
    )
    document = build_provider_workload("sample", _contract(tmp_path))
    assert document["controls"][0]["description"] == "primary"
    assert document["controls"][0]["name"].startswith("SC-7")


def test_tier_source_override_replaces_the_default_path(tmp_path):
    _write_system(tmp_path)
    _write_tier(tmp_path, rows=[{"control_id": "ac-1", "name": "Default"}])
    override = tmp_path / "elsewhere.yaml"
    override.write_text(yaml.safe_dump({"controls": [{"control_id": "ia-2", "name": "Override"}]}))
    document = build_provider_workload("sample", _contract(tmp_path, overrides={"alpha": override}))
    assert [c["name"] for c in document["controls"]] == ["IA-2 - Override"]


def test_dependency_asset_uses_the_contract_display_name(tmp_path):
    _write_system(
        tmp_path,
        workload_extra={
            "model_role": "supplement",
            "option_membership": ["option-1"],
            "depends_on_system": CORE,
        },
    )
    _write_tier(tmp_path)
    document = build_provider_workload("sample", _contract(tmp_path))
    related = [
        a for a in document["blueprints"][0]["assets"] if a["bom-ref"].startswith("related-model-")
    ]
    assert related[0]["name"] == "Synthetic Core"
    serial = uuid.uuid5(NAMESPACE, CORE)
    assert related[0]["externalReferences"][0]["url"] == f"urn:cdx:{serial}/1"


def test_requires_exactly_one_crm_tier(tmp_path):
    _write_system(tmp_path, manifest_tiers=["alpha", "beta"])
    with pytest.raises(ProviderWorkloadError, match="exactly one CRM tier"):
        load_provider_workload("sample", _contract(tmp_path))


def test_unknown_tier_fails(tmp_path):
    _write_system(tmp_path, tier="missing")
    (tmp_path / "tiers").mkdir()
    with pytest.raises(ProviderWorkloadError, match="does not exist"):
        load_provider_workload("sample", _contract(tmp_path))


def test_duplicate_topology_refs_are_rejected(tmp_path):
    _write_system(tmp_path)
    _write_tier(tmp_path)
    path = tmp_path / "systems" / "sample" / "workload.yaml"
    workload = yaml.safe_load(path.read_text())
    workload["topology"]["assets"].append({"bom-ref": "asset-app", "name": "Again"})
    path.write_text(yaml.safe_dump(workload))
    with pytest.raises(ProviderWorkloadError, match="duplicate topology bom-ref"):
        load_provider_workload("sample", _contract(tmp_path))


def test_crm_target_asset_must_be_a_workload_asset(tmp_path):
    _write_system(tmp_path, workload_extra={"crm_target_asset": "asset-missing"})
    _write_tier(tmp_path)
    with pytest.raises(ProviderWorkloadError, match="not a workload asset"):
        build_provider_workload("sample", _contract(tmp_path))


def test_packaged_crm_requires_the_canonical_artifacts(tmp_path):
    _write_system(tmp_path, tier="beta")
    _write_tier(tmp_path, tier="beta")
    contract = _contract(tmp_path, packages={"beta": ("beta-pkg", "beta-pkg-crm")})
    with pytest.raises(ProviderWorkloadError, match="canonical CRM artifacts missing"):
        load_provider_workload("sample", contract)


def test_packaged_crm_prefers_a_built_package_then_the_tiers_copy(tmp_path):
    _write_system(tmp_path, tier="beta")
    _write_tier(tmp_path, tier="beta")
    package = {
        "specFormat": "CycloneDX",
        "specVersion": "2.0",
        "metadata": {"component": {"name": "Pkg"}, "properties": []},
        "blueprints": [{"bom-ref": "bp", "name": "Pkg"}],
        "controls": [
            {
                "bom-ref": "c1",
                "status": "implemented",
                "properties": [{"name": "ctrl:id", "value": "AC-2"}],
            }
        ],
        "threats": {"threats": [], "scenarios": []},
    }
    pack = {"pack": {"slug": "beta-pkg-crm"}}
    tiers_copy = tmp_path / "tiers" / "crm-packages" / "beta-pkg"
    (tiers_copy / "pack").mkdir(parents=True)
    (tiers_copy / "pack" / "pack.yaml").write_text(yaml.safe_dump(pack))
    (tiers_copy / "beta-pkg.cdx.json").write_text(json.dumps(package))
    contract = _contract(tmp_path, packages={"beta": ("beta-pkg", "beta-pkg-crm")})
    document = build_provider_workload("sample", contract)
    assert document["controls"][0]["bom-ref"] == "c1"

    built = tmp_path / "built" / "beta-pkg"
    (built / "pack").mkdir(parents=True)
    (built / "pack" / "pack.yaml").write_text(yaml.safe_dump(pack))
    changed = json.loads(json.dumps(package))
    changed["controls"][0]["bom-ref"] = "from-built"
    (built / "beta-pkg.cdx.json").write_text(json.dumps(changed))
    assert build_provider_workload("sample", contract)["controls"][0]["bom-ref"] == "from-built"


def test_pack_slug_mismatch_fails(tmp_path):
    _write_system(tmp_path, tier="beta")
    _write_tier(tmp_path, tier="beta")
    tiers_copy = tmp_path / "tiers" / "crm-packages" / "beta-pkg"
    (tiers_copy / "pack").mkdir(parents=True)
    (tiers_copy / "pack" / "pack.yaml").write_text(yaml.safe_dump({"pack": {"slug": "wrong"}}))
    (tiers_copy / "beta-pkg.cdx.json").write_text("{}")
    contract = _contract(tmp_path, packages={"beta": ("beta-pkg", "beta-pkg-crm")})
    with pytest.raises(ProviderWorkloadError, match="pack slug mismatch"):
        load_provider_workload("sample", contract)


def test_write_defaults_to_the_contract_build_directory(tmp_path):
    _write_system(tmp_path)
    _write_tier(tmp_path)
    contract = _contract(tmp_path)
    path = write_provider_workload("sample", contract)
    assert path == tmp_path / "built" / "sample" / "sample.cdx.json"
    assert json.loads(path.read_text())["serialNumber"].startswith("urn:uuid:")
    summary = yaml.safe_load(path.with_name("import-summary.yaml").read_text())
    assert summary["statistics"]["controls"] == 3


def test_option_membership_requires_an_options_contract(tmp_path):
    with pytest.raises(ValueError, match="options_path and options_schema"):
        validate_option_membership(_contract(tmp_path))


def test_option_membership_checks_supplements(tmp_path):
    _write_system(
        tmp_path,
        slug="supp",
        workload_extra={
            "system": "supp",
            "model_role": "supplement",
            "option_membership": ["option-1"],
            "depends_on_system": CORE,
        },
    )
    _write_tier(tmp_path)
    schema = tmp_path / "options.schema.json"
    schema.write_text(json.dumps({"type": "object", "required": ["core_system", "options"]}))
    options = tmp_path / "options.yaml"
    options.write_text(
        yaml.safe_dump({"core_system": CORE, "options": {"option-1": {"supplements": ["supp"]}}})
    )
    contract = _contract(tmp_path, options=options, options_schema=schema)
    assert validate_option_membership(contract) == []

    options.write_text(
        yaml.safe_dump({"core_system": "other", "options": {"option-2": {"supplements": ["supp"]}}})
    )
    errors = validate_option_membership(contract)
    assert any("option_membership must be exactly ['option-2']" in e for e in errors)
    assert any("depends_on_system must be 'other'" in e for e in errors)


def test_contract_has_no_defaults_for_consumer_specific_values():
    with pytest.raises(TypeError):
        ProviderWorkloadContract()  # type: ignore[call-arg]
