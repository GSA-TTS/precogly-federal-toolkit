"""Engine tests for source validation, against the installed package (synthetic data)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit.provider_workload import ProviderWorkloadError
from precogly_toolkit.source_validation import (
    SourceValidationContract,
    schema_errors,
    validate_architecture,
    validate_dfd,
    validate_sources,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
AUTH_CATALOG = ROOT / "data" / "catalog" / "flow-auth-mechanisms.yaml"


def _dfd() -> dict:
    return {
        "specFormat": "CycloneDX",
        "specVersion": "2.0",
        "metadata": {},
        "blueprints": [
            {
                "bom-ref": "bp-1",
                "assets": [
                    {"bom-ref": "asset-user", "zone": "zone-public"},
                    {"bom-ref": "asset-app", "zone": "zone-app"},
                ],
                "zones": [
                    {"bom-ref": "zone-public", "name": "Public zone"},
                    {"bom-ref": "zone-app", "name": "Application zone"},
                ],
                "flows": [
                    {
                        "bom-ref": "flow-user-app",
                        "source": "asset-user",
                        "destination": "asset-app",
                    }
                ],
            }
        ],
    }


def _arch() -> dict:
    return {
        "assets": {"user": "asset-user", "app": "asset-app"},
        "flows": {},
        "flow_overrides": {
            "flow-user-app": {
                "protocols": ["HTTPS"],
                "authMechanism": "OIDC",
                "encrypted": True,
                "crosses_trust_zone": True,
                "data_classification": "Public",
            }
        },
        "flow_bindings": {"AC-4": ["flow-user-app"]},
        "asset_groups": {},
        "family_asset_map": {"AC": ["app"]},
        "default_assets": ["app"],
        "status_risk": {"": "medium"},
    }


def _contract(
    tmp_path: Path,
    *,
    forbidden=None,
    load_workload=None,
    build_workload=None,
    validate_options=None,
) -> SourceValidationContract:
    patterns = forbidden if forbidden is not None else [(re.compile(r"SECRET_TOKEN"), "secret")]
    return SourceValidationContract(
        repository=tmp_path,
        schemas_dir=SCHEMAS,
        auth_catalog_path=AUTH_CATALOG,
        load_forbidden=lambda _r, _c=None: patterns,
        load_provider_workload=load_workload or (lambda slug: None),
        build_provider_workload=build_workload or (lambda slug: _dfd()),
        validate_options=validate_options,
    )


def _write_dfd_system(tmp_path: Path, slug: str = "sample", *, dfd=None, arch=None):
    sys_root = tmp_path / "systems" / slug
    model = sys_root / "model"
    model.mkdir(parents=True)
    manifest = sys_root / "system.yaml"
    manifest.write_text(yaml.safe_dump({"schema_version": 1, "slug": slug, "name": "Sample"}))
    dfd_path = model / "base-dfd.cdx.json"
    arch_path = model / "architecture.yaml"
    dfd_path.write_text(json.dumps(dfd or _dfd()))
    arch_path.write_text(yaml.safe_dump(arch or _arch()))
    return SimpleNamespace(
        slug=slug,
        root=sys_root,
        manifest=manifest,
        model_dfd=dfd_path,
        model_architecture=arch_path,
        responses=None,
        redaction=None,
        cui=None,
    )


def test_contract_requires_explicit_consumer_arguments():
    with pytest.raises(TypeError):
        SourceValidationContract()  # type: ignore[call-arg]


def test_validate_dfd_accepts_clean_blueprint_and_rejects_authors(tmp_path):
    source = tmp_path / "dfd.json"
    assets, zones, flows, errors = validate_dfd(_dfd(), source=source, repository=tmp_path)
    assert errors == []
    assert assets == {"asset-user", "asset-app"}
    assert zones == {"zone-public", "zone-app"}
    assert flows == {"flow-user-app"}

    dirty = _dfd()
    dirty["metadata"]["authors"] = [{"name": "Jane"}]
    _, _, _, author_errors = validate_dfd(dirty, source=source, repository=tmp_path)
    assert author_errors == ["dfd.json: metadata.authors must be stripped before generation"]


def test_validate_dfd_catches_cross_section_collisions_and_unknown_refs(tmp_path):
    dfd = _dfd()
    dfd["blueprints"][0]["zones"].append({"bom-ref": "asset-user", "name": "Collision"})
    dfd["blueprints"][0]["assets"][1]["zone"] = "zone-missing"
    dfd["blueprints"][0]["flows"][0]["destination"] = "node-missing"
    _, _, _, errors = validate_dfd(dfd, source=tmp_path / "dfd.json", repository=tmp_path)
    assert any("used by both a zone and an asset" in e for e in errors)
    assert any("references unknown zone zone-missing" in e for e in errors)
    assert any("references unknown DFD node node-missing" in e for e in errors)


def test_validate_architecture_detects_zone_cycles_and_auth_warnings(tmp_path):
    dfd = _dfd()
    arch = _arch()
    arch["zone_overrides"] = {
        "zone-public": {"parentZone": "zone-app"},
        "zone-app": {"parentZone": "zone-public"},
    }
    arch["flow_overrides"]["flow-user-app"]["authMechanism"] = "Anonymous"
    errors, warnings = validate_architecture(
        arch,
        source=tmp_path / "arch.yaml",
        dfd=dfd,
        asset_refs={"asset-user", "asset-app"},
        zone_refs={"zone-public", "zone-app"},
        flow_refs={"flow-user-app"},
        auth_catalog_path=AUTH_CATALOG,
        repository=tmp_path,
    )
    assert any("parentZone cycle" in e for e in errors)
    assert any("Anonymous" in w for w in warnings)


def test_schema_errors_validate_against_supplied_directory(tmp_path):
    arch = _arch()
    arch["diagram_order"] = "invalid"
    errors = schema_errors(
        arch,
        "architecture.schema.json",
        tmp_path / "arch.yaml",
        schemas_dir=SCHEMAS,
        repository=tmp_path,
    )
    assert any("diagram_order" in e for e in errors)


def test_validate_sources_passes_valid_dfd_system_and_catches_redaction(tmp_path):
    paths = _write_dfd_system(tmp_path)
    contract = _contract(tmp_path)
    assert validate_sources(paths, contract) == ([], [])

    paths.model_architecture.write_text(
        paths.model_architecture.read_text() + "\n# leaked SECRET_TOKEN\n"
    )
    errors, _ = validate_sources(paths, contract)
    assert any("unredacted secret found before generation" in e for e in errors)


def test_validate_sources_validates_control_implementation_contract(tmp_path):
    paths = _write_dfd_system(tmp_path)
    responses_path = paths.root / "responses.yaml"
    responses_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "system": "sample",
                "responses": {
                    "AC-2": {
                        "status": "implemented",
                        "statement": "Managed.",
                    }
                },
            }
        )
    )
    paths.responses = responses_path
    contract_path = paths.root / "control-implementation-validation.yaml"
    contract_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "system": "wrong-slug",
                "controls": {
                    "AC-3": {
                        "validation_method": "automated-test",
                        "implementation_artifacts": [{"path": "missing.py", "role": "test"}],
                    }
                },
            }
        )
    )
    errors, _ = validate_sources(paths, _contract(tmp_path))
    assert any("control-implementation-validation.yaml:<root>:" in e for e in errors)
    assert any("system must match sample" in e for e in errors)
    assert any("controls.AC-3 has no matching response" in e for e in errors)
    assert any("references missing artifact 'missing.py'" in e for e in errors)


def test_validate_sources_handles_provider_workload_and_options(tmp_path):
    sys_root = tmp_path / "systems" / "wk"
    sys_root.mkdir(parents=True)
    manifest = sys_root / "system.yaml"
    manifest.write_text(yaml.safe_dump({"schema_version": 1, "slug": "wk", "name": "WK"}))
    workload = sys_root / "workload.yaml"
    workload.write_text("schema_version: 1\n")
    paths = SimpleNamespace(
        slug="wk",
        root=sys_root,
        manifest=manifest,
        model_dfd=None,
        model_architecture=None,
        responses=None,
        redaction=None,
        cui=None,
    )
    contract = _contract(tmp_path, validate_options=lambda: ["option-error"])
    errors, warnings = validate_sources(paths, contract)
    assert warnings == []
    assert errors == ["option-error"]

    failing_contract = _contract(
        tmp_path,
        load_workload=lambda _s: (_ for _ in ()).throw(ProviderWorkloadError("bad workload")),
    )
    assert validate_sources(paths, failing_contract) == (["bad workload"], [])
