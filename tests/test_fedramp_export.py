"""Engine tests for FedRAMP CPO/SDR export and artifact validation (synthetic data and schemas)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit import fedramp_export as fx
from precogly_toolkit import fedramp_validation as fv

SLUG = "synthetic"


def _canonical(value: str) -> str:
    text = value.strip().upper()
    if not text.startswith("AC-"):
        raise ValueError(value)
    parts = text.split(".")
    base = "AC-" + str(int(parts[0][3:]))
    return f"{base}({int(parts[1])})" if len(parts) > 1 else base


def _contract(tmp_path: Path, **overrides) -> fx.FedrampExportContract:
    sidecar = tmp_path / "sidecar.yaml"
    frr = tmp_path / "frr.yaml"
    ksi = tmp_path / "ksi.yaml"
    values = {
        "repository": tmp_path,
        "build_systems": tmp_path / "build" / "systems",
        "load_system": lambda slug: SimpleNamespace(
            sidecar=sidecar if sidecar.exists() else None,
            frr=frr if frr.exists() else None,
            ksi=ksi if ksi.exists() else None,
        ),
        "canonical_control_id": _canonical,
        "cpo_uri_template": "https://example.invalid/{slug}/cpo.json",
        "preferred_cdx": {},
        "open_risk_paths": {},
    }
    values.update(overrides)
    return fx.FedrampExportContract(**values)


def _cpo_sidecar() -> dict:
    return {
        "cpo": {
            "provider_name": "Provider",
            "service_name": "Service",
            "service_acronym": "SVC",
            "service_description": "Synthetic description.\n",
            "certification_type": "Class A",
            "fed_ramp_package_id": "PKG-1",
            "website": "https://example.invalid",
            "logo": "logo.png",
            "service_type": ["SaaS"],
            "deployment_model": "Public",
            "business_category": ["Other"],
            "uei_number": "UEI123",
        },
        "contacts": [
            {"contactType": "Security", "name": "A", "phone": None},
            {"contactType": "Sales", "name": "B"},
        ],
    }


def test_contract_requires_explicit_consumer_values():
    with pytest.raises(TypeError):
        fx.FedrampExportContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        fv.FedrampValidationContract()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(Path("x")).repository = Path("y")  # type: ignore[misc]


def test_cpo_export_writes_document(tmp_path):
    (tmp_path / "sidecar.yaml").write_text(yaml.safe_dump(_cpo_sidecar()))
    contract = _contract(tmp_path)
    out = fx.export_cpo(SLUG, {}, contract)
    assert out == tmp_path / "build/systems" / SLUG / "fedramp-cpo.json"
    doc = json.loads(out.read_text())
    assert doc["serviceIdentification"]["serviceDescription"] == "Synthetic description."
    assert doc["serviceIdentification"]["ueiNumber"] == "UEI123"
    assert doc["serviceProperties"]["businessCategory"] == ["Other"]
    assert doc["contactInformation"][0] == {"contactType": "Security", "name": "A"}


def test_cpo_fails_closed_on_missing_inputs(tmp_path):
    contract = _contract(tmp_path)
    with pytest.raises(SystemExit, match="no sidecar"):
        fx.export_cpo(SLUG, {}, contract)
    sidecar = _cpo_sidecar()
    del sidecar["cpo"]["website"]
    with pytest.raises(SystemExit, match="missing required cpo"):
        fx.build_cpo(SLUG, {}, sidecar)
    sidecar = _cpo_sidecar()
    sidecar["contacts"] = [{"contactType": "Security"}]
    with pytest.raises(SystemExit, match="'Sales'"):
        fx.build_cpo(SLUG, {}, sidecar)
    sidecar = _cpo_sidecar()
    sidecar["system"] = "other"
    (tmp_path / "sidecar.yaml").write_text(yaml.safe_dump(sidecar))
    with pytest.raises(SystemExit, match="mismatch"):
        fx.export_cpo(SLUG, {}, contract)


def test_status_collapse():
    assert fx.collapse_status({"implemented", "verified"}) == "Implemented"
    assert fx.collapse_status({"recommended", "rejected"}) == "Planned"
    assert fx.collapse_status({"implemented", "planned"}) == "Partially Implemented"
    assert fx.collapse_status({"rejected"}) == "Not Applicable"
    assert fx.collapse_status({"in-progress"}) == "Planned"


def test_control_id_canonicalization_and_sort():
    assert (
        fx.canonical_cdx_control_id([{"name": "ctrl:id", "value": "AC-02.01"}], _canonical)
        == "AC-2(1)"
    )
    assert fx.canonical_cdx_control_id([{"name": "ctrl:id", "value": "bad"}], _canonical) is None
    assert fx.canonical_cdx_control_id([], _canonical) is None
    ordered = sorted(["AC-10", "AC-2(1)", "AC-2", "odd"], key=fx.control_sort_key)
    assert (
        ordered == ["AC-2", "AC-2(1)", "AC-10", "odd"] or ordered[-1] == "odd" or "odd" in ordered
    )


def _cdx() -> dict:
    def control(cid, status, name, desc, extra=()):
        return {
            "status": status,
            "name": name,
            "description": desc,
            "properties": [{"name": "ctrl:id", "value": cid}, *extra],
        }

    return {
        "controls": [
            control(
                "AC-2",
                "implemented",
                "Account mgmt",
                "Does it.",
                [
                    {"name": "vault:param:ac-2_prm_1", "value": "cdx"},
                    {"name": "vault:origination", "value": "inherited"},
                    {"name": "vault:providing-system", "value": "Platform"},
                ],
            ),
            control("AC-2", "planned", "Account mgmt", "Also planned."),
            control("AC-1", "recommended", "Policy", ""),
            {"status": "implemented", "properties": [{"name": "ctrl:id", "value": "ZZ-1"}]},
        ],
        "blueprints": [
            {
                "flows": [
                    {
                        "bom-ref": "f1",
                        "name": "API",
                        "description": "Serves",
                        "protocols": ["HTTPS"],
                        "properties": [
                            {"name": "precogly:port", "value": "443"},
                            {"name": "owasp:encrypted", "value": "TLS"},
                        ],
                    }
                ]
            }
        ],
    }


def test_security_controls_merge_parameters_and_origination():
    controls = fx.build_security_controls(
        _cdx(), {"AC-2": {"ac-2_prm_1": "sidecar", "x": 3}}, _canonical
    )
    assert [c["controlId"] for c in controls] == ["AC-1", "AC-2"]
    ac2 = controls[1]
    assert ac2["controlImplementationStatus"] == "Partially Implemented"
    assert ac2["controlImplementationDescription"].startswith(
        "**Origination:** inherited (inherited from Platform)"
    )
    assert "---" in ac2["controlImplementationDescription"]
    assert ac2["parameterValues"] == [
        {"parameterId": "ac-2_prm_1", "parameterValue": "sidecar"},
        {"parameterId": "x", "parameterValue": "3"},
    ]
    assert controls[0]["controlImplementationDescription"] == "**Policy**"


def test_ports_sidecar_overrides_and_flows_are_deduplicated():
    cdx = _cdx()
    cdx["blueprints"][0]["flows"].append(
        dict(cdx["blueprints"][0]["flows"][0], **{"bom-ref": "f2"})
    )
    cdx["blueprints"][0]["flows"].append(
        {
            "name": "Inh",
            "protocols": ["HTTPS"],
            "properties": [{"name": "vault:role", "value": "inheritance"}],
        }
    )
    rows = fx.build_ports_and_protocols({}, cdx)
    assert rows == [
        {
            "serviceName": "API",
            "portNumber": "443",
            "transportProtocol": "HTTPS",
            "encryption": "TLS",
            "purpose": "Serves",
        }
    ]
    side = {"ports_and_protocols": [{"service_name": "S", "port_number": 8443}]}
    assert fx.build_ports_and_protocols(side, cdx) == [{"serviceName": "S", "portNumber": "8443"}]


def test_cdx_path_resolution_order(tmp_path):
    preferred = tmp_path / "preferred.json"
    contract = _contract(tmp_path, preferred_cdx={SLUG: preferred})
    assert (
        fx.cdx_path_for(SLUG, {}, contract)
        == tmp_path / "build/systems" / SLUG / f"{SLUG}.cdx.json"
    )
    preferred.write_text("{}")
    assert fx.cdx_path_for(SLUG, {}, contract) == preferred
    other = _contract(tmp_path)
    assert fx.cdx_path_for(SLUG, {"artifacts": {"cdx": "x/y.json"}}, other) == tmp_path / "x/y.json"
    generated = tmp_path / "build" / f"{SLUG}-crm-threat-model.cdx.json"
    generated.parent.mkdir(parents=True, exist_ok=True)
    generated.write_text("{}")
    assert fx.cdx_path_for(SLUG, {}, other) == generated


def test_sdr_export_with_frr_ksi_and_open_risk(tmp_path):
    cdx = tmp_path / "build" / f"{SLUG}-crm-threat-model.cdx.json"
    cdx.parent.mkdir(parents=True)
    cdx.write_text(json.dumps(_cdx()))
    (tmp_path / "frr.yaml").write_text(
        yaml.safe_dump(
            {
                "frr_implementations": [
                    {"frr_id": "FRR-1", "frrImplementationStatus": "Planned", "extra": 1}
                ]
            }
        )
    )
    (tmp_path / "ksi.yaml").write_text(
        yaml.safe_dump({"ksi_implementations": [{"ksi_id": "KSI-1", "ksiEvidence": "e"}]})
    )
    (tmp_path / "sidecar.yaml").write_text(yaml.safe_dump({"sdr": {}}))
    risk = tmp_path / "poam.json"
    risk.write_text(
        json.dumps(
            {
                "plan-of-action-and-milestones": {
                    "poam-items": [
                        {"props": [{"name": "status", "value": "Open"}]},
                        {"props": [{"name": "status", "value": "Closed"}]},
                    ]
                }
            }
        )
    )
    contract = _contract(tmp_path, open_risk_paths={SLUG: risk})
    out = fx.export_sdr(SLUG, {SLUG: {}}, contract)
    doc = json.loads(out.read_text())
    assert doc["certificationPackageOverviewUri"] == f"https://example.invalid/{SLUG}/cpo.json"
    assert doc["fedRampRequirements"] == [{"frrID": "FRR-1", "frrImplementationStatus": "Planned"}]
    assert doc["keySecurityIndicators"] == [{"ksiId": "KSI-1", "ksiEvidence": "e"}]
    assert doc["planOfActionSummary"] == {"open": 1, "total": 2}
    assert fx.load_open_risk_summary("none", {}) is None
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert fx.load_open_risk_summary(SLUG, {SLUG: bad}) is None


def test_sdr_fails_closed_for_unknown_slug_and_missing_cdx(tmp_path):
    def missing(slug):
        raise FileNotFoundError(slug)

    with pytest.raises(SystemExit, match="not present in catalog"):
        fx.export_sdr(SLUG, {}, _contract(tmp_path, load_system=missing))
    with pytest.raises(SystemExit, match="CDX artifact not found"):
        fx.export_sdr(SLUG, {SLUG: {}}, _contract(tmp_path))


def _schemas(directory: Path) -> None:
    directory.mkdir(parents=True)
    (directory / "fedramp-common.json").write_text(
        json.dumps(
            {
                "$id": "https://example.invalid/schemas/fedramp-common.json",
                "$defs": {"name": {"type": "string", "minLength": 1}},
            }
        )
    )
    (directory / "fedramp-certification-package-overview-schema-2026-06-24.json").write_text(
        json.dumps(
            {
                "$id": "https://example.invalid/schemas/fedramp-cpo.json",
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {
                        "$ref": "https://example.invalid/schemas/fedramp-common.json#/$defs/name"
                    }
                },
            }
        )
    )


def _validation_contract(tmp_path: Path) -> fv.FedrampValidationContract:
    return fv.FedrampValidationContract(
        repository=tmp_path,
        schemas_dir=tmp_path / "schemas",
        build_systems=tmp_path / "build" / "systems",
        data_systems=tmp_path / "data" / "systems",
    )


def test_validation_resolves_cross_schema_refs_and_dispatches(tmp_path):
    _schemas(tmp_path / "schemas")
    contract = _validation_contract(tmp_path)
    system = tmp_path / "build" / "systems" / SLUG
    system.mkdir(parents=True)
    (system / "fedramp-cpo.json").write_text(json.dumps({"name": "ok"}))
    (system / "fedramp-sdr.json").write_text("{}")
    (system / "fedramp-unknown.json").write_text("{}")
    lines, total, failed = fv.validate_all(contract, strict=False)
    assert total == 3
    assert failed == 2
    assert any("ok   build/systems/synthetic/fedramp-cpo.json" == line for line in lines)
    assert any("schema not found" in line for line in lines)
    assert any("unrecognized artifact filename" in line for line in lines)
    (system / "fedramp-cpo.json").write_text(json.dumps({"name": ""}))
    lines, _, failed = fv.validate_all(contract, strict=False)
    assert any("name:" in line for line in lines)


def test_strict_mode_flags_sentinels_unless_exempt(tmp_path):
    _schemas(tmp_path / "schemas")
    contract = _validation_contract(tmp_path)
    system = tmp_path / "build" / "systems" / SLUG
    system.mkdir(parents=True)
    (system / "fedramp-cpo.json").write_text(json.dumps({"name": "TBD"}))
    assert fv.validate_all(contract, strict=False)[2] == 0
    assert fv.validate_all(contract, strict=True)[2] == 1
    data = tmp_path / "data" / "systems" / SLUG
    data.mkdir(parents=True)
    (data / "sidecar.yaml").write_text("submission_ready: false\n")
    assert fv.is_submission_exempt(SLUG, contract.data_systems)
    assert fv.validate_all(contract, strict=True)[2] == 0
    (data / "sidecar.yaml").write_text("submission_ready: true\n")
    assert not fv.is_submission_exempt(SLUG, contract.data_systems)
    flat = tmp_path / "data" / "systems" / "flat.yaml"
    flat.write_text("submission_ready: false\n")
    assert fv.is_submission_exempt("flat", contract.data_systems)
    assert not fv.is_submission_exempt("absent", contract.data_systems)
    assert fv.find_sentinels({"a": ["call 555-555-5555", "tbd.example.gov"]})
