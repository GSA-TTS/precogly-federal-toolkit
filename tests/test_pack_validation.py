"""Engine tests for pack metadata and content validation (synthetic packs and contract)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

from precogly_toolkit import pack_validation as pv

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
PACK_SCHEMA = yaml.safe_load((SCHEMAS / "pack.schema.json").read_text())


def _contract(tmp_path: Path, **overrides) -> pv.PackContract:
    names = tmp_path / "control-names.json"
    if not names.exists():
        names.write_text(json.dumps({"ac-2": "Account Management"}))
    values = {
        "display_root": tmp_path,
        "service_schema_path": SCHEMAS / "service-descriptor.schema.json",
        "offerings_schema_path": SCHEMAS / "offerings.schema.json",
        "control_names_path": names,
        "pack_globs": ("packs/*/pack.yaml",),
    }
    values.update(overrides)
    return pv.PackContract(**values)


def _lint(path: Path, contract: pv.PackContract) -> list[str]:
    return pv.validate_pack(path, Draft202012Validator(PACK_SCHEMA), contract)


def _write_pack(tmp_path: Path, icon_map: list[dict] | None = None) -> Path:
    pack = tmp_path / "pack"
    pack.mkdir(parents=True, exist_ok=True)
    meta = {
        "schema_version": 1,
        "slug": "example-pack",
        "name": "Example",
        "version": "1.0.0",
        "description": "Example pack.",
        "author": "Example",
        "maintainer": "Example",
        "pack_type": "technology",
        "precogly_schema_version": "2.0",
        "maturity": "Draft",
    }
    if icon_map is not None:
        meta["icon_map"] = icon_map
    (pack / "pack.yaml").write_text(yaml.safe_dump({"pack": meta}))
    (pack / "components.yaml").write_text(yaml.safe_dump({"components": [{"id": "app"}]}))
    (pack / "threats.yaml").write_text(yaml.safe_dump({"threats": [{"id": "threat"}]}))
    (pack / "countermeasures.yaml").write_text(
        yaml.safe_dump({"countermeasures": [{"id": "countermeasure"}]})
    )
    return pack / "pack.yaml"


def _with_components(tmp_path: Path, components: list[dict]) -> Path:
    path = _write_pack(tmp_path)
    (path.parent / "components.yaml").write_text(yaml.safe_dump({"components": components}))
    return path


def _template(path: Path, edge: dict) -> None:
    template = path.parent / "dfd-templates" / "example.yaml"
    template.parent.mkdir(exist_ok=True)
    template.write_text(yaml.safe_dump({"canvas_data": {"edges": [edge]}}))


def _offering(**plan_overrides: object) -> dict:
    plan = {
        "id": "standard",
        "name": "Standard",
        "description": "Standard tier.",
        "incorporates": ["app"],
        "provides": [
            {
                "control": "ac-2",
                "origination": "shared",
                "provider_does": "Keeps accounts.",
                "consumer_must": "Reviews accounts.",
            }
        ],
    }
    plan.update(plan_overrides)
    return {
        "offerings": [
            {"id": "svc", "name": "Service", "description": "A service.", "plans": [plan]}
        ]
    }


def _offerings_pack(tmp_path: Path, offerings: dict) -> Path:
    path = _with_components(tmp_path, [{"id": "app"}, {"id": "db"}])
    (path.parent / "offerings.yaml").write_text(yaml.safe_dump(offerings))
    return path


def test_contract_requires_explicit_consumer_values(tmp_path):
    with pytest.raises(TypeError):
        pv.PackContract()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).pack_globs = ()  # type: ignore[misc]


def test_valid_pack_passes(tmp_path):
    assert _lint(_write_pack(tmp_path), _contract(tmp_path)) == []


def test_missing_and_empty_content_files_are_rejected(tmp_path):
    path = _write_pack(tmp_path)
    (path.parent / "threats.yaml").unlink()
    (path.parent / "countermeasures.yaml").write_text(yaml.safe_dump({"countermeasures": []}))
    errors = _lint(path, _contract(tmp_path))
    assert any("threats.yaml: missing required pack content file" in e for e in errors)
    assert any("expected non-empty 'countermeasures' list" in e for e in errors)


def test_invalid_yaml_and_non_mapping_are_reported(tmp_path):
    path = _write_pack(tmp_path)
    (path.parent / "threats.yaml").write_text("- not\n- a mapping\n")
    (path.parent / "countermeasures.yaml").write_text("a: [unclosed\n")
    errors = _lint(path, _contract(tmp_path))
    assert any("threats.yaml: invalid YAML: expected YAML mapping, got list" in e for e in errors)
    assert any("countermeasures.yaml: invalid YAML" in e for e in errors)


def test_errors_display_relative_to_the_contract_root(tmp_path):
    path = _write_pack(tmp_path)
    (path.parent / "threats.yaml").unlink()
    in_root = _lint(path, _contract(tmp_path))
    elsewhere = _lint(path, _contract(tmp_path, display_root=tmp_path / "other"))
    assert any(e.startswith("pack/threats.yaml:") for e in in_root)
    assert any(e.startswith(str(path.parent / "threats.yaml")) for e in elsewhere)


def test_icon_map_requires_declared_unique_component(tmp_path):
    contract = _contract(tmp_path)
    path = _write_pack(tmp_path, [{"component": "missing", "icon": "server"}])
    assert any("unknown component: missing" in e for e in _lint(path, contract))
    path = _write_pack(
        tmp_path / "dup",
        [{"component": "app", "icon": "server"}, {"component": "app", "icon": "cloud"}],
    )
    assert any("duplicates component: app" in e for e in _lint(path, contract))


def test_service_descriptor_rules(tmp_path):
    contract = _contract(tmp_path)
    assert _lint(_with_components(tmp_path / "none", [{"id": "app"}]), contract) == []

    valid = _with_components(
        tmp_path / "valid",
        [
            {"id": "base"},
            {
                "id": "app",
                "service": {
                    "provisioning": {"method": "ticket"},
                    "prerequisites": ["base"],
                    "provider_responsibilities": ["Patch the platform."],
                    "tenant_responsibilities": ["Define sizing."],
                    "maintenance": {"cadence": "monthly", "notice": "30 days"},
                },
            },
        ],
    )
    assert _lint(valid, contract) == []

    bad = _with_components(
        tmp_path / "bad",
        [{"id": "app", "service": {"provisioning": {"method": "fax"}, "owner": "x"}}],
    )
    errors = _lint(bad, contract)
    assert any("app.service.provisioning.method" in e for e in errors)
    assert any("owner" in e for e in errors)

    refs = _with_components(
        tmp_path / "refs", [{"id": "app", "service": {"prerequisites": ["ghost", "app"]}}]
    )
    errors = _lint(refs, contract)
    assert any("unknown prerequisite: ghost" in e for e in errors)
    assert any("lists itself as a prerequisite" in e for e in errors)

    cycle = _with_components(
        tmp_path / "cycle",
        [
            {"id": "a", "service": {"prerequisites": ["b"]}},
            {"id": "b", "service": {"prerequisites": ["a"]}},
        ],
    )
    assert any("prerequisite cycle" in e for e in _lint(cycle, contract))


def test_service_schema_comes_from_the_contract(tmp_path):
    strict = tmp_path / "strict.json"
    strict.write_text(json.dumps({"type": "object", "required": ["never-present"]}))
    path = _with_components(tmp_path, [{"id": "app", "service": {}}])
    errors = _lint(path, _contract(tmp_path, service_schema_path=strict))
    assert any("never-present" in e for e in errors)


def test_dfd_template_rules(tmp_path):
    contract = _contract(tmp_path)
    path = _with_components(tmp_path / "missing", [{"id": "app"}])
    _template(path, {"id": "example", "data": {"label": "Expected"}})
    errors = _lint(path, contract)
    assert any("edge example: missing port" in e for e in errors)
    assert any("authentication must be a non-empty list" in e for e in errors)

    path = _with_components(tmp_path / "stray", [{"id": "app"}])
    _template(
        path,
        {
            "id": "example",
            "data": {"label": "Expected", "stray": "x", "port": 443, "authentication": ["OIDC"]},
        },
    )
    assert any("edge example: unknown data key(s): stray" in e for e in _lint(path, contract))

    path = _with_components(tmp_path / "pending", [{"id": "app"}])
    _template(
        path,
        {
            "id": "example",
            "data": {
                "label": "Expected",
                "port": 443,
                "authentication": ["pending-consumer-decision", "OIDC"],
            },
        },
    )
    assert any("pending authentication cannot be combined" in e for e in _lint(path, contract))

    path = _with_components(tmp_path / "ok", [{"id": "app"}])
    _template(
        path,
        {
            "id": "example",
            "data": {"label": "Expected", "port": "443", "authentication": ["OIDC"]},
        },
    )
    assert _lint(path, contract) == []


def test_dfd_template_shape_errors(tmp_path):
    contract = _contract(tmp_path)
    path = _with_components(tmp_path / "edge", [{"id": "app"}])
    _template(path, "not-a-mapping")  # type: ignore[arg-type]
    assert any("edge 0 must be a mapping" in e for e in _lint(path, contract))
    path = _with_components(tmp_path / "data", [{"id": "app"}])
    _template(path, {"id": "example", "data": "x"})
    assert any("edge example.data must be a mapping" in e for e in _lint(path, contract))


def test_offerings_rules(tmp_path):
    contract = _contract(tmp_path)
    assert _lint(_offerings_pack(tmp_path / "ok", _offering()), contract) == []
    assert pv.validate_offerings(tmp_path / "nowhere", contract) == []

    status = _offering()
    status["offerings"][0]["plans"][0]["provides"][0]["implementation_status"] = "operational"
    assert any(
        "implementation_status" in e
        for e in _lint(_offerings_pack(tmp_path / "s", status), contract)
    )

    missing = _offering()
    del missing["offerings"][0]["plans"][0]["provides"][0]["consumer_must"]
    assert any(
        "consumer_must" in e for e in _lint(_offerings_pack(tmp_path / "m", missing), contract)
    )
    missing["offerings"][0]["plans"][0]["provides"][0]["origination"] = "inherited"
    assert _lint(_offerings_pack(tmp_path / "i", missing), contract) == []


def test_offering_reference_integrity(tmp_path):
    contract = _contract(tmp_path)
    offering = _offering(incorporates=["ghost"])
    plan = offering["offerings"][0]["plans"][0]
    plan["provides"].append(dict(plan["provides"][0]))
    offering["offerings"][0]["plans"].append(dict(plan))
    errors = _lint(_offerings_pack(tmp_path, offering), contract)
    assert any("unknown component: ghost" in e for e in errors)
    assert any("duplicate control: ac-2" in e for e in errors)
    assert any("duplicate plan id" in e for e in errors)

    dup = _offering()
    dup["offerings"].append(dict(dup["offerings"][0]))
    errors = _lint(_offerings_pack(tmp_path / "dup", dup), contract)
    assert any("duplicate offering id: svc" in e for e in errors)


def test_control_names_come_from_the_contract(tmp_path):
    contract = _contract(tmp_path)
    assert pv.known_control_ids(contract) == {"ac-2"}
    unknown = _offering()
    unknown["offerings"][0]["plans"][0]["provides"][0]["control"] = "zz-99"
    errors = _lint(_offerings_pack(tmp_path / "u", unknown), contract)
    assert any("unknown control: zz-99" in e for e in errors)

    absent = _contract(tmp_path, control_names_path=tmp_path / "missing.json")
    assert pv.known_control_ids(absent) is None
    assert _lint(_offerings_pack(tmp_path / "a", unknown), absent) == []

    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert pv.known_control_ids(_contract(tmp_path, control_names_path=broken)) is None


def test_iter_pack_paths_uses_contract_globs_and_explicit_paths(tmp_path):
    for name in ("one", "two"):
        (tmp_path / "packs" / name).mkdir(parents=True)
        (tmp_path / "packs" / name / "pack.yaml").write_text("pack: {}\n")
    (tmp_path / "other" / "three").mkdir(parents=True)
    (tmp_path / "other" / "three" / "pack.yaml").write_text("pack: {}\n")

    found = pv.iter_pack_paths(tmp_path, [], _contract(tmp_path))
    assert [p.parent.name for p in found] == ["one", "two"]
    custom = _contract(tmp_path, pack_globs=("other/*/pack.yaml",))
    assert [p.parent.name for p in pv.iter_pack_paths(tmp_path, [], custom)] == ["three"]
    explicit = pv.iter_pack_paths(tmp_path, ["other/three/pack.yaml"], custom)
    assert explicit == [(tmp_path / "other" / "three" / "pack.yaml").resolve()]


def test_lint_packs_reports_exit_codes(tmp_path, capsys):
    contract = _contract(tmp_path)
    schema = tmp_path / "pack.schema.json"
    schema.write_text(json.dumps(PACK_SCHEMA))
    assert pv.lint_packs(tmp_path, [], schema, contract) == 1
    assert "FAIL: no pack.yaml files found" in capsys.readouterr().err

    path = _write_pack(tmp_path / "packs" / "one")
    assert pv.lint_packs(tmp_path, [str(path)], schema, contract) == 0
    assert "OK: validated 1 packs against pack.schema.json" in capsys.readouterr().out

    (path.parent / "threats.yaml").unlink()
    assert pv.lint_packs(tmp_path, [str(path)], schema, contract) == 1
    assert "FAIL: " in capsys.readouterr().err
