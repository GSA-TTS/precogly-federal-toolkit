"""Engine tests for vault-to-pack/CycloneDX projection (synthetic fixtures, injected readers)."""

from __future__ import annotations

import json
import re
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from precogly_toolkit import vault_projection as vp


class _Status:
    def lookup(self, value: Any) -> tuple[str, str]:
        return (str(value), "")


class _Origin:
    def resolve_all(self, value: Any) -> list[str]:
        return list(value or ["shared"])

    def lookup(self, value: Any) -> tuple[str, str, list[str]]:
        return ("shared", "", list(value or []))


def _split(text: str) -> tuple[dict, str]:
    match = re.match(r"^---\n(.*?)\n---\n?(.*)$", text, re.DOTALL)
    if not match:
        return {}, text
    return yaml.safe_load(match.group(1)) or {}, match.group(2)


def _record(status: str = "planned", prose: str = "Synthetic narrative.") -> Any:
    part = SimpleNamespace(part="a", prose=prose)
    return SimpleNamespace(
        control_id="AC-2",
        title="Account Management",
        implementation_status=status,
        origination=["shared"],
        normalized_status=status,
        normalized_origination="shared",
        parameters=[{"param_id": "p1", "value": "30"}],
        parts=[part],
        body_sections={"Evidence": "- [[folder/Synthetic Evidence]]"},
        combined_prose=prose,
    )


def _contract(tmp_path: Path, **overrides: Any) -> vp.VaultProjectionContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "systems_data_dir": tmp_path / "data" / "systems",
        "default_vault": tmp_path / "vault",
        "default_out_root": tmp_path / "build" / "systems",
        "component_provider": "synthetic-provider",
        "pack_author": "Synthetic Author",
        "pack_tags": ("synthetic",),
        "description": "synthetic projection",
        "origination_to_control_type": {"shared": "procedural"},
        "crm_origination_map": {"shared": "shared"},
        "status_risk": {"planned": "high"},
        "status_to_cdx": {"planned": "planned"},
        "classify_control_type": lambda origination, prose: "preventive",
        "redact": lambda text, internal=False: text,
        "parse_control": lambda path, **_kw: _record(),
        "parse_inheritance": lambda path: [],
        "load_topology": lambda vault_root, slug: [],
        "load_status_and_origination": lambda vault_root: (_Status(), _Origin()),
        "split_frontmatter": _split,
        "build_canvas": lambda name, topo: {"nodes": [], "edges": []},
        "build_topology": lambda cid, name, flows: None,
        "canvas_visualization": lambda canvas, name, ref: {"name": name, "ref": ref},
        "timestamp": lambda millis=False: "2026-01-01T00:00:00Z",
        "serial": lambda namespace, payload: f"urn:uuid:{namespace}",
    }
    values.update(overrides)
    return vp.VaultProjectionContract(**values)


def _vault(tmp_path: Path, slug: str = "synthetic-system") -> Path:
    controls = tmp_path / "vault" / "examples" / "vault" / slug / "Controls"
    controls.mkdir(parents=True)
    (controls / "AC-2.md").write_text("synthetic", encoding="utf-8")
    return tmp_path / "vault"


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        vp.VaultProjectionContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vp.main()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).pack_author = "x"  # type: ignore[misc]


def test_merge_overlay_and_replace(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    community = "---\nnist_control_id: AC-3\nimplementation_status: planned\n---\ncommunity"
    agency = "---\nnist_control_id: AC-3\nimplementation_status: operational\nx: y\n---\nagency"
    merged = vp.merge_vault_notes(contract, community, agency)
    front, body = _split(merged)
    assert front["implementation_status"] == "operational"
    assert front["x"] == "y"
    assert body.strip() == "agency"
    assert vp.merge_vault_notes(contract, community, None) == community
    assert vp.merge_vault_notes(contract, community, agency, strategy="replace") == agency
    with pytest.raises(ValueError):
        vp.merge_vault_notes(contract, community, agency, strategy="bogus")


def test_extract_evidence_and_slugify(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    rows = vp.extract_evidence(contract, "- [[folder/Synthetic Evidence]]")
    assert rows[0]["key"] == "synthetic-evidence"
    assert vp.extract_evidence(contract, "No evidence references recorded") == []
    assert vp.slugify("A B/C!") == "a-b-c"


def test_convert_system_writes_pack_and_cdx(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    vault = _vault(tmp_path)
    out = tmp_path / "out"
    stats = vp.convert_system(
        contract, str(vault), "synthetic-system", str(out), _Status(), _Origin()
    )
    assert stats["controls_parsed"] == 1
    cdx = json.loads((out / "synthetic-system.cdx.json").read_text(encoding="utf-8"))
    assert cdx["serialNumber"] == "urn:uuid:vault-cdx:synthetic-system"
    assert cdx["controls"][0]["status"] == "planned"
    assert cdx["controls"][0]["category"] == "preventive"
    pack = yaml.safe_load((out / "pack" / "components.yaml").read_text(encoding="utf-8"))
    assert pack["components"][0]["provider"] == "synthetic-provider"
    meta = yaml.safe_load((out / "pack" / "pack.yaml").read_text(encoding="utf-8"))
    assert meta["pack"]["author"] == "Synthetic Author"
    assert meta["pack"]["tags"][:1] == ["synthetic"]


def test_not_applicable_control_is_skipped(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    result = vp._emit_one_control_record(
        contract, _record(status="not-applicable"), {}, [], "c", "C", "asset-c", 0
    )
    assert result == (None, None, None, 1)


def test_sidecar_augment_reads_contract_directory(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    contract.systems_data_dir.mkdir(parents=True)
    (contract.systems_data_dir / "synthetic-system.yaml").write_text(
        yaml.safe_dump({"augment": {"controls": [{"bom-ref": "aug-1"}]}}), encoding="utf-8"
    )
    cdx: dict[str, Any] = {"threats": {"threats": [], "scenarios": []}, "controls": []}
    vp._sidecar_augment(contract, cdx, "synthetic-system")
    assert cdx["controls"] == [{"bom-ref": "aug-1"}]
    vp._sidecar_augment(contract, cdx, "missing")
    assert len(cdx["controls"]) == 1


def test_main_writes_index_and_honours_no_index(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = _contract(tmp_path)
    vault = _vault(tmp_path)
    (vault / "examples" / "vault" / "empty-system").mkdir()
    out = tmp_path / "out"
    argv = ["--vault-root", str(vault), "--all", "--out-root", str(out)]
    vp.main(contract, argv)
    index = yaml.safe_load((out / "index.yaml").read_text(encoding="utf-8"))
    assert index["systems"][0]["system"] == "synthetic-system"
    skipped = yaml.safe_load((out / "skipped.yaml").read_text(encoding="utf-8"))
    assert skipped["skipped"][0]["skip_class"] == "missing-controls-dir"
    assert skipped["skipped"][0]["vault_path"].startswith("archive://oscal-vault/examples/vault/")
    assert "synthetic-system: controls=1" in capsys.readouterr().err

    out2 = tmp_path / "out2"
    vp.main(contract, [*argv[:-1], str(out2), "--no-index"])
    assert not (out2 / "index.yaml").exists()


def test_main_requires_systems_and_vault(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    with pytest.raises(SystemExit) as missing:
        vp.main(contract, ["--vault-root", str(tmp_path / "nope")])
    assert missing.value.code == 2
    with pytest.raises(SystemExit) as nothing:
        vp.main(contract, ["--vault-root", str(tmp_path)])
    assert nothing.value.code == 2


def test_convert_system_emits_multi_origination_and_organizations(tmp_path: Path) -> None:
    def _multi_record(path: str, **_kw: Any) -> Any:
        rec = _record()
        rec.origination = ["inherited", "system-specific"]
        return rec

    party = SimpleNamespace(
        name="Synthetic Governance Office",
        acronym="SGO",
        role="Authorizing Official",
        contact_type="Security",
        org_type="agency",
    )
    contract = _contract(
        tmp_path,
        parse_control=_multi_record,
        parse_org_parties=lambda _dir: [party],
    )
    vault = _vault(tmp_path)
    out = tmp_path / "out"
    stats = vp.convert_system(
        contract, str(vault), "synthetic-system", str(out), _Status(), _Origin()
    )
    assert stats["organizations"] == 1
    cdx = json.loads((out / "synthetic-system.cdx.json").read_text(encoding="utf-8"))
    meta_props = {p["name"]: p["value"] for p in cdx["metadata"]["properties"]}
    assert meta_props["vault:organization"] == "Synthetic Governance Office"
    assert (
        meta_props["vault:organization-role:synthetic-governance-office"] == "Authorizing Official"
    )
    ctrl_props = {p["name"]: p["value"] for p in cdx["controls"][0]["properties"]}
    assert ctrl_props["vault:origination-all"] == "inherited,system-specific"
    pack_meta = yaml.safe_load((out / "pack" / "pack.yaml").read_text(encoding="utf-8"))
    assert pack_meta["pack"]["organizations"][0]["name"] == "Synthetic Governance Office"
