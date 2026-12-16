"""Engine tests for the Precogly CDX import planner (synthetic data, no API access)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from precogly_toolkit import precogly_import_plan as plan


def _write_cdx(path: Path, name: str | None, **extra) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "blueprints": [{"name": name}] if name else [],
        "controls": [{"name": "Access Control"}],
        "threats": {"threats": [{"name": "Missing access control"}]},
    }
    doc.update(extra)
    path.write_text(json.dumps(doc))
    return path


def _contract(tmp_path: Path, **overrides) -> plan.ImportPlanContract:
    values = {
        "systems_root": tmp_path / "systems",
        "primary_artifact": tmp_path / "primary.cdx.json",
        "portfolio_slugs": ("core", "extra"),
    }
    values.update(overrides)
    return plan.ImportPlanContract(**values)


def test_contract_is_required_and_frozen(tmp_path):
    with pytest.raises(TypeError):
        plan.ImportPlanContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        plan.discover_artifacts()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).portfolio_slugs = ()  # type: ignore[misc]


def test_artifact_from_cdx_extracts_name_counts_and_hash(tmp_path):
    artifact = plan.artifact_from_cdx(_write_cdx(tmp_path / "model.cdx.json", "Demo Model"))
    assert (artifact.name, artifact.controls, artifact.threats) == ("Demo Model", 1, 1)
    assert len(artifact.sha256) == 64


def test_artifact_name_falls_back_to_file_stem_and_counts_list_threats(tmp_path):
    path = _write_cdx(tmp_path / "unnamed.json", None, threats=[{"a": 1}, {"b": 2}])
    artifact = plan.artifact_from_cdx(path)
    assert artifact.name == "unnamed"
    assert artifact.threats == 2
    assert plan.threat_count({"threats": "bad"}) == 0
    assert plan.threat_count({}) == 0


def test_discover_artifacts_orders_primary_then_sorted_systems(tmp_path):
    contract = _contract(tmp_path)
    _write_cdx(contract.primary_artifact, "Primary")
    _write_cdx(contract.systems_root / "b" / "b.cdx.json", "B")
    _write_cdx(contract.systems_root / "a" / "a.cdx.json", "A")
    _write_cdx(contract.systems_root / "c" / "other.cdx.json", "ignored")
    (contract.systems_root / "stray.txt").write_text("x")

    names = [p.name for p in plan.discover_artifacts(contract)]
    assert names == ["primary.cdx.json", "a.cdx.json", "b.cdx.json"]
    names = [p.name for p in plan.discover_artifacts(contract, include_primary=False)]
    assert names == ["a.cdx.json", "b.cdx.json"]
    assert plan.discover_artifacts(_contract(tmp_path, systems_root=tmp_path / "none")) == [
        contract.primary_artifact
    ]


def test_resolve_paths_portfolio_slug_and_primary_rules(tmp_path):
    contract = _contract(tmp_path)
    _write_cdx(contract.primary_artifact, "Primary")
    for slug in ("core", "extra", "solo"):
        _write_cdx(contract.systems_root / slug / f"{slug}.cdx.json", slug)

    ordered = plan.resolve_paths(contract, portfolio=True)
    assert [p.parent.name for p in ordered] == ["core", "extra"]
    solo = plan.resolve_paths(contract, slugs=["solo"])
    assert [p.parent.name for p in solo] == ["solo"]
    with_primary = plan.resolve_paths(contract, slugs=["solo"], include_primary=True)
    assert with_primary[-1] == contract.primary_artifact
    everything = plan.resolve_paths(contract)
    assert everything[0] == contract.primary_artifact and len(everything) == 4
    explicit = plan.resolve_paths(contract, artifacts=[str(contract.primary_artifact)])
    assert explicit == [contract.primary_artifact]


def test_resolve_paths_fails_closed_on_missing_artifact(tmp_path):
    with pytest.raises(FileNotFoundError, match="Missing CDX artifact"):
        plan.resolve_paths(_contract(tmp_path), slugs=["absent"])


def test_normalize_threat_models_shapes():
    rows = [{"id": 1, "name": "x"}]
    assert plan.normalize_threat_models(rows) == rows
    assert plan.normalize_threat_models({"results": rows}) == rows
    assert plan.normalize_threat_models({"threat_models": rows}) == rows
    with pytest.raises(ValueError, match="results/threat_models"):
        plan.normalize_threat_models({"other": 1})
    with pytest.raises(ValueError):
        plan.normalize_threat_models("nope")


def test_load_existing_reads_export_or_defaults_empty(tmp_path):
    assert plan.load_existing(None) == []
    export = tmp_path / "export.json"
    export.write_text(json.dumps({"results": [{"id": 3, "name": "Demo"}]}))
    assert plan.load_existing(str(export)) == [{"id": 3, "name": "Demo"}]


def test_plan_imports_create_skip_replace(tmp_path):
    artifact = plan.artifact_from_cdx(_write_cdx(tmp_path / "m.cdx.json", "Demo Model"))
    created = plan.plan_imports([artifact], [])[0]
    assert (created.action, created.existing_ids) == ("create", [])

    existing = [
        {"id": 41, "name": "Demo Model"},
        {"id": 42, "name": " demo model "},
        {"id": None, "name": "Demo Model"},
        {"id": 9, "name": ""},
    ]
    skipped = plan.plan_imports([artifact], existing)[0]
    assert (skipped.action, skipped.existing_ids) == ("skip", [41, 42])
    replaced = plan.plan_imports([artifact], existing, replace=True)[0]
    assert (replaced.action, replaced.existing_ids) == ("replace", [41, 42])


def test_render_plan_is_stable_json(tmp_path):
    artifact = plan.artifact_from_cdx(_write_cdx(tmp_path / "m.cdx.json", "Demo Model"))
    text = plan.render_plan(plan.plan_imports([artifact], []))
    assert text.endswith("\n")
    decision = json.loads(text)["decisions"][0]
    assert decision["action"] == "create"
    assert decision["sha256"] == artifact.sha256
