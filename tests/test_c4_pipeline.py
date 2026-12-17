"""Engine tests for the C4 enrichment pipeline (synthetic enrichment and a stub topology core)."""

from __future__ import annotations

import json
import re
from dataclasses import FrozenInstanceError, dataclass, field
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit import c4_pipeline as c4

DATASTORE = "datastore"
PROCESS = "process"
ZONE_APP = "app"
ZONE_PLATFORM = "platform"


@dataclass(frozen=True)
class Component:
    key: str
    name: str
    kind: str
    zone: str
    store_type: str | None = None


@dataclass(frozen=True)
class Flow:
    ref: str
    source: str
    destination: str
    label: str
    purpose: str
    protocol: str
    port: int | None
    encrypted: bool
    crosses_boundary: bool
    sensitivity: str


@dataclass
class Topology:
    system_id: str
    display: str
    components: list = field(default_factory=list)
    flows: list = field(default_factory=list)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")[:40]


def _text(value: str) -> str:
    return re.sub(r"\s+", " ", value.replace('"', "'")).strip()


def _alias(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_") or "x"


def _tech(flow: Flow) -> str:
    parts = [flow.protocol.upper() if flow.protocol else ""]
    if flow.port:
        parts.append(str(flow.port))
    return " / ".join(p for p in parts if p)


@dataclass
class _Element:
    label: str
    kind: str
    boundary: str = ""


def _parse(block: str):
    elements: dict[str, _Element] = {}
    rels: list[SimpleNamespace] = []
    boundaries: list[str] = []
    current = ""
    for line in block.splitlines():
        line = line.strip()
        m = re.match(r"(System_Boundary|Boundary)\((\w+), \"([^\"]*)\"", line)
        if m:
            current = m.group(3)
            boundaries.append(current)
            continue
        if line == "}":
            current = ""
            continue
        m = re.match(r"(Person|System_Ext|Container|ContainerDb)\((\w+), \"([^\"]*)\"", line)
        if m:
            kind = {"Person": "person", "System_Ext": "external"}.get(m.group(1), "container")
            elements[m.group(2)] = _Element(m.group(3), kind, current)
            continue
        m = re.match(r"Rel\((\w+), (\w+),", line)
        if m:
            rels.append(SimpleNamespace(source=m.group(1), destination=m.group(2)))
    level = block.split("\n", 1)[0].strip()
    title = bool(re.search(r"^\s*title ", block, re.MULTILINE))
    return SimpleNamespace(
        level=level, title=title, elements=elements, rels=rels, boundaries=boundaries, errors=[]
    )


def _core():
    topology = SimpleNamespace(
        DATASTORE=DATASTORE,
        ZONE_APP=ZONE_APP,
        ZONE_PLATFORM=ZONE_PLATFORM,
        Component=Component,
        Flow=Flow,
        Topology=Topology,
        slug=_slug,
        classify=lambda name: DATASTORE if "db" in name.lower() else PROCESS,
        zone_for=lambda name, kind: ZONE_PLATFORM if kind == DATASTORE else ZONE_APP,
        store_type=lambda name: "relational",
        parse_port=lambda value: int(value) if str(value).isdigit() else None,
    )
    c4mod = SimpleNamespace(
        _text=_text,
        _alias=_alias,
        _tech=_tech,
        _tech_from_name=lambda name: "",
        _rel=lambda s, d, label, tech: f'Rel({s}, {d}, "{label}", "{tech}")',
        render_context=lambda topo: "C4Context\n    title ctx\n",
        render_container=lambda topo: "C4Container\n    title container\n",
    )
    cdx = SimpleNamespace(to_cyclonedx_blueprint=lambda topo: {})
    evalmod = SimpleNamespace(
        parse_c4=_parse,
        names_match=lambda a, b: a.lower() == b.lower(),
        validate_generated_c4=lambda block: {
            "has_title": "title " in block,
            "syntax_errors": [],
            "orphan_elements": [],
        },
        readability=lambda topo, block: {"elements": 1, "longest_label": 1, "max_degree": 1},
    )
    return topology, c4mod, cdx, evalmod


def _contract(tmp_path: Path, **overrides) -> c4.C4Contract:
    values = {
        "schema_candidates": (tmp_path / "missing.schema.json",),
        "load_core": _core,
        "platform_boundary_label": "Synthetic platform services",
    }
    values.update(overrides)
    return c4.C4Contract(**values)


def _enrichment() -> dict:
    return {
        "schema_version": 1,
        "system": "demo",
        "components": [
            {"name": "Web App", "status": "verified", "source": "doc#1", "technology": "Python"},
            {
                "name": "Main DB",
                "status": "conflict",
                "source": "doc#2",
                "note": "disagreement",
                "kind": DATASTORE,
            },
        ],
        "relationships": [
            {
                "source": "Web App",
                "destination": "Main DB",
                "label": "reads",
                "port": "5432",
                "status": "verified",
                "source_ref": "doc#3",
            }
        ],
    }


def test_contract_requires_explicit_consumer_values(tmp_path):
    with pytest.raises(TypeError):
        c4.C4Contract()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).platform_boundary_label = "x"  # type: ignore[misc]


def test_valid_enrichment_surfaces_conflicts(tmp_path):
    errors, conflicts = c4.validate_enrichment(_enrichment(), _contract(tmp_path))
    assert errors == []
    assert conflicts == [
        {"kind": "component", "item": "Main DB", "source": "doc#2", "note": "disagreement"}
    ]


def test_enrichment_requires_sources_and_status(tmp_path):
    contract = _contract(tmp_path)
    assert c4.validate_enrichment([], contract) == (
        ["enrichment payload must be a YAML/JSON mapping"],
        [],
    )
    data = _enrichment()
    data["schema_version"] = 2
    data["system"] = " "
    data["components"][0].update(source="", status="maybe")
    data["components"].append("nope")
    data["relationships"][0].update(source_ref="", status="")
    data["relationships"].append({"source": "a"})
    data["deployment"] = {"nodes": [{"label": "n", "status": "bad"}, "skip"]}
    errors, _ = c4.validate_enrichment(data, contract)
    for expected in (
        "schema_version must be 1",
        "system slug is required",
        "components[0] (Web App): invalid status 'maybe'",
        "components[0] (Web App): missing required source",
        "components[2]: must be an object",
        "relationships[0] (Web App -> Main DB): missing required source_ref",
        "relationships[0] (Web App -> Main DB): invalid status ''",
        "relationships[1] (a -> ): source, destination, and label are required",
        "deployment.nodes[0] (n): invalid status 'bad'",
        "deployment.nodes[0] (n): missing required source",
    ):
        assert expected in errors


def test_conflict_relationships_and_deployment_nodes_are_listed(tmp_path):
    data = _enrichment()
    data["relationships"][0]["status"] = "conflict"
    data["deployment"] = {"nodes": [{"label": "n", "status": "conflict", "source": "s"}]}
    _, conflicts = c4.validate_enrichment(data, _contract(tmp_path))
    assert {c["kind"] for c in conflicts} == {"component", "relationship", "deployment"}


def test_schema_candidates_come_from_the_contract(tmp_path):
    schema = tmp_path / "enrichment.schema.json"
    schema.write_text(json.dumps({"type": "object", "required": ["never-present"]}))
    contract = _contract(tmp_path, schema_candidates=(tmp_path / "absent.json", schema))
    errors, _ = c4.validate_enrichment(_enrichment(), contract)
    assert any("schema error at <root>" in e and "never-present" in e for e in errors)


def test_merge_enrichment_adds_components_and_flows(tmp_path):
    contract = _contract(tmp_path)
    topo = Topology("demo", "Demo")
    merged = c4.merge_enrichment(topo, _enrichment(), contract)
    assert [c.key for c in merged.components] == ["main-db", "web-app"]
    flow = merged.flows[0]
    assert flow.ref == "flow-demo-web-app-to-main-db-5432"
    assert flow.crosses_boundary is True
    assert flow.encrypted is True
    again = c4.merge_enrichment(merged, _enrichment(), contract)
    assert len(again.flows) == 1


def test_render_views_use_the_contract_boundary_label(tmp_path):
    contract = _contract(tmp_path)
    merged = c4.merge_enrichment(Topology("demo", "Demo"), _enrichment(), contract)
    data = _enrichment()
    data["subsystems"] = {"core": {"title": "Core", "components": ["web-app"]}}
    data["deployment"] = {
        "title": "Deploy",
        "nodes": [{"alias": "n1", "label": "Node", "containers": ["web-app", "main-db", "ghost"]}],
    }
    views = c4.render_system_views(merged, data, contract)
    assert set(views) == {"c4-context", "c4-container-core", "c4-deployment"}
    assert "Synthetic platform services" in views["c4-container-core"]
    assert "Person(" not in views["c4-container-core"]
    assert 'Container(web_app, "Web App", "Python")' in views["c4-container-core"]
    assert 'ContainerDb(main_db, "Main DB", "")' in views["c4-container-core"]
    assert "C4Deployment" in views["c4-deployment"]
    assert 'Rel(web_app, main_db, "reads", "5432")' in views["c4-deployment"]
    assert set(c4.render_system_views(merged, None, contract)) == {"c4-context", "c4-container"}


def test_boundary_consistency_detects_missing_crossings(tmp_path):
    contract = _contract(tmp_path)
    blueprint = {
        "assets": [{"bom-ref": "a", "name": "Web", "zone": "z1"}],
        "dataStores": [{"bom-ref": "b", "name": "Db", "zone": "z2"}],
        "flows": [{"source": "a", "destination": "b"}],
        "zones": [{"name": "Public users"}],
    }
    result = c4.check_dfd_c4_boundary_consistency(blueprint, [], contract)
    assert result == {
        "dfd_crossings_missing_in_c4": ["Web -> Db"],
        "c4_crossings_missing_in_dfd": [],
        "unexplained_zones": ["Public users"],
    }
    block = (
        "C4Container\n    title t\n"
        '    System_Boundary(b1, "App") {\n        Container(web, "Web", "x")\n    }\n'
        '    ContainerDb(db, "Db", "x")\n    Rel(web, db, "r", "t")\n'
    )
    result = c4.check_dfd_c4_boundary_consistency(blueprint, [block], contract)
    assert not result["dfd_crossings_missing_in_c4"]
    assert not result["c4_crossings_missing_in_dfd"]
    other = dict(blueprint, flows=[])
    result = c4.check_dfd_c4_boundary_consistency(other, [block], contract)
    assert result["c4_crossings_missing_in_dfd"] == ["Web -> Db"]


def test_run_validates_without_a_vault_system(tmp_path, capsys):
    contract = _contract(tmp_path)
    path = tmp_path / "enrichment.yaml"
    path.write_text(yaml.safe_dump(_enrichment()))
    assert c4.run(path, None, contract) == 0
    out = capsys.readouterr().out
    assert "CONFLICT [component] Main DB (source: doc#2): disagreement" in out
    assert f"OK - {path} valid (1 documented conflict item(s))" in out

    bad = _enrichment()
    bad["components"][0]["source"] = ""
    path.write_text(yaml.safe_dump(bad))
    assert c4.run(path, None, contract) == 1
    assert "FAIL: components[0] (Web App): missing required source" in capsys.readouterr().err


def _vault_core():
    core = _core()
    core[0].load_pps_rows = lambda vault: []
    core[0].build_topology = lambda sid, display, rows, resolve_via: Topology(sid, display)
    return core


def _vault_run(tmp_path, core):
    path = tmp_path / "enrichment.yaml"
    path.write_text(yaml.safe_dump(_enrichment()))
    return c4.run(path, tmp_path, _contract(tmp_path, load_core=lambda: core))


def test_run_passes_for_a_consistent_vault_system(tmp_path, capsys):
    assert _vault_run(tmp_path, _vault_core()) == 0
    assert "OK - " in capsys.readouterr().out


def test_run_fails_on_invalid_generated_view(tmp_path, capsys):
    core = _vault_core()
    core[3].validate_generated_c4 = lambda block: {
        "has_title": False,
        "syntax_errors": [],
        "orphan_elements": [],
    }
    assert _vault_run(tmp_path, core) == 1
    assert "FAIL [c4-context]" in capsys.readouterr().err


def test_run_fails_on_unreadable_view(tmp_path, capsys):
    core = _vault_core()
    core[3].readability = lambda topo, block: {"elements": 21, "longest_label": 1, "max_degree": 1}
    assert _vault_run(tmp_path, core) == 1
    assert "FAIL readability [c4-context]" in capsys.readouterr().err


def test_run_fails_on_boundary_inconsistency(tmp_path, capsys):
    core = _vault_core()
    core[2].to_cyclonedx_blueprint = lambda topo: {
        "assets": [{"bom-ref": "a", "name": "Web", "zone": "z1"}],
        "dataStores": [{"bom-ref": "b", "name": "Db", "zone": "z2"}],
        "flows": [{"source": "a", "destination": "b"}],
    }
    assert _vault_run(tmp_path, core) == 1
    assert "FAIL boundary consistency" in capsys.readouterr().err


def test_missing_core_propagates_import_error(tmp_path):
    def unavailable():
        raise ImportError("core unavailable")

    contract = _contract(tmp_path, load_core=unavailable)
    with pytest.raises(ImportError, match="core unavailable"):
        c4.merge_enrichment(Topology("demo", "Demo"), _enrichment(), contract)
