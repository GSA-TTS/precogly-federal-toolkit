"""Engine tests for the CDX-to-Precogly sync (synthetic data, fake transport, no network)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit import precogly_cdx_sync as sync

API = "http://api.invalid"


def _canonical(value: str) -> str:
    text = value.strip().upper()
    if not text.startswith("AC-"):
        raise ValueError(value)
    parts = text.split(".")
    base = "AC-" + str(int(parts[0][3:]))
    return f"{base}({int(parts[1])})" if len(parts) > 1 else base


class FakeResponse:
    def __init__(self, data=None, status=200):
        self._data = data
        self.status_code = status
        self.ok = status < 400
        self.text = "body"

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError(f"http {self.status_code}")

    def json(self):
        return self._data


class FakeSession:
    """Routes by URL; records every call so tests can assert on the wire."""

    def __init__(self, routes=None, fail_patch=()):
        self.routes = routes or {}
        self.fail_patch = set(fail_patch)
        self.calls: list[tuple] = []

    def get(self, url, headers, timeout):
        self.calls.append(("GET", url, headers, timeout))
        if url not in self.routes:
            return FakeResponse(status=404)
        return FakeResponse(self.routes[url])

    def post(self, url, json, timeout):
        self.calls.append(("POST", url, json, timeout))
        return FakeResponse({"access": "tok"})

    def patch(self, url, headers, json, timeout):
        self.calls.append(("PATCH", url, headers, json))
        if url in self.fail_patch:
            return FakeResponse(status=500)
        return FakeResponse({"ok": True})

    def methods(self, method):
        return [c for c in self.calls if c[0] == method]


def _contract(tmp_path: Path, **overrides) -> sync.SyncContract:
    values = {
        "systems_dir": tmp_path / "systems",
        "primary_cdx": tmp_path / "primary.cdx.json",
        "primary_slug": "primary",
        "canonical_control_id": _canonical,
        "baseline_control_ids": {"Baseline Logging": "AU-6"},
    }
    values.update(overrides)
    return sync.SyncContract(**values)


def _cdx(path: Path, bp_name: str | None, controls=()) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"blueprints": [{"name": bp_name}] if bp_name else [], "controls": list(controls)}
    path.write_text(json.dumps(doc))
    return path


def _control(name="Account Management", ctrl="AC-02.01", **props):
    properties = [{"name": "ctrl:id", "value": ctrl}]
    properties += [{"name": k, "value": v} for k, v in props.items()]
    return {
        "bom-ref": "control-ac-2-1",
        "name": name,
        "status": "implemented",
        "description": "Statement.",
        "properties": properties,
    }


def test_contract_is_required_and_frozen(tmp_path):
    with pytest.raises(TypeError):
        sync.SyncContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        sync.collect_cdx_files()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).primary_slug = "x"  # type: ignore[misc]


def test_client_requires_explicit_transport():
    with pytest.raises(TypeError):
        sync.PrecoglyClient(API, "tok")  # type: ignore[call-arg]


def test_login_posts_explicit_credentials_through_injected_session():
    session = FakeSession()
    token = sync.login(API, session, {"email": "u", "password": "p"})
    assert token == "tok"
    assert session.calls == [
        ("POST", f"{API}/api/auth/login/", {"email": "u", "password": "p"}, 10)
    ]


def test_client_sends_bearer_token_and_follows_pagination():
    page2 = f"{API}/api/x/?page=2"
    session = FakeSession(
        {
            f"{API}/api/x/": {"results": [1], "next": page2},
            page2: {"results": [2], "next": None},
            f"{API}/api/list/": [7, 8],
            f"{API}/api/one/": {"a": 1},
        }
    )
    client = sync.PrecoglyClient(API + "/", "tok", session)
    assert client.list_all("/api/x/") == [1, 2]
    assert client.list_all("/api/list/") == [7, 8]
    assert client.get("/api/one/") == {"a": 1}
    assert all(call[2]["Authorization"] == "Bearer tok" for call in session.methods("GET"))
    with pytest.raises(RuntimeError):
        client.get("/missing/")


def test_client_patch_dry_run_sends_nothing_and_errors_surface(capsys):
    session = FakeSession(fail_patch={f"{API}/bad/"})
    dry = sync.PrecoglyClient(API, "tok", session, dry_run=True)
    assert dry.patch("/p/", {"a": 1}) == {}
    assert session.calls == []
    assert "DRY PATCH /p/" in capsys.readouterr().out

    live = sync.PrecoglyClient(API, "tok", session)
    assert live.patch("/p/", {"a": 1}) == {"ok": True}
    with pytest.raises(RuntimeError):
        live.patch("/bad/", {"a": 1})
    assert "ERROR 500 PATCH /bad/" in capsys.readouterr().err


def test_load_cdx_index_canonicalizes_and_filters_properties(tmp_path):
    path = tmp_path / "m.cdx.json"
    path.write_text(
        json.dumps(
            {
                "controls": [
                    {
                        **_control(**{"resp:source": "tenant", "vault:origination": "shared"}),
                        "externalReferences": [
                            {"type": "evidence", "url": "ftp://skip"},
                            {"type": "documentation", "url": "https://example.invalid/e"},
                        ],
                    },
                    _control(name="Bad Id", ctrl="ZZ-9"),
                ]
            }
        )
    )
    index = sync.load_cdx_index(str(path), _canonical)
    entry = index["account management"]
    assert entry["nist_id"] == "AC-2(1)" and entry["nist_family"] == "AC"
    assert entry["is_inherited"] is True
    assert entry["evidence_url"] == "https://example.invalid/e"
    assert entry["cdx_properties"] == {"resp:source": "tenant", "vault:origination": "shared"}
    assert index["bad id"]["nist_id"] == ""


def test_control_key_truncates_and_lowercases():
    assert sync.control_key("  AbC  ") == "abc"
    assert sync.control_key("X" * 100) == "x" * 60


def test_entry_lookup_prefers_cdx_then_baseline_then_none():
    entry = {"nist_id": "SC-8"}
    baseline = {"Baseline Logging": "AU-6"}
    found, name = sync.entry_for_countermeasure(
        {"countermeasureNameDisplay": "TLS"}, {"tls": entry}, baseline
    )
    assert found is entry and name == "TLS"
    found, name = sync.entry_for_countermeasure(
        {"countermeasure_name": "Baseline Logging"}, {}, baseline
    )
    assert found["nist_id"] == "AU-6" and found["nist_family"] == "AU"
    found, name = sync.entry_for_countermeasure({"countermeasureNameDisplay": "Nope"}, {}, baseline)
    assert found is None and name == "Nope"
    found, _ = sync.entry_for_countermeasure(
        {"countermeasureNameDisplay": "Baseline Logging"}, {}, {}
    )
    assert found is None


def _entry(**overrides):
    entry = {
        "nist_id": "AC-2",
        "nist_family": "AC",
        "cdx_bom_ref": "ref",
        "cdx_status": "implemented",
        "cdx_properties": {"resp:source": "shared"},
        "evidence_url": "https://example.invalid/e",
        "responsibility_source": "shared",
        "providing_system": "platform",
        "control_type": "hybrid",
        "implementation_statement": "Prose.",
        "is_inherited": True,
        "poam_id": "P-1",
        "due_date": "2030-01-01",
    }
    entry.update(overrides)
    return entry


def test_build_patch_payload_sets_all_changed_fields_and_is_idempotent():
    ic = {"id": 1, "formatMetadata": {"cyclonedx": {}}}
    payload = sync.build_patch_payload(ic, _entry())
    cdx = payload["formatMetadata"]["cyclonedx"]
    assert cdx["ctrlId"] == "AC-2" and cdx["isInherited"] is True
    assert payload["formatMetadata"]["poam"] == {
        "planned": True,
        "source": "cdx",
        "id": "P-1",
        "due_date": "2030-01-01",
    }
    assert payload["evidenceUrl"] == "https://example.invalid/e"
    assert payload["isInherited"] is True

    current = {
        "id": 1,
        "isInherited": True,
        "evidenceUrl": "https://example.invalid/e",
        "formatMetadata": payload["formatMetadata"],
    }
    assert sync.build_patch_payload(current, _entry()) is None


def test_plan_patches_classifies_and_describe_patch_reports_changes():
    ics = [
        {"id": 1, "countermeasureNameDisplay": "Patch Me", "formatMetadata": {}},
        {"id": 2, "countermeasureNameDisplay": "Unknown"},
    ]
    planned = sync.plan_countermeasure_patches(ics, {"patch me": _entry()}, {})
    assert [p.status for p in planned] == ["patch", "no_match"]
    changes = sync.describe_patch(ics[0], planned[0].payload)
    assert {"section": "cyclonedx", "field": "ctrlId", "from": "", "to": "AC-2"} in changes
    assert any(c["section"] == "poam" and c["field"] == "id" for c in changes)
    assert any(c["section"] == "instance" and c["field"] == "isInherited" for c in changes)

    unchanged = sync.plan_countermeasure_patches(
        [{"id": 3, "countermeasureNameDisplay": "Same", **planned[0].payload, "isInherited": True}],
        {"same": _entry()},
        {},
    )
    assert unchanged[0].status == "unchanged"


def test_collect_cdx_files_filters_by_slug_and_primary_label(tmp_path):
    contract = _contract(tmp_path)
    _cdx(contract.primary_cdx, "P")
    _cdx(contract.systems_dir / "b" / "b.cdx.json", "B")
    _cdx(contract.systems_dir / "a" / "a.cdx.json", "A")

    def names(system):
        return [Path(p).name for p in sync.collect_cdx_files(contract, system)]

    assert names(None) == ["primary.cdx.json", "a.cdx.json", "b.cdx.json"]
    assert names("all") == names(None)
    assert names("A, b") == ["a.cdx.json", "b.cdx.json"]
    assert names("primary") == ["primary.cdx.json"]
    assert names("zzz") == []
    assert sync.collect_cdx_files(_contract(tmp_path, systems_dir=tmp_path / "none"), "a") == []


def test_sidecar_threat_model_pins_id_and_ignores_bad_sidecars(tmp_path):
    cdx = _cdx(tmp_path / "m.cdx.json", "M")
    assert sync.sidecar_threat_model(str(cdx), "M") is None
    sidecar = tmp_path / "sidecar.yaml"
    sidecar.write_text(yaml.safe_dump({"threat_model": {"id": "7"}}))
    assert sync.sidecar_threat_model(str(cdx), "M") == {"id": 7, "name": "M"}
    sidecar.write_text(yaml.safe_dump({"threat_model": {}}))
    assert sync.sidecar_threat_model(str(cdx), "M") is None
    sidecar.write_text(": : not yaml [")
    assert sync.sidecar_threat_model(str(cdx), "M") is None


def _routes(tm_id=5, ics=()):
    return {
        f"{API}/api/threat-models/": {
            "results": [{"id": 1, "name": "demo"}, {"id": tm_id, "name": "Demo"}]
        },
        f"{API}/api/countermeasures/?threat_model={tm_id}": list(ics),
    }


def test_run_sync_patches_through_fake_transport_and_summarizes(tmp_path, capsys):
    contract = _contract(tmp_path)
    _cdx(contract.systems_dir / "demo" / "demo.cdx.json", "Demo", [_control(name="Acct")])
    ics = [
        {"id": 11, "countermeasureNameDisplay": "Acct", "formatMetadata": {}},
        {"id": 12, "countermeasureNameDisplay": "Unknown"},
    ]
    session = FakeSession(_routes(ics=ics))
    client = sync.PrecoglyClient(API, "tok", session)

    assert sync.run_sync(client, contract) == 0

    patches = session.methods("PATCH")
    assert [p[1] for p in patches] == [f"{API}/api/countermeasures/11/"]
    assert patches[0][3]["formatMetadata"]["cyclonedx"]["ctrlId"] == "AC-2(1)"
    out = capsys.readouterr().out
    assert "Syncing TM [5] Demo" in out  # highest id wins for duplicate names
    assert "Summary: patched=1 unchanged=0 no_match=1" in out


def test_run_sync_dry_run_never_patches(tmp_path):
    contract = _contract(tmp_path)
    _cdx(contract.systems_dir / "demo" / "demo.cdx.json", "Demo", [_control(name="Acct")])
    session = FakeSession(
        _routes(ics=[{"id": 11, "countermeasureNameDisplay": "Acct", "formatMetadata": {}}])
    )
    client = sync.PrecoglyClient(API, "tok", session, dry_run=True)
    assert sync.run_sync(client, contract) == 0
    assert session.methods("PATCH") == []


def test_run_sync_sidecar_id_overrides_name_lookup(tmp_path):
    contract = _contract(tmp_path)
    cdx = _cdx(contract.systems_dir / "demo" / "demo.cdx.json", "Unlisted", [_control(name="A")])
    (cdx.parent / "sidecar.yaml").write_text(yaml.safe_dump({"threat_model": {"id": 9}}))
    session = FakeSession(
        {
            f"{API}/api/threat-models/": [],
            f"{API}/api/countermeasures/?threat_model=9": [
                {"id": 1, "countermeasureNameDisplay": "A", "formatMetadata": {}}
            ],
        }
    )
    assert sync.run_sync(sync.PrecoglyClient(API, "t", session), contract) == 0
    assert len(session.methods("PATCH")) == 1


def test_run_sync_skips_unmatched_blueprint_missing_blueprint_and_empty(tmp_path, capsys):
    contract = _contract(tmp_path)
    session = FakeSession(_routes())
    client = sync.PrecoglyClient(API, "tok", session)
    assert sync.run_sync(client, contract) == 0
    assert "No matching CDX files" in capsys.readouterr().out

    _cdx(contract.systems_dir / "nobp" / "nobp.cdx.json", None)
    _cdx(contract.systems_dir / "other" / "other.cdx.json", "Not In Precogly")
    assert sync.run_sync(client, contract) == 0
    out = capsys.readouterr().out
    assert "no blueprints found" in out
    assert "not found in Precogly" in out
    assert session.methods("PATCH") == []


def test_run_sync_fails_closed_when_threat_models_cannot_load(tmp_path, capsys):
    session = FakeSession({})
    client = sync.PrecoglyClient(API, "tok", session)
    assert sync.run_sync(client, _contract(tmp_path)) == 1
    assert "Failed to load threat models" in capsys.readouterr().err


def test_run_sync_continues_after_countermeasure_load_and_patch_errors(tmp_path, capsys):
    contract = _contract(tmp_path)
    _cdx(contract.systems_dir / "demo" / "demo.cdx.json", "Demo", [_control(name="Acct")])
    routes = _routes()
    del routes[f"{API}/api/countermeasures/?threat_model=5"]
    client = sync.PrecoglyClient(API, "tok", FakeSession(routes))
    assert sync.run_sync(client, contract) == 0
    assert "Failed to load countermeasures for TM 5" in capsys.readouterr().err

    session = FakeSession(
        _routes(ics=[{"id": 11, "countermeasureNameDisplay": "Acct", "formatMetadata": {}}]),
        fail_patch={f"{API}/api/countermeasures/11/"},
    )
    assert sync.run_sync(sync.PrecoglyClient(API, "tok", session), contract) == 0
    captured = capsys.readouterr()
    assert "ERROR patching countermeasure 11" in captured.err
    assert "patched=0" in captured.out


def test_run_sync_counts_unchanged_and_prints_patch_details(tmp_path, capsys):
    contract = _contract(tmp_path)
    _cdx(contract.systems_dir / "demo" / "demo.cdx.json", "Demo", [_control(name="Acct")])
    index = sync.load_cdx_index(
        str(contract.systems_dir / "demo" / "demo.cdx.json"), contract.canonical_control_id
    )
    current = sync.build_patch_payload({"id": 1, "formatMetadata": {}}, index["acct"])
    ics = [
        {"id": 1, "countermeasureNameDisplay": "Acct", **current, "isInherited": False},
        {"id": 2, "countermeasureNameDisplay": "Acct", **current},
    ]
    # id 1 is already current except the inherited flag; id 2 carries the full current state.
    index_entry = {**index["acct"], "is_inherited": False}
    assert sync.build_patch_payload(ics[1], index_entry) is None

    sync.print_patch_details(
        {"formatMetadata": {}},
        {},
        {
            "formatMetadata": {
                "cyclonedx": {"implementationStatement": "abc", "ctrlId": "AC-2"},
            },
            "evidenceUrl": "https://example.invalid/e",
        },
    )
    out = capsys.readouterr().out
    assert "implementationStatement: (set, 3 chars)" in out
    assert "cyclonedx.ctrlId: '' → 'AC-2'" in out
    assert "evidence_url: 'https://example.invalid/e'" in out

    session = FakeSession(_routes(ics=[{"id": 9, **ics[1], "isInherited": True}]))
    assert sync.run_sync(sync.PrecoglyClient(API, "tok", session), contract) == 0
    assert "unchanged=1" in capsys.readouterr().out
    assert session.methods("PATCH") == []
