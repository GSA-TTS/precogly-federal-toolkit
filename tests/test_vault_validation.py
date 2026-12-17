"""Engine tests for vault-projected system artifact validation (synthetic fixtures)."""

from __future__ import annotations

import json
import re
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import vault_validation as vv


def _contract(tmp_path: Path, **overrides: Any) -> vv.VaultValidationContract:
    values: dict[str, Any] = {
        "cdx_optional_systems": frozenset({"optional-sys"}),
        "categories": frozenset({"preventive", "detective", "corrective"}),
        "statuses": frozenset({"implemented", "planned", "recommended"}),
        "risk_levels": frozenset({"low", "medium", "high", "critical"}),
        "forbidden_patterns": (
            (re.compile(r"https?://(?!localhost)\S+"), "URL"),
            (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "email"),
        ),
        "find_ipv4_leak": lambda text: re.search(r"\b10\.20\.30\.40\b", text),
        "bidirectional_control_threat_errors": lambda threats, controls: [
            f"bidirectional link broken: {t['bom-ref']}"
            for t in threats
            if t.get("bom-ref") == "t-broken-bi"
        ],
        "default_build_root": tmp_path / "systems",
        "default_summary_path": Path("import-summary.yaml"),
    }
    values.update(overrides)
    return vv.VaultValidationContract(**values)


def _valid_cdx() -> dict[str, Any]:
    return {
        "specFormat": "CycloneDX",
        "blueprints": [
            {
                "assets": [{"bom-ref": "asset-app", "name": "App", "zone": "zone-main"}],
                "dataStores": [{"bom-ref": "ds-db", "name": "DB", "zone": "zone-main"}],
                "zones": [{"bom-ref": "zone-main", "name": "Main"}],
                "flows": [
                    {
                        "bom-ref": "flow-1",
                        "source": "asset-app",
                        "destination": "ds-db",
                    }
                ],
            }
        ],
        "threats": {
            "threats": [
                {
                    "bom-ref": "t-1",
                    "name": "Threat 1",
                    "mitigations": ["c-1"],
                    "affectedAssets": ["asset-app"],
                    "properties": [
                        {"name": "ctrl:id", "value": "AC-2"},
                        {
                            "name": "resp:evidence-link",
                            "value": "https://evidence.example.org/doc",
                        },
                    ],
                }
            ],
            "scenarios": [
                {
                    "bom-ref": "s-1",
                    "threats": ["t-1"],
                    "riskScore": {"level": "medium"},
                    "affectedAssets": ["asset-app", "ds-db"],
                }
            ],
        },
        "controls": [
            {
                "bom-ref": "c-1",
                "name": "Control 1",
                "category": "preventive",
                "status": "implemented",
                "description": "Implemented control prose.",
                "mitigations": ["t-1"],
                "externalReferences": [
                    {"type": "evidence", "url": "https://evidence.example.org/ref"}
                ],
                "properties": [
                    {"name": "ctrl:id", "value": "AC-2"},
                    {"name": "vault:implementation-status", "value": "implemented"},
                    {"name": "vault:origination", "value": "system-specific"},
                ],
            }
        ],
    }


def _write_valid_pack(pack_dir: Path) -> None:
    (pack_dir / "joins").mkdir(parents=True, exist_ok=True)
    (pack_dir / "pack.yaml").write_text(yaml.safe_dump({"id": "demo-pack"}))
    (pack_dir / "components.yaml").write_text(yaml.safe_dump({"components": [{"id": "comp-1"}]}))
    (pack_dir / "threats.yaml").write_text(yaml.safe_dump({"threats": [{"id": "threat-1"}]}))
    (pack_dir / "countermeasures.yaml").write_text(
        yaml.safe_dump(
            {
                "countermeasures": [
                    {
                        "id": "cm-1",
                        "control_type": "preventive",
                        "default_status": "implemented",
                    }
                ]
            }
        )
    )
    (pack_dir / "joins" / "components-threats.yaml").write_text(
        yaml.safe_dump({"mappings": [{"component": "comp-1", "threats": [{"threat": "threat-1"}]}]})
    )
    (pack_dir / "joins" / "threats-countermeasures.yaml").write_text(
        yaml.safe_dump({"mappings": [{"threat": "threat-1", "countermeasures": ["cm-1"]}]})
    )
    (pack_dir / "joins" / "countermeasures-nist-800-53-r5.yaml").write_text(
        yaml.safe_dump({"mappings": [{"countermeasure": "cm-1", "controls": ["AC-2"]}]})
    )


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        vv.VaultValidationContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vv.validate_cdx("sys", "path.json")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vv.validate_pack("sys", "pack")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vv.validate_summary("sys", "dir", 0, 0, 0)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        vv.main([])  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.categories = frozenset()  # type: ignore[misc]


def test_validate_cdx_accepts_valid_document_and_strips_evidence_urls(
    tmp_path: Path,
) -> None:
    cdx_path = tmp_path / "alpha.cdx.json"
    cdx_path.write_text(json.dumps(_valid_cdx()), encoding="utf-8")
    failures: list[str] = []
    warnings: list[str] = []
    counts = vv.validate_cdx(
        "alpha",
        cdx_path,
        _contract(tmp_path),
        failures=failures,
        warnings=warnings,
    )
    assert counts == (1, 1, 1)
    assert failures == []
    assert warnings == []


def test_validate_cdx_reports_structural_and_redaction_errors(tmp_path: Path) -> None:
    doc = {
        "specFormat": "OtherFormat",
        "blueprints": [
            {
                "assets": [
                    {"bom-ref": "a-no-zone", "name": "NoZone"},
                    {"bom-ref": "a-bad-zone", "name": "BadZone", "zone": "z-missing"},
                    {
                        "bom-ref": "a-ext-ref",
                        "name": "ExtRef",
                        "externalReferences": [{"type": "threat-model", "url": "ref"}],
                    },
                ],
                "dataStores": [{"bom-ref": "ds-bad-zone", "name": "DS", "zone": "z-missing"}],
                "zones": [{"bom-ref": "z-empty", "name": "Empty"}],
                "flows": [
                    {
                        "bom-ref": "f-bad",
                        "source": "a-no-zone",
                        "destination": "unknown-target",
                    }
                ],
            }
        ],
        "threats": {
            "threats": [
                {
                    "bom-ref": "t-broken-bi",
                    "name": "Leak https://secret.example.org/x and 10.20.30.40",
                    "mitigations": ["c-missing"],
                    "affectedAssets": ["asset-missing"],
                    "properties": [],
                }
            ],
            "scenarios": [
                {
                    "bom-ref": "s-bad",
                    "threats": ["t-missing"],
                    "riskScore": {"level": "extreme"},
                    "affectedAssets": ["asset-missing"],
                }
            ],
        },
        "controls": [
            {
                "bom-ref": "c-vault-incomplete",
                "category": "invalid-cat",
                "status": "invalid-status",
                "description": "   ",
                "mitigations": ["t-missing"],
                "properties": [{"name": "vault:implementation-status", "value": "planned"}],
            },
            {
                "bom-ref": "c-non-vault-missing-id",
                "category": "preventive",
                "status": "implemented",
                "properties": [],
            },
        ],
    }
    cdx_path = tmp_path / "broken.cdx.json"
    cdx_path.write_text(json.dumps(doc), encoding="utf-8")
    failures: list[str] = []
    warnings: list[str] = []
    vv.validate_cdx(
        "broken",
        cdx_path,
        _contract(tmp_path),
        failures=failures,
        warnings=warnings,
    )
    joined = "\n".join(failures)
    assert "specFormat=OtherFormat" in joined
    assert "flow f-bad bad destination unknown-target" in joined
    assert "asset a-no-zone has no zone" in joined
    assert "asset a-bad-zone references missing zone z-missing" in joined
    assert "dataStore ds-bad-zone references missing zone z-missing" in joined
    assert "zone z-empty is empty" in joined
    assert "scenario s-bad -> missing threat t-missing" in joined
    assert "scenario s-bad bad risk level extreme" in joined
    assert "scenario s-bad bad asset asset-missing" in joined
    assert "threat t-broken-bi -> missing control c-missing" in joined
    assert "threat t-broken-bi bad asset asset-missing" in joined
    assert "control c-vault-incomplete bad category invalid-cat" in joined
    assert "control c-vault-incomplete bad status invalid-status" in joined
    assert "control c-vault-incomplete -> missing threat t-missing" in joined
    assert "control c-vault-incomplete missing ctrl:id property" in joined
    assert "control c-vault-incomplete missing vault:origination property" in joined
    assert "bidirectional link broken: t-broken-bi" in joined
    assert "unredacted URL in cdx" in joined
    assert "unredacted IPv4 in cdx: '10.20.30.40'" in joined

    warn_joined = "\n".join(warnings)
    assert "threat t-broken-bi missing ctrl:id property" in warn_joined
    assert "control c-vault-incomplete status=planned with no prose" in warn_joined
    assert "control c-non-vault-missing-id missing ctrl:id property" in warn_joined


def test_validate_cdx_handles_missing_blueprints(tmp_path: Path) -> None:
    cdx_path = tmp_path / "empty.cdx.json"
    cdx_path.write_text(json.dumps({"specFormat": "CycloneDX"}), encoding="utf-8")
    failures: list[str] = []
    assert vv.validate_cdx("empty", cdx_path, _contract(tmp_path), failures=failures) == (
        0,
        0,
        0,
    )
    assert "[empty] no blueprints[]" in failures


def test_validate_pack_checks_joins_and_redaction(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    failures: list[str] = []
    warnings: list[str] = []

    # Optional system is skipped even if directory is missing
    vv.validate_pack(
        "optional-sys",
        tmp_path / "nonexistent",
        contract,
        failures=failures,
        warnings=warnings,
    )
    assert failures == []

    # Non-optional system with missing pack dir fails
    vv.validate_pack(
        "strict-sys",
        tmp_path / "nonexistent",
        contract,
        failures=failures,
        warnings=warnings,
    )
    assert any("pack/ directory missing" in f for f in failures)

    # Broken joins and leaks in pack files
    pack_dir = tmp_path / "bad-pack"
    _write_valid_pack(pack_dir)
    (pack_dir / "countermeasures.yaml").write_text(
        yaml.safe_dump(
            {
                "countermeasures": [
                    {"id": "cm-1", "description": "contact user@example.org 10.20.30.40"}
                ]
            }
        )
    )
    (pack_dir / "joins" / "components-threats.yaml").write_text(
        yaml.safe_dump(
            {"mappings": [{"component": "comp-unknown", "threats": [{"threat": "t-unknown"}]}]}
        )
    )
    (pack_dir / "joins" / "threats-countermeasures.yaml").write_text(
        yaml.safe_dump({"mappings": [{"threat": "t-unknown", "countermeasures": ["cm-unknown"]}]})
    )
    (pack_dir / "joins" / "countermeasures-nist-800-53-r5.yaml").write_text(
        yaml.safe_dump({"mappings": [{"countermeasure": "cm-unknown"}]})
    )

    failures.clear()
    warnings.clear()
    vv.validate_pack(
        "strict-sys",
        pack_dir,
        contract,
        failures=failures,
        warnings=warnings,
    )
    joined = "\n".join(failures)
    assert "countermeasure cm-1 missing control_type" in joined
    assert "components-threats join references unknown component comp-unknown" in joined
    assert "components-threats join references unknown threat t-unknown" in joined
    assert "threats-countermeasures join references unknown threat t-unknown" in joined
    assert "threats-countermeasures join references unknown countermeasure cm-unknown" in joined
    assert "framework join references unknown countermeasure cm-unknown" in joined
    assert "unredacted email in pack/countermeasures.yaml" in joined
    assert "unredacted IPv4 in pack/countermeasures.yaml" in joined
    assert any("missing default_status" in w for w in warnings)


def test_validate_summary_and_main_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    systems_root = tmp_path / "systems"
    alpha_dir = systems_root / "alpha"
    alpha_dir.mkdir(parents=True)
    (alpha_dir / "alpha.cdx.json").write_text(json.dumps(_valid_cdx()), encoding="utf-8")
    _write_valid_pack(alpha_dir / "pack")
    (alpha_dir / "import-summary.yaml").write_text(yaml.safe_dump({"threats": 1, "controls": 1}))

    opt_dir = systems_root / "optional-sys"
    opt_dir.mkdir(parents=True)

    contract = _contract(tmp_path, default_build_root=systems_root)
    rc = vv.main([], contract=contract)
    assert rc == 0
    out = capsys.readouterr()
    assert "OK - 2 system(s) validated, 0 warning(s)." in out.out

    # Mismatched summary causes failure
    (alpha_dir / "import-summary.yaml").write_text(yaml.safe_dump({"threats": 99, "controls": 88}))
    rc_fail = vv.main(["--only", "alpha"], contract=contract)
    assert rc_fail == 1
    err = capsys.readouterr().err
    assert "summary threats=99" in err
    assert "summary controls=88" in err

    # Missing root returns 2
    assert vv.main(["--systems-root", str(tmp_path / "missing")], contract=contract) == 2
