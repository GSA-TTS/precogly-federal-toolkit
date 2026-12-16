"""Engine tests for interconnection contract validation (synthetic data)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit import interconnection_contracts as ic


def _write(path: Path, data) -> Path:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _contract(tmp_path: Path, **overrides) -> ic.InterconnectionContract:
    values = {
        "schema_path": tmp_path / "schema.json",
        "architecture_path": tmp_path / "architecture.yaml",
        "docx_path": tmp_path / "docx.yaml",
        "viewpoint_exchange": "read",
        "viewpoint_system": "local-sys",
        "viewpoint_label": "Local",
        "peer_row_name": "peer-sys",
        "peer_label": "Peer Sys",
    }
    values.update(overrides)
    return ic.InterconnectionContract(**values)


def _fixture(tmp_path: Path) -> tuple[Path, ic.InterconnectionContract]:
    (tmp_path / "schema.json").write_text(json.dumps({"type": "object", "required": ["system"]}))
    _write(
        tmp_path / "architecture.yaml",
        {
            "flows": {"read_flow": {}},
            "flow_overrides": {
                "read_flow": {
                    "protocols": ["HTTPS"],
                    "port_number": 443,
                    "authMechanism": "OIDC",
                    "encrypted": True,
                }
            },
        },
    )
    _write(
        tmp_path / "docx.yaml",
        {
            "chapters": {
                "interconnections": [
                    {
                        "system": "Peer Sys",
                        "direction": "Inbound",
                        "connection_security": "HTTPS with OIDC",
                        "system_type": "Major Application",
                    }
                ]
            }
        },
    )
    contract_path = _write(
        tmp_path / "contract.yaml",
        {
            "system": "peer-sys",
            "exchanges": {
                "read": {
                    "architecture_flow": "read_flow",
                    "destination_system": "local-sys",
                    "protocol": "HTTPS",
                    "port": "443",
                    "authentication": "OIDC",
                    "encrypted": True,
                }
            },
        },
    )
    return contract_path, _contract(tmp_path)


def _edit(path: Path, fn) -> None:
    data = yaml.safe_load(path.read_text())
    fn(data)
    _write(path, data)


def test_contract_requires_explicit_consumer_values():
    with pytest.raises(TypeError):
        ic.InterconnectionContract()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(Path("x")).peer_label = "y"  # type: ignore[misc]


def test_valid_contract_passes(tmp_path):
    path, contract = _fixture(tmp_path)
    assert ic.validate_contract(path, contract) == []


def test_architecture_drift_is_rejected(tmp_path):
    path, contract = _fixture(tmp_path)
    for field, value, message in (
        ("protocol", "SFTP", "protocol does not match"),
        ("port", "22", "port does not match"),
        ("authentication", "mTLS", "authentication does not match"),
        ("encrypted", False, "encryption does not match"),
    ):
        _edit(path, lambda d, f=field, v=value: d["exchanges"]["read"].__setitem__(f, v))
        assert any(message in e for e in ic.validate_contract(path, contract)), field
        _edit(
            path,
            lambda d, f=field: d["exchanges"]["read"].__setitem__(
                f,
                {"protocol": "HTTPS", "port": "443", "authentication": "OIDC", "encrypted": True}[
                    f
                ],
            ),
        )
    assert ic.validate_contract(path, contract) == []


def test_unknown_architecture_flow_is_rejected(tmp_path):
    path, contract = _fixture(tmp_path)
    _edit(path, lambda d: d["exchanges"]["read"].__setitem__("architecture_flow", "missing"))
    assert any(
        "unknown architecture_flow 'missing'" in e for e in ic.validate_contract(path, contract)
    )


def test_docx_row_rules(tmp_path):
    path, contract = _fixture(tmp_path)
    docx = tmp_path / "docx.yaml"
    _edit(docx, lambda d: d["chapters"]["interconnections"][0].__setitem__("direction", "Both"))
    errors = ic.validate_contract(path, contract)
    assert any("Peer Sys direction must be Inbound from the Local viewpoint" in e for e in errors)
    _edit(path, lambda d: d["exchanges"]["read"].__setitem__("destination_system", "other"))
    assert any("direction must be Outbound" in e for e in ic.validate_contract(path, contract))
    _edit(path, lambda d: d["exchanges"]["read"].__setitem__("destination_system", "local-sys"))
    _edit(
        docx,
        lambda d: d["chapters"]["interconnections"][0].update(
            direction="Inbound", connection_security="TLS", system_type="Minor Application"
        ),
    )
    errors = ic.validate_contract(path, contract)
    assert any("omits canonical HTTPS" in e for e in errors)
    assert any("omits canonical OIDC" in e for e in errors)
    assert any("must not be classified as a Minor Application" in e for e in errors)


def test_missing_peer_row_and_name_normalization(tmp_path):
    path, contract = _fixture(tmp_path)
    docx = tmp_path / "docx.yaml"
    _edit(docx, lambda d: d["chapters"]["interconnections"][0].__setitem__("system", "PEER-SYS"))
    assert ic.validate_contract(path, contract) == []
    _edit(docx, lambda d: d["chapters"]["interconnections"][0].__setitem__("system", "Other"))
    assert any(
        "missing Peer Sys interconnection row" in e for e in ic.validate_contract(path, contract)
    )


def test_path_overrides_and_schema_enforcement(tmp_path):
    path, contract = _fixture(tmp_path)
    alt_arch = tmp_path / "alt-architecture.yaml"
    _write(alt_arch, {"flows": {}})
    assert any(
        "unknown architecture_flow" in e
        for e in ic.validate_contract(path, contract, architecture_path=alt_arch)
    )
    alt_docx = _write(tmp_path / "alt-docx.yaml", {"chapters": {}})
    assert any(
        "alt-docx.yaml" in e for e in ic.validate_contract(path, contract, docx_path=alt_docx)
    )
    _edit(path, lambda d: d.pop("system"))
    assert any("required property" in e for e in ic.validate_contract(path, contract))
