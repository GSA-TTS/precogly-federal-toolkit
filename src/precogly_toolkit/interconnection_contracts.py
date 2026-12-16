"""Validate canonical interconnection contracts against system source views.

Engine only: no repository paths, system names or labels. Everything a consumer owns (the contract
schema, the architecture and DOCX source views, the exchange and system that anchor the DOCX
cross-check, and the display labels used in messages) is supplied through a required
:class:`InterconnectionContract`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class InterconnectionContract:
    """Everything the interconnection validator needs from its consumer."""

    schema_path: Path
    architecture_path: Path
    docx_path: Path
    viewpoint_exchange: str
    viewpoint_system: str
    viewpoint_label: str
    peer_row_name: str
    peer_label: str


def load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def schema_errors(data: dict[str, Any], path: Path, schema_path: Path) -> list[str]:
    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        return []
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    return [
        f"{path}:{'/'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
        for error in sorted(validator.iter_errors(data), key=lambda item: list(item.path))
    ]


def _normalize(name: object) -> str:
    return str(name or "").casefold().replace("-", " ")


def validate_contract(
    contract_path: Path,
    contract: InterconnectionContract,
    *,
    architecture_path: Path | None = None,
    docx_path: Path | None = None,
) -> list[str]:
    data = load_yaml(contract_path)
    errors = schema_errors(data, contract_path, contract.schema_path)
    architecture = load_yaml(architecture_path or contract.architecture_path)
    docx = docx_path or contract.docx_path
    flows = architecture.get("flows") or {}
    overrides = architecture.get("flow_overrides") or {}

    for exchange_id, exchange in (data.get("exchanges") or {}).items():
        alias = exchange.get("architecture_flow")
        if alias not in flows:
            errors.append(
                f"{contract_path}:exchanges/{exchange_id}: unknown architecture_flow {alias!r}"
            )
            continue
        override = overrides.get(alias) or {}
        if exchange.get("protocol") not in (override.get("protocols") or []):
            errors.append(
                f"{contract_path}:exchanges/{exchange_id}: protocol does not match architecture flow {alias}"
            )
        if str(override.get("port_number") or "") != str(exchange.get("port") or ""):
            errors.append(
                f"{contract_path}:exchanges/{exchange_id}: port does not match architecture flow {alias}"
            )
        if override.get("authMechanism") != exchange.get("authentication"):
            errors.append(
                f"{contract_path}:exchanges/{exchange_id}: authentication does not match architecture flow {alias}"
            )
        if override.get("encrypted") is not exchange.get("encrypted"):
            errors.append(
                f"{contract_path}:exchanges/{exchange_id}: encryption does not match architecture flow {alias}"
            )

    anchor = (data.get("exchanges") or {}).get(contract.viewpoint_exchange) or {}
    interconnections = (load_yaml(docx).get("chapters") or {}).get("interconnections") or []
    peer_name = _normalize(contract.peer_row_name)
    row = next((r for r in interconnections if _normalize(r.get("system")) == peer_name), None)
    if not row:
        errors.append(f"{docx}: missing {contract.peer_label} interconnection row")
        return errors
    expected_direction = (
        "Inbound" if anchor.get("destination_system") == contract.viewpoint_system else "Outbound"
    )
    if row.get("direction") != expected_direction:
        errors.append(
            f"{docx}: {contract.peer_label} direction must be {expected_direction} "
            f"from the {contract.viewpoint_label} viewpoint"
        )
    security = str(row.get("connection_security") or "")
    for expected in (anchor.get("protocol"), anchor.get("authentication")):
        if expected and str(expected).casefold() not in security.casefold():
            errors.append(
                f"{docx}: {contract.peer_label} connection_security omits canonical {expected}"
            )
    if row.get("system_type") == "Minor Application":
        errors.append(
            f"{docx}: {contract.peer_label} must not be classified as a Minor Application"
        )
    return errors
