"""Export Precogly-native CycloneDX to an OWASP threat-model JSON projection.

Engine only: no repository paths or consumer system defaults are hardcoded.
Everything a consumer owns (default input CDX, output path, schema URI, and
schema config path) is supplied through a required :class:`OwaspExportContract`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "DEFAULT_SCHEMA",
    "OwaspExportContract",
    "clean",
    "effective_trust_level",
    "load_export_config",
    "main",
    "project_owasp_model",
    "property_map",
    "run_cli",
    "validate_owasp_projection",
]

DEFAULT_SCHEMA = (
    "https://raw.githubusercontent.com/OWASP/www-project-threat-model-library/"
    "main/schemas/threat-model.schema.json"
)


@dataclass(frozen=True)
class OwaspExportContract:
    """Consumer-supplied defaults for OWASP threat-model JSON export."""

    default_in: Path
    default_out: Path
    default_schema: str
    default_schema_config: Path
    repo_root: Path | None = None
    default_model_name: str = "Example System CRM Threat Model"


def load_export_config(path: str | Path | None) -> dict[str, Any]:
    if not path or not os.path.exists(str(path)):
        return {}
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data if isinstance(data, dict) else {}


def clean(obj: Any) -> Any:
    """Drop empty optional fields recursively while preserving falsey scalars."""
    if isinstance(obj, dict):
        cleaned = {k: clean(v) for k, v in obj.items()}
        return {k: v for k, v in cleaned.items() if v not in (None, [], {})}
    if isinstance(obj, list):
        cleaned_list = []
        for value in obj:
            item = clean(value)
            if item not in (None, [], {}):
                cleaned_list.append(item)
        return cleaned_list
    return obj


def property_map(items: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {p.get("name"): p.get("value") for p in items or [] if p.get("name")}


def effective_trust_level(
    zone_ref: str,
    zones_by_ref: dict[str, dict[str, Any]],
    seen: set[str] | None = None,
) -> Any:
    """Return the most restrictive trustLevel across a zone and its parents."""
    seen = seen or set()
    zone = zones_by_ref.get(zone_ref) or {}
    trust = zone.get("trustLevel")
    parent = zone.get("parentZone")
    if not parent or parent in seen:
        return trust
    parent_trust = effective_trust_level(parent, zones_by_ref, seen | {zone_ref})
    if trust is None:
        return parent_trust
    if parent_trust is None:
        return trust
    return min(trust, parent_trust)


def project_owasp_model(
    cdx: dict[str, Any],
    schema: str = DEFAULT_SCHEMA,
    *,
    default_name: str = "Example System CRM Threat Model",
) -> dict[str, Any]:
    bp = cdx["blueprints"][0]
    threats_doc = cdx.get("threats", {})

    asset_by_ref = {a["bom-ref"]: a for a in bp.get("assets", [])}
    zones_by_ref = {z["bom-ref"]: z for z in bp.get("zones", [])}
    zones = [
        clean(
            {
                "id": z["bom-ref"],
                "name": z.get("name"),
                "type": z.get("type"),
                "trust_level": z.get("trustLevel"),
                "effective_trust_level": effective_trust_level(z["bom-ref"], zones_by_ref),
                "parent_trust_zone": z.get("parentZone"),
                "properties": property_map(z.get("properties", [])),
            }
        )
        for z in bp.get("zones", [])
    ]

    components = [
        clean(
            {
                "id": a["bom-ref"],
                "name": a.get("name"),
                "type": a.get("type"),
                "trust_zone": a.get("zone"),
                "description": a.get("description"),
            }
        )
        for a in bp.get("assets", [])
    ]

    data_flows = []
    for f in bp.get("flows", []):
        src = asset_by_ref.get(f.get("source"), {})
        dst = asset_by_ref.get(f.get("destination"), {})
        data_flows.append(
            clean(
                {
                    "id": f["bom-ref"],
                    "name": f.get("name") or f["bom-ref"],
                    "source": f.get("source"),
                    "destination": f.get("destination"),
                    "type": f.get("type"),
                    "protocols": f.get("protocols"),
                    "auth_mechanism": f.get("authMechanism"),
                    "source_trust_zone": src.get("zone"),
                    "destination_trust_zone": dst.get("zone"),
                    "properties": property_map(f.get("properties", [])),
                }
            )
        )

    threats = [
        clean(
            {
                "id": t["bom-ref"],
                "name": t.get("name"),
                "description": t.get("description"),
                "components_affected": t.get("affectedAssets"),
                "data_flows_affected": t.get("affectedFlows"),
                "mitigations": t.get("mitigations"),
                "properties": property_map(t.get("properties", [])),
            }
        )
        for t in threats_doc.get("threats", [])
    ]

    mitigations = [
        clean(
            {
                "id": c["bom-ref"],
                "name": c.get("name"),
                "description": c.get("description"),
                "status": c.get("status"),
                "category": c.get("category"),
                "threats_mitigated": c.get("mitigations"),
                "properties": property_map(c.get("properties", [])),
            }
        )
        for c in cdx.get("controls", [])
    ]

    model = clean(
        {
            "$schema": schema,
            "name": bp.get("name", default_name),
            "version": str(cdx.get("version", 1)),
            "source": "Precogly CycloneDX",
            "source_serial_number": cdx.get("serialNumber"),
        }
    )
    model.update(
        {
            "trust_zones": zones,
            "components": components,
            "data_flows": data_flows,
            "threats": threats,
            "mitigations": mitigations,
        }
    )
    return model


def validate_owasp_projection(model: dict[str, Any]) -> list[str]:
    """Local structural validator for the OWASP projection.

    This is intentionally schema-light and network-free. It catches broken
    mappings before optional external JSON Schema validation runs.
    """
    errors: list[str] = []
    for field in (
        "$schema",
        "name",
        "version",
        "trust_zones",
        "components",
        "data_flows",
        "threats",
        "mitigations",
    ):
        if field not in model:
            errors.append(f"missing top-level field: {field}")
    zones = {z.get("id") for z in model.get("trust_zones", [])}
    components = {c.get("id") for c in model.get("components", [])}
    flows = {f.get("id") for f in model.get("data_flows", [])}
    threats = {t.get("id") for t in model.get("threats", [])}
    mitigations = {m.get("id") for m in model.get("mitigations", [])}

    for zone in model.get("trust_zones", []):
        if not zone.get("id"):
            errors.append("trust_zones[] entry missing id")
        parent = zone.get("parent_trust_zone")
        if parent and parent not in zones:
            errors.append(
                f"zone {zone.get('id')} parent_trust_zone references missing zone {parent}"
            )
    for component in model.get("components", []):
        if not component.get("id"):
            errors.append("components[] entry missing id")
        trust_zone = component.get("trust_zone")
        if trust_zone and trust_zone not in zones:
            errors.append(
                f"component {component.get('id')} trust_zone references missing zone {trust_zone}"
            )
    for flow in model.get("data_flows", []):
        if not flow.get("id"):
            errors.append("data_flows[] entry missing id")
        for endpoint in ("source", "destination"):
            ref = flow.get(endpoint)
            if ref and ref not in components:
                errors.append(
                    f"flow {flow.get('id')} {endpoint} references missing component {ref}"
                )
    for threat in model.get("threats", []):
        if not threat.get("id"):
            errors.append("threats[] entry missing id")
        for ref in threat.get("components_affected", []) or []:
            if ref not in components and ref not in flows:
                errors.append(
                    f"threat {threat.get('id')} components_affected references missing "
                    f"component/flow {ref}"
                )
        for ref in threat.get("data_flows_affected", []) or []:
            if ref not in flows:
                errors.append(
                    f"threat {threat.get('id')} data_flows_affected references missing flow {ref}"
                )
        for ref in threat.get("mitigations", []) or []:
            if ref not in mitigations:
                errors.append(
                    f"threat {threat.get('id')} mitigation references missing mitigation {ref}"
                )
    for mitigation in model.get("mitigations", []):
        if not mitigation.get("id"):
            errors.append("mitigations[] entry missing id")
        for ref in mitigation.get("threats_mitigated", []) or []:
            if ref not in threats:
                errors.append(
                    f"mitigation {mitigation.get('id')} threats_mitigated references missing "
                    f"threat {ref}"
                )
    return errors


def run_cli(
    contract: OwaspExportContract,
    argv: list[str] | None = None,
) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="in_path", default=str(contract.default_in))
    ap.add_argument("--out", default=str(contract.default_out))
    ap.add_argument("--schema", default=contract.default_schema)
    ap.add_argument(
        "--schema-config",
        default=str(contract.default_schema_config),
        help="YAML config containing schema_uri and strict_local_validation",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Validate output against OWASP TM JSON schema (M4)",
    )
    args = ap.parse_args(argv)

    config = load_export_config(args.schema_config)
    schema = args.schema
    if schema == contract.default_schema and config.get("schema_uri"):
        schema = str(config["schema_uri"])
    strict = bool(args.strict or config.get("strict_local_validation", False))

    with open(args.in_path, encoding="utf-8") as f:
        cdx = json.load(f)

    model = project_owasp_model(cdx, schema=schema, default_name=contract.default_model_name)

    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(model, f, indent=2, ensure_ascii=False)
        f.write("\n")

    root = contract.repo_root or contract.default_in.parent.parent
    print(f"Wrote {os.path.relpath(args.out, str(root))}")

    if strict:
        errors = validate_owasp_projection(model)
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            raise SystemExit(1)
        print("Local OWASP projection validation passed.")

        try:
            import urllib.request

            import jsonschema

            print(f"Fetching schema: {schema}")
            with urllib.request.urlopen(schema, timeout=10) as resp:
                remote_schema = json.load(resp)
            jsonschema.validate(instance=model, schema=remote_schema)
            print("External schema validation passed.")
        except ImportError:
            print(
                "WARNING: jsonschema not installed; skipping external schema validation",
                file=sys.stderr,
            )
        except jsonschema.ValidationError as exc:
            print(f"ERROR: OWASP schema validation failed: {exc.message}", file=sys.stderr)
            raise SystemExit(1) from None
        except Exception as exc:  # noqa: BLE001
            print(
                f"WARNING: External schema fetch/validate error (non-fatal): {exc}",
                file=sys.stderr,
            )


main = run_cli
