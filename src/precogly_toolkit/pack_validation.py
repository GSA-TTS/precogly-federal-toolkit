"""Validate Precogly pack metadata and required pack content files.

Engine only: no repository paths, schema locations or pack layout. Everything a consumer owns (the
display root used in messages, the service-descriptor and offerings schemas, the control-name list
used to check offering control ids, and the globs that locate packs) is supplied through a required
:class:`PackContract`.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

REQUIRED_CONTENT = {
    "components.yaml": "components",
    "threats.yaml": "threats",
    "countermeasures.yaml": "countermeasures",
}
DFD_EDGE_DATA_KEYS = {
    "authentication",
    "data_classification",
    "description",
    "encrypted",
    "label",
    "port",
    "protocol",
}
PENDING_CONSUMER_DECISION = "pending-consumer-decision"


@dataclass(frozen=True)
class PackContract:
    """Everything the pack validator needs from its consumer."""

    display_root: Path
    service_schema_path: Path
    offerings_schema_path: Path
    control_names_path: Path
    pack_globs: tuple[str, ...]


def load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(  # noqa: TRY004 - callers catch ValueError for unreadable content
            f"expected YAML mapping, got {type(data).__name__}"
        )
    return data


def iter_pack_paths(root: Path, explicit: list[str], contract: PackContract) -> list[Path]:
    if explicit:
        return sorted(
            (root / p).resolve() if not Path(p).is_absolute() else Path(p) for p in explicit
        )
    found: set[Path] = set()
    for pattern in contract.pack_globs:
        found.update(path.resolve() for path in root.glob(pattern))
    return sorted(found)


def format_error(path: Path, message: str, contract: PackContract) -> str:
    try:
        display = path.relative_to(contract.display_root)
    except ValueError:
        display = path
    return f"{display}: {message}"


def validate_content_file(
    pack_dir: Path, file_name: str, key: str, contract: PackContract
) -> list[str]:
    path = pack_dir / file_name
    if not path.is_file():
        return [format_error(path, "missing required pack content file", contract)]
    try:
        data = load_yaml(path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return [format_error(path, f"invalid YAML: {exc}", contract)]
    items = data.get(key)
    if not isinstance(items, list) or not items:
        return [format_error(path, f"expected non-empty '{key}' list", contract)]
    return []


def validate_icon_map(pack_dir: Path, data: dict, contract: PackContract) -> list[str]:
    icon_map = data.get("pack", {}).get("icon_map", [])
    if not icon_map:
        return []
    components_path = pack_dir / "components.yaml"
    try:
        components = load_yaml(components_path).get("components", [])
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return [format_error(components_path, f"invalid YAML: {exc}", contract)]
    component_ids = {component.get("id") for component in components if isinstance(component, dict)}
    errors: list[str] = []
    seen: set[str] = set()
    for mapping in icon_map:
        if not isinstance(mapping, dict):
            continue
        component = mapping.get("component")
        if component in seen:
            errors.append(
                format_error(
                    pack_dir / "pack.yaml",
                    f"icon_map duplicates component: {component}",
                    contract,
                )
            )
        seen.add(component)
        if component not in component_ids:
            errors.append(
                format_error(
                    pack_dir / "pack.yaml",
                    f"icon_map references unknown component: {component}",
                    contract,
                )
            )
    return errors


def validate_service_descriptors(pack_dir: Path, contract: PackContract) -> list[str]:
    components_path = pack_dir / "components.yaml"
    try:
        components = load_yaml(components_path).get("components", [])
    except (OSError, ValueError, yaml.YAMLError):
        return []
    described = [c for c in components if isinstance(c, dict) and "service" in c]
    if not described:
        return []
    service_validator = Draft202012Validator(load_yaml(contract.service_schema_path))
    component_ids = {c.get("id") for c in components if isinstance(c, dict)}
    errors: list[str] = []
    for component in described:
        cid = component.get("id")
        service = component["service"]
        for error in sorted(service_validator.iter_errors(service), key=lambda e: list(e.path)):
            location = ".".join(str(part) for part in error.path) or "<service>"
            errors.append(
                format_error(
                    components_path, f"{cid}.service.{location}: {error.message}", contract
                )
            )
        if not isinstance(service, dict):
            continue
        for prerequisite in service.get("prerequisites", []):
            if prerequisite == cid:
                message = "lists itself as a prerequisite"
            elif prerequisite not in component_ids:
                message = f"has unknown prerequisite: {prerequisite}"
            else:
                continue
            errors.append(format_error(components_path, f"{cid}.service {message}", contract))
    errors.extend(_prerequisite_cycles(components_path, described, contract))
    return errors


def _prerequisite_cycles(
    components_path: Path, described: list[dict], contract: PackContract
) -> list[str]:
    graph = {
        c["id"]: [
            p
            for p in c["service"].get("prerequisites", [])
            if isinstance(c.get("service"), dict) and p != c["id"]
        ]
        for c in described
        if isinstance(c.get("service"), dict) and "id" in c
    }
    errors: list[str] = []
    state: dict[str, int] = {}

    def visit(node: str, trail: list[str]) -> None:
        if state.get(node) == 2 or node not in graph:
            return
        if state.get(node) == 1:
            cycle = " -> ".join([*trail[trail.index(node) :], node])
            errors.append(format_error(components_path, f"prerequisite cycle: {cycle}", contract))
            return
        state[node] = 1
        for nxt in graph[node]:
            visit(nxt, [*trail, node])
        state[node] = 2

    for node in graph:
        visit(node, [])
    return errors


def known_control_ids(contract: PackContract) -> set[str] | None:
    """Control ids from the contract's control-name list, or None when that list is not present."""
    try:
        return set(json.loads(contract.control_names_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None


def validate_offerings(pack_dir: Path, contract: PackContract) -> list[str]:
    path = pack_dir / "offerings.yaml"
    if not path.is_file():
        return []
    try:
        data = load_yaml(path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return [format_error(path, f"invalid YAML: {exc}", contract)]
    validator = Draft202012Validator(load_yaml(contract.offerings_schema_path))
    errors = [
        format_error(path, f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}", contract)
        for e in sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    ]
    if errors:
        return errors

    try:
        components = load_yaml(pack_dir / "components.yaml").get("components", [])
    except (OSError, ValueError, yaml.YAMLError):
        return errors
    component_ids = {c.get("id") for c in components if isinstance(c, dict)}
    known_controls = known_control_ids(contract)
    seen_offerings: set[str] = set()
    for offering in data["offerings"]:
        if offering["id"] in seen_offerings:
            errors.append(format_error(path, f"duplicate offering id: {offering['id']}", contract))
        seen_offerings.add(offering["id"])
        seen_plans: set[str] = set()
        for plan in offering["plans"]:
            where = f"{offering['id']}/{plan['id']}"
            if plan["id"] in seen_plans:
                errors.append(format_error(path, f"{where}: duplicate plan id", contract))
            seen_plans.add(plan["id"])
            for ref in plan["incorporates"]:
                if ref not in component_ids:
                    errors.append(
                        format_error(path, f"{where}: unknown component: {ref}", contract)
                    )
            controls = [row["control"] for row in plan["provides"]]
            for control in sorted({c for c in controls if controls.count(c) > 1}):
                errors.append(
                    format_error(path, f"{where}: duplicate control: {control}", contract)
                )
            if known_controls is not None:
                for control in controls:
                    if control not in known_controls:
                        errors.append(
                            format_error(path, f"{where}: unknown control: {control}", contract)
                        )
    return errors


def validate_dfd_templates(pack_dir: Path, contract: PackContract) -> list[str]:
    """Validate reusable DFD edge contract fields and reject parsed stray keys."""
    errors: list[str] = []
    for path in sorted((pack_dir / "dfd-templates").glob("*.yaml")):
        try:
            edges = load_yaml(path).get("canvas_data", {}).get("edges", [])
        except (OSError, ValueError, yaml.YAMLError) as exc:
            errors.append(format_error(path, f"invalid YAML: {exc}", contract))
            continue
        if not isinstance(edges, list):
            errors.append(format_error(path, "canvas_data.edges must be a list", contract))
            continue
        for index, edge in enumerate(edges):
            if not isinstance(edge, dict):
                errors.append(format_error(path, f"edge {index} must be a mapping", contract))
                continue
            edge_id = edge.get("id", index)
            data = edge.get("data")
            if not isinstance(data, dict):
                errors.append(
                    format_error(path, f"edge {edge_id}.data must be a mapping", contract)
                )
                continue
            unknown = sorted(set(data) - DFD_EDGE_DATA_KEYS)
            if unknown:
                errors.append(
                    format_error(
                        path,
                        f"edge {edge_id}: unknown data key(s): {', '.join(unknown)}",
                        contract,
                    )
                )
            if not isinstance(data.get("port"), (int, str)) or not str(data.get("port")).strip():
                errors.append(format_error(path, f"edge {edge_id}: missing port", contract))
            authentication = data.get("authentication")
            if (
                not isinstance(authentication, list)
                or not authentication
                or not all(isinstance(item, str) and item.strip() for item in authentication)
            ):
                errors.append(
                    format_error(
                        path, f"edge {edge_id}: authentication must be a non-empty list", contract
                    )
                )
            if PENDING_CONSUMER_DECISION in (authentication or []) and len(authentication) != 1:
                errors.append(
                    format_error(
                        path,
                        f"edge {edge_id}: pending authentication cannot be combined with another value",
                        contract,
                    )
                )
    return errors


def validate_pack(path: Path, validator: Draft202012Validator, contract: PackContract) -> list[str]:
    errors: list[str] = []
    try:
        data = load_yaml(path)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return [format_error(path, f"invalid YAML: {exc}", contract)]

    for error in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        location = ".".join(str(part) for part in error.path) or "<root>"
        errors.append(format_error(path, f"{location}: {error.message}", contract))

    for file_name, key in REQUIRED_CONTENT.items():
        errors.extend(validate_content_file(path.parent, file_name, key, contract))
    errors.extend(validate_icon_map(path.parent, data, contract))
    errors.extend(validate_service_descriptors(path.parent, contract))
    errors.extend(validate_offerings(path.parent, contract))
    errors.extend(validate_dfd_templates(path.parent, contract))
    return errors


def lint_packs(
    root: Path,
    explicit: list[str],
    schema_path: Path,
    contract: PackContract,
) -> int:
    """Validate every selected pack against ``schema_path``; return a process exit code."""
    root = Path(root).resolve()
    schema_path = Path(schema_path).resolve()
    schema = load_yaml(schema_path)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)

    pack_paths = iter_pack_paths(root, explicit, contract)
    if not pack_paths:
        print("FAIL: no pack.yaml files found", file=sys.stderr)
        return 1

    errors: list[str] = []
    for pack_path in pack_paths:
        errors.extend(validate_pack(pack_path, validator, contract))

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"OK: validated {len(pack_paths)} packs against {schema_path.relative_to(root)}")
    return 0
