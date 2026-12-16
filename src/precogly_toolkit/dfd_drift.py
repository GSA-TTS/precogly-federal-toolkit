"""Emit a drift report for a Precogly editor DFD export.

Engine only: no repository paths, no policy imports, and no CLI. The caller
passes ``forbidden_patterns`` (or a ``rehydrate_fn`` callback) and ``repository``
root explicitly.
"""

from __future__ import annotations

import copy
import json
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from precogly_toolkit import dfd_rehydrate
from precogly_toolkit.dfd_scrub import PatternSet

SECTION_FIELDS = {
    "zones": ("name", "type", "trustLevel", "parentZone"),
    "assets": ("name", "type", "zone"),
    "flows": ("name", "source", "destination"),
    "boundaries": ("name", "zones"),
    "dataStores": ("name", "zone"),
}
DFD_SECTIONS = tuple(SECTION_FIELDS)


def _rel(path: Path, repository: Path | None = None) -> str:
    if repository is not None:
        try:
            return path.relative_to(repository).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _counts(blueprint: dict[str, Any]) -> dict[str, int]:
    return {section: len(blueprint.get(section, []) or []) for section in DFD_SECTIONS}


def first_blueprint(doc: dict[str, Any]) -> dict[str, Any]:
    blueprints = doc.get("blueprints") or []
    if not blueprints:
        return {}
    return blueprints[0]


def _item_ref(section: str, item: dict[str, Any]) -> str | None:
    if section == "boundaries" and item.get("zones"):
        return "zones:" + ",".join(sorted(str(zone) for zone in item["zones"]))
    if section == "assets" and any(
        isinstance(ext, dict) and ext.get("type") == "threat-model"
        for ext in item.get("externalReferences") or []
    ):
        return f"related-model:{item.get('name')}"
    ref = item.get("bom-ref")
    if ref:
        return str(ref)
    return None


def normalize_tmbom_shape(doc: dict[str, Any]) -> dict[str, Any]:
    """Project legacy and Precogly TM-BOM shapes onto one comparable form."""
    for blueprint in doc.get("blueprints") or []:
        if not isinstance(blueprint, dict):
            continue
        for zone in blueprint.get("zones") or []:
            if not isinstance(zone, dict) or "trustLevel" in zone:
                continue
            for prop in zone.get("properties") or []:
                if (
                    isinstance(prop, dict)
                    and prop.get("name") == "precogly:trust-level"
                ):
                    value = prop.get("value")
                    try:
                        zone["trustLevel"] = int(value)
                    except (TypeError, ValueError):
                        zone["trustLevel"] = value
                    break
        assets = blueprint.get("assets") or []
        stores = [
            a for a in assets if isinstance(a, dict) and a.get("type") == "data-store"
        ]
        if stores:
            blueprint["assets"] = [a for a in assets if a not in stores]
            blueprint["dataStores"] = [
                {k: v for k, v in store.items() if k != "type"} for store in stores
            ] + list(blueprint.get("dataStores") or [])
    return doc


def _rehydrated(
    doc: dict[str, Any],
    redaction_path: Path | None,
    *,
    forbidden_patterns: PatternSet | None = None,
    rehydrate_fn: Callable[..., tuple[dict[str, Any], dict[str, Any]]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    normalized = normalize_tmbom_shape(copy.deepcopy(doc))
    if rehydrate_fn is not None:
        return rehydrate_fn(
            normalized,
            redaction_path=redaction_path,
            merge_types=set(dfd_rehydrate.DEFAULT_MERGE_TYPES),
        )
    if forbidden_patterns is None:
        raise TypeError(
            "build_report requires explicit forbidden_patterns or rehydrate_fn"
        )
    return dfd_rehydrate.rehydrate_dfd(
        normalized,
        redaction_path=redaction_path,
        merge_types=set(dfd_rehydrate.DEFAULT_MERGE_TYPES),
        forbidden_patterns=forbidden_patterns,
    )


def _index(
    section: str, items: list[dict[str, Any]]
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    indexed: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    for item in items:
        ref = _item_ref(section, item)
        if not ref:
            duplicates.append("<missing bom-ref>")
            continue
        if ref in indexed:
            duplicates.append(ref)
        indexed[ref] = item
    return indexed, duplicates


def _finding(section: str, kind: str, message: str, **extra: Any) -> dict[str, Any]:
    out = {"severity": "warning", "section": section, "kind": kind, "message": message}
    out.update(extra)
    return out


def _diff_section(
    section: str,
    base_items: list[dict[str, Any]],
    export_items: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    base, base_dupes = _index(section, base_items)
    export, export_dupes = _index(section, export_items)
    for ref in base_dupes:
        findings.append(
            _finding(
                section,
                "duplicate-base-ref",
                f"base DFD duplicates {section} ref {ref}",
                ref=ref,
            )
        )
    for ref in export_dupes:
        findings.append(
            _finding(
                section,
                "duplicate-export-ref",
                f"editor export duplicates {section} ref {ref}",
                ref=ref,
            )
        )

    for ref in sorted(set(base) - set(export)):
        findings.append(
            _finding(
                section,
                "removed",
                f"editor export removed {section} ref {ref}",
                ref=ref,
            )
        )
    for ref in sorted(set(export) - set(base)):
        findings.append(
            _finding(
                section, "added", f"editor export added {section} ref {ref}", ref=ref
            )
        )

    for ref in sorted(set(base) & set(export)):
        changed = {}
        for field in SECTION_FIELDS[section]:
            if (
                section in ("flows", "boundaries")
                and field == "name"
                and not base[ref].get(field)
            ):
                continue
            if base[ref].get(field) != export[ref].get(field):
                changed[field] = {
                    "base": base[ref].get(field),
                    "export": export[ref].get(field),
                }
        if changed:
            findings.append(
                _finding(
                    section,
                    "modified",
                    f"editor export modified {section} ref {ref}",
                    ref=ref,
                    fields=changed,
                )
            )
    return findings


def _endpoint_findings(export_bp: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    asset_refs = {
        item.get("bom-ref")
        for item in export_bp.get("assets", [])
        if item.get("bom-ref")
    }
    zone_refs = {
        item.get("bom-ref")
        for item in export_bp.get("zones", [])
        if item.get("bom-ref")
    }
    store_refs = {
        item.get("bom-ref")
        for item in export_bp.get("dataStores", []) or []
        if item.get("bom-ref")
    }
    endpoints = asset_refs | zone_refs | store_refs
    for flow in export_bp.get("flows", []) or []:
        ref = flow.get("bom-ref", "<missing bom-ref>")
        for field in ("source", "destination"):
            target = flow.get(field)
            if target not in endpoints:
                findings.append(
                    _finding(
                        "flows",
                        "bad-endpoint",
                        f"editor export flow {ref} {field} references unknown DFD node {target}",
                        ref=ref,
                        field=field,
                        target=target,
                    )
                )
    return findings


def build_report(
    system: str,
    base_path: Path,
    export_path: Path,
    *,
    redaction_path: Path | None = None,
    forbidden_patterns: PatternSet | None = None,
    rehydrate_fn: Callable[..., tuple[dict[str, Any], dict[str, Any]]] | None = None,
    repository: Path | None = None,
) -> dict[str, Any]:
    base = load_json(base_path)
    raw_export = load_json(export_path)
    export, normalization = _rehydrated(
        raw_export,
        redaction_path,
        forbidden_patterns=forbidden_patterns,
        rehydrate_fn=rehydrate_fn,
    )
    normalized_base, _ = _rehydrated(
        base,
        redaction_path,
        forbidden_patterns=forbidden_patterns,
        rehydrate_fn=rehydrate_fn,
    )
    base_bp = first_blueprint(base)
    normalized_base_bp = first_blueprint(normalized_base)
    export_bp = first_blueprint(export)
    raw_export_bp = first_blueprint(raw_export)

    findings: list[dict[str, Any]] = []
    if (raw_export.get("metadata") or {}).get("authors"):
        findings.append(
            _finding(
                "metadata",
                "editor-authors",
                "editor export includes metadata.authors; strip before replacing the base DFD",
                field="metadata.authors",
            )
        )

    for section in DFD_SECTIONS:
        findings.extend(
            _diff_section(
                section,
                normalized_base_bp.get(section, []) or [],
                export_bp.get(section, []) or [],
            )
        )
    findings.extend(_endpoint_findings(export_bp))

    by_kind = Counter(finding["kind"] for finding in findings)
    return {
        "system": system,
        "status": "drift" if findings else "clean",
        "generated_at": datetime.now(UTC).isoformat(),
        "base_dfd": _rel(base_path, repository),
        "editor_export": _rel(export_path, repository),
        "summary": {
            "findings": len(findings),
            "by_kind": dict(sorted(by_kind.items())),
            "base_counts": _counts(base_bp),
            "export_counts": _counts(export_bp),
            "raw_export_counts": _counts(raw_export_bp),
            "normalization": normalization["summary"],
        },
        "findings": findings,
    }


def format_counts(counts: dict[str, int]) -> str:
    labels = {
        "zones": "zones",
        "assets": "assets",
        "flows": "flows",
        "boundaries": "boundaries",
        "dataStores": "data stores",
    }
    return " / ".join(
        f"{counts[section]} {labels[section]}" for section in DFD_SECTIONS
    )


def exit_code(report: dict[str, Any], *, advisory: bool) -> int:
    if advisory:
        return 0
    return 1 if report["summary"]["findings"] else 0


def write_report(report: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        yaml.safe_dump(report, f, sort_keys=False, allow_unicode=False)


__all__ = [
    "DFD_SECTIONS",
    "SECTION_FIELDS",
    "build_report",
    "exit_code",
    "first_blueprint",
    "format_counts",
    "load_json",
    "normalize_tmbom_shape",
    "write_report",
]
