"""Emit a portfolio-level CycloneDX BOM referencing every per-system CDX.

Engine only: no repository paths or identity namespaces are hardcoded.
Everything a consumer owns (default catalog input path, default CDX output path,
deterministic serial and timestamp callables, and optional tool metadata
callable) is supplied through a required :class:`PortfolioCdxContract`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "PortfolioCdxContract",
    "_target_slug",
    "build_portfolio_cdx",
    "default_tool_metadata",
    "main",
    "slugify",
]


def default_tool_metadata() -> list[dict[str, Any]]:
    """Default empty tool metadata list when a consumer does not emit metadata.tools."""
    return []


@dataclass(frozen=True)
class PortfolioCdxContract:
    """Consumer-supplied paths and stamp callables for portfolio CDX generation."""

    default_catalog: Path
    default_out: Path
    serial: Callable[..., str]
    timestamp: Callable[..., str]
    tool_metadata: Callable[..., list[dict[str, Any]]] = default_tool_metadata
    repo_root: Path | None = None
    adr_id: str = "ADR-SSPP-004"
    serial_namespace: str = "portfolio-cdx"


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return s or "unknown"


def _target_slug(target: str, known_slugs: set[str], source_slug: str = "") -> str:
    """Map an inheritance provider name onto a system slug when possible."""
    candidate = slugify(target)
    if candidate in known_slugs and candidate != source_slug:
        return candidate
    if len(candidate) >= 4:
        ordered = sorted(
            known_slugs,
            key=lambda s: ("-hosting-" in s or "-composite-" in s, s),
        )
        for slug in ordered:
            if slug != source_slug and (candidate in slug or slug in candidate):
                return slug
    return f"external:{candidate}"


def _resolve_timestamp(timestamp_fn: Callable[..., str]) -> str:
    try:
        return timestamp_fn(millis=True)
    except TypeError:
        return timestamp_fn()


def build_portfolio_cdx(
    catalog: dict[str, Any],
    contract: PortfolioCdxContract,
) -> dict[str, Any]:
    systems = catalog["catalog"]["systems"]
    known_slugs = {s["slug"] for s in systems}

    blueprints: list[dict[str, Any]] = []
    dependencies: list[dict[str, Any]] = []
    external_refs: list[dict[str, Any]] = []

    for entry in systems:
        slug = entry["slug"]
        bp_ref = f"system:{slug}"
        cdx_path = entry.get("artifacts", {}).get("cdx")
        stats = entry.get("stats") or {}
        properties = [
            {"name": "catalog:slug", "value": slug},
            {"name": "catalog:name", "value": entry.get("name") or slug},
            {
                "name": "vault:data-sensitivity",
                "value": entry.get("data_sensitivity") or entry.get("fips_199") or "unknown",
            },
            {"name": "vault:status", "value": entry.get("status") or "unknown"},
            {"name": "vault:organization", "value": entry.get("organization") or ""},
            {"name": "vault:system-id", "value": entry.get("system_id") or ""},
            {"name": "stats:threats", "value": str(stats.get("threats", 0))},
            {"name": "stats:controls", "value": str(stats.get("countermeasures", 0))},
            {
                "name": "stats:inheritance",
                "value": str(stats.get("inheritance_entries", 0)),
            },
        ]

        refs = []
        if cdx_path:
            refs.append({"type": "other", "url": cdx_path, "comment": "per-system Precogly CDX"})
            refs.append(
                {
                    "type": "other",
                    "url": entry["artifacts"]["pack"],
                    "comment": "per-system Precogly pack",
                }
            )

        blueprints.append(
            {
                "bom-ref": bp_ref,
                "name": entry.get("name") or slug,
                "modelTypes": ["system"],
                "properties": properties,
                "externalReferences": refs,
            }
        )

        deps_targets: list[str] = []
        for rel in entry.get("relationships", []):
            if rel.get("type") != "depends_on":
                continue
            target = rel.get("target")
            if not target:
                continue
            deps_targets.append(_target_slug(target, known_slugs, source_slug=slug))

        if deps_targets:
            dependencies.append(
                {
                    "ref": bp_ref,
                    "dependsOn": sorted(
                        {
                            f"system:{t}" if not t.startswith("external:") else t
                            for t in deps_targets
                        }
                    ),
                }
            )

    for entry in catalog["catalog"].get("skipped", []):
        external_refs.append(
            {
                "type": "issue-tracker",
                "url": entry.get("vault_path", ""),
                "comment": f"skipped: {entry.get('system')} ({entry.get('reason')})",
            }
        )

    metadata: dict[str, Any] = {
        "timestamp": _resolve_timestamp(contract.timestamp),
        "properties": [
            {"name": "catalog:kind", "value": "system-of-systems"},
            {"name": "adr", "value": contract.adr_id},
            {
                "name": "catalog:vault-root",
                "value": catalog["catalog"].get("metadata_source") or "",
            },
            {"name": "catalog:system-count", "value": str(len(blueprints))},
            {
                "name": "catalog:skipped-count",
                "value": str(len(catalog["catalog"].get("skipped", []))),
            },
        ],
        "externalReferences": external_refs,
    }
    tools = contract.tool_metadata() if contract.tool_metadata is not None else []
    if tools:
        metadata["tools"] = tools

    cdx: dict[str, Any] = {
        "specFormat": "CycloneDX",
        "specVersion": "2.0",
        "serialNumber": "",
        "version": 1,
        "metadata": metadata,
        "blueprints": blueprints,
        "dependencies": dependencies,
    }
    cdx["serialNumber"] = contract.serial(contract.serial_namespace, cdx)
    return cdx


def main(
    contract: PortfolioCdxContract,
    argv: list[str] | None = None,
) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--catalog", default=str(contract.default_catalog))
    ap.add_argument("--out", default=str(contract.default_out))
    args = ap.parse_args(argv)

    if not os.path.isfile(args.catalog):
        print(f"FAIL: catalog not found: {args.catalog}", file=sys.stderr)
        return 2

    with open(args.catalog, encoding="utf-8") as f:
        catalog = yaml.safe_load(f) or {}
    bom = build_portfolio_cdx(catalog, contract)
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(bom, f, indent=2, ensure_ascii=False)
        f.write("\n")

    repo_root = (
        str(contract.repo_root)
        if contract.repo_root is not None
        else str(contract.default_out.parent.parent)
    )
    print(
        f"Wrote {os.path.relpath(args.out, repo_root)} "
        f"({len(bom['blueprints'])} blueprints, "
        f"{len(bom['dependencies'])} dependency edges)"
    )
    return 0
