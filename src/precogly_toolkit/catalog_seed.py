"""Emit a portable Precogly seed manifest from a catalog index YAML.

Engine only: no repository paths or shared library pack lists are hardcoded.
Everything a consumer owns (default catalog input path, default seed manifest
output path, shared library packs, and deterministic timestamp callable) is
supplied through a required :class:`CatalogSeedContract`.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "CatalogSeedContract",
    "_criticality",
    "_resolve_target_slug",
    "build_manifest",
    "main",
]


@dataclass(frozen=True)
class CatalogSeedContract:
    """Consumer-supplied paths, shared packs, and timestamp callable for seed manifest generation."""

    default_catalog: Path
    default_out: Path
    shared_packs: Sequence[str]
    timestamp: Callable[[], str]
    repo_root: Path | None = None
    default_organization: str = "gsa"
    generated_by: str = "scripts/catalog/build_precogly_seed.py"


def _criticality(fips: str | None) -> str:
    mapping = {"low": "low", "moderate": "medium", "high": "high"}
    return mapping.get((fips or "").lower(), "medium")


def _resolve_target_slug(
    target: str, source_slug: str, known_slugs: set[str] | list[str]
) -> str | None:
    """Resolve a relationship target to a catalog system slug deterministically.

    Prefers an exact slug match, never resolves a system to itself, requires at
    least 4 characters before attempting substring matching (so short agency
    acronyms stay external unless they match a slug exactly), and orders primary
    system slugs ahead of ``-hosting-`` / ``-composite-`` variants.
    """
    simplified = target.lower().replace(".", "-").replace(" ", "-")
    ordered = sorted(
        known_slugs,
        key=lambda s: ("-hosting-" in s or "-composite-" in s, s),
    )
    if simplified in known_slugs and simplified != source_slug:
        return simplified
    if len(simplified) < 4:
        return None
    for candidate in ordered:
        if candidate == source_slug:
            continue
        if simplified in candidate or candidate in simplified:
            return candidate
    return None


def build_manifest(
    catalog: dict[str, Any],
    contract: CatalogSeedContract,
) -> dict[str, Any]:
    systems = catalog["catalog"]["systems"]
    known_slugs = {s["slug"] for s in systems}
    shared_packs = list(contract.shared_packs)

    orgsystems: list[dict[str, Any]] = []
    threat_models: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []

    for entry in systems:
        slug = entry["slug"]
        orgsystems.append(
            {
                "slug": slug,
                "name": entry.get("name") or slug,
                "acronym": entry.get("acronym"),
                "criticality": _criticality(entry.get("data_sensitivity") or entry.get("fips_199")),
                "lifecycle_state": entry.get("status") or "unknown",
                "organization": entry.get("organization") or contract.default_organization,
                "system_id": entry.get("system_id"),
                "tags": entry.get("tags") or [],
            }
        )

        artifacts = entry.get("artifacts") or {}
        threat_models.append(
            {
                "slug": f"{slug}-tm",
                "name": f"{entry.get('name') or slug} - Threat Model",
                "orgsystems": [slug],
                "library_packs": [f"packs/{slug}-crm"] + shared_packs,
                "compliance_frameworks": entry.get("compliance_frameworks", []),
                "artifacts": {
                    "cdx": artifacts.get("cdx"),
                    "pack": artifacts.get("pack"),
                },
            }
        )

        for rel in entry.get("relationships", []) or []:
            target = rel.get("target")
            if not target:
                continue
            slug_target = _resolve_target_slug(target, slug, known_slugs)
            relationships.append(
                {
                    "type": rel.get("type", "depends_on"),
                    "source": slug,
                    "target": slug_target or f"external:{target}",
                    "mode": rel.get("mode"),
                    "resolved": bool(slug_target),
                }
            )

    return {
        "manifest_version": 1,
        "generated_by": contract.generated_by,
        "generated_at": contract.timestamp(),
        "shared_library_packs": shared_packs,
        "orgsystems": orgsystems,
        "threat_models": threat_models,
        "relationships": relationships,
    }


def main(
    contract: CatalogSeedContract,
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

    manifest = build_manifest(catalog, contract)
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        yaml.safe_dump(manifest, f, sort_keys=False, allow_unicode=True, width=100)

    repo_root = (
        str(contract.repo_root)
        if contract.repo_root is not None
        else str(contract.default_out.parent.parent)
    )
    unresolved = [r for r in manifest["relationships"] if not r["resolved"]]
    print(
        f"Wrote {os.path.relpath(args.out, repo_root)} "
        f"(orgsystems={len(manifest['orgsystems'])}, "
        f"threat_models={len(manifest['threat_models'])}, "
        f"relationships={len(manifest['relationships'])}, "
        f"unresolved-targets={len(unresolved)})"
    )
    return 0
