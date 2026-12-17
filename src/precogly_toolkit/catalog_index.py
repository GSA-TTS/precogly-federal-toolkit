"""Build a portfolio-level catalog/index.yaml and catalog/inheritance.yaml from build/systems/* outputs.

Engine only: no repository paths or consumer sidecar locations are hardcoded.
Everything a consumer owns (repository root, build/systems path, output paths,
ownership and archive metadata sidecar paths, and deterministic timestamp
callable) is supplied through a required :class:`CatalogIndexContract`.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "_BUILD_SYSTEMS_MARKER",
    "CatalogIndexContract",
    "_artifact_ref",
    "_relationships",
    "_wiki_target",
    "archive_system_metadata",
    "build_catalog",
    "build_index",
    "build_inheritance_index",
    "inheritance_edges",
    "load_yaml",
    "main",
    "split_frontmatter",
    "summarize_cdx",
]

_BUILD_SYSTEMS_MARKER = f"{os.sep}build{os.sep}systems{os.sep}"


@dataclass(frozen=True)
class CatalogIndexContract:
    """Consumer-supplied paths and stamp callable for catalog index generation."""

    repo_root: Path
    default_systems: Path
    default_out: Path
    default_inh_out: Path
    ownership_sidecar: Path
    archive_metadata: Path
    timestamp: Callable[[], str]
    generated_by: str = "scripts/catalog/build_catalog_index.py"
    metadata_source: str = "data/catalog/archive-system-metadata.yaml"
    compliance_frameworks: tuple[str, ...] = ("nist-800-53-r5",)


def _artifact_ref(path: str | Path, contract: CatalogIndexContract) -> str:
    """Return a stable repository-relative build artifact reference.

    Catalog generation may read build artifacts from another checkout or a
    temporary worktree. ``os.path.relpath(path, repo_root)`` would serialize that
    machine-specific absolute path as a long ``../../..`` traversal. Every
    catalog artifact belongs under ``build/systems/``; retain that stable suffix
    instead of the invocation-specific filesystem prefix.
    """
    normalized = os.path.abspath(str(path))
    marker_at = normalized.find(_BUILD_SYSTEMS_MARKER)
    if marker_at >= 0:
        return normalized[marker_at + 1 :].replace(os.sep, "/")
    return os.path.relpath(normalized, str(contract.repo_root)).replace(os.sep, "/")


def load_yaml(path: str | Path) -> dict[str, Any]:
    path_str = str(path)
    if not os.path.isfile(path_str):
        return {}
    with open(path_str, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def split_frontmatter(text: str) -> dict[str, Any]:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    try:
        data = yaml.safe_load(text[3:end]) or {}
    except yaml.YAMLError:
        return {}
    return data if isinstance(data, dict) else {}


def _wiki_target(value: Any) -> str | None:
    if not value:
        return None
    m = re.search(r"\[\[[^\]|]*?/([^\]|/]+)(?:\|[^\]]+)?\]\]", str(value))
    if m:
        return m.group(1)
    m = re.search(r"\[\[([^\]|]+)(?:\|[^\]]+)?\]\]", str(value))
    return m.group(1) if m else str(value)


def archive_system_metadata(contract: CatalogIndexContract) -> dict[str, dict[str, Any]]:
    """Load the reviewed, sanitized metadata projection retained after archival."""
    return load_yaml(contract.archive_metadata).get("systems") or {}


def summarize_cdx(cdx_path: str | Path) -> dict[str, int]:
    path_str = str(cdx_path)
    if not os.path.isfile(path_str):
        return {}
    with open(path_str, encoding="utf-8") as f:
        d = json.load(f)
    bp = (d.get("blueprints") or [{}])[0]
    return {
        "assets": len(bp.get("assets", [])),
        "flows": len(bp.get("flows", [])),
        "zones": len(bp.get("zones", [])),
        "threats": len(d.get("threats", {}).get("threats", [])),
        "scenarios": len(d.get("threats", {}).get("scenarios", [])),
        "controls": len(d.get("controls", [])),
    }


def inheritance_edges(system_dir: str | Path) -> list[dict[str, Any]]:
    inh = load_yaml(os.path.join(str(system_dir), "pack", "joins", "inheritance.yaml"))
    consumer = inh.get("consumer_system", "")
    edges: list[dict[str, Any]] = []
    for entry in inh.get("entries", []):
        provider = entry.get("provider_system")
        if not provider:
            continue
        edges.append(
            {
                "consumer": consumer,
                "provider": provider,
                "provider_owner": entry.get("provider_owner"),
                "control_id": entry["control_id"],
                "mode": entry.get("mode"),
                "direction": entry.get("direction"),
            }
        )
    return edges


def _relationships(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicated depends_on tuples for the catalog relationships field."""
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for e in edges:
        key = (e["provider"], e.get("mode") or "")
        if key in seen:
            continue
        seen.add(key)
        out.append({"type": "depends_on", "target": e["provider"], "mode": e.get("mode")})
    return out


def build_catalog(
    systems_root: str | Path,
    contract: CatalogIndexContract,
) -> dict[str, Any]:
    systems_root_str = str(systems_root)
    idx = load_yaml(os.path.join(systems_root_str, "index.yaml"))
    skipped = load_yaml(os.path.join(systems_root_str, "skipped.yaml"))
    ownership_overrides: dict[str, dict[str, Any]] = (
        load_yaml(contract.ownership_sidecar).get("systems") or {}
    )
    source_metadata = archive_system_metadata(contract)
    systems_out: list[dict[str, Any]] = []

    listed_slugs = {entry["system"] for entry in idx.get("systems", [])}
    for name in sorted(os.listdir(systems_root_str)):
        system_dir = os.path.join(systems_root_str, name)
        if not os.path.isdir(system_dir):
            continue
        if name in listed_slugs:
            continue
        summary = load_yaml(os.path.join(system_dir, "import-summary.yaml"))
        stats = summary.get("stats") or {}
        idx.setdefault("systems", []).append(
            {
                "system": name,
                "controls_parsed": stats.get("controls") or stats.get("countermeasures"),
                "threats": stats.get("threats"),
                "countermeasures": stats.get("controls") or stats.get("countermeasures"),
                "inheritance_entries": 0,
            }
        )

    for entry in idx.get("systems", []):
        slug = entry["system"]
        system_dir = os.path.join(systems_root_str, slug)
        cdx_files = glob.glob(os.path.join(system_dir, "*.cdx.json"))
        cdx_stats = summarize_cdx(cdx_files[0]) if cdx_files else {}
        meta = source_metadata.get(slug) or {}
        edges = inheritance_edges(system_dir)
        own = ownership_overrides.get(slug) or {}

        systems_out.append(
            {
                "slug": slug,
                "name": meta.get("name") or slug.replace("-", " ").title(),
                "acronym": meta.get("acronym"),
                "status": meta.get("status"),
                "owner": meta.get("owner") or own.get("owner"),
                "isso": meta.get("isso") or own.get("isso"),
                "ao": own.get("ao"),
                "system_id": meta.get("system_id"),
                "data_sensitivity": (
                    meta.get("fips_199")
                    or meta.get("fips_level")
                    or meta.get("data_sensitivity")
                    or own.get("data_sensitivity")
                ),
                "impact_level": meta.get("impact_level") or own.get("impact_level"),
                "organization": meta.get("organization"),
                "source_last_updated": meta.get("source_last_updated"),
                "tags": meta.get("tags") or [],
                "source_doc": own.get("source_doc"),
                "artifacts": {
                    "cdx": _artifact_ref(cdx_files[0], contract) if cdx_files else None,
                    "pack": _artifact_ref(os.path.join(system_dir, "pack"), contract),
                    "summary": _artifact_ref(
                        os.path.join(system_dir, "import-summary.yaml"),
                        contract,
                    ),
                },
                "stats": {
                    "controls_parsed": entry.get("controls_parsed"),
                    "threats": cdx_stats.get("threats", entry.get("threats")),
                    "countermeasures": entry.get("countermeasures"),
                    "scenarios": cdx_stats.get("scenarios"),
                    "assets": cdx_stats.get("assets"),
                    "flows": cdx_stats.get("flows"),
                    "zones": cdx_stats.get("zones"),
                    "inheritance_entries": entry.get("inheritance_entries"),
                },
                "compliance_frameworks": list(contract.compliance_frameworks),
                "relationships": _relationships(edges),
                "inheritance": edges,
            }
        )

    return {
        "catalog": {
            "version": "1.0",
            "generated_by": contract.generated_by,
            "catalog_generated_at": contract.timestamp(),
            "metadata_source": contract.metadata_source,
            "systems": systems_out,
            "skipped": skipped.get("skipped", []),
        }
    }


build_index = build_catalog


def build_inheritance_index(
    systems_out: list[dict[str, Any]],
    contract: CatalogIndexContract | None = None,
) -> dict[str, Any]:
    """Flatten all per-system inheritance edges into a portfolio-level index."""
    all_edges: list[dict[str, Any]] = []
    for s in systems_out:
        all_edges.extend(s.get("inheritance", []))
    generated_by = (
        contract.generated_by if contract is not None else "scripts/catalog/build_catalog_index.py"
    )
    return {
        "inheritance": {
            "generated_by": generated_by,
            "description": "Queryable consumer/provider/mode tuples across all vault systems",
            "entries": all_edges,
        }
    }


def main(
    contract: CatalogIndexContract,
    argv: list[str] | None = None,
    *,
    which: Callable[[str], str | None] = shutil.which,
    run_cmd: Callable[..., Any] = subprocess.run,
) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--systems-root", default=str(contract.default_systems))
    ap.add_argument("--out", default=str(contract.default_out))
    ap.add_argument("--inheritance-out", default=str(contract.default_inh_out))
    args = ap.parse_args(argv)

    if not os.path.isdir(args.systems_root):
        print(f"FAIL: systems root missing: {args.systems_root}", file=sys.stderr)
        return 2

    catalog = build_catalog(args.systems_root, contract)
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        yaml.safe_dump(catalog, f, sort_keys=False, allow_unicode=True, width=100)

    inh_index = build_inheritance_index(catalog["catalog"]["systems"], contract)
    inh_dir = os.path.dirname(args.inheritance_out)
    if inh_dir:
        os.makedirs(inh_dir, exist_ok=True)
    with open(args.inheritance_out, "w", encoding="utf-8") as f:
        yaml.safe_dump(inh_index, f, sort_keys=False, allow_unicode=True, width=100)

    dprint_cmd = which("dprint")
    if dprint_cmd:
        run_cmd([dprint_cmd, "fmt", args.out, args.inheritance_out], capture_output=True)
    elif which("mise"):
        run_cmd(
            ["mise", "x", "--", "dprint", "fmt", args.out, args.inheritance_out],
            capture_output=True,
        )

    repo_root = str(contract.repo_root)
    total_edges = len(inh_index["inheritance"]["entries"])
    print(
        f"Wrote {os.path.relpath(args.out, repo_root)} "
        f"({len(catalog['catalog']['systems'])} systems, "
        f"{len(catalog['catalog']['skipped'])} skipped)"
    )
    print(
        f"Wrote {os.path.relpath(args.inheritance_out, repo_root)} "
        f"({total_edges} inheritance entries)"
    )
    return 0
