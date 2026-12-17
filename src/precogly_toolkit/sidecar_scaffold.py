"""Scaffold FedRAMP CPO/SDR sidecars for catalog systems that do not already have one.

Engine only: no repository paths, organization mappings, or vault party parsers
are hardcoded. Everything a consumer owns is supplied through a required
:class:`SidecarScaffoldContract`.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "SidecarScaffoldContract",
    "_contacts_from_vault",
    "derive_acronym",
    "load_catalog",
    "main",
    "run_cli",
    "scaffold",
    "write_sidecar",
]


@dataclass(frozen=True)
class SidecarScaffoldContract:
    """Consumer-supplied paths, organization-to-provider map, and optional vault party parser."""

    repo_root: Path
    systems_dir: Path
    catalog_index: Path
    org_to_provider: Mapping[str, str]
    parse_org_parties: Callable[[str], list[Any]] | None


def load_catalog(contract: SidecarScaffoldContract) -> dict[str, dict[str, Any]]:
    with Path(contract.catalog_index).open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return {s["slug"]: s for s in data["catalog"]["systems"]}


def derive_acronym(entry: dict[str, Any]) -> str:
    if entry.get("acronym"):
        return str(entry["acronym"])
    slug = entry["slug"]
    tokens = [t for t in re.split(r"[^a-z0-9]", slug) if t and not t.isdigit()]
    initials = "".join(t[0] for t in tokens[:4]).upper()
    return initials or slug.upper()[:6]


def _contacts_from_vault(
    vault_system_dir: str,
    slug: str,
    parse_org_parties: Callable[[str], list[Any]] | None = None,
) -> list[dict[str, str]]:
    """Return CPO contacts pre-populated from vault Organizations/*.md, falling back to sentinels."""
    if parse_org_parties is None or not vault_system_dir:
        parties: list[Any] = []
    else:
        parties = parse_org_parties(vault_system_dir)

    seen_types: set[str] = set()
    contacts: list[dict[str, str]] = []
    for p in parties:
        if p.contact_type in seen_types:
            continue
        seen_types.add(p.contact_type)
        contacts.append(
            {
                "contactType": p.contact_type,
                "contactName": p.name,
                "contactEmail": f"tbd-{p.contact_type.lower()}-{slug}@example.gov",
                "contactPhone": "555-555-5555",
            }
        )

    for contact_type in ("Security", "Sales"):
        if contact_type not in seen_types:
            contacts.append(
                {
                    "contactType": contact_type,
                    "contactName": f"TBD {contact_type} Contact",
                    "contactEmail": f"tbd-{contact_type.lower()}-{slug}@example.gov",
                    "contactPhone": "555-555-5555",
                }
            )
    return contacts


def scaffold(
    entry: dict[str, Any],
    contract: SidecarScaffoldContract,
    vault_root: str | None = None,
) -> dict[str, Any]:
    slug = entry["slug"]
    name = entry.get("name") or slug
    provider = contract.org_to_provider.get(entry.get("organization") or "", "TBD provider name")
    acronym = derive_acronym(entry)
    vault_system_dir = str(Path(vault_root) / "examples" / "vault" / slug) if vault_root else ""
    contacts = _contacts_from_vault(vault_system_dir, slug, contract.parse_org_parties)
    return {
        "system": slug,
        "cpo": {
            "provider_name": provider,
            "service_name": name,
            "service_acronym": acronym,
            "service_description": (
                f"TBD — replace with a 2-5 sentence description of {name} for FedRAMP CPO. "
                "Include service model, primary users, and hosting environment."
            ),
            "certification_type": "Rev5",
            "fed_ramp_package_id": f"TBD-{slug.upper()}",
            "website": f"https://tbd.example.gov/{slug}",
            "logo": f"https://tbd.example.gov/{slug}/logo.png",
            "service_type": ["PaaS"],
            "deployment_model": "Government Community Cloud",
            "business_category": [],
        },
        "contacts": contacts,
        "sdr": {
            "certification_package_overview_uri": f"https://tbd.example.gov/{slug}/cpo.json",
            "parameter_values": {},
        },
    }


def write_sidecar(
    slug: str,
    entry: dict[str, Any],
    contract: SidecarScaffoldContract,
    vault_root: str | None = None,
) -> tuple[Path, bool]:
    systems_dir = Path(contract.systems_dir)
    systems_dir.mkdir(parents=True, exist_ok=True)
    path = systems_dir / f"{slug}.yaml"
    if path.exists():
        return path, False
    doc = scaffold(entry, contract, vault_root=vault_root)
    payload = yaml.safe_dump(doc, sort_keys=False, width=100, default_flow_style=False)
    banner = (
        "# SCAFFOLDED SIDECAR — replace every `TBD ...` value and\n"
        "# `https://tbd.example.gov/...` URL before FedRAMP submission.\n"
        "# See data/systems/README.md for authoring guidance.\n"
    )
    path.write_text(banner + payload, encoding="utf-8")
    return path, True


def run_cli(
    contract: SidecarScaffoldContract,
    argv: list[str] | None = None,
) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--vault-root",
        default=None,
        help="path to oscal-vault checkout (to pre-populate contacts from Organizations/*.md)",
    )
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--system", help="single system slug")
    g.add_argument("--all", action="store_true", help="scaffold every missing sidecar")
    args = p.parse_args(argv)

    catalog = load_catalog(contract)
    if args.system:
        if args.system not in catalog:
            sys.exit(f"slug not in catalog: {args.system}")
        path, wrote = write_sidecar(
            args.system,
            catalog[args.system],
            contract,
            vault_root=args.vault_root,
        )
        print(f"{'wrote' if wrote else 'exists'}: {path.relative_to(contract.repo_root)}")
        return 0

    wrote_count = 0
    exists_count = 0
    for slug in sorted(catalog.keys()):
        path, wrote = write_sidecar(slug, catalog[slug], contract, vault_root=args.vault_root)
        if wrote:
            wrote_count += 1
            print(f"wrote  {path.relative_to(contract.repo_root)}")
        else:
            exists_count += 1
    print(f"\nscaffolded={wrote_count} already_present={exists_count}")
    return 0


main = run_cli
