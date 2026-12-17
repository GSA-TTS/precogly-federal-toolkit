"""Render a human-readable catalog page from a catalog index YAML.

Engine only: no repository paths or agency headers. Everything a consumer owns
(repository root, default catalog input path, default Markdown output path, and
frontmatter header) is supplied through a required :class:`CatalogRenderContract`.
"""

from __future__ import annotations

import argparse
import collections
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class CatalogRenderContract:
    """Consumer-supplied paths and frontmatter header for catalog rendering."""

    repo_root: Path
    default_catalog: Path
    default_out: Path
    header: str


def _fmt(value: Any) -> str:
    if value is None or value == "":
        return "-"
    return str(value)


def render(catalog: dict[str, Any], contract: CatalogRenderContract) -> str:
    systems = catalog["catalog"]["systems"]
    skipped = catalog["catalog"].get("skipped", [])
    # Artifact paths in the catalog index are repo-root-relative; rewrite them
    # relative to the directory containing the rendered output page.
    out_dir = os.path.dirname(str(contract.default_out))
    repo_root = str(contract.repo_root)

    def _rel_to_page(p: str) -> str:
        if not p or "://" in p:
            return p
        return os.path.relpath(os.path.join(repo_root, p), out_dir)

    def _exists(p: str) -> bool:
        return bool(p) and os.path.exists(os.path.join(repo_root, p))

    lines: list[str] = [contract.header, ""]
    lines.append(f"- **Systems imported:** {len(systems)}")
    lines.append(f"- **Systems skipped:** {len(skipped)}")
    lines.append(
        f"- **Catalog regenerated:** {catalog['catalog'].get('catalog_generated_at', '-')}"
    )
    lines.append(
        "- **Source last updated:** The review date declared by each upstream system record; "
        "it does not indicate when this catalog was regenerated."
    )
    lines.append("")
    lines.append("## Systems")
    lines.append("")
    lines.append(
        "| Slug | Name | Sensitivity | Source updated | Owner | ISSO | AO | Status | Threats | Controls | Inh. | Providers | Artifacts |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---:|---:|---:|---|---|")

    for s in sorted(systems, key=lambda e: e["slug"]):
        stats = s.get("stats") or {}
        art = s.get("artifacts") or {}
        # Only link artifacts that are actually present on disk.
        cdx = _rel_to_page(art.get("cdx")) if _exists(art.get("cdx")) else None
        pack = _rel_to_page(art.get("pack")) if _exists(art.get("pack")) else None
        art_cell_parts: list[str] = []
        if cdx:
            art_cell_parts.append(f"[cdx]({cdx})")
        if pack:
            art_cell_parts.append(f"[pack]({pack})")
        art_cell = " / ".join(art_cell_parts) or "-"
        # Count unique providers for this system
        edges = s.get("inheritance") or []
        unique_providers = sorted({e.get("provider", "") for e in edges if e.get("provider")})
        prov_cell = ", ".join(unique_providers) if unique_providers else "-"
        inh_count = len(edges)
        lines.append(
            "| {slug} | {name} | {fips} | {source_updated} | {owner} | {isso} | {ao} | {status} | {threats} | {controls} | {inh} | {prov} | {art} |".format(
                slug=s["slug"],
                name=_fmt(s.get("name")),
                fips=_fmt(s.get("data_sensitivity")),
                source_updated=_fmt(s.get("source_last_updated")),
                owner=_fmt(s.get("owner")),
                isso=_fmt(s.get("isso")),
                ao=_fmt(s.get("ao")),
                status=_fmt(s.get("status")),
                threats=_fmt(stats.get("threats")),
                controls=_fmt(stats.get("countermeasures")),
                inh=inh_count if inh_count else "-",
                prov=prov_cell,
                art=art_cell,
            )
        )

    lines.append("")
    if skipped:
        lines.append("## Skipped")
        lines.append("")
        lines.append("| Slug | Class | Reason | Vault path |")
        lines.append("|---|---|---|---|")
        for entry in skipped:
            lines.append(
                "| {s} | {cls} | {r} | `{p}` |".format(
                    s=entry.get("system", "-"),
                    cls=_fmt(entry.get("skip_class")),
                    r=entry.get("reason", "-"),
                    p=entry.get("vault_path", "-"),
                )
            )
        lines.append("")

    lines.append("## Cross-system inheritance")
    lines.append("")
    provider_consumers: dict[str, set[str]] = collections.defaultdict(set)
    provider_controls: dict[str, int] = collections.Counter()
    for s in systems:
        for e in s.get("inheritance", []) or []:
            prov = e.get("provider", "")
            provider_consumers[prov].add(s["slug"])
            provider_controls[prov] += 1

    lines.append("### Provider dependency summary")
    lines.append("")
    lines.append("| Provider | Consumer systems | Controls inherited |")
    lines.append("|---|---:|---:|")
    for prov, consumers in sorted(provider_consumers.items(), key=lambda x: -len(x[1])):
        lines.append(f"| {prov} | {len(consumers)} | {provider_controls[prov]} |")
    lines.append("")

    lines.append("### Per-system inheritance")
    lines.append("")
    lines.append("| Consumer | Provider | Mode | Controls |")
    lines.append("|---|---|---|---:|")
    for s in sorted(systems, key=lambda e: e["slug"]):
        by_provider: dict[tuple[str, str], int] = collections.Counter()
        for e in s.get("inheritance", []) or []:
            by_provider[(e.get("provider", ""), e.get("mode", ""))] += 1
        for (prov, mode), count in sorted(by_provider.items()):
            lines.append(f"| {s['slug']} | {prov} | {_fmt(mode)} | {count} |")
    lines.append("")

    # Callers own the one required terminal newline. Keeping the rendered body
    # newline-free avoids an EOF blank line when the final section adds spacing.
    return "\n".join(lines).rstrip("\n")


def main(
    contract: CatalogRenderContract,
    argv: list[str] | None = None,
    *,
    which: Callable[[str], str | None] = shutil.which,
    run_cmd: Callable[..., Any] = subprocess.run,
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

    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(render(catalog, contract))
        f.write("\n")

    dprint_cmd = which("dprint")
    command = (
        [dprint_cmd, "fmt", args.out]
        if dprint_cmd
        else ["mise", "x", "--", "dprint", "fmt", args.out]
    )
    try:
        run_cmd(command, check=True, capture_output=True, text=True)
    except FileNotFoundError:
        print("FAIL: dprint is required to render the catalog page.", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        print(exc.stderr, file=sys.stderr, end="")
        return exc.returncode

    print(f"Wrote {os.path.relpath(args.out, str(contract.repo_root))}")
    return 0
