"""Vault-catalog drift detector.

Detects whether any ``build/systems/<slug>/`` artifact is stale relative to
what the current vault source would produce. Exits non-zero if any drift is
found; exits 0 when the tracked tree is a faithful snapshot of the vault.

Engine only: no repository paths or converter script locations are hardcoded.
Everything a consumer owns (repository root, default build/systems directory,
default vault checkout path, co-located artifact allowlist, and per-system
conversion callable) is supplied through a required :class:`VaultDriftContract`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "_CDX_VOLATILE",
    "_COLOCATED_ARTIFACTS",
    "_SUMMARY_VOLATILE",
    "VaultDriftContract",
    "_content_equal",
    "_diff_catalog",
    "_diff_system",
    "_load_json",
    "_load_yaml",
    "_normalise_index",
    "_regenerate_system",
    "_strip_volatile_cdx",
    "_strip_volatile_yaml",
    "_walk_files",
    "check_all",
    "check_system",
    "main",
    "run_converter_script",
]

# CDX top-level fields that change on every regeneration — never diff these.
_CDX_VOLATILE = {"serialNumber", "version"}
# import-summary.yaml keys that carry mtime-like timestamps.
_SUMMARY_VOLATILE: frozenset[str] = frozenset()
# Default co-located artifact filenames when no contract is passed to _diff_system.
_COLOCATED_ARTIFACTS = frozenset({"fedramp-cpo.json", "fedramp-sdr.json"})


@dataclass(frozen=True)
class VaultDriftContract:
    """Consumer-supplied paths, co-located artifact allowlist, and converter callback."""

    repo_root: Path
    default_systems: Path
    default_vault: Path
    colocated_artifacts: frozenset[str]
    convert_system: Callable[..., Any]
    catalog_scripts: Sequence[tuple[Path, Path]] = ()


def _strip_volatile_cdx(d: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a CDX dict with volatile top-level and metadata fields removed."""
    out = {k: v for k, v in d.items() if k not in _CDX_VOLATILE}
    if isinstance(out.get("metadata"), dict):
        out["metadata"] = {k: v for k, v in out["metadata"].items() if k != "timestamp"}
    return out


def _normalise_index(d: dict[str, Any]) -> dict[str, Any]:
    """Strip volatile catalog-generation timestamps from index.yaml before diffing."""
    out = dict(d)
    out.pop("generated_at", None)
    out.pop("catalog_generated_at", None)
    return out


def _load_json(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _load_yaml(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _walk_files(directory: str) -> dict[str, str]:
    """Return {relative_path: absolute_path} for every file under directory."""
    result: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(directory):
        for fname in files:
            abs_path = os.path.join(dirpath, fname)
            rel = os.path.relpath(abs_path, directory)
            result[rel] = abs_path
    return result


def _strip_volatile_yaml(d: dict[str, Any]) -> dict[str, Any]:
    """Recursively strip volatile keys (generated_at, vault_root) from a YAML dict."""
    out: dict[str, Any] = {}
    for k, v in d.items():
        if k in ("generated_at", "catalog_generated_at", "vault_root"):
            continue
        if isinstance(v, dict):
            out[k] = _strip_volatile_yaml(v)
        elif isinstance(v, list):
            out[k] = [_strip_volatile_yaml(i) if isinstance(i, dict) else i for i in v]
        else:
            out[k] = v
    return out


def _content_equal(path_a: str, path_b: str) -> bool:
    """Compare two files semantically (strip volatile fields for known types)."""
    ext = os.path.splitext(path_a)[1].lower()

    try:
        if ext == ".json":
            a = _strip_volatile_cdx(_load_json(path_a))
            b = _strip_volatile_cdx(_load_json(path_b))
            return a == b
        if ext in (".yaml", ".yml"):
            a = _load_yaml(path_a)
            b = _load_yaml(path_b)
            if isinstance(a, dict):
                a = _strip_volatile_yaml(a)
            if isinstance(b, dict):
                b = _strip_volatile_yaml(b)
            return a == b
        with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
            return fa.read() == fb.read()
    except (OSError, ValueError, yaml.YAMLError, KeyError, TypeError):
        return False


def run_converter_script(
    vault_root: str,
    slug: str,
    tmp_dir: str,
    converter_script: str | Path,
) -> bool:
    """Run a vault converter script for a single system slug into tmp_dir."""
    result = subprocess.run(
        [
            sys.executable,
            str(converter_script),
            "--vault-root",
            vault_root,
            "--system",
            slug,
            "--out-root",
            tmp_dir,
            "--internal",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        stderr_lower = result.stderr.lower()
        if "skip" in stderr_lower or "filenotfounderror" in stderr_lower:
            return False
        print(result.stderr, file=sys.stderr)
        sys.exit(result.returncode)
    return True


def _regenerate_system(
    vault_root: str,
    slug: str,
    tmp_dir: str,
    contract: VaultDriftContract,
) -> bool:
    """Invoke the consumer-supplied converter callback for a single system slug."""
    return bool(contract.convert_system(vault_root, slug, tmp_dir))


def _diff_system(
    slug: str,
    tracked_dir: str,
    fresh_dir: str,
    contract: VaultDriftContract | None = None,
) -> list[str]:
    """Return drift lines for a single system dir comparison."""
    lines: list[str] = []
    colocated = contract.colocated_artifacts if contract is not None else _COLOCATED_ARTIFACTS

    tracked_files = _walk_files(tracked_dir)
    fresh_files = _walk_files(fresh_dir)

    for rel in sorted(set(fresh_files) - set(tracked_files)):
        lines.append(f"  MISSING in tracked (generator now emits): {rel}")

    for rel in sorted(set(tracked_files) - set(fresh_files)):
        if rel == "sidecar.yaml" or rel in colocated:
            continue
        lines.append(f"  EXTRA in tracked (generator no longer emits): {rel}")

    for rel in sorted(set(tracked_files) & set(fresh_files)):
        if rel == "sidecar.yaml":
            continue
        if not _content_equal(tracked_files[rel], fresh_files[rel]):
            lines.append(f"  MODIFIED (tracked ≠ fresh generator output): {rel}")

    return lines


def _diff_catalog(tmp_root: str, contract: VaultDriftContract) -> list[str]:
    """Re-run catalog builders into a temp dir and compare tracked outputs."""
    lines: list[str] = []
    repo_root = str(contract.repo_root)

    for script_path, tracked_path in contract.catalog_scripts:
        tracked_str = str(tracked_path)
        script_str = str(script_path)
        if not os.path.isfile(tracked_str) or not os.path.isfile(script_str):
            continue
        tmp_out = os.path.join(tmp_root, os.path.basename(tracked_str))
        result = subprocess.run(
            [
                sys.executable,
                script_str,
                "--systems-root",
                str(contract.default_systems),
                "--out",
                tmp_out,
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            lines.append(
                f"  WARN: {os.path.basename(script_str)} failed (skipping catalog diff): "
                f"{result.stderr.strip()[:120]}"
            )
            continue
        if not _content_equal(tracked_str, tmp_out):
            lines.append(f"  MODIFIED: catalog artifact {os.path.relpath(tracked_str, repo_root)}")

    return lines


def check_system(
    vault_root: str,
    slug: str,
    tracked_dir: str,
    tmp_dir: str,
    contract: VaultDriftContract,
) -> list[str]:
    """Check one system slug for drift against tracked_dir using tmp_dir."""
    if not os.path.isdir(tracked_dir):
        return [f"  MISSING tracked dir: {tracked_dir}"]

    tmp_out = os.path.join(tmp_dir, slug)
    os.makedirs(tmp_out, exist_ok=True)

    ok = _regenerate_system(vault_root, slug, tmp_dir, contract)
    fresh_dir = os.path.join(tmp_dir, slug)

    if not ok or not os.path.isdir(fresh_dir):
        non_trivial = [f for f in _walk_files(tracked_dir) if f != "sidecar.yaml"]
        if non_trivial:
            return [
                ("  WARN: generator skipped (no Controls/ in vault) but tracked artifacts exist")
            ]
        return []

    return _diff_system(slug, tracked_dir, fresh_dir, contract)


def check_all(
    vault_root: str,
    systems_root: str,
    slugs: Sequence[str],
    contract: VaultDriftContract,
    *,
    include_catalog: bool = True,
) -> dict[str, list[str]]:
    """Run drift checks across all requested system slugs and optional catalog scripts."""
    all_drift: dict[str, list[str]] = {}

    with tempfile.TemporaryDirectory(prefix="vault-drift-") as tmp:
        for slug in slugs:
            tracked_dir = os.path.join(systems_root, slug)
            lines = check_system(vault_root, slug, tracked_dir, tmp, contract)
            if lines:
                all_drift[slug] = lines

        if include_catalog:
            catalog_lines = _diff_catalog(tmp, contract)
            if catalog_lines:
                all_drift["[catalog]"] = catalog_lines

    return all_drift


def main(
    contract: VaultDriftContract,
    argv: list[str] | None = None,
) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--vault-root",
        default=str(contract.default_vault),
        help="Path to the sibling oscal-vault checkout.",
    )
    ap.add_argument(
        "--systems-root",
        default=str(contract.default_systems),
        help="Directory holding the tracked build/systems/* artifacts.",
    )
    ap.add_argument(
        "--system",
        action="append",
        dest="systems",
        help="Slug(s) to check (repeatable). Defaults to all systems in index.yaml.",
    )
    ap.add_argument(
        "--exclude-system",
        action="append",
        default=[],
        help="Slug(s) to omit when checking a portfolio vault (repeatable).",
    )
    ap.add_argument(
        "--no-catalog",
        action="store_true",
        help="Skip the catalog-level artifact diff (faster; per-system only).",
    )
    args = ap.parse_args(argv)

    vault_root = os.path.abspath(args.vault_root)
    systems_root = os.path.abspath(args.systems_root)

    if not os.path.isdir(vault_root):
        print(f"FAIL: vault_root not found: {vault_root}", file=sys.stderr)
        print("Pass --vault-root pointing to an oscal-vault checkout.", file=sys.stderr)
        sys.exit(2)

    if args.systems:
        slugs = list(args.systems)
    else:
        index_path = os.path.join(systems_root, "index.yaml")
        if not os.path.isfile(index_path):
            print(
                f"FAIL: {index_path} not found; run `make vault-import-all` first.",
                file=sys.stderr,
            )
            sys.exit(2)
        idx = _load_yaml(index_path)
        slugs = [s["system"] for s in (idx.get("systems") or []) if s.get("system")]

    excluded = set(args.exclude_system)
    slugs = [slug for slug in slugs if slug not in excluded]

    if not slugs:
        print("FAIL: no systems to check.", file=sys.stderr)
        sys.exit(2)

    all_drift = check_all(
        vault_root,
        systems_root,
        slugs,
        contract,
        include_catalog=not args.no_catalog,
    )

    if not all_drift:
        systems_checked = len(slugs)
        print(f"vault-drift: OK — {systems_checked} system(s) up to date.")
        sys.exit(0)

    print("vault-drift: DRIFT DETECTED\n", file=sys.stderr)
    for key, lines in sorted(all_drift.items()):
        print(f"[{key}]", file=sys.stderr)
        for line in lines:
            print(line, file=sys.stderr)
        print(file=sys.stderr)

    total = sum(len(v) for v in all_drift.values())
    print(
        f"vault-drift: {total} drift item(s) across {len(all_drift)} system(s).\n"
        "Re-run `make vault-import-all` then commit to sync.",
        file=sys.stderr,
    )
    sys.exit(1)
