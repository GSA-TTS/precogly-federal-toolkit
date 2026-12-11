#!/usr/bin/env python3
# isort: skip_file
"""Rehydrate a Precogly editor DFD export into a tracked system base DFD.

Legacy CLI over the installed rehydrate engine (``precogly_toolkit.dfd_rehydrate``).
This shim binds the repository's system paths and forbidden-pattern policy.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
ROOT = SCRIPTS.parent

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from validate import _load_forbidden  # noqa: E402

from precogly_toolkit import dfd_rehydrate as _engine  # noqa: E402
from systems.loader import DEFAULT_SYSTEM, load_system  # noqa: E402

DFD_SECTIONS = _engine.DFD_SECTIONS
DEFAULT_MERGE_TYPES = _engine.DEFAULT_MERGE_TYPES
remap_architecture = _engine.remap_architecture
load_json = _engine.load_json
write_json = _engine.write_json
write_yaml = _engine.write_yaml
_merge_types = _engine.parse_merge_types


def _rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def rehydrate_dfd(
    dfd: dict[str, Any], *, redaction_path: Path | None, merge_types: set[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    return _engine.rehydrate_dfd(
        dfd,
        redaction_path=redaction_path,
        merge_types=merge_types,
        forbidden_patterns=_load_forbidden(redaction_path),
    )


def build_report(
    system: str,
    export_path: Path,
    out_path: Path,
    report: dict[str, Any],
    *,
    arch_changed: bool,
) -> dict[str, Any]:
    return _engine.build_report(
        system, export_path, out_path, report, arch_changed=arch_changed, repository=ROOT
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system", nargs="?", default=DEFAULT_SYSTEM)
    parser.add_argument(
        "--from", dest="source", required=True, help="Precogly editor CycloneDX export"
    )
    parser.add_argument(
        "--out", help="DFD output path (default: system model/base-dfd.cdx.json)"
    )
    parser.add_argument(
        "--report", help="Remap report path (default: build/<system>-dfd-remap.yaml)"
    )
    parser.add_argument(
        "--merge-types",
        default=",".join(DEFAULT_MERGE_TYPES),
        help="Comma-separated asset types to merge by name, preferring system when present",
    )
    parser.add_argument(
        "--strict-conflicts",
        action="store_true",
        help="Fail without updating source files when duplicate fields conflict",
    )
    args = parser.parse_args(argv)

    paths = load_system(args.system)
    if not paths.model_dfd and not args.out:
        print(
            f"FAIL: {args.system} has no model/base-dfd.cdx.json; pass --out",
            file=sys.stderr,
        )
        return 1

    source = Path(args.source)
    if not source.is_absolute():
        source = ROOT / source
    out = Path(args.out) if args.out else paths.model_dfd
    if out is None:
        raise AssertionError("out path must be resolved")
    if not out.is_absolute():
        out = ROOT / out
    report_path = (
        Path(args.report)
        if args.report
        else ROOT / "build" / f"{args.system}-dfd-remap.yaml"
    )
    if not report_path.is_absolute():
        report_path = ROOT / report_path

    rehydrated, details = rehydrate_dfd(
        load_json(source),
        redaction_path=paths.redaction,
        merge_types=_merge_types(args.merge_types),
    )
    if args.strict_conflicts and details["conflicts"]:
        report = build_report(args.system, source, out, details, arch_changed=False)
        write_yaml(report_path, report)
        print(
            f"FAIL: found {len(details['conflicts'])} conflicting duplicate field(s); "
            f"review {_rel(report_path)}.",
            file=sys.stderr,
        )
        return 1
    write_json(out, rehydrated)

    arch_changed = False
    if paths.model_architecture:
        arch = (
            yaml.safe_load(paths.model_architecture.read_text(encoding="utf-8")) or {}
        )
        remapped_arch = remap_architecture(arch, details.get("remap", {}))
        if remapped_arch != arch:
            write_yaml(paths.model_architecture, remapped_arch)
            arch_changed = True

    report = build_report(args.system, source, out, details, arch_changed=arch_changed)
    write_yaml(report_path, report)
    counts = report["summary"]
    print(
        f"Wrote {_rel(out)} and {_rel(report_path)}; "
        f"removed {sum(counts['removed_counts'].values())} duplicate DFD item(s), "
        f"remapped {counts['remapped_refs']} ref(s), scrubbed {counts['scrubbed_fields']} field(s), "
        f"stripped {counts['stripped_editor_fields']} editor-only field(s)."
    )
    if arch_changed:
        print(f"Updated {_rel(paths.model_architecture)} through the same remap.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
