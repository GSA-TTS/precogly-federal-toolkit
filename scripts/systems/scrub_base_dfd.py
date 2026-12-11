#!/usr/bin/env python3
# isort: skip_file
"""Scrub editor-injected sensitive fields from a system base DFD.

Legacy CLI over the installed scrub engine (``precogly_toolkit.dfd_scrub``). This
shim binds the repository's forbidden-pattern policy (``validate._load_forbidden``).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
ROOT = SCRIPTS.parent

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from validate import _load_forbidden  # noqa: E402

from precogly_toolkit import dfd_scrub as _engine  # noqa: E402
from systems.loader import DEFAULT_SYSTEM, load_system  # noqa: E402

DEFAULT_FIELDS = _engine.DEFAULT_FIELDS
Finding = _engine.Finding


def _rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def scrub_dfd(
    dfd: dict[str, Any], *, redaction_path: Path | None = None
) -> tuple[dict[str, Any], list[Finding]]:
    return _engine.scrub_dfd(
        dfd,
        redaction_path=redaction_path,
        forbidden_patterns=_load_forbidden(redaction_path),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system", nargs="?", default=DEFAULT_SYSTEM)
    parser.add_argument(
        "--check", action="store_true", help="fail if scrubbing would change the file"
    )
    args = parser.parse_args(argv)

    paths = load_system(args.system)
    if not paths.model_dfd:
        print(f"FAIL: {args.system} has no model/base-dfd.cdx.json", file=sys.stderr)
        return 1

    with paths.model_dfd.open(encoding="utf-8") as f:
        dfd = json.load(f)
    scrubbed, findings = scrub_dfd(dfd, redaction_path=paths.redaction)

    if findings:
        for finding in findings:
            print(f"{finding.action}: {finding.path} ({finding.label})")
        if args.check:
            print(
                f"FAIL: {_rel(paths.model_dfd)} needs pre-generation DFD scrubbing",
                file=sys.stderr,
            )
            return 1
        with paths.model_dfd.open("w", encoding="utf-8") as f:
            json.dump(scrubbed, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(f"Wrote scrubbed {_rel(paths.model_dfd)}")
        return 0

    print(f"OK: {_rel(paths.model_dfd)} needs no DFD scrubbing")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
