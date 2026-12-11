#!/usr/bin/env python3
"""Render system assets and user roles from per-system sources.

Legacy CLI over the installed profile engine (``precogly_toolkit.system_profile``).
This shim binds the repository root and the system loader.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
ROOT = SCRIPTS.parent

if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from precogly_toolkit import system_profile as _engine  # noqa: E402
from systems.loader import DEFAULT_SYSTEM, load_system  # noqa: E402

ASSETS_START = _engine.ASSETS_START
ASSETS_END = _engine.ASSETS_END
ROLES_START = _engine.ROLES_START
ROLES_END = _engine.ROLES_END
load_json = _engine.load_json
load_yaml = _engine.load_yaml
system_assets = _engine.system_assets
user_roles = _engine.user_roles
render_markdown = _engine.render_markdown
build_profile = _engine.build_profile
sync_document = _engine.sync_document
document_is_current = _engine.document_is_current


def _rel(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system", nargs="?", default=DEFAULT_SYSTEM)
    parser.add_argument(
        "--out", help="Output path (default: build/<system>-system-profile.md)"
    )
    parser.add_argument(
        "--sync-doc", type=Path, help="Update marked tables in a document"
    )
    parser.add_argument(
        "--check-doc", type=Path, help="Fail when marked tables differ from sources"
    )
    args = parser.parse_args(argv)

    paths = load_system(args.system)
    if args.sync_doc or args.check_doc:
        doc = args.sync_doc or args.check_doc
        if not doc.is_absolute():
            doc = ROOT / doc
        current = doc.read_text(encoding="utf-8")
        profile = build_profile(paths)
        if args.check_doc:
            if not document_is_current(current, profile):
                print(f"FAIL: {_rel(doc)} profile tables are stale", file=sys.stderr)
                return 1
            print(f"OK - {_rel(doc)} profile tables match source data.")
            return 0
        updated = sync_document(current, profile)
        doc.write_text(updated, encoding="utf-8")
        print(f"Updated {_rel(doc)}")
        return 0
    out = (
        Path(args.out)
        if args.out
        else ROOT / "build" / f"{args.system}-system-profile.md"
    )
    if not out.is_absolute():
        out = ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_profile(paths), encoding="utf-8")
    print(f"Wrote {_rel(out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
