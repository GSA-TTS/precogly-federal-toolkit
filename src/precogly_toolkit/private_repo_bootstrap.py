"""Validate a private system repository before local reconciliation checks run.

Engine only: no hardcoded required file or directory lists. Everything a
consumer owns (required system-level artifact filenames and required repository
directory paths) is supplied through a required
:class:`PrivateRepoBootstrapContract`.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

__all__ = [
    "PrivateRepoBootstrapContract",
    "main",
    "run_cli",
    "validate_layout",
]


@dataclass(frozen=True)
class PrivateRepoBootstrapContract:
    """Consumer-supplied required system files and repository directories."""

    required_system_files: tuple[str, ...]
    required_repo_dirs: tuple[str, ...]


def validate_layout(
    repository: Path,
    system_slug: str,
    contract: PrivateRepoBootstrapContract,
) -> list[str]:
    """Return layout errors without reading source documents or contacting a forge."""
    errors: list[str] = []
    repo = Path(repository)
    system_dir = repo / "data" / "systems" / system_slug
    for name in contract.required_system_files:
        if not (system_dir / name).is_file():
            errors.append(f"missing required system artifact: data/systems/{system_slug}/{name}")
    for name in contract.required_repo_dirs:
        if not (repo / name).is_dir():
            errors.append(f"missing required repository directory: {name}")
    return errors


def run_cli(
    contract: PrivateRepoBootstrapContract,
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("system_slug")
    parser.add_argument("--repository", default=".", type=Path)
    args = parser.parse_args(argv)
    errors = validate_layout(args.repository.resolve(), args.system_slug, contract)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("OK - private system repository layout is ready for local validation")
    return 0


main = run_cli
