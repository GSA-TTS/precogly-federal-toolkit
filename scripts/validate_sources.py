#!/usr/bin/env python3
"""Validate source DFD and architecture bindings before generation.

Legacy CLI over the installed source-validation engine
(``precogly_toolkit.source_validation``).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCHEMAS = ROOT / "schemas"
AUTH_CATALOG = ROOT / "data" / "catalog" / "flow-auth-mechanisms.yaml"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from precogly_toolkit import source_validation as _core  # noqa: E402
from systems.loader import DEFAULT_SYSTEM, SystemPaths, load_system  # noqa: E402
from systems.provider_workload import (  # noqa: E402
    ProviderWorkloadError,
    build_provider_workload,
    load_provider_workload,
    validate_example_system_options,
)
from validate import _load_forbidden  # noqa: E402

RISK_LEVELS = _core.RISK_LEVELS
SourceValidationContract = _core.SourceValidationContract
_load_json = _core.load_json
_load_yaml = _core.load_yaml

CONTRACT = SourceValidationContract(
    repository=ROOT,
    schemas_dir=SCHEMAS,
    auth_catalog_path=AUTH_CATALOG,
    load_forbidden=lambda redaction, cui=None: _load_forbidden(redaction, cui),
    load_provider_workload=load_provider_workload,
    build_provider_workload=build_provider_workload,
    validate_options=validate_example_system_options,
)


def _rel(path: Path) -> str:
    return _core._rel(path, ROOT)


def _schema_errors(payload: dict[str, Any], schema_name: str, source: Path) -> list[str]:
    return _core.schema_errors(
        payload, schema_name, source, schemas_dir=SCHEMAS, repository=ROOT
    )


def validate_dfd(
    dfd: dict[str, Any], *, source: Path
) -> tuple[set[str], set[str], set[str], list[str]]:
    return _core.validate_dfd(dfd, source=source, repository=ROOT)


def validate_architecture(
    arch: dict[str, Any],
    *,
    source: Path,
    dfd: dict[str, Any] | None = None,
    asset_refs: set[str],
    zone_refs: set[str],
    flow_refs: set[str],
) -> tuple[list[str], list[str]]:
    return _core.validate_architecture(
        arch,
        source=source,
        dfd=dfd,
        asset_refs=asset_refs,
        zone_refs=zone_refs,
        flow_refs=flow_refs,
        auth_catalog_path=AUTH_CATALOG,
        repository=ROOT,
    )


def validate_sources(paths: SystemPaths) -> tuple[list[str], list[str]]:
    return _core.validate_sources(paths, CONTRACT)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system", default=DEFAULT_SYSTEM)
    args = parser.parse_args(argv)

    errors, warnings = validate_sources(load_system(args.system))
    for warning in warnings:
        print(f"WARN: {warning}", file=sys.stderr)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"OK - source DFD and architecture bindings valid for {args.system}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
