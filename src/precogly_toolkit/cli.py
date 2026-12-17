"""Offline flow-binding validation; never contacts a running service."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _reconciliation_check(args: argparse.Namespace) -> int:
    from functools import partial

    from precogly_toolkit import (
        cui_contracts,
        publication_contracts,
        reconciliation_contracts,
        reconciliation_runner,
        tmbom_validation,
    )

    schemas = args.schemas_dir.resolve()
    forbidden = tmbom_validation.load_forbidden
    publication = publication_contracts.PublicationContract(
        schema_path=schemas / "publication-concurrence.schema.json",
        load_forbidden=forbidden,
    )
    reconciliation = reconciliation_contracts.ReconciliationContract(
        publication=publication,
        proposal_schema_path=schemas / "reconciliation-proposal.schema.json",
        evidence_schema_path=schemas / "reconciliation-evidence.schema.json",
    )
    cui = cui_contracts.CuiContract(
        schema_path=schemas / "cui-provenance.schema.json", load_forbidden=forbidden
    )
    repository = args.repository.resolve()
    contract = reconciliation_runner.ReconciliationRunnerContract(
        repo_root=repository,
        validate_systems=partial(cui_contracts.validate_systems, contract=cui),
        validate_manifest=partial(publication_contracts.validate_manifest, contract=publication),
        validate_proposal=partial(
            reconciliation_contracts.validate_proposal, contract=reconciliation
        ),
        validate_evidence=partial(
            reconciliation_contracts.validate_evidence, contract=reconciliation
        ),
        validate_chain=partial(reconciliation_contracts.validate_chain, contract=reconciliation),
    )
    errors = reconciliation_runner.validate_repository(repository, contract, core=args.core)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("OK - local publication and reconciliation gates valid")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version="%(prog)s 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True)
    flows = commands.add_parser("flow-bindings", help="Validate architecture flow bindings")
    flows.add_argument("--architecture", type=Path, required=True)
    flows.add_argument("--cdx", type=Path, required=True)
    recon = commands.add_parser(
        "reconciliation-check",
        help="Run publication, CUI and reconciliation validators against a repository",
    )
    recon.add_argument("--repository", type=Path, default=Path("."))
    recon.add_argument("--schemas-dir", type=Path, required=True)
    recon.add_argument("--core", type=Path, help="Path to oscal-vault-core checkout")
    args = parser.parse_args(argv)
    if args.command == "reconciliation-check":
        return _reconciliation_check(args)
    from precogly_toolkit.flow_refs import first_blueprint, resolve_flow_bindings

    try:
        architecture = json.loads(args.architecture.read_text(encoding="utf-8"))
        cdx = json.loads(args.cdx.read_text(encoding="utf-8"))
        if not isinstance(architecture, dict) or not isinstance(cdx, dict):
            raise ValueError("architecture and CDX must be JSON objects")
        if not isinstance(architecture.get("flow_bindings", {}), dict):
            raise ValueError("flow_bindings must be a JSON object")
        bindings, errors = resolve_flow_bindings(
            architecture.get("flow_bindings", {}), architecture, first_blueprint(cdx)
        )
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
        print(f"FAIL: invalid input: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"bindings": bindings, "errors": errors}, sort_keys=True))
    return int(bool(errors))
