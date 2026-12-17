"""Run local publication and reconciliation validators in dependency order.

Engine only: no repository paths or consumer validator bindings are hardcoded.
Everything a consumer owns (repository root and validator callables for CUI
sidecars, publication manifests, reconciliation proposals, decision evidence,
and chain completeness) is supplied through a required
:class:`ReconciliationRunnerContract`.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

__all__ = [
    "ReconciliationRunnerContract",
    "_load_validate_overlay",
    "_resolve_tooling_root",
    "main",
    "run_cli",
    "validate_repository",
]


@dataclass(frozen=True)
class ReconciliationRunnerContract:
    """Consumer-supplied repository root and governance validator callables."""

    repo_root: Path
    validate_systems: Callable[..., list[str]]
    validate_manifest: Callable[..., list[str]]
    validate_proposal: Callable[..., list[str]]
    validate_evidence: Callable[..., list[str]]
    validate_chain: Callable[..., list[str]]


def _load_validate_overlay(tooling_root: Path) -> Callable[..., list[str]]:
    # Load by path so a different top-level ``compliance`` package cannot
    # satisfy the reconciliation contract.
    path = Path(tooling_root) / "compliance/lib/reconciliation.py"
    spec = importlib.util.spec_from_file_location("_sspp_core_reconciliation", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.validate_overlay


def _resolve_tooling_root(
    repository: Path,
    core: Path | None = None,
    *,
    fallback_repo_root: Path | None = None,
) -> Path | None:
    if core is not None:
        resolved = Path(core).resolve()
        return resolved if (resolved / "compliance/lib/reconciliation.py").is_file() else None
    candidates = [Path(repository) / "vendor/oscal-vault-core"]
    if fallback_repo_root is not None:
        candidates.append(Path(fallback_repo_root) / "vendor/oscal-vault-core")
    return next(
        (root for root in candidates if (root / "compliance/lib/reconciliation.py").is_file()),
        None,
    )


def validate_repository(
    repository: Path,
    contract: ReconciliationRunnerContract,
    core: Path | None = None,
) -> list[str]:
    """Validate system-owned artifacts while loading schemas from the consumer contract."""
    repository = Path(repository).resolve()
    systems_dir = repository / "data" / "systems"
    if not systems_dir.is_dir():
        return [f"missing system data directory: {systems_dir}"]
    errors = list(contract.validate_systems(systems_dir, require_all=False))
    for system_dir in sorted(systems_dir.iterdir()):
        if not system_dir.is_dir():
            continue
        publication = system_dir / "publication.yaml"
        proposal = system_dir / "reconciliation-proposal.yaml"
        if publication.exists():
            errors.extend(contract.validate_manifest(publication, repository=repository))
        if proposal.exists():
            errors.extend(contract.validate_proposal(proposal, repository=repository))
        for evidence in sorted((system_dir / "reconciliation-evidence").glob("*.yaml")):
            errors.extend(contract.validate_evidence(evidence, repository=repository))
        automation_overlay = system_dir / "reconciliation" / "automation-overlay.yaml"
        if automation_overlay.is_file():
            tooling_root = _resolve_tooling_root(
                repository, core=core, fallback_repo_root=contract.repo_root
            )
            if tooling_root is None:
                errors.append(
                    f"{automation_overlay}: missing compliance/lib/reconciliation.py "
                    "(initialize vendor/oscal-vault-core or pass --core)"
                )
            else:
                validate_overlay = _load_validate_overlay(tooling_root)
                data = yaml.safe_load(automation_overlay.read_text(encoding="utf-8")) or {}
                errors.extend(
                    f"{automation_overlay}: {error}"
                    for error in validate_overlay(data, require_ready=False)
                )
    errors.extend(contract.validate_chain(systems_dir, repository=repository))
    return errors


def run_cli(
    contract: ReconciliationRunnerContract,
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default=".", type=Path)
    parser.add_argument("--core", type=Path, help="Path to oscal-vault-core checkout")
    args = parser.parse_args(argv)
    errors = validate_repository(args.repository.resolve(), contract, core=args.core)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("OK - local publication and reconciliation gates valid")
    return 0


main = run_cli
