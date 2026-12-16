"""Plan idempotent Precogly CDX imports without touching the API.

The planner compares local CDX artifacts to an exported threat-model list and emits
create/skip/replace decisions. It is intentionally offline so destructive reimport behavior can be
reviewed before any live API call is made.

Engine only: no repository paths, system names or API access. Everything a consumer owns (where
built artifacts live, the primary artifact and the ordered portfolio of system slugs) is supplied
through a required :class:`ImportPlanContract`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ImportPlanContract:
    """Everything the import planner needs from its consumer."""

    systems_root: Path
    primary_artifact: Path
    portfolio_slugs: tuple[str, ...]


@dataclass(frozen=True)
class ImportArtifact:
    path: str
    name: str
    sha256: str
    controls: int
    threats: int


@dataclass(frozen=True)
class ImportDecision:
    action: str
    name: str
    path: str
    existing_ids: list[int]
    reason: str
    sha256: str
    controls: int
    threats: int


def load_json(path: Path) -> Any:
    return json.loads(path.read_text())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def threat_count(cdx: dict[str, Any]) -> int:
    threats = cdx.get("threats", {})
    if isinstance(threats, dict):
        return len(threats.get("threats", []) or [])
    if isinstance(threats, list):
        return len(threats)
    return 0


def artifact_from_cdx(path: Path) -> ImportArtifact:
    cdx = load_json(path)
    blueprints = cdx.get("blueprints") or []
    name = (blueprints[0] if blueprints else {}).get("name") or path.stem
    return ImportArtifact(
        path=str(path),
        name=str(name),
        sha256=sha256_file(path),
        controls=len(cdx.get("controls", []) or []),
        threats=threat_count(cdx),
    )


def discover_artifacts(
    contract: ImportPlanContract,
    *,
    include_primary: bool = True,
    systems_root: Path | None = None,
) -> list[Path]:
    root = contract.systems_root if systems_root is None else systems_root
    artifacts: list[Path] = []
    if include_primary and contract.primary_artifact.exists():
        artifacts.append(contract.primary_artifact)
    if root.exists():
        for child in sorted(root.iterdir()):
            if not child.is_dir():
                continue
            candidate = child / f"{child.name}.cdx.json"
            if candidate.exists():
                artifacts.append(candidate)
    return artifacts


def resolve_paths(
    contract: ImportPlanContract,
    *,
    artifacts: list[str] | None = None,
    slugs: list[str] | None = None,
    portfolio: bool = False,
    include_all: bool = False,
    include_primary: bool = False,
) -> list[Path]:
    """Resolve the CDX artifacts to plan; raises FileNotFoundError when any is missing."""
    root = contract.systems_root
    paths: list[Path] = []
    if artifacts:
        paths.extend(Path(p) for p in artifacts)
    if slugs:
        paths.extend(root / slug / f"{slug}.cdx.json" for slug in slugs)
    if portfolio:
        paths.extend(root / slug / f"{slug}.cdx.json" for slug in contract.portfolio_slugs)
    if include_all or not paths:
        paths.extend(discover_artifacts(contract, include_primary=include_primary or not slugs))
    elif include_primary:
        paths.append(contract.primary_artifact)

    missing = [str(path) for path in paths if not path.exists()]
    if missing:
        raise FileNotFoundError(f"Missing CDX artifact(s): {', '.join(missing)}")
    return paths


def normalize_threat_models(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        if isinstance(raw.get("results"), list):
            return raw["results"]
        if isinstance(raw.get("threat_models"), list):
            return raw["threat_models"]
    if isinstance(raw, list):
        return raw
    raise ValueError("existing threat-model export must be a list or contain results/threat_models")


def existing_by_name(
    existing: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    by_name: dict[str, list[dict[str, Any]]] = {}
    for tm in existing:
        name = str(tm.get("name") or "").lower().strip()
        if not name:
            continue
        by_name.setdefault(name, []).append(tm)
    return by_name


def plan_imports(
    artifacts: list[ImportArtifact],
    existing: list[dict[str, Any]],
    *,
    replace: bool = False,
) -> list[ImportDecision]:
    by_name = existing_by_name(existing)
    decisions: list[ImportDecision] = []
    for artifact in artifacts:
        matches = by_name.get(artifact.name.lower().strip(), [])
        ids = [int(tm["id"]) for tm in matches if tm.get("id") is not None]
        if not matches:
            action = "create"
            reason = "no existing threat model with matching name"
        elif replace:
            action = "replace"
            reason = "matching threat model exists and replace was requested"
        else:
            action = "skip"
            reason = "matching threat model exists; use replace to reimport"
        decisions.append(
            ImportDecision(
                action=action,
                name=artifact.name,
                path=artifact.path,
                existing_ids=ids,
                reason=reason,
                sha256=artifact.sha256,
                controls=artifact.controls,
                threats=artifact.threats,
            )
        )
    return decisions


def load_existing(path: str | None) -> list[dict[str, Any]]:
    if not path:
        return []
    return normalize_threat_models(load_json(Path(path)))


def render_plan(decisions: list[ImportDecision]) -> str:
    return json.dumps({"decisions": [asdict(decision) for decision in decisions]}, indent=2) + "\n"
