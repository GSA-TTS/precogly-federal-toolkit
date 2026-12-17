"""Platform siting scoring engine using weighted right-sizing rubric dimensions.

Engine only: consumers supply the rubric YAML path and residual-control count
lookup through a required :class:`PlatformRubricContract`.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "PlatformRubricContract",
    "PlatformScore",
    "WorkloadProfile",
    "_capability_blockers",
    "_load_yaml",
    "_profile_from_args",
    "_sensitivity_rank",
    "recommend",
    "score_platforms",
    "to_json",
    "to_markdown",
]


@dataclass(frozen=True)
class PlatformRubricContract:
    """Consumer contract for platform selection rubric evaluation."""

    rubric_path: Path
    tier_residuals: Callable[[], Mapping[str, int]]


@dataclass
class WorkloadProfile:
    name: str
    archetype: str
    sensitivity: str
    custom_runtime: bool = False
    persistent_backend: bool = False
    custom_container: bool = False
    specialized_aws: bool = False
    gpu: bool = False
    direct_vpc: bool = False
    non_http: bool = False


@dataclass
class PlatformScore:
    platform: str
    label: str
    viable: bool
    total_score: float
    compliance_score: float
    velocity_score: float
    operations_score: float
    workload_fit_score: float
    cost_portability_score: float
    residual_controls: int | None
    blockers: list[str]
    notes: list[str]


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text()) or {}


def _sensitivity_rank(rubric: dict[str, Any], value: str) -> int:
    order = rubric.get("sensitivity_order", ["public", "moderate", "high"])
    try:
        return order.index(value)
    except ValueError:
        raise ValueError(f"unknown sensitivity: {value}") from None


def _profile_from_args(args: argparse.Namespace) -> WorkloadProfile:
    if getattr(args, "profile", None):
        data = _load_yaml(Path(args.profile))
        return WorkloadProfile(
            name=str(data.get("name") or data.get("slug") or "workload"),
            archetype=str(data.get("archetype", "web-app")),
            sensitivity=str(data.get("sensitivity", "moderate")),
            custom_runtime=bool(data.get("custom_runtime", False)),
            persistent_backend=bool(data.get("persistent_backend", False)),
            custom_container=bool(data.get("custom_container", False)),
            specialized_aws=bool(data.get("specialized_aws", False)),
            gpu=bool(data.get("gpu", False)),
            direct_vpc=bool(data.get("direct_vpc", False)),
            non_http=bool(data.get("non_http", False)),
        )
    return WorkloadProfile(
        name=args.name,
        archetype=args.archetype,
        sensitivity=args.sensitivity,
        custom_runtime=args.custom_runtime,
        persistent_backend=args.persistent_backend,
        custom_container=args.custom_container,
        specialized_aws=args.specialized_aws,
        gpu=args.gpu,
        direct_vpc=args.direct_vpc,
        non_http=args.non_http,
    )


def _capability_blockers(profile: WorkloadProfile, platform: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    capabilities = platform.get("capabilities", {})
    required = {
        "custom_runtime": profile.custom_runtime,
        "persistent_backend": profile.persistent_backend,
        "custom_container": profile.custom_container,
        "specialized_aws": profile.specialized_aws,
        "gpu": profile.gpu,
        "direct_vpc": profile.direct_vpc,
        "non_http": profile.non_http,
    }
    for capability, needed in required.items():
        if needed and not capabilities.get(capability, False):
            blockers.append(f"requires {capability.replace('_', ' ')}")
    return blockers


def score_platforms(
    profile: WorkloadProfile,
    rubric: dict[str, Any] | None = None,
    *,
    contract: PlatformRubricContract,
) -> list[PlatformScore]:
    loaded_rubric = rubric or _load_yaml(contract.rubric_path)
    weights = loaded_rubric["weights"]
    residuals = contract.tier_residuals()
    max_residual = max(residuals.values()) if residuals else 1
    scores: list[PlatformScore] = []

    profile_sensitivity = _sensitivity_rank(loaded_rubric, profile.sensitivity)
    for slug, platform in loaded_rubric["platforms"].items():
        notes: list[str] = []
        blockers = _capability_blockers(profile, platform)
        if profile.archetype not in platform.get("archetypes", []):
            notes.append(f"archetype mismatch: {profile.archetype}")
        max_sensitivity = _sensitivity_rank(
            loaded_rubric, str(platform.get("max_sensitivity", "moderate"))
        )
        if profile_sensitivity > max_sensitivity:
            blockers.append(f"sensitivity exceeds {platform.get('max_sensitivity')} boundary")

        residual = residuals.get(slug)
        residual_penalty = (residual or 0) / max_residual if residual is not None else 1.0
        compliance_score = max(0.0, 5.0 * (1.0 - residual_penalty))
        velocity_score = float(platform.get("self_service_score", 0))
        operations_score = float(platform.get("operations_score", 0))
        cost_score = float(platform.get("cost_portability_score", 0))
        workload_fit_score = 5.0 if profile.archetype in platform.get("archetypes", []) else 2.0
        if blockers:
            workload_fit_score = 0.0

        total = (
            compliance_score * weights["compliance"]
            + velocity_score * weights["velocity"]
            + operations_score * weights["operations"]
            + workload_fit_score * weights["workload_fit"]
            + cost_score * weights["cost_portability"]
        ) / 5.0
        if blockers:
            total = min(total, 49.0)

        scores.append(
            PlatformScore(
                platform=slug,
                label=str(platform["label"]),
                viable=not blockers,
                total_score=round(total, 1),
                compliance_score=round(compliance_score, 1),
                velocity_score=velocity_score,
                operations_score=operations_score,
                workload_fit_score=workload_fit_score,
                cost_portability_score=cost_score,
                residual_controls=residual,
                blockers=blockers,
                notes=notes,
            )
        )
    return sorted(
        scores,
        key=lambda s: (not s.viable, -s.total_score, s.residual_controls or 9999),
    )


def recommend(profile: WorkloadProfile, scores: list[PlatformScore]) -> PlatformScore:
    for score in scores:
        if score.viable:
            return score
    return scores[0]


def to_markdown(profile: WorkloadProfile, scores: list[PlatformScore]) -> str:
    rec = recommend(profile, scores)
    lines = [
        "# Platform Selection Rubric Result",
        "",
        f"**Workload:** {profile.name}",
        f"**Archetype:** `{profile.archetype}`",
        f"**Sensitivity:** `{profile.sensitivity}`",
        f"**Recommended platform:** `{rec.platform}` — {rec.label}",
        "",
        "| Platform | Viable | Score | Residual controls | Blockers / notes |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for score in scores:
        details = "; ".join(score.blockers + score.notes) or "-"
        residual = "-" if score.residual_controls is None else str(score.residual_controls)
        lines.append(
            f"| `{score.platform}` — {score.label} | {'yes' if score.viable else 'no'} | "
            f"{score.total_score:0.1f} | {residual} | {details} |"
        )
    lines.extend(
        [
            "",
            "## Methodology",
            "",
            "Scores use the weighted dimensions in `data/platform-selection-rubric.yaml`: compliance, developer velocity, operational burden, workload fit, and cost/portability. Residual-control counts are loaded from `scripts/analysis/residual_controls_by_tier.py` so the recommendation changes when the tier CRM changes.",
        ]
    )
    return "\n".join(lines)


def to_json(profile: WorkloadProfile, scores: list[PlatformScore]) -> str:
    return json.dumps(
        {
            "profile": asdict(profile),
            "recommendation": asdict(recommend(profile, scores)),
            "scores": [asdict(score) for score in scores],
        },
        indent=2,
    )
