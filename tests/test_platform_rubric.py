"""Synthetic engine tests for platform_rubric."""

from __future__ import annotations

import argparse
import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
import yaml

from precogly_toolkit import platform_rubric as pr


def _rubric_dict() -> dict:
    return {
        "sensitivity_order": ["public", "moderate", "high"],
        "weights": {
            "compliance": 30,
            "velocity": 25,
            "operations": 20,
            "workload_fit": 15,
            "cost_portability": 10,
        },
        "platforms": {
            "gsa-pages": {
                "label": "GSA Pages",
                "max_sensitivity": "public",
                "archetypes": ["static-site"],
                "self_service_score": 5,
                "operations_score": 5,
                "cost_portability_score": 5,
                "capabilities": {},
            },
            "cloud-gov": {
                "label": "cloud.gov PaaS",
                "max_sensitivity": "moderate",
                "archetypes": ["web-app", "rest-api"],
                "self_service_score": 5,
                "operations_score": 4,
                "cost_portability_score": 4,
                "capabilities": {"persistent_backend": True},
            },
            "cloud-gov-workshop": {
                "label": "cloud.gov Workshop",
                "max_sensitivity": "moderate",
                "archetypes": ["container-service", "web-app"],
                "self_service_score": 4,
                "operations_score": 4,
                "cost_portability_score": 4,
                "capabilities": {
                    "persistent_backend": True,
                    "custom_container": True,
                },
            },
        },
    }


def _contract(tmp_path: Path) -> pr.PlatformRubricContract:
    rubric_path = tmp_path / "rubric.yaml"
    rubric_path.write_text(yaml.safe_dump(_rubric_dict()))
    return pr.PlatformRubricContract(
        rubric_path=rubric_path,
        tier_residuals=lambda: {
            "gsa-pages": 0,
            "cloud-gov": 10,
            "cloud-gov-workshop": 10,
        },
    )


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        pr.PlatformRubricContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.rubric_path = tmp_path / "other.yaml"  # type: ignore[misc]


def test_score_recommend_and_renderers(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    static_profile = pr.WorkloadProfile(
        name="Public Docs",
        archetype="static-site",
        sensitivity="public",
    )
    scores = pr.score_platforms(static_profile, contract=contract)
    rec = pr.recommend(static_profile, scores)
    assert rec.platform == "gsa-pages"
    assert rec.viable
    assert rec.residual_controls == 0

    container_profile = pr.WorkloadProfile(
        name="Container API",
        archetype="container-service",
        sensitivity="moderate",
        custom_container=True,
    )
    c_scores = pr.score_platforms(container_profile, contract=contract)
    c_rec = pr.recommend(container_profile, c_scores)
    assert c_rec.platform == "cloud-gov-workshop"

    md = pr.to_markdown(container_profile, c_scores)
    assert "**Recommended platform:** `cloud-gov-workshop`" in md

    payload = json.loads(pr.to_json(container_profile, c_scores))
    assert payload["recommendation"]["platform"] == "cloud-gov-workshop"


def test_profile_from_args_yaml(tmp_path: Path) -> None:
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        yaml.safe_dump(
            {
                "name": "Demo Service",
                "archetype": "web-app",
                "sensitivity": "moderate",
                "persistent_backend": True,
            }
        )
    )
    ns = argparse.Namespace(profile=str(profile_path))
    prof = pr._profile_from_args(ns)
    assert prof.name == "Demo Service"
    assert prof.persistent_backend is True
