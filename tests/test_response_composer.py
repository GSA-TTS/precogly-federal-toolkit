from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit.response_composer import (
    ResponseComposerContract,
    compose,
    run_cli,
)


def _contract(tmp_path: Path) -> ResponseComposerContract:
    return ResponseComposerContract(
        components_dir=tmp_path / "components",
        seeds_dir=tmp_path / "seeds",
        responses_dir=tmp_path / "responses",
        load_system=lambda slug: SimpleNamespace(
            root=tmp_path / "systems" / slug,
            seed=tmp_path / "systems" / slug / "seed.yaml",
        ),
    )


def test_contract_requires_consumer_values(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        ResponseComposerContract()  # type: ignore[call-arg]
    contract = _contract(tmp_path)
    with pytest.raises(FrozenInstanceError):
        contract.components_dir = tmp_path / "other"  # type: ignore[misc]


def test_compose_and_cli(tmp_path: Path) -> None:
    contract = _contract(tmp_path)
    comp = contract.components_dir / "platform" / "example.yaml"
    comp.parent.mkdir(parents=True)
    comp.write_text(
        yaml.safe_dump(
            {
                "params": {"env": {"default": "prod"}},
                "controls": {
                    "ac-02": [
                        {
                            "part": "a",
                            "implementation": "Accounts are managed in {env}.",
                        }
                    ]
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    seed = tmp_path / "systems" / "alpha" / "seed.yaml"
    seed.parent.mkdir(parents=True)
    seed.write_text(
        yaml.safe_dump(
            {
                "system": "alpha",
                "response_defaults": {"implementation_status": "planned"},
                "control_metadata": {"AC-2": {"responsible_roles": ["system-owner"]}},
                "components": [{"id": "platform/example", "params": {"env": "staging"}}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    out = tmp_path / "systems" / "alpha" / "responses.yaml"
    result = compose(seed, out, contract)
    assert result["controls"] == 1
    data = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert "staging" in data["responses"]["AC-2"][0]["implementation"]
    assert data["response_defaults"]["implementation_status"] == "planned"
    assert run_cli(contract, ["--system", "alpha"]) == 0
