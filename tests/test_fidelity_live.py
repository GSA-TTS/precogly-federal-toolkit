"""Engine tests for live Precogly API fidelity reporting (synthetic fake session)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
import yaml

from precogly_toolkit import fidelity_live as fl


class _Response:
    def __init__(self, payload: Any) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> Any:
        return self._payload


class _Session:
    def __init__(self, routes: dict[str, Any]) -> None:
        self.routes = routes

    def get(self, url: str) -> _Response:
        for suffix, payload in self.routes.items():
            if url.endswith(suffix):
                return _Response(payload)
        raise RuntimeError(f"no route for {url}")


def _contract(tmp_path: Path, session: Any = None, **overrides: Any) -> fl.FidelityLiveContract:
    values: dict[str, Any] = {
        "repo_root": tmp_path,
        "systems_dir": tmp_path / "systems",
        "default_api_url": "http://localhost:0",
        "default_thresholds": {"nist_id_pct": 100, "prose_pct": 100},
        "load_token": lambda: "synthetic-token",
        "make_session": lambda token: session,
    }
    values.update(overrides)
    return fl.FidelityLiveContract(**values)


def _sidecar(contract: fl.FidelityLiveContract, name: str, tm_id: int) -> None:
    folder = contract.systems_dir / name
    folder.mkdir(parents=True)
    (folder / "sidecar.yaml").write_text(
        yaml.safe_dump({"threat_model": {"id": tm_id}}), encoding="utf-8"
    )


CONTROLS = [
    {
        "countermeasureNameDisplay": "Control one",
        "evidenceUrl": "http://localhost/e",
        "formatMetadata": {"cyclonedx": {"ctrlId": "AC-2"}},
    },
    {"countermeasureNameDisplay": "", "isInherited": True},
]
ROUTES = {
    "/api/countermeasures/?threat_model=7": CONTROLS,
    "/api/threat-models/7/threats/": {"totalCount": 3},
    "/api/threat-models/7/": {"dfds": [1, 2]},
    "/api/flows/?threat_model=7": [1],
}


def test_contract_is_required_and_frozen(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        fl.FidelityLiveContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        fl.main()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).default_api_url = "x"  # type: ignore[misc]


def test_analyze_system_and_thresholds(tmp_path: Path) -> None:
    row = fl.analyze_system(_Session(ROUTES), "", "sys", 7)
    assert row["controls"] == 2
    assert (row["nist_id"], row["prose"], row["inherited"], row["evidence_url"]) == (1, 1, 1, 1)
    assert (row["scenarios"], row["dfds"], row["flows"]) == (3, 2, 1)
    violations = fl.check_thresholds([row], {"nist_id_pct": 100, "prose_pct": 40})
    assert violations == ["sys: nist_id 50% < 100%"]
    assert fl.pct(0, 0) == "n/a"


def test_analyze_system_reports_fetch_error(tmp_path: Path) -> None:
    row = fl.analyze_system(_Session({}), "", "sys", 7)
    assert row["controls"] == 0 and "error" in row


def test_main_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    contract = _contract(tmp_path, session=_Session(ROUTES))
    with pytest.raises(SystemExit):
        fl.main(contract, [])  # no sidecars
    _sidecar(contract, "sys", 7)
    with pytest.raises(SystemExit) as failed:
        fl.main(contract, [])
    assert failed.value.code == 1
    assert "Threshold violations" in capsys.readouterr().out
    fl.main(contract, ["--no-thresholds", "--system", "sys"])
    assert "TOTAL" in capsys.readouterr().out
