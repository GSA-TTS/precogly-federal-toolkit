"""Engine tests for the Precogly pack seeder (synthetic pack, contract and subprocess stubs)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
import uuid
import zlib
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from precogly_toolkit import precogly_seed as seed


def _catalog():
    reqs = {
        "ac-1": {"identifier": "AC-1", "text": "Policy.", "title": "Policy and Procedures"},
        "ac-2": {"identifier": "AC-2", "text": "", "title": "Account Management"},
    }
    return SimpleNamespace(catalog_control_ids=lambda: list(reqs), requirement=reqs.__getitem__)


def _contract(tmp_path: Path, **overrides) -> seed.SeedContract:
    pack = tmp_path / "pack.yaml"
    if not pack.exists():
        pack.write_text(
            yaml.safe_dump(
                {"pack": {"slug": "synthetic"}, "frameworks": [{"slug": "fw", "requirements": []}]}
            )
        )
    values = {
        "pack_yaml": pack,
        "pack_dir_name": "synthetic-pack",
        "container": "synthetic-backend",
        "task_prefix": "seed-synthetic",
        "load_catalog": _catalog,
    }
    values.update(overrides)
    return seed.SeedContract(**values)


def test_contract_requires_explicit_consumer_values(tmp_path):
    with pytest.raises(TypeError):
        seed.SeedContract()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _contract(tmp_path).container = "x"  # type: ignore[misc]


def test_snippet_embeds_round_trippable_pack_under_the_contract_name(tmp_path):
    pack = b"pack:\n  name: synthetic\n"
    encoded = base64.b64encode(pack).decode()
    snippet = seed.build_django_snippet(encoded, _contract(tmp_path))
    assert f"PACK_B64 = {json.dumps(encoded)}" in snippet
    assert 'Path(tmp) / "synthetic-pack"' in snippet
    assert "import_pack_from_path(p, force=True)" in snippet
    assert base64.b64decode(encoded) == pack


def test_full_catalog_pack_replaces_requirements_and_keeps_metadata(tmp_path):
    contract = _contract(tmp_path)
    pack = yaml.safe_load(seed.full_catalog_pack_bytes(contract))
    assert pack["pack"] == {"slug": "synthetic"}
    assert pack["frameworks"][0]["slug"] == "fw"
    assert pack["frameworks"][0]["requirements"] == [
        {"section_code": "AC-1", "description": "Policy."},
        {"section_code": "AC-2", "description": "Account Management"},
    ]


def test_full_catalog_is_none_without_a_catalog(tmp_path):
    assert seed.full_catalog_pack_bytes(_contract(tmp_path, load_catalog=lambda: None)) is None


@pytest.mark.parametrize(
    ("probe_rc", "workdir"), [(0, "/app/backend"), (1, "/app")], ids=["current", "older"]
)
def test_run_docker_sends_the_snippet_over_stdin(monkeypatch, tmp_path, probe_rc, workdir):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        if "test" in cmd:
            return subprocess.CompletedProcess(cmd, probe_rc, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="seeded\n", stderr="")

    monkeypatch.setattr(seed.subprocess, "run", fake_run)
    assert seed.run_docker("print('seed')", _contract(tmp_path)) == "seeded"
    probe, run = calls
    assert probe[0] == [
        "docker", "exec", "synthetic-backend", "test", "-f", "/app/backend/manage.py",
    ]  # fmt: skip
    assert run == (
        [
            "docker", "exec", "-i", "-w", workdir, "synthetic-backend",
            "python", "manage.py", "shell",
        ],
        {"input": "print('seed')", "capture_output": True, "text": True},
    )  # fmt: skip
    assert "-c" not in run[0]


def test_container_runtime_falls_back_to_podman(monkeypatch):
    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd[0])
        if cmd[0] == "docker":
            raise FileNotFoundError
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(seed.subprocess, "run", fake_run)
    assert seed.run_container(["ps"]).returncode == 0
    assert seen == ["docker", "podman"]


def test_run_docker_exits_and_preserves_stderr(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        seed.subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, 7, stdout="", stderr="container unavailable"
        ),
    )
    with pytest.raises(SystemExit, match="7"):
        seed.run_docker("print('seed')", _contract(tmp_path))
    assert "container unavailable" in capsys.readouterr().err


def _capture_cf(monkeypatch, tmp_path, snippet):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="submitted", stderr="")

    monkeypatch.setattr(seed.subprocess, "run", fake_run)
    assert seed.run_cf(snippet, "synthetic-app", _contract(tmp_path)) == ""
    assert len(calls) == 1
    return calls[0]


def test_run_cf_uses_base64_payload_and_contract_task_name(monkeypatch, tmp_path, capsys):
    class FixedUUID:
        hex = "0123456789abcdef"

    monkeypatch.setattr(uuid, "uuid4", FixedUUID)
    snippet = 'print("line\\path")\n'
    payload = base64.b64encode(zlib.compress(snippet.encode(), 9)).decode()
    cmd = _capture_cf(monkeypatch, tmp_path, snippet)
    assert cmd == [
        "cf",
        "run-task",
        "synthetic-app",
        "--command",
        (
            'python manage.py shell -c "import base64,zlib;'
            f"exec(zlib.decompress(base64.b64decode('{payload}')).decode(),{{}})\""
        ),
        "--name",
        "seed-synthetic-01234567",
        "--memory",
        "256M",
    ]
    out = capsys.readouterr().out
    assert "Submitting CF task: seed-synthetic-01234567" in out
    assert "cf logs synthetic-app --recent | grep seed-synthetic-01234567" in out


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_run_cf_command_executes_multiline_snippet_under_a_shell(monkeypatch, tmp_path):
    snippet = (
        "import json\n"
        "with open(__import__('os').devnull) as fh:\n"
        '    print(json.dumps({"q": "a\\"b", "bs": "c\\\\d", "s": \'x$y`z\'}))\n'
    )
    real_run = subprocess.run
    cmd = _capture_cf(monkeypatch, tmp_path, snippet)
    command = cmd[cmd.index("--command") + 1]
    command = command.replace("python manage.py shell -c", f"{sys.executable} -c", 1)
    result = real_run(["bash", "-c", command], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"q": 'a"b', "bs": "c\\d", "s": "x$y`z"}


def test_run_cf_rejects_command_over_cf_limit(monkeypatch, tmp_path, capsys):
    def fail_run(*args, **kwargs):
        raise AssertionError("cf must not be invoked")

    monkeypatch.setattr(seed.subprocess, "run", fail_run)
    incompressible = base64.b64encode(os.urandom(8192)).decode()
    with pytest.raises(SystemExit, match="1"):
        seed.run_cf(f"x = {incompressible!r}", "synthetic-app", _contract(tmp_path))
    assert f"allows at most {seed.CF_COMMAND_MAX_LENGTH}" in capsys.readouterr().err


def test_run_cf_exits_and_preserves_stderr(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        seed.subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, 9, stdout="", stderr="CF unavailable"
        ),
    )
    with pytest.raises(SystemExit, match="9"):
        seed.run_cf("print('seed')", "synthetic-app", _contract(tmp_path))
    assert "CF unavailable" in capsys.readouterr().err
