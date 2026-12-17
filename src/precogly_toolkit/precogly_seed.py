"""Deploy a compliance pack to a Precogly instance through its Django shell.

Engine only: no repository paths, container or application names, pack contents or catalog
sources. Everything a consumer owns (the pack file, the pack directory name used inside the
instance, the container and task naming, and the loader for the optional full control catalog) is
supplied through a required :class:`SeedContract`. Two backends are supported: a local container
runtime (``docker``, falling back to ``podman``) and a Cloud Foundry run-task.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Cloud Controller limit on `cf run-task --command` (COMMAND_MAX_LENGTH).
CF_COMMAND_MAX_LENGTH = 4096


@dataclass(frozen=True)
class SeedContract:
    """Everything the pack seeder needs from its consumer.

    ``load_catalog`` returns the control-catalog module (exposing ``catalog_control_ids()`` and
    ``requirement(id)``), or ``None`` when no full catalog is available.
    """

    pack_yaml: Path
    pack_dir_name: str
    container: str
    task_prefix: str
    load_catalog: Callable[[], Any | None]


def full_catalog_pack_bytes(contract: SeedContract) -> bytes | None:
    """The shipped pack with every control of the full catalog.

    The checked-in pack may list only the requirements observed in one earlier set of parsed
    files, so a system citing any other control imports with no framework link. Returns None
    when the consumer has no full catalog.
    """
    catalog = contract.load_catalog()
    if catalog is None:
        return None
    import yaml

    pack = yaml.safe_load(contract.pack_yaml.read_text(encoding="utf-8"))
    pack["frameworks"][0]["requirements"] = [
        {
            "section_code": req["identifier"],
            "description": req.get("text") or req["title"],
        }
        for req in map(catalog.requirement, catalog.catalog_control_ids())
    ]
    return yaml.safe_dump(pack, sort_keys=False, allow_unicode=True).encode("utf-8")


def build_django_snippet(pack_b64: str, contract: SeedContract) -> str:
    return f"""
import base64, tempfile, json
from pathlib import Path
PACK_B64 = {json.dumps(pack_b64)}
with tempfile.TemporaryDirectory() as tmp:
    p = Path(tmp) / {json.dumps(contract.pack_dir_name)}
    p.mkdir()
    (p / "pack.yaml").write_bytes(base64.b64decode(PACK_B64))
    from apps.packs.services import import_pack_from_path
    result = import_pack_from_path(p, force=True)
    print(json.dumps({{"success": result.success, "message": result.message}}))
""".strip()


def run_container(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["docker", *args], **kwargs)  # noqa: PLW1510
    except FileNotFoundError:
        return subprocess.run(["podman", *args], **kwargs)  # noqa: PLW1510


def app_dir(contract: SeedContract) -> str:
    """Where manage.py lives: /app/backend in current Precogly images, /app in older ones."""
    probe = run_container(
        ["exec", contract.container, "test", "-f", "/app/backend/manage.py"],
        capture_output=True,
    )
    return "/app/backend" if probe.returncode == 0 else "/app"


def run_docker(snippet: str, contract: SeedContract) -> str:
    """Run the snippet in the backend's Django shell.

    The snippet goes over stdin, not ``-c``: it embeds the whole pack, and one command-line
    argument is limited to 128 KB on Linux (a full catalog pack is several hundred KB).
    """
    cmd = [
        "exec",
        "-i",
        "-w",
        app_dir(contract),
        contract.container,
        "python",
        "manage.py",
        "shell",
    ]
    result = run_container(cmd, input=snippet, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        sys.exit(result.returncode)
    return result.stdout.strip()


def run_cf(snippet: str, cf_app: str, contract: SeedContract) -> str:
    import uuid

    task_name = f"{contract.task_prefix}-{uuid.uuid4().hex[:8]}"
    # `cf run-task --command` is executed by a shell, so a multi-line snippet with
    # quotes/backslashes cannot be passed inline (escaping newlines as a literal
    # backslash-n yields a Python SyntaxError). Base64 contains only [A-Za-z0-9+/=],
    # so it is safe inside the quotes below with no escaping at all. The snippet is
    # zlib-compressed first because CF rejects commands over CF_COMMAND_MAX_LENGTH.
    payload = base64.b64encode(zlib.compress(snippet.encode(), 9)).decode()
    command = (
        'python manage.py shell -c "import base64,zlib;'
        f"exec(zlib.decompress(base64.b64decode('{payload}')).decode(),{{}})\""
    )
    if len(command) > CF_COMMAND_MAX_LENGTH:
        print(
            f"ERROR: CF task command is {len(command)} chars; "
            f"cf run-task allows at most {CF_COMMAND_MAX_LENGTH}.",
            file=sys.stderr,
        )
        sys.exit(1)
    cmd = [
        "cf",
        "run-task",
        cf_app,
        "--command",
        command,
        "--name",
        task_name,
        "--memory",
        "256M",
    ]
    print(f"Submitting CF task: {task_name}")
    result = subprocess.run(cmd, capture_output=True, text=True)  # noqa: PLW1510
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        sys.exit(result.returncode)
    print(result.stdout)
    print(f"Task submitted. To see output: cf logs {cf_app} --recent | grep {task_name}")
    return ""
