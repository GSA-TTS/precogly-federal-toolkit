"""Reproducible timestamps and serial numbers for generated artifacts.

Engine only: no consumer repository identifiers.
- ``timestamp()`` follows the reproducible-builds ``SOURCE_DATE_EPOCH`` convention
  and falls back to the Unix epoch.
- ``serial(namespace, payload)`` is a UUIDv5 over the canonical JSON payload.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any

DEFAULT_ROOT_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_URL, "urn:ttse-petrified-forest-sspp:build"
)


def _instant() -> datetime:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    return datetime.fromtimestamp(int(raw) if raw else 0, UTC)


def timestamp(*, millis: bool = False) -> str:
    """ISO-8601 UTC instant; ``millis`` gives the CycloneDX ``...000Z`` form."""
    if millis:
        return _instant().isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return _instant().isoformat()


def date_stamp() -> str:
    return _instant().date().isoformat()


def serial(
    namespace: str,
    payload: Any,
    *,
    root_namespace: uuid.UUID = DEFAULT_ROOT_NAMESPACE,
) -> str:
    """Return a ``urn:uuid:`` serial derived from ``namespace`` and ``payload``."""
    digest = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return f"urn:uuid:{uuid.uuid5(uuid.uuid5(root_namespace, namespace), digest)}"


__all__ = [
    "DEFAULT_ROOT_NAMESPACE",
    "date_stamp",
    "serial",
    "timestamp",
]
