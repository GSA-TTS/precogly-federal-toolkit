"""Scrub editor-injected sensitive fields from a base DFD.

Pure engine: no repository paths and no policy import. The caller supplies the
forbidden-pattern set explicitly (``forbidden_patterns``); an optional redaction
YAML may add ``scrub.patterns`` and ``scrub.fields``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

PatternSet = Iterable[tuple[re.Pattern[str], str]]

FLAG_MAP = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
}

DEFAULT_FIELDS = [
    "metadata.description",
    "metadata.tools[].name",
    "blueprints[].zones[].name",
    "blueprints[].zones[].description",
    "blueprints[].assets[].name",
    "blueprints[].assets[].description",
    "blueprints[].flows[].name",
    "blueprints[].flows[].description",
]


@dataclass(frozen=True)
class Finding:
    path: str
    label: str
    action: str


def _placeholder(label: str) -> str:
    token = re.sub(r"[^A-Za-z0-9]+", "_", label.upper()).strip("_") or "VALUE"
    return f"<REDACTED_{token}>"


def _redact_text(text: str, pattern: re.Pattern[str], label: str) -> tuple[str, bool]:
    if not pattern.search(text):
        return text, False
    replacement = _placeholder(label)
    if "URL" in label or "URI" in label:
        return re.sub(
            r"https?://[^\s\"'>,)\]]+", replacement, text, flags=re.IGNORECASE
        ), True
    return pattern.sub(replacement, text), True


def _compile_scrub_patterns(
    redaction_path: Path | None, forbidden_patterns: PatternSet
) -> list[tuple[re.Pattern[str], str]]:
    patterns = list(forbidden_patterns)
    if not redaction_path:
        return patterns
    with redaction_path.open(encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    for entry in (cfg.get("scrub") or {}).get("patterns", []) or []:
        pattern = entry.get("pattern")
        if not pattern:
            continue
        flags = 0
        for flag_name in entry.get("flags", []) or []:
            flags |= FLAG_MAP.get(str(flag_name).upper(), 0)
        patterns.append(
            (re.compile(pattern, flags), entry.get("label", "scrub pattern"))
        )
    return patterns


def _scrub_fields(redaction_path: Path | None) -> list[str]:
    fields = list(DEFAULT_FIELDS)
    if not redaction_path:
        return fields
    with redaction_path.open(encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    for field in (cfg.get("scrub") or {}).get("fields", []) or []:
        fields.append(str(field))
    return fields


def _walk_string_fields(root: Any, path_expr: str):
    parts = path_expr.split(".")

    def visit(value: Any, index: int, rendered: list[str]):
        if index == len(parts) - 1:
            key = parts[index]
            if isinstance(value, dict) and isinstance(value.get(key), str):
                yield value, key, ".".join([*rendered, key]), value[key]
            return
        part = parts[index]
        is_list = part.endswith("[]")
        key = part[:-2] if is_list else part
        if not isinstance(value, dict) or key not in value:
            return
        child = value[key]
        if is_list:
            if not isinstance(child, list):
                return
            for item_index, item in enumerate(child):
                yield from visit(item, index + 1, [*rendered, f"{key}[{item_index}]"])
        else:
            yield from visit(child, index + 1, [*rendered, key])

    yield from visit(root, 0, [])


def scrub_dfd(
    dfd: dict[str, Any],
    *,
    forbidden_patterns: PatternSet,
    redaction_path: Path | None = None,
) -> tuple[dict[str, Any], list[Finding]]:
    """Return ``(scrubbed_copy, findings)``.

    ``forbidden_patterns`` is required so a caller can never scrub with an empty
    policy by omission; pass an empty list deliberately to disable pattern redaction.
    """
    scrubbed = json.loads(json.dumps(dfd))
    findings: list[Finding] = []

    metadata = scrubbed.get("metadata")
    if isinstance(metadata, dict) and metadata.get("authors"):
        metadata.pop("authors", None)
        findings.append(Finding("metadata.authors", "metadata.authors", "removed"))

    patterns = _compile_scrub_patterns(redaction_path, forbidden_patterns)
    for field in _scrub_fields(redaction_path):
        for parent, key, rendered_path, value in _walk_string_fields(scrubbed, field):
            redacted = value
            for pattern, label in patterns:
                redacted, changed = _redact_text(redacted, pattern, label)
                if changed:
                    findings.append(Finding(rendered_path, label, "redacted"))
            if redacted != value:
                parent[key] = redacted

    return scrubbed, findings
