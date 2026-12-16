"""Validate an ideal/desired-state CRM threat model CycloneDX artifact.

Engine only: no repository paths and no CLI. The caller supplies
``forbidden_patterns`` explicitly.
"""

from __future__ import annotations

import json
from typing import Any

from precogly_toolkit.dfd_scrub import PatternSet

ALLOWED_STATUS = {"verified", "implemented"}
SEVERITY_LEVELS = {"info", "low", "medium", "high", "critical"}


class IdealValidationError(ValueError):
    """Ideal-state CycloneDX document failed validation."""


def get_prop(props: list[dict[str, Any]] | None, name: str) -> Any:
    return next((p.get("value") for p in props or [] if p.get("name") == name), None)


def has_evidence(ctrl: dict[str, Any]) -> bool:
    if ctrl.get("externalReferences"):
        return True
    return get_prop(ctrl.get("properties", []), "evidence:url") is not None


def validate_ideal_document(
    d: dict[str, Any],
    *,
    forbidden_patterns: PatternSet,
) -> str:
    """Validate an ideal-state CDX document and return the summary string."""
    if forbidden_patterns is None:
        raise TypeError("validate_ideal_document requires explicit forbidden_patterns")

    controls = d.get("controls", []) or []
    scenarios = (d.get("threats", {}) or {}).get("scenarios", []) or []
    threats = (d.get("threats", {}) or {}).get("threats", []) or []
    risks_block = d.get("risks", {})
    risks = (
        risks_block.get("risks", [])
        if isinstance(risks_block, dict)
        else (risks_block or [])
    )

    if not controls:
        raise IdealValidationError("no controls[] emitted")

    control_refs = {
        str(control["bom-ref"]) for control in controls if control.get("bom-ref")
    }
    bad_status = [
        c["bom-ref"] for c in controls if c.get("status") not in ALLOWED_STATUS
    ]
    if bad_status:
        raise IdealValidationError(
            f"{len(bad_status)} control(s) not in {sorted(ALLOWED_STATUS)}: "
            f"e.g. {bad_status[:3]}"
        )

    missing_props = []
    missing_evidence = []
    for c in controls:
        props = c.get("properties", [])
        ctrl_id = get_prop(props, "ctrl:id")
        if not ctrl_id:
            missing_props.append(c["bom-ref"])
        if not has_evidence(c):
            missing_evidence.append(c["bom-ref"])

    if missing_props:
        raise IdealValidationError(
            f"{len(missing_props)} control(s) missing ctrl:id "
            f"property: e.g. {missing_props[:3]}"
        )
    if missing_evidence:
        raise IdealValidationError(
            f"{len(missing_evidence)} control(s) missing evidence "
            f"(externalReferences or evidence:url property): e.g. "
            f"{missing_evidence[:3]}"
        )

    bad_scen = []
    for s in scenarios:
        i = (s.get("inherentSeverity") or "").lower()
        r = (s.get("residualSeverity") or "").lower()
        if i not in SEVERITY_LEVELS or r not in SEVERITY_LEVELS:
            bad_scen.append(s.get("bom-ref"))
    if bad_scen:
        raise IdealValidationError(
            f"{len(bad_scen)} scenario(s) missing / bad severity: e.g. {bad_scen[:3]}"
        )

    if len(risks) < 7:
        raise IdealValidationError(
            f"expected >= 7 risks (one per priority cluster), got {len(risks)}"
        )

    op = [
        t
        for t in threats
        if (t.get("name") or "").strip().lower() == "object poisoning"
    ]
    if op:
        for t in op:
            if not t.get("mitigations"):
                raise IdealValidationError(
                    f"Object Poisoning threat {t['bom-ref']} has no linked controls"
                )
            unknown_mitigations = sorted(set(t["mitigations"]) - control_refs)
            if unknown_mitigations:
                raise IdealValidationError(
                    f"Object Poisoning threat {t['bom-ref']} references unknown "
                    f"control(s): {unknown_mitigations[:3]}"
                )

    raw = json.dumps(d)
    for pattern, label in forbidden_patterns:
        m = pattern.search(raw)
        if m:
            raise IdealValidationError(f"unredacted {label}: {m.group(0)}")

    return (
        f"OK - {len(controls)} controls (all implemented/verified), "
        f"{len(scenarios)} scenarios scored, {len(risks)} risks, "
        f"redaction clean."
    )


__all__ = [
    "ALLOWED_STATUS",
    "SEVERITY_LEVELS",
    "IdealValidationError",
    "get_prop",
    "has_evidence",
    "validate_ideal_document",
]
