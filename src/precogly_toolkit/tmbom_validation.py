"""Validate a generated CRM threat-model CycloneDX document.

Engine only: no repository paths, no system names, and no CLI.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import yaml

from precogly_toolkit import flow_auth, hosting_overlay
from precogly_toolkit.dfd_scrub import PatternSet

PatternRule = tuple[re.Pattern[str], str]

CATEGORIES = {"preventive", "detective", "corrective"}
STATUSES = {
    "verified",
    "recommended",
    "rejected",
    "implemented",
    "in-progress",
    "planned",
}
TRANSPORT_THREAT_RE = re.compile(
    r"\b(mitm|man[- ]in[- ]the[- ]middle|eavesdropp?ing|replay|downgrade|cleartext|transport)\b",
    re.IGNORECASE,
)

FORBIDDEN: list[PatternRule] = [
    (
        re.compile(
            r"https?://(?!(?:localhost|127\.0\.0\.1|github\.com)(?=[:/]|$))",
            re.IGNORECASE,
        ),
        "URL/URI",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "email / POC identifier",
    ),
    (re.compile(r"itplaybook\.gsa\.gov", re.IGNORECASE), "internal DocOps host"),
    (re.compile(r"\bCUI//[A-Z][A-Z0-9_-]*\b"), "CUI banner marking"),
    (
        re.compile(
            r"\b(?:arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s\"']+|i-[0-9a-f]{8,17}|vpc-[0-9a-f]{8,17}|subnet-[0-9a-f]{8,17}|sg-[0-9a-f]{8,17})\b"
        ),
        "ISVI cloud resource identifier",
    ),
]

_FLAG_MAP = {
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
}


class TmbomValidationError(ValueError):
    """Generated CRM threat-model CycloneDX document failed validation."""


def load_forbidden(
    redaction_path: str | Path | None,
    cui_path: str | Path | None = None,
    *,
    universal_patterns: PatternSet = FORBIDDEN,
) -> list[PatternRule]:
    """Merge universal + CUI-sidecar + per-system forbidden patterns."""
    patterns = list(universal_patterns)
    if cui_path is None and redaction_path:
        sibling_cui = os.path.join(os.path.dirname(str(redaction_path)), "cui.yaml")
        if os.path.isfile(sibling_cui):
            cui_path = sibling_cui

    requires_redaction = False
    if cui_path and os.path.isfile(cui_path):
        with open(cui_path, encoding="utf-8") as f:
            cui_cfg = yaml.safe_load(f) or {}
        det_status = cui_cfg.get("determination_status")
        classification = cui_cfg.get("classification") or {}
        category = classification.get("cui_category")
        marking = classification.get("cui_marking")
        if isinstance(marking, str) and marking and marking != "not_cui":
            patterns.append(
                (re.compile(re.escape(marking)), f"CUI marking ({marking})")
            )
        if det_status == "pending" or (
            isinstance(category, str) and category and category != "not_cui"
        ):
            requires_redaction = True

    system_patterns: list[PatternRule] = []
    if redaction_path and os.path.isfile(redaction_path):
        with open(redaction_path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        for entry in cfg.get("forbidden_patterns", []) or []:
            if not isinstance(entry, dict):
                raise ValueError(
                    f"{redaction_path}: forbidden_patterns entries must be mappings"
                )
            pat = entry.get("pattern")
            label = entry.get("label", "system-specific redaction")
            if not pat:
                continue
            flags = 0
            for flag_name in entry.get("flags", []) or []:
                flags |= _FLAG_MAP.get(flag_name.upper(), 0)
            system_patterns.append((re.compile(pat, flags), label))

    if requires_redaction and not system_patterns:
        raise ValueError(
            f"{cui_path}: classified or pending CUI sidecar requires non-empty redaction.yaml forbidden_patterns"
        )

    patterns.extend(system_patterns)
    return patterns


def same_boundary(source_zone: Any, destination_zone: Any) -> bool:
    return source_zone == destination_zone and source_zone is not None


def validate_document(
    d: dict[str, Any],
    *,
    base: dict[str, Any],
    arch: dict[str, Any],
    idx: dict[str, Any],
    auth_catalog_path: Path,
    forbidden_patterns: PatternSet,
) -> tuple[str, list[str]]:
    """Validate ``d`` against ``base``, ``arch``, and ``idx``.

    Returns ``(summary_message, warnings)`` or raises :class:`TmbomValidationError`.
    """
    if auth_catalog_path is None or forbidden_patterns is None:
        raise TypeError(
            "validate_document requires explicit auth_catalog_path and forbidden_patterns"
        )

    warnings: list[str] = []
    allowed_auth, warning_auth = flow_auth.load_auth_catalog(
        path=auth_catalog_path, arch=arch
    )
    known_auth = allowed_auth | set(warning_auth)

    bp, base_bp = d["blueprints"][0], base["blueprints"][0]
    if len(bp["assets"]) != len(base_bp["assets"]):
        raise TmbomValidationError("asset count changed vs base DFD")
    if len(bp["flows"]) != len(base_bp["flows"]):
        raise TmbomValidationError("flow count changed vs base DFD")
    if len(bp.get("visualizations", [])) != len(base_bp.get("visualizations", [])):
        raise TmbomValidationError("visualization changed vs base DFD")

    threats = d["threats"]["threats"]
    scenarios = d["threats"]["scenarios"]
    controls = d.get("controls", [])
    tset = {t["bom-ref"] for t in threats}
    cset = {c["bom-ref"] for c in controls}
    aset = {a["bom-ref"] for a in bp["assets"]}
    zset = {z["bom-ref"] for z in bp.get("zones", [])}
    flows = bp.get("flows", [])
    fset = {f["bom-ref"] for f in flows}
    asset_by_ref = {a["bom-ref"]: a for a in bp["assets"]}

    for z in bp.get("zones", []):
        parent = z.get("parentZone")
        if parent and parent not in zset:
            raise TmbomValidationError(
                f"zone {z['bom-ref']} parentZone references missing zone {parent}"
            )
        if parent == z["bom-ref"]:
            raise TmbomValidationError(
                f"zone {z['bom-ref']} parentZone cannot reference itself"
            )

    for f in flows:
        src = asset_by_ref.get(f.get("source"))
        dst = asset_by_ref.get(f.get("destination"))
        source_zone = (
            src.get("zone")
            if src
            else f.get("source")
            if f.get("source") in zset
            else None
        )
        destination_zone = (
            dst.get("zone")
            if dst
            else f.get("destination")
            if f.get("destination") in zset
            else None
        )
        boundary_crossing = not same_boundary(source_zone, destination_zone)
        flow_props = {
            prop.get("name"): prop.get("value")
            for prop in f.get("properties", []) or []
            if isinstance(prop, dict)
        }
        auth = f.get("authMechanism") or flow_props.get("owasp:auth_mechanism")
        if boundary_crossing:
            if not f.get("protocols"):
                raise TmbomValidationError(
                    f"boundary-crossing flow {f['bom-ref']} missing protocols[]"
                )
            if not auth:
                raise TmbomValidationError(
                    f"boundary-crossing flow {f['bom-ref']} missing authMechanism"
                )
        if auth and auth not in known_auth:
            raise TmbomValidationError(
                f"flow {f['bom-ref']} unsupported authMechanism {auth}"
            )

    for bt in base.get("threats", {}).get("threats", []):
        if bt["bom-ref"] not in tset:
            raise TmbomValidationError(f"base threat lost: {bt['bom-ref']}")

    for s in scenarios:
        threat_refs = s.get("threats") or [s.get("threat")]
        for threat_ref in threat_refs:
            if threat_ref not in tset:
                raise TmbomValidationError(f"dangling scenario -> {threat_ref}")
        for a in s.get("affectedAssets", []):
            if a not in aset and a not in fset:
                raise TmbomValidationError(f"scenario {s['bom-ref']} bad asset {a}")
        for flow_ref in s.get("affectedFlows", []):
            if flow_ref not in fset:
                raise TmbomValidationError(
                    f"scenario {s['bom-ref']} bad affectedFlow {flow_ref}"
                )

    if not controls:
        raise TmbomValidationError(
            "no controls[] (Precogly countermeasures) emitted"
        )
    control_mitigations = {}
    for c in controls:
        if c.get("category") not in CATEGORIES:
            raise TmbomValidationError(
                f"control {c['bom-ref']} bad category {c.get('category')}"
            )
        if c.get("status") not in STATUSES:
            raise TmbomValidationError(
                f"control {c['bom-ref']} bad status {c.get('status')}"
            )
        props = {
            prop.get("name"): prop.get("value")
            for prop in c.get("properties", []) or []
            if isinstance(prop, dict)
        }
        linked = c.get("mitigations", [])
        if not linked and props.get("precogly:mitigates"):
            try:
                linked = json.loads(props["precogly:mitigates"])
            except json.JSONDecodeError:
                linked = []
        control_mitigations[c["bom-ref"]] = linked
        for tref in linked:
            if tref not in tset:
                raise TmbomValidationError(
                    f"control {c['bom-ref']} links missing threat {tref}"
                )

    expected = {c["control_id"] for c in idx["controls"]}
    seen = set()
    base_threat_refs = {
        bt["bom-ref"] for bt in base.get("threats", {}).get("threats", [])
    }
    for t in threats:
        if t.get("bom-ref") in base_threat_refs:
            continue
        cid = next(
            (p["value"] for p in t.get("properties", []) if p["name"] == "ctrl:id"),
            None,
        )
        if not cid:
            continue
        seen.add(cid)
        mits = t.get("mitigations", [])
        if not mits:
            raise TmbomValidationError(
                f"{cid}: threat has no linked controls (mitigations[])"
            )
        for cref in mits:
            if cref not in cset:
                raise TmbomValidationError(
                    f"{cid}: threat links missing control {cref}"
                )
            ctrl = next(c for c in controls if c["bom-ref"] == cref)
            if (
                control_mitigations[ctrl["bom-ref"]]
                and t["bom-ref"] not in control_mitigations[ctrl["bom-ref"]]
            ):
                raise TmbomValidationError(
                    f"{cid}: control {cref} not linked back to threat {t['bom-ref']}"
                )
        for a in t.get("affectedAssets", []):
            if a not in aset and a not in fset:
                raise TmbomValidationError(f"{cid}: bad asset ref {a}")
        affected_flows = t.get("affectedFlows", []) or [
            ref for ref in t.get("affectedAssets", []) if ref in fset
        ]
        for flow_ref in affected_flows:
            if flow_ref not in fset:
                raise TmbomValidationError(f"{cid}: bad affectedFlow ref {flow_ref}")
        text = " ".join([t.get("name", ""), t.get("description", "")])
        if TRANSPORT_THREAT_RE.search(text) and not affected_flows:
            warnings.append(
                f"{cid or t['bom-ref']}: transport-oriented threat SHOULD populate affectedFlows[]"
            )

    missing = expected - seen
    extra = seen - expected
    if missing:
        raise TmbomValidationError(
            f"controls in index.yaml missing from output: {sorted(missing)}"
        )
    if extra:
        raise TmbomValidationError(
            f"controls in output not in index.yaml: {sorted(extra)}"
        )

    if "risks" in d:
        raise TmbomValidationError(
            "gap CDX must not contain a top-level 'risks' key (ideal-state only)"
        )
    raw = json.dumps(d)
    for pattern, label in forbidden_patterns:
        m = pattern.search(raw)
        if m:
            raise TmbomValidationError(
                f"unredacted {label} found in output: '{m.group(0)}' (see docs/redaction-guide.md)"
            )

    reusable = sum(
        1
        for c in controls
        if any(p.get("name") == "resp:evidence-key" for p in c.get("properties", []))
    )
    summary = (
        f"OK - DFD intact, {len(seen)} CRM threats fully formed, "
        f"{len(scenarios)} scenarios valid, {len(controls)} controls "
        f"({reusable} reusable) bidirectionally linked."
    )
    return summary, warnings


def validate_system_artifact(
    artifact_path: str | Path,
    paths: Any,
    *,
    auth_catalog_path: Path,
    hosting_name: str | None = None,
    hosting_schema_path: Path | None = None,
    universal_patterns: PatternSet = FORBIDDEN,
) -> tuple[str, list[str]]:
    """Load system sources + artifact and run ``validate_document``."""
    with Path(artifact_path).open(encoding="utf-8") as f:
        d = json.load(f)
    with Path(paths.model_dfd).open(encoding="utf-8") as f:
        base = json.load(f)
    with Path(paths.model_architecture).open(encoding="utf-8") as f:
        arch = yaml.safe_load(f) or {}
    if hosting_name:
        if hosting_schema_path is None:
            raise TypeError(
                "validate_system_artifact requires hosting_schema_path when hosting_name is set"
            )
        overlay = hosting_overlay.load_hosting_overlay(
            paths, hosting_name, schema_path=hosting_schema_path
        )
        composed = hosting_overlay.compose_hosting_overlay(base, overlay, arch)
        base = composed.dfd
        arch = composed.architecture or arch
    with Path(paths.crm_index).open(encoding="utf-8") as f:
        idx = yaml.safe_load(f)
    forbidden = load_forbidden(
        paths.redaction, paths.cui, universal_patterns=universal_patterns
    )
    return validate_document(
        d,
        base=base,
        arch=arch,
        idx=idx,
        auth_catalog_path=auth_catalog_path,
        forbidden_patterns=forbidden,
    )


__all__ = [
    "CATEGORIES",
    "FORBIDDEN",
    "STATUSES",
    "TRANSPORT_THREAT_RE",
    "TmbomValidationError",
    "load_forbidden",
    "same_boundary",
    "validate_document",
    "validate_system_artifact",
]
