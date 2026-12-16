"""Generate an ideal/desired-state CRM threat model CycloneDX projection.

Engine only: no repository paths, no system names, and no CLI.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from pathlib import Path
from typing import Any

import yaml

from precogly_toolkit import build_stamp

SEVERITY_LEVELS = {"info", "low", "medium", "high", "critical"}
_IDEAL_UUID_NS = uuid.UUID("f9d1dea1-0000-4000-8000-000000000001")


def load_yaml(path: str | Path) -> dict[str, Any]:
    with Path(path).open(encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def get_prop(props: list[dict[str, Any]] | None, name: str) -> Any:
    return next((p.get("value") for p in props or [] if p.get("name") == name), None)


def upsert_prop(props: list[dict[str, Any]], name: str, value: Any) -> None:
    """Insert or replace a CycloneDX-style {name, value} property."""
    for p in props:
        if p.get("name") == name:
            p["value"] = value
            return
    props.append({"name": name, "value": value})


def control_id_for(ctrl: dict[str, Any]) -> Any:
    props = ctrl.get("properties", [])
    return get_prop(props, "ctrl:id")


def is_residual(ctrl: dict[str, Any]) -> bool:
    return get_prop(ctrl.get("properties", []), "resp:residual") == "true"


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def add_evidence(
    ctrl: dict[str, Any],
    url: str,
    description: str | None = None,
    key: str | None = None,
) -> None:
    ext = ctrl.setdefault("externalReferences", [])
    ref: dict[str, Any] = {"type": "documentation", "url": url}
    if description:
        ref["comment"] = description
    ext.append(ref)
    props = ctrl.setdefault("properties", [])
    upsert_prop(props, "evidence:url", url)
    if key:
        upsert_prop(props, "evidence:key", key)


def promote_and_evidence(
    controls: list[dict[str, Any]], overlay: dict[str, Any]
) -> int:
    root = overlay["evidence_root"].rstrip("/")
    target_status = overlay.get("default_target_status", "verified")
    priorities = overlay["priorities"]
    control_priority_map = overlay["control_priority_map"]
    extra_evidence = overlay.get("extra_evidence", {})
    control_overrides = overlay.get("control_evidence_overrides", {})

    promoted = 0
    for ctrl in controls:
        cid = control_id_for(ctrl) or ""
        props = ctrl.setdefault("properties", [])

        norm = get_prop(props, "ctrl:id")
        if norm:
            upsert_prop(props, "ctrl:id", norm)

        old_status = ctrl.get("status")
        if old_status in ("recommended", "in-progress"):
            ctrl["status"] = target_status
            promoted += 1
            upsert_prop(props, "mock:promotion", "true")
            upsert_prop(props, "mock:previous-status", old_status)

        pri = control_priority_map.get(cid)
        if pri is None:
            pri = "P0"
        pri_meta = priorities[pri]
        pri_slug = pri_meta["slug"]
        control_slug = slug(cid) if cid else slug(ctrl.get("name", ""))
        url = f"{root}/{pri_slug}/{control_slug or ctrl['bom-ref']}.pdf"
        add_evidence(
            ctrl,
            url,
            description=f"Mock evidence bundle for {pri} — {pri_meta['title']}",
        )

        for k in control_overrides.get(cid, []):
            snippet = extra_evidence.get(k)
            if snippet:
                upsert_prop(props, f"evidence:{k}", snippet.strip())

        upsert_prop(props, "mock:priority", pri)
        upsert_prop(props, "mock:priority-title", pri_meta["title"])

    return promoted


def score_scenarios(
    scenarios: list[dict[str, Any]],
    controls: list[dict[str, Any]],
    overlay: dict[str, Any],
) -> int:
    scored = 0
    for s in scenarios:
        rs = s.get("riskScore", {}) or {}
        inherent = (rs.get("level") or "medium").lower()
        if inherent not in SEVERITY_LEVELS:
            inherent = "medium"
        s["inherentSeverity"] = inherent
        s["residualSeverity"] = "low"
        scenario_threats = s.get("threats") or (
            [s["threat"]] if s.get("threat") else []
        )
        linked = [
            c
            for c in controls
            if any(ref in c.get("mitigations", []) for ref in scenario_threats)
        ]
        pri = None
        for c in linked:
            pri = get_prop(c.get("properties", []), "mock:priority")
            if pri:
                break
        if pri:
            s.setdefault("properties", []).append(
                {"name": "mock:priority", "value": pri}
            )
        scored += 1
    return scored


def build_risks(
    controls: list[dict[str, Any]], overlay: dict[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    level_to_score = {"info": 10, "low": 20, "medium": 45, "high": 70, "critical": 90}
    ctrl_by_pri: dict[str, list[str]] = {}
    for c in controls:
        p = get_prop(c.get("properties", []), "mock:priority")
        if p:
            ctrl_by_pri.setdefault(p, []).append(c["bom-ref"])
    risks = []
    for r in overlay["risks"]:
        risk = {
            "bom-ref": r["id"],
            "name": r["name"],
            "statement": r["description"].strip(),
            "inherentRisk": {
                "riskScore": {
                    "level": r["inherent_level"],
                    "score": level_to_score[r["inherent_level"]],
                }
            },
            "residualRisk": {
                "riskScore": {
                    "level": r["residual_level"],
                    "score": level_to_score[r["residual_level"]],
                }
            },
            "targetRisk": {
                "riskScore": {
                    "level": r["target_level"],
                    "score": level_to_score[r["target_level"]],
                }
            },
            "domains": r.get("domains", []),
            "properties": [
                {"name": "mock:priority", "value": r["priority"]},
                {
                    "name": "mock:mitigating-controls",
                    "value": ",".join(ctrl_by_pri.get(r["priority"], [])),
                },
            ],
        }
        risks.append(risk)
    return {"risks": risks}


def add_object_poisoning_countermeasure(
    cdx: dict[str, Any], overlay: dict[str, Any], next_seq: int
) -> dict[str, Any] | None:
    threats = (cdx.get("threats", {}) or {}).get("threats", [])
    op_threats = [
        t
        for t in threats
        if (t.get("name") or "").strip().lower() == "object poisoning"
    ]
    if not op_threats:
        return None
    op_meta = overlay["object_poisoning_countermeasure"]
    root = overlay["evidence_root"].rstrip("/")
    pri_slug = overlay["priorities"]["P8"]["slug"]
    ctrl: dict[str, Any] = {
        "bom-ref": f"control-p8-object-poisoning-{next_seq}",
        "name": op_meta["name"],
        "status": "verified",
        "description": op_meta["description"].strip(),
        "category": op_meta.get("category", "preventive"),
        "properties": [
            {"name": "ctrl:id", "value": "SI-10"},
            {"name": "mock:priority", "value": "P8"},
            {
                "name": "mock:priority-title",
                "value": overlay["priorities"]["P8"]["title"],
            },
            {"name": "mock:synthetic", "value": "true"},
        ],
        "mitigations": [t["bom-ref"] for t in op_threats],
    }
    for k in op_meta.get("evidence_keys", []):
        snippet = overlay.get("extra_evidence", {}).get(k, "")
        if snippet:
            upsert_prop(ctrl["properties"], f"evidence:{k}", snippet.strip())
    add_evidence(
        ctrl,
        f"{root}/{pri_slug}/object-poisoning.pdf",
        description="Mock evidence bundle for P8 — Data-supply-chain integrity",
    )
    for t in op_threats:
        t.setdefault("mitigations", []).append(ctrl["bom-ref"])
    return ctrl


def bump_metadata(
    cdx: dict[str, Any],
    *,
    blueprint_name: str,
    notice_text: str,
    generated_by: str = "scripts/generate_ideal.py",
) -> None:
    if not blueprint_name or not notice_text:
        raise TypeError("bump_metadata requires explicit blueprint_name and notice_text")
    cdx["serialNumber"] = (
        f"urn:uuid:{uuid.uuid5(_IDEAL_UUID_NS, json.dumps(cdx.get('controls', []), sort_keys=True))}"
    )
    cdx["version"] = int(cdx.get("version", 1)) + 100
    bp = cdx["blueprints"][0]
    bp["name"] = blueprint_name
    meta = cdx.setdefault("metadata", {})
    meta["timestamp"] = build_stamp.timestamp(millis=True)
    props = meta.setdefault("properties", [])
    upsert_prop(props, "resp:profile", "ideal-state")
    upsert_prop(props, "resp:generated-by", generated_by)
    upsert_prop(props, "resp:notice", notice_text)


def generate_ideal_document(
    source_cdx: dict[str, Any],
    overlay: dict[str, Any],
    *,
    blueprint_name: str,
    notice_text: str,
    generated_by: str = "scripts/generate_ideal.py",
    next_seq: int = 1000,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build an ideal-state CycloneDX document and return ``(cdx, stats)``."""
    cdx = copy.deepcopy(source_cdx)
    controls = cdx.get("controls", [])
    scenarios = (cdx.get("threats", {}) or {}).get("scenarios", [])

    promoted = promote_and_evidence(controls, overlay)
    target_status = overlay.get("default_target_status", "verified")
    scored = score_scenarios(scenarios, controls, overlay)

    op_ctrl = add_object_poisoning_countermeasure(cdx, overlay, next_seq)
    if op_ctrl is not None:
        controls.append(op_ctrl)

    cdx["risks"] = build_risks(controls, overlay)
    bump_metadata(
        cdx,
        blueprint_name=blueprint_name,
        notice_text=notice_text,
        generated_by=generated_by,
    )
    stats = {
        "promoted": promoted,
        "target_status": target_status,
        "scored": scored,
        "op_ctrl_ref": op_ctrl["bom-ref"] if op_ctrl else None,
        "risks_count": len(cdx["risks"]["risks"]),
    }
    return cdx, stats


__all__ = [
    "SEVERITY_LEVELS",
    "_IDEAL_UUID_NS",
    "add_evidence",
    "add_object_poisoning_countermeasure",
    "build_risks",
    "bump_metadata",
    "control_id_for",
    "generate_ideal_document",
    "get_prop",
    "is_residual",
    "load_yaml",
    "promote_and_evidence",
    "score_scenarios",
    "slug",
    "upsert_prop",
]
