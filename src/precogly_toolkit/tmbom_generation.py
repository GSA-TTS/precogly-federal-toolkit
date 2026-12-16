"""Generate a CRM threat-model CycloneDX (Precogly-native) document from system sources.

Engine only: no repository paths, system names or provider labels. Everything a
consumer owns (evidence-to-control maps, display names, CRM source keys and labels,
identity namespace, metadata text, authentication catalog path) is passed through
a required :class:`GenerationContract` with no defaults for consumer-specific
values.

Controls are emitted at top level and linked bidirectionally to threats by bom-ref
so countermeasures survive a Precogly editor round-trip. One control is created per
evidence MECHANISM, reused many-to-many.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from precogly_toolkit.control_identity import canonical_control_id
from precogly_toolkit.flow_auth import (
    auth_mechanism_properties,
    load_auth_catalog,
    load_auth_metadata,
)
from precogly_toolkit.flow_refs import resolve_flow_bindings, resolve_flow_overrides
from precogly_toolkit.tmbom_standards import project_nist_standard
from precogly_toolkit.tmbom_topology import project_tmbom_topology

# Precogly slug rule (derived empirically from an editor export):
#   lowercase -> non-alphanumeric collapsed to '-' -> truncate to 40 chars
#   (trailing '-' kept) -> prefixed 'threat-'/'control-' -> suffix '-<seq>'.
SLUG_CAP = 40
STABLE_TIMESTAMP = "1970-01-01T00:00:00.000Z"

STRATEGY_TO_CATEGORY = {
    "PREVENTIVE": "preventive",
    "DETECTIVE": "detective",
    "CORRECTIVE": "corrective",
}

STATUS_RANK = {
    "verified": 4,
    "implemented": 3,
    "in-progress": 2,
    "planned": 1,
    "recommended": 0,
}


@dataclass(frozen=True)
class GenerationContract:
    """Everything the engine needs from its consumer, passed explicitly."""

    auth_catalog_path: Path
    identity_namespace: uuid.UUID
    evidence_nist_ids: Mapping[str, str]
    evidence_control_names: Mapping[str, str]
    platform_source: str
    platform_label: str
    tenant_source: str
    tenant_label: str
    tenant_boundary_phrase: str
    generated_by: str
    sources_text: str
    countermeasures_text: str
    object_poisoning_threat_ref: str = "threat-object-poisoning-1"
    object_poisoning_control_id: str = "SR-3"


def responsibility_source(inheritance: str | None) -> str:
    """Classify a CRM inheritance string into the responsibility_source enum."""
    s = (inheritance or "").lower()
    if not s:
        return "tenant"
    if s == "tenant" or s == "system specific":
        return "tenant"
    if "fedramp" in s:
        return "fedramp-inherited"
    if "tenant" in s:
        return "shared"
    return "platform-inherited"


def load_yaml_path(path: str | Path) -> Any:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s[:SLUG_CAP]


def family(cid: str) -> str:
    return cid.split("-", 1)[0]


def by_id(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for control in doc.get("controls", []):
        cid = canonical_control_id(control["control_id"])
        if cid in result:
            raise ValueError(f"duplicate canonical control ID: {cid}")
        control["control_id"] = cid
        result[cid] = control
    return result


def merge_properties(existing, additions):
    """Merge CycloneDX-style name/value properties by name."""
    merged = list(existing or [])
    by_name = {p.get("name"): p for p in merged if p.get("name")}
    for prop in additions or []:
        name = prop.get("name")
        if not name:
            continue
        if name in by_name:
            by_name[name]["value"] = prop.get("value", "")
        else:
            new_prop = {"name": name, "value": prop.get("value", "")}
            merged.append(new_prop)
            by_name[name] = new_prop
    return merged


def apply_architecture_overrides(
    cdx: dict[str, Any], arch: dict[str, Any], contract: GenerationContract
) -> None:
    """Apply ADR-005 DFD enrichments managed outside the editor export."""
    allowed_auth, warning_auth = load_auth_catalog(
        path=contract.auth_catalog_path, arch=arch
    )
    auth_metadata = load_auth_metadata(path=contract.auth_catalog_path, arch=arch)
    known_auth = allowed_auth | set(warning_auth)
    bp = cdx["blueprints"][0]
    zones = {z["bom-ref"]: z for z in bp.get("zones", [])}
    for zref, override in arch.get("zone_overrides", {}).items():
        if zref not in zones:
            raise KeyError(f"zone override references unknown zone: {zref}")
        zone = zones[zref]
        if override.get("parentZone"):
            parent = override["parentZone"]
            if parent not in zones:
                raise KeyError(
                    f"zone {zref} parentZone references unknown zone: {parent}"
                )
            zone["parentZone"] = parent
        if override.get("properties"):
            zone["properties"] = merge_properties(
                zone.get("properties", []), override["properties"]
            )
    assets = {a["bom-ref"]: a for a in bp.get("assets", [])}
    for aref, override in arch.get("asset_overrides", {}).items():
        if aref not in assets:
            raise KeyError(f"asset override references unknown asset: {aref}")
        asset = assets[aref]
        if override.get("zone"):
            zref = override["zone"]
            if zref not in zones:
                raise KeyError(f"asset {aref} zone references unknown zone: {zref}")
            asset["zone"] = zref
        if override.get("properties"):
            asset["properties"] = merge_properties(
                asset.get("properties", []), override["properties"]
            )
    flows = {f["bom-ref"]: f for f in bp.get("flows", [])}
    flow_overrides, flow_errors = resolve_flow_overrides(arch, bp)
    if flow_errors:
        raise KeyError("; ".join(flow_errors))
    for fref, override in flow_overrides.items():
        if fref not in flows:
            raise KeyError(f"flow override references unknown flow: {fref}")
        flow = flows[fref]
        if override.get("protocols"):
            flow["protocols"] = list(override["protocols"])
        auth = override.get("authMechanism")
        if auth:
            if auth not in known_auth:
                raise ValueError(f"flow {fref} uses unsupported authMechanism: {auth}")
            flow["authMechanism"] = auth
            flow["properties"] = merge_properties(
                flow.get("properties", []),
                auth_mechanism_properties(auth, metadata=auth_metadata),
            )
        for field in ("encrypted", "crosses_trust_zone", "data_classification"):
            val = override.get(field)
            if val is None:
                continue
            flow[field] = val
            prop_name = f"resp:{field.replace('_', '-')}"
            flow["properties"] = merge_properties(
                flow.get("properties", []),
                [
                    {
                        "name": prop_name,
                        "value": str(val).lower() if isinstance(val, bool) else val,
                    }
                ],
            )


def build_mitigation_text(cid, mc, db, contract: GenerationContract) -> str:
    blocks = []
    if mc and mc.get("responsibility"):
        blocks.append(
            f"== {contract.platform_label} Tenant Responsibility ==\n"
            + mc["responsibility"]
        )
    if db:
        five_w = [
            f"{label}: {db[key]}"
            for label, key in (
                ("WHO", "who"),
                ("WHAT", "what"),
                ("HOW", "how"),
                ("WHEN", "when"),
                ("WHERE (evidence source)", "where"),
            )
            if db.get(key)
        ]
        if five_w:
            blocks.append(
                f"== {contract.tenant_label} Tenant Implementation ==\n"
                + "\n".join(five_w)
            )
        if db.get("assessment_objective"):
            ao = re.split(r"\.\s*Additionally", db["assessment_objective"])[0].strip()
            blocks.append(f"== Assessment Objective ==\n{ao}")
        if db.get("assessment_method"):
            am = re.split(r"\.\s*Additionally", db["assessment_method"])[0].strip()
            blocks.append(f"== Assessment Method ==\n{am}")
        if db.get("evidence"):
            blocks.append(f"== Evidence Artifacts ==\n{db['evidence']}")
    return "\n\n".join(blocks).strip()


def build_threat_desc(cid, mc, db, contract: GenerationContract) -> str:
    parts = []
    if db and db.get("impact_if_unaddressed"):
        impact = re.split(r"\.\s*Additionally", db["impact_if_unaddressed"])[0].strip()
        parts.append(f"Risk if unaddressed: {impact}.")
    parts.append(
        "Customer/tenant responsibility control - failure to fully implement "
        "the tenant-side obligations for this NIST 800-53 Rev.5 control leaves "
        f"the shared-responsibility gap unmitigated within the {contract.tenant_boundary_phrase} "
        "tenant boundary."
    )
    return " ".join(parts)


class ControlRegistry:
    """Deduplicates evidence-mechanism controls with monotonic bom-ref sequences."""

    def __init__(
        self,
        start_seq,
        evidence_links=None,
        evidence_artifacts=None,
        evidence_ids=None,
        evidence_roles=None,
        *,
        base_evidence_ids: Mapping[str, str],
    ):
        self.seq = start_seq
        self.by_key: dict[str, dict[str, Any]] = {}
        self.controls: list[dict[str, Any]] = []
        self._evidence_links = evidence_links or {}
        self._evidence_artifacts = evidence_artifacts or {}
        # Per-system overrides layer over the consumer's built-in map.
        self._evidence_ids = {**base_evidence_ids, **(evidence_ids or {})}
        self._evidence_roles = evidence_roles or {}

    def _new_ref(self, name):
        self.seq += 1
        return f"control-{slug(name)}-{self.seq}"

    def shared_evidence(self, key, name, description, category):
        """Reusable control for an evidence key; created once, linked N times."""
        ctrl = self.by_key.get(key)
        if ctrl is None:
            props = [{"name": "resp:evidence-key", "value": key}]
            evidence_role = self._evidence_roles.get(key, "implementation")
            props.append({"name": "resp:evidence-role", "value": evidence_role})
            if key in self._evidence_ids:
                props.append({"name": "ctrl:id", "value": self._evidence_ids[key]})
            nist_id = self._evidence_ids.get(key)
            ctrl = {
                "bom-ref": self._new_ref(name),
                "name": name,
                "status": "recommended"
                if evidence_role == "observation"
                else "verified",
                "description": description,
                "category": category,
                "properties": props,
                "mitigations": [],
            }
            if nist_id:
                ctrl["satisfies"] = [
                    {"reference": nist_id, "framework": "nist-800-53-r5"}
                ]
            url = self._evidence_links.get(key)
            if url:
                ctrl["externalReferences"] = [{"type": "evidence", "url": url}]
            artifact = self._evidence_artifacts.get(key)
            if artifact:
                for field in (
                    "artifact_type",
                    "is_continuous",
                    "captured_at",
                    "expires_at",
                    "title",
                ):
                    val = artifact.get(field)
                    if val is not None:
                        ctrl["properties"] = merge_properties(
                            ctrl.get("properties", []),
                            [
                                {
                                    "name": f"resp:evidence-{field.replace('_', '-')}",
                                    "value": str(val).lower()
                                    if isinstance(val, bool)
                                    else str(val),
                                }
                            ],
                        )
            self.by_key[key] = ctrl
            self.controls.append(ctrl)
        return ctrl

    def one_off(
        self,
        name,
        description,
        category,
        status,
        properties=None,
        evidence_url=None,
        implementation_statement=None,
        responsibility_source=None,
        test_steps=None,
        nist_id=None,
    ):
        ctrl: dict[str, Any] = {
            "bom-ref": self._new_ref(name),
            "name": name,
            "status": status,
            "description": description,
            "category": category,
            "mitigations": [],
        }
        if nist_id:
            ctrl["satisfies"] = [{"reference": nist_id, "framework": "nist-800-53-r5"}]
        props = list(properties or [])
        if implementation_statement:
            props.append({"name": "resp:statement", "value": implementation_statement})
        if responsibility_source:
            props.append({"name": "resp:source", "value": responsibility_source})
        if test_steps:
            props.append({"name": "resp:test-steps", "value": json.dumps(test_steps)})
        if props:
            ctrl["properties"] = props
        if evidence_url:
            ctrl["externalReferences"] = [{"type": "evidence", "url": evidence_url}]
        self.controls.append(ctrl)
        return ctrl


def max_seq(items):
    m = 0
    for it in items:
        mm = re.search(r"-(\d+)$", it.get("bom-ref", ""))
        if mm:
            m = max(m, int(mm.group(1)))
    return m


def assets_for(cid, fam_map, default_assets, alias):
    aliases = fam_map.get(family(cid), default_assets)
    return [alias[a] for a in aliases]


def primary_asset(cid, fam_map, default_assets, alias):
    """Primary asset only (avoids Precogly duplicate rows; full set in props)."""
    all_assets = assets_for(cid, fam_map, default_assets, alias)
    return [all_assets[0]] if all_assets else []


def index_references_source(index, source: str) -> bool:
    """True if any control in a CRM index lists ``source`` (``sources`` or ``crm_sources``)."""
    for row in (index or {}).get("controls") or []:
        if not isinstance(row, dict):
            continue
        for key in ("sources", "crm_sources"):
            listed = row.get(key)
            if isinstance(listed, list) and source in listed:
                return True
    return False


def load_data(
    cdx, paths: Any, contract: GenerationContract, architecture=None
) -> dict[str, Any]:
    """Load all YAML data sources; apply architecture overrides; return dict.

    ``paths`` is any resolved system exposing ``model_architecture``,
    ``model_evidence``, ``crm_index``, ``countermeasures`` and ``crm_source``.
    The returned mapping uses ``platform`` and ``tenant`` for the two CRM sources.
    """
    arch = architecture or load_yaml_path(paths.model_architecture)
    apply_architecture_overrides(cdx, arch, contract)
    ev = load_yaml_path(paths.model_evidence) if paths.model_evidence else {}
    platform = paths.crm_source(contract.platform_source)
    tenant = paths.crm_source(contract.tenant_source)
    # The tenant CRM is optional only for a system whose CRM index never
    # references it; otherwise dropping it would silently produce a model with no
    # tenant responsibilities.
    needs_tenant = bool(paths.crm_index) and index_references_source(
        load_yaml_path(paths.crm_index), contract.tenant_source
    )
    if not (
        paths.crm_index
        and platform
        and paths.countermeasures
        and (tenant or not needs_tenant)
    ):
        missing = [
            name
            for name, p in (
                ("crm_index", paths.crm_index),
                (f"crm/{contract.platform_source}.yaml", platform),
                (
                    f"crm/{contract.tenant_source}.yaml (referenced by the CRM index)",
                    tenant if needs_tenant else True,
                ),
                ("countermeasures", paths.countermeasures),
            )
            if not p
        ]
        raise FileNotFoundError(
            f"system '{paths.slug}' is missing required CRM data: {missing}"
        )
    return {
        "arch": arch,
        "evidence": ev.get("evidence") or {},
        "evidence_links": ev.get("evidence_links") or {},
        "evidence_artifacts": ev.get("evidence_artifacts") or {},
        "evidence_ids": ev.get("evidence_ids") or {},
        "evidence_roles": ev.get("evidence_roles") or {},
        "index": load_yaml_path(paths.crm_index),
        "platform": by_id(load_yaml_path(platform)),
        "tenant": by_id(load_yaml_path(tenant)) if tenant else {},
        "cms": {
            canonical_control_id(c["control_id"]): c
            for c in load_yaml_path(paths.countermeasures)["countermeasures"]
        },
    }


def build_threat_properties(cid, mc, db, all_affected, sources):
    props = [{"name": "ctrl:id", "value": cid}]
    if len(all_affected) > 1:
        props.append({"name": "resp:affected-assets", "value": " ".join(all_affected)})
    if mc:
        if mc.get("baseline_low"):
            props.append({"name": "gsa:baseline-low", "value": "included"})
        if mc.get("baseline_moderate"):
            props.append({"name": "gsa:baseline-moderate", "value": "included"})
        pr = (mc.get("privacy_related") or "").strip()
        if pr and pr.upper() != "NA":
            props.append({"name": "privacy:related", "value": pr})
    if db:
        if db.get("implementation_status"):
            props.append({"name": "resp:status", "value": db["implementation_status"]})
        if db.get("inheritance"):
            props.append({"name": "resp:inheritance", "value": db["inheritance"]})
        if db.get("evidence_link") and db["evidence_link"].upper() != "N/A":
            props.append({"name": "resp:evidence-link", "value": db["evidence_link"]})
    props.append({"name": "resp:source", "value": "+".join(sources)})
    return props


def build_controls_for_threat(
    cid,
    cm,
    db,
    mc,
    registry,
    cdx_ctrl_status,
    inline_evidence_url,
    t_ref,
    resp_src,
    evidence,
    contract: GenerationContract,
):
    """Build all controls for a control-id; return linked bom-ref list."""
    category = STRATEGY_TO_CATEGORY.get(cm["strategy"], "preventive")
    cm_test_steps = cm.get("test_procedures")
    has_text_mech = any("text" in m for m in cm.get("mechanisms", []))

    linked = []
    for mech in cm["mechanisms"]:
        if "ref" in mech:
            key = mech["ref"]
            if key not in evidence:
                raise KeyError(f"{cid}: evidence key '{key}' not found")
            ctrl = registry.shared_evidence(
                key,
                contract.evidence_control_names.get(key, key),
                evidence[key].strip(),
                category,
            )
        elif "text" in mech:
            impl_stmt = None
            if db:
                writeup = build_mitigation_text(cid, mc, db, contract)
                if writeup:
                    impl_stmt = writeup[:2000]
            ctrl = registry.one_off(
                f"{cid} specific control",
                mech["text"].strip(),
                category,
                cdx_ctrl_status,
                properties=[{"name": "ctrl:id", "value": cid}],
                evidence_url=inline_evidence_url,
                implementation_statement=impl_stmt,
                responsibility_source=resp_src,
                test_steps=cm_test_steps,
                nist_id=cid,
            )
        else:
            raise ValueError(f"{cid}: mechanism needs ref or text: {mech}")
        ctrl["mitigations"].append(t_ref)
        linked.append(ctrl["bom-ref"])

    if cm_test_steps and not has_text_mech and linked:
        last_ctrl = next(
            (c for c in registry.controls if c["bom-ref"] == linked[-1]), None
        )
        if last_ctrl and not any(
            p["name"] == "resp:test-steps" for p in last_ctrl.get("properties", [])
        ):
            last_ctrl.setdefault("properties", []).append(
                {"name": "resp:test-steps", "value": json.dumps(cm_test_steps)}
            )

    for gap in cm.get("residual_actions", []):
        ctrl = registry.one_off(
            f"{cid} residual action",
            gap.strip(),
            category,
            "recommended",
            properties=[
                {"name": "ctrl:id", "value": cid},
                {"name": "resp:residual", "value": "true"},
            ],
            responsibility_source=resp_src,
            nist_id=cid,
        )
        ctrl["mitigations"].append(t_ref)
        linked.append(ctrl["bom-ref"])

    return linked


def build_scenario(s_ref, t_ref, affected, flows, impl_status, status_risk, db, resp_src):
    level = status_risk.get(impl_status, status_risk.get("", "medium"))
    inherent = "high" if level in {"high", "critical"} else "medium"
    scenario_props = [{"name": "resp:source", "value": resp_src}]
    if db and db.get("impact_if_unaddressed"):
        narrative = re.split(r"\.\s*Additionally", db["impact_if_unaddressed"])[
            0
        ].strip()
        scenario_props.append({"name": "resp:residual-narrative", "value": narrative})
    return {
        "bom-ref": s_ref,
        "threat": t_ref,
        "affectedAssets": affected + flows,
        **({"affectedFlows": flows} if flows else {}),
        "riskScore": {"level": level},
        "inherentSeverity": inherent,
        "residualSeverity": level,
        "properties": scenario_props,
    }


def process_control_id(
    cid,
    seq,
    platform,
    tenant,
    cms,
    evidence,
    registry,
    fam_map,
    default_assets,
    alias,
    flow_bindings,
    status_risk,
    contract: GenerationContract,
):
    """Process one control-id; return (threat, scenario, new_seq)."""
    mc, db = platform.get(cid), tenant.get(cid)
    sources = [
        s
        for s, present in (
            (contract.platform_label, mc),
            (contract.tenant_label, db),
        )
        if present
    ]
    name = (db and db.get("name")) or (mc and mc.get("name")) or cid
    all_affected = assets_for(cid, fam_map, default_assets, alias)
    affected = primary_asset(cid, fam_map, default_assets, alias)
    seq += 1
    t_ref = f"threat-{slug(f'{cid} {name}')}-{seq}"
    s_ref = f"scenario-{slug(f'{cid} {name}')}-{seq}"

    props = build_threat_properties(cid, mc, db, all_affected, sources)
    mitig_text = build_mitigation_text(cid, mc, db, contract)
    threat_desc = mitig_text if mitig_text else build_threat_desc(cid, mc, db, contract)
    flows = flow_bindings.get(cid, [])
    threat: dict[str, Any] = {
        "bom-ref": t_ref,
        "name": f"{cid} {name}",
        "description": threat_desc,
        "affectedAssets": affected + flows,
        "properties": props,
        "mitigations": [],
    }
    if flows:
        threat["affectedFlows"] = flows

    cm = cms.get(cid)
    if not cm:
        raise KeyError(f"no countermeasure for {cid} in countermeasures.yaml")
    impl_status = (db and db.get("implementation_status", "").lower()) or ""
    cdx_ctrl_status = {
        "fully implemented": "implemented",
        "partially implemented": "in-progress",
        "planned": "planned",
        "not implemented": "recommended",
    }.get(impl_status, "recommended")
    inline_evidence_url = db.get("evidence_link") if db else None
    if inline_evidence_url and inline_evidence_url.upper() == "N/A":
        inline_evidence_url = None
    resp_src = responsibility_source(db.get("inheritance") if db else None)

    linked = build_controls_for_threat(
        cid,
        cm,
        db,
        mc,
        registry,
        cdx_ctrl_status,
        inline_evidence_url,
        t_ref,
        resp_src,
        evidence,
        contract,
    )
    threat["mitigations"] = linked
    if mitig_text:
        threat["properties"].append({"name": "resp:writeup", "value": mitig_text})
    return (
        threat,
        build_scenario(
            s_ref, t_ref, affected, flows, impl_status, status_risk, db, resp_src
        ),
        seq,
    )


def link_object_poisoning(threats, all_controls, contract: GenerationContract):
    """Link the Object Poisoning threat to the supply-chain control."""
    op_ref = contract.object_poisoning_threat_ref
    op_threat = next((t for t in threats if t.get("bom-ref") == op_ref), None)
    if op_threat is None:
        return
    sc_ctrl = next(
        (
            c
            for c in all_controls
            if any(
                p.get("name") == "ctrl:id"
                and p.get("value") == contract.object_poisoning_control_id
                for p in (c.get("properties") or [])
            )
        ),
        None,
    )
    if sc_ctrl is None:
        return
    op_threat.setdefault("mitigations", [])
    if sc_ctrl["bom-ref"] not in op_threat["mitigations"]:
        op_threat["mitigations"].append(sc_ctrl["bom-ref"])
    sc_ctrl.setdefault("mitigations", [])
    if op_ref not in sc_ctrl["mitigations"]:
        sc_ctrl["mitigations"].append(op_ref)


def aggregate_status(statuses):
    """Return the weakest required countermeasure status for a NIST control."""
    if not statuses:
        raise ValueError("cannot aggregate an empty status list")
    required = [status for status in statuses if status != "rejected"]
    if not required:
        return "rejected"
    unknown = sorted(set(required) - set(STATUS_RANK))
    if unknown:
        raise ValueError(f"unknown control statuses: {unknown}")
    return min(required, key=STATUS_RANK.__getitem__)


def compute_control_rollup(all_controls):
    """ADR-012: per-NIST-control aggregate status rollup."""
    rollup: dict[str, list[str]] = {}
    for ctrl in all_controls:
        props = {p["name"]: p["value"] for p in ctrl.get("properties", [])}
        nid = props.get("ctrl:id")
        if not nid:
            continue
        rollup.setdefault(nid, []).append(ctrl["status"])
    return [
        {
            "control_id": nid,
            "aggregate_status": aggregate_status(statuses),
            "cm_count": len(statuses),
        }
        for nid, statuses in sorted(rollup.items())
    ]


def emit_metadata(cdx, controls_list, rollup_entries, contract: GenerationContract):
    """Stamp deterministic metadata so source-only regeneration is stable."""
    stable_payload = {
        "blueprints": cdx.get("blueprints", []),
        "threats": cdx.get("threats", {}),
        "controls": cdx.get("controls", []),
    }
    cdx["serialNumber"] = (
        f"urn:uuid:{uuid.uuid5(contract.identity_namespace, json.dumps(stable_payload, sort_keys=True))}"
    )
    cdx["version"] = int(cdx.get("version", 1)) + 1
    meta = cdx.setdefault("metadata", {})
    meta["timestamp"] = STABLE_TIMESTAMP
    meta.setdefault("properties", []).extend(
        [
            {"name": "resp:generated-by", "value": contract.generated_by},
            {"name": "resp:sources", "value": contract.sources_text},
            {"name": "resp:control-count", "value": str(len(controls_list))},
            {"name": "resp:countermeasures", "value": contract.countermeasures_text},
            {
                "name": "resp:control-rollup",
                "value": json.dumps(rollup_entries, separators=(",", ":")),
            },
        ]
    )


def resolve_bindings(flow_bindings, arch, cdx):
    resolved, errors = resolve_flow_bindings(flow_bindings, arch, cdx["blueprints"][0])
    if errors:
        raise KeyError("; ".join(errors))
    return resolved


def build_document(
    cdx: dict[str, Any],
    paths: Any,
    architecture: dict[str, Any],
    contract: GenerationContract,
) -> dict[str, Any]:
    """Populate ``cdx`` in place and return the pieces a caller may report on."""
    data = load_data(cdx, paths, contract, architecture)
    arch = data["arch"]
    fam_map = arch["family_asset_map"]
    default_assets = arch["default_assets"]
    alias = arch["assets"]
    gwt_bindings = arch.get("gwt_bindings", {})
    flow_bindings = resolve_bindings(arch.get("flow_bindings", {}), arch, cdx)

    existing_threats = cdx.get("threats", {}).get("threats", [])
    existing_scenarios = cdx.get("threats", {}).get("scenarios", [])
    existing_controls = cdx.get("controls", [])

    seq = max_seq(existing_threats + existing_scenarios)
    threats = list(existing_threats)
    scenarios = list(existing_scenarios)
    registry = ControlRegistry(
        max_seq(existing_controls),
        evidence_links=data["evidence_links"],
        evidence_artifacts=data["evidence_artifacts"],
        evidence_ids=data["evidence_ids"],
        evidence_roles=data["evidence_roles"],
        base_evidence_ids=contract.evidence_nist_ids,
    )
    controls_list = [c["control_id"] for c in data["index"]["controls"]]

    for cid in controls_list:
        threat, scenario, seq = process_control_id(
            cid,
            seq,
            data["platform"],
            data["tenant"],
            data["cms"],
            data["evidence"],
            registry,
            fam_map,
            default_assets,
            alias,
            flow_bindings,
            arch["status_risk"],
            contract,
        )
        threats.append(threat)
        scenarios.append(scenario)

    for t in threats:
        cid = next(
            (p["value"] for p in t.get("properties", []) if p["name"] == "ctrl:id"),
            None,
        )
        if cid and cid in gwt_bindings:
            gwt = gwt_bindings[cid]
            for key in ("given", "when", "then"):
                if gwt.get(key):
                    t.setdefault("properties", []).append(
                        {"name": f"gwt.{key}", "value": gwt[key]}
                    )

    cdx["threats"] = {"threats": threats, "scenarios": scenarios}
    all_controls = existing_controls + registry.controls
    link_object_poisoning(threats, all_controls, contract)
    cdx["controls"] = all_controls

    project_nist_standard(cdx)
    project_tmbom_topology(cdx)

    emit_metadata(cdx, controls_list, compute_control_rollup(all_controls), contract)
    return {
        "data": data,
        "controls_list": controls_list,
        "threats": threats,
        "scenarios": scenarios,
        "registry": registry,
    }


__all__ = [
    "ControlRegistry",
    "GenerationContract",
    "apply_architecture_overrides",
    "build_document",
    "load_data",
]
