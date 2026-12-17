"""Extract and convert ODF workbooks and OSCAL component definitions into CRM tier YAML files.

Engine only: no repository paths, sibling directory assumptions, or private
platform/system identifiers are hardcoded. Everything a consumer owns
(repository root, tiers output directory, NIST control title lookup path,
control-identity canonicalizer, component-definition directory, and managed
service tier column specification) is supplied through a required
:class:`CrmTierConvertersContract`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

try:
    from odf.opendocument import load as odf_load
    from odf.table import Table, TableCell, TableRow
    from odf.text import P
except ImportError:  # pragma: no cover

    class _OdfElement:
        pass

    class Table(_OdfElement):
        pass

    class TableCell(_OdfElement):
        pass

    class TableRow(_OdfElement):
        pass

    class P(_OdfElement):
        pass

    def odf_load(path: str) -> Any:
        raise RuntimeError(f"odfpy is required to load ODF workbooks: {path}")


__all__ = [
    "ORIG_HEADERS",
    "STATUS_HEADERS",
    "CrmTierConvertersContract",
    "LiteralStr",
    "ManagedServiceTierSpec",
    "_component_rule_index",
    "_get_prop_values",
    "_render_responsibility",
    "build_vpcaas_tier",
    "clean_text",
    "convert_file",
    "convert_to_literal_strs",
    "expand_row",
    "extract_cloned_tier",
    "extract_fcs_core",
    "extract_gsa_moderate_baseline",
    "extract_inheritance_model_controls",
    "extract_managed_service_tier",
    "extract_paas_crm_workbook",
    "get_cell_text",
    "literal_str_representer",
    "load_nist_names",
    "map_origination",
    "normalize_for_lookup",
    "normalize_ods_control_id",
    "normalize_oscal_control_id",
    "normalize_status",
    "odf_load",
    "redact",
    "reject_duplicate_controls",
    "run_cloudgov_paas_cli",
    "run_crm_tiers_cli",
    "run_oscal_to_crm_cli",
    "write_tier_yaml",
]

STATUS_HEADERS = (
    "Implemented",
    "Partially Implemented",
    "Planned",
    "Alternative Implementation",
    "N/A",
)

ORIG_HEADERS = (
    "Service Provider Corporate (GSA/18F)",
    "Service Provider System Specific (cloud.gov)",
    "Service Provider Hybrid (Service Provider Corporate and Service Provider System Specific)",
    "Configured by Customer (Customer System Specific)",
    "Provided by Customer (Customer System Specific)",
    "Shared (Service Provider and Customer Responsibility)",
    "Inherited from Pre-Existing Provisional Authorization (AWS GovCloud)",
)


@dataclass(frozen=True)
class ManagedServiceTierSpec:
    """Consumer-supplied column and metadata mapping for a primary managed service tier."""

    tier_slug: str
    tier_name: str
    tier_description: str
    source_sheet_label: str
    service_column: str
    tenant_column: str
    service_inheritance_column: str
    tenant_inheritance_column: str
    cloned_tiers: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class CrmTierConvertersContract:
    """Consumer-supplied paths, control canonicalizer, and tier extraction parameters."""

    repo_root: Path
    tiers_dir: Path
    names_json: Path
    canonical_control_id: Callable[[str], str]
    comp_def_dir: Path | None = None
    managed_tier_spec: ManagedServiceTierSpec | None = None


class LiteralStr(str):
    """String that should be rendered as a literal block scalar."""


def literal_str_representer(dumper: Any, data: LiteralStr) -> Any:
    """Represent LiteralStr as a literal block scalar."""
    if "\n" in data or len(data) > 80:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


yaml.add_representer(LiteralStr, literal_str_representer)


def convert_to_literal_strs(
    obj: Any,
    *,
    strip_trailing: bool = False,
    min_len: int = 100,
) -> Any:
    """Convert long or multiline strings to LiteralStr for block scalar output."""
    if isinstance(obj, dict):
        return {
            k: convert_to_literal_strs(v, strip_trailing=strip_trailing, min_len=min_len)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [
            convert_to_literal_strs(item, strip_trailing=strip_trailing, min_len=min_len)
            for item in obj
        ]
    if isinstance(obj, str):
        cleaned = "\n".join(line.rstrip() for line in obj.splitlines()) if strip_trailing else obj
        if "\n" in cleaned or len(cleaned) > min_len:
            return LiteralStr(cleaned)
        return cleaned
    return obj


def get_cell_text(cell: Any) -> str:
    """Extract text from an ODF table cell."""
    ps = cell.getElementsByType(P)
    parts: list[str] = []
    for p in ps:
        for child in p.childNodes:
            if hasattr(child, "data"):
                parts.append(child.data)
            elif hasattr(child, "childNodes"):
                for gc in child.childNodes:
                    if hasattr(gc, "data"):
                        parts.append(gc.data)
    return " ".join(parts).strip()


def expand_row(row: Any, max_cols: int = 100) -> list[str]:
    """Expand a row's cells, handling column repeats."""
    cells = row.getElementsByType(TableCell)
    vals: list[str] = []
    for c in cells:
        repeat = int(c.getAttribute("numbercolumnsrepeated") or 1)
        txt = get_cell_text(c)
        vals.extend([txt] * min(repeat, max_cols - len(vals)))
        if len(vals) >= max_cols:
            break
    return vals


def clean_text(text: str, *, collapse_whitespace: bool = True) -> str:
    """Clean text: normalize whitespace, strip."""
    if not text:
        return ""
    if collapse_whitespace:
        text = re.sub(r"\s+", " ", text)
    return text.strip()


def redact(text: str, *, strict_delimiters: bool = False) -> str:
    """Apply redaction rules (URLs, emails, etc.)."""
    if not text:
        return ""
    if strict_delimiters:
        text = re.sub(r"https?://docs\.google\.com/[^\s\"'>,)]*", "<INTERNAL_GOOGLE_DOC>", text)
        text = re.sub(r"https?://(?!localhost)[^\s\"'>,)]+", "<REDACTED_URL>", text)
    else:
        text = re.sub(r"https?://docs\.google\.com/[^\s]+", "<INTERNAL_GOOGLE_DOC>", text)
        text = re.sub(
            r"https?://[^\s]*google\.com/spreadsheets[^\s]*",
            "<INTERNAL_GOOGLE_DOC>",
            text,
        )
        text = re.sub(r"https?://(?!localhost)[^\s]+", "<REDACTED_URL>", text)
    text = re.sub(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", "<REDACTED_EMAIL>", text)
    return text


def normalize_for_lookup(cid: str) -> str:
    """Normalize control ID for title lookup: AC-01 (a) -> ac-1, AC-02 (1) -> ac-2.1."""
    cid = cid.lower().strip()
    m = re.match(r"([a-z]{2})-0*(\d+)(?:\s*\((.*?)\))?", cid)
    if m:
        family, num, suffix = m.groups()
        if suffix:
            if suffix.isdigit():
                return f"{family}-{num}.{suffix}"
            return f"{family}-{num}"
        return f"{family}-{num}"
    return cid


def normalize_ods_control_id(raw: str) -> str:
    """Normalize ODF control ID: AC-02-00 -> AC-2, AC-02-01 -> AC-2(1)."""
    if not raw:
        return ""
    m = re.match(r"([A-Z]{2})-0*(\d+)(?:-0*(\d+))?", raw.upper())
    if not m:
        return raw.upper()
    family, num, enh = m.groups()
    if enh and int(enh) > 0:
        return f"{family}-{int(num)}({int(enh)})"
    return f"{family}-{int(num)}"


def normalize_oscal_control_id(
    raw: str,
    canonical_control_id: Callable[[str], str],
) -> str:
    """Return the shared canonical representation for an OSCAL control ID."""
    return canonical_control_id(raw) if raw and raw.strip() else ""


def reject_duplicate_controls(controls: list[dict[str, Any]]) -> None:
    """Fail before writing a tier when canonical IDs collide."""
    seen: set[str] = set()
    for control in controls:
        cid = control["control_id"]
        if cid in seen:
            raise ValueError(f"duplicate canonical control ID: {cid}")
        seen.add(cid)


def load_nist_names(names_json: Path) -> dict[str, str]:
    """Load official NIST control titles."""
    path = Path(names_json)
    if path.exists():
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    print("Warning: NIST control names lookup file not found, titles will be blank.")
    return {}


def write_tier_yaml(
    tier_data: dict[str, Any],
    output_dir: Path,
    *,
    verbose: bool = False,
) -> Path | None:
    """Write tier data to YAML file."""
    if not tier_data or "tier" not in tier_data:
        return None

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    output_path = out_dir / f"{tier_data['tier']}.yaml"

    formatted = convert_to_literal_strs(tier_data)

    with open(output_path, "w", encoding="utf-8") as f:
        yaml.dump(
            formatted,
            f,
            default_flow_style=False,
            allow_unicode=True,
            width=120,
            sort_keys=False,
        )
    if verbose:
        print(f"Wrote {tier_data['control_count']} controls to {output_path}")
    return output_path


def extract_paas_crm_workbook(
    doc: Any,
    nist_names: Mapping[str, str],
    *,
    tier_slug: str = "cloud-gov-paas",
    tier_name: str = "Cloud.gov PaaS",
    tier_description: str = (
        "Cloud.gov Platform as a Service (PaaS) Customer Responsibility Matrix (CRM) "
        "and Control Implementation Summary (CIS)"
    ),
) -> dict[str, Any]:
    """Extract Cloud.gov PaaS CRM + CIS Worksheet from an ODF document."""
    sheets = doc.spreadsheet.getElementsByType(Table)
    s_cis = next(s for s in sheets if s.getAttribute("name") == "CIS Worksheet")
    rows_cis = s_cis.getElementsByType(TableRow)

    cis_data: dict[str, dict[str, Any]] = {}
    for row in rows_cis[3:]:
        vals = expand_row(row, 25)
        if not vals or not vals[0]:
            continue
        control_id = vals[0].strip()

        status = ""
        for i, h in enumerate(STATUS_HEADERS):
            val = vals[i + 1] if len(vals) > i + 1 else ""
            if "X" in val.upper():
                status = h
                break

        origination = []
        for i, h in enumerate(ORIG_HEADERS):
            val = vals[i + 6] if len(vals) > i + 6 else ""
            if "X" in val.upper():
                origination.append(h)

        cis_data[control_id] = {
            "implementation_status": status,
            "control_origination": origination,
        }

    s_crm = next(s for s in sheets if s.getAttribute("name") == "PaaS CRM")
    rows_crm = s_crm.getElementsByType(TableRow)

    controls = []
    for row in rows_crm[3:]:
        vals = expand_row(row, 10)
        if not vals or not vals[0]:
            continue

        control_id = vals[0].strip()
        can_inherit = clean_text(vals[1]) if len(vals) > 1 else ""
        resp_text = redact(clean_text(vals[2])) if len(vals) > 2 else ""

        lookup_key = normalize_for_lookup(control_id)
        name = nist_names.get(lookup_key, "")
        cis = cis_data.get(control_id, {})

        controls.append(
            {
                "control_id": control_id,
                "name": name,
                "can_be_inherited": can_inherit,
                "customer_responsibility": resp_text,
                "implementation_status": cis.get("implementation_status", ""),
                "control_origination": cis.get("control_origination", []),
            }
        )

    return {
        "tier": tier_slug,
        "name": tier_name,
        "description": tier_description,
        "source_sheet": "PaaS CRM + CIS Worksheet",
        "control_count": len(controls),
        "controls": controls,
    }


def extract_gsa_moderate_baseline(doc: Any) -> dict[str, Any]:
    """Extract GSA Moderate Baseline from sheet '3 - GSA Moderate Baseline'."""
    sheets = doc.spreadsheet.getElementsByType(Table)
    for s in sheets:
        if s.getAttribute("name") == "3 - GSA Moderate Baseline":
            rows = s.getElementsByType(TableRow)
            controls = []
            for row in rows[1:]:
                vals = expand_row(row, 20)
                if not vals or not vals[0]:
                    continue
                control_id = normalize_ods_control_id(vals[2] if len(vals) > 2 else "")
                if not control_id:
                    continue
                ctrl = {
                    "control_id": control_id,
                    "name": clean_text(vals[3]) if len(vals) > 3 else "",
                    "description": redact(clean_text(vals[4])) if len(vals) > 4 else "",
                    "discussion": redact(clean_text(vals[5])) if len(vals) > 5 else "",
                    "privacy_related": "X" in (vals[6] if len(vals) > 6 else ""),
                    "baseline_low": "X" in (vals[7] if len(vals) > 7 else "")
                    or bool(vals[7] if len(vals) > 7 else ""),
                    "baseline_moderate": "X" in (vals[8] if len(vals) > 8 else "")
                    or bool(vals[8] if len(vals) > 8 else ""),
                    "fedramp_low_params": redact(clean_text(vals[9])) if len(vals) > 9 else "",
                    "fedramp_moderate_params": redact(clean_text(vals[10]))
                    if len(vals) > 10
                    else "",
                    "fedramp_high_params": redact(clean_text(vals[11])) if len(vals) > 11 else "",
                    "assessment_procedures": redact(clean_text(vals[12])) if len(vals) > 12 else "",
                    "inheritance_type": clean_text(vals[13]) if len(vals) > 13 else "",
                    "responsible_program": clean_text(vals[14]) if len(vals) > 14 else "",
                }
                controls.append(ctrl)
            return {
                "tier": "gsa-moderate-baseline",
                "name": "GSA Moderate Baseline",
                "description": (
                    "NIST 800-53 Rev 5 controls at GSA Moderate baseline with FedRAMP parameters"
                ),
                "source_sheet": "3 - GSA Moderate Baseline",
                "control_count": len(controls),
                "controls": controls,
            }
    return {}


def extract_fcs_core(doc: Any) -> dict[str, Any]:
    """Extract FCS Core from sheet 'FCS Core'."""
    sheets = doc.spreadsheet.getElementsByType(Table)
    for s in sheets:
        if s.getAttribute("name") == "FCS Core":
            rows = s.getElementsByType(TableRow)
            controls = []
            for row in rows[1:]:
                vals = expand_row(row, 15)
                if not vals or not vals[0]:
                    continue
                control_id = normalize_ods_control_id(vals[2] if len(vals) > 2 else "")
                if not control_id:
                    continue
                ctrl = {
                    "control_id": control_id,
                    "name": clean_text(vals[3]) if len(vals) > 3 else "",
                    "description": redact(clean_text(vals[4])) if len(vals) > 4 else "",
                    "discussion": redact(clean_text(vals[5])) if len(vals) > 5 else "",
                    "inheritance_type": clean_text(vals[6]) if len(vals) > 6 else "",
                    "responsible_program": clean_text(vals[7]) if len(vals) > 7 else "",
                    "fcs_core_responsibility": redact(clean_text(vals[8])) if len(vals) > 8 else "",
                    "fcs_core_tenant_responsibility": redact(clean_text(vals[9]))
                    if len(vals) > 9
                    else "",
                }
                controls.append(ctrl)
            return {
                "tier": "fcs-core",
                "name": "FCS Core",
                "description": (
                    "FCS Core platform controls with program and tenant responsibilities"
                ),
                "source_sheet": "FCS Core",
                "control_count": len(controls),
                "controls": controls,
            }
    return {}


def extract_inheritance_model_controls(
    doc: Any,
) -> tuple[list[tuple[str, list[str]]], dict[str, int]]:
    """Extract raw control rows and column header map from '4 - FCS Inheritance Model'."""
    sheets = doc.spreadsheet.getElementsByType(Table)
    for s in sheets:
        if s.getAttribute("name") == "4 - FCS Inheritance Model":
            rows = s.getElementsByType(TableRow)
            if len(rows) < 7:
                return [], {}
            headers = expand_row(rows[6], 30)
            col_idx = {h: i for i, h in enumerate(headers) if h}

            controls: list[tuple[str, list[str]]] = []
            for row in rows[7:]:
                vals = expand_row(row, 30)
                if not vals or not vals[0]:
                    continue
                control_id = normalize_ods_control_id(vals[0])
                if not control_id:
                    continue
                controls.append((control_id, vals))
            return controls, col_idx
    return [], {}


def extract_managed_service_tier(
    controls: Sequence[tuple[str, Sequence[str]]],
    col_idx: Mapping[str, int],
    spec: ManagedServiceTierSpec,
) -> dict[str, Any]:
    """Build a primary managed service tier from raw inheritance controls and column spec."""
    tier_controls = []
    slug = spec.tier_slug
    for cid, vals in controls:
        svc_val = (
            clean_text(vals[col_idx[spec.service_column]])
            if spec.service_column in col_idx and len(vals) > col_idx[spec.service_column]
            else ""
        )
        tenant_val = (
            clean_text(vals[col_idx[spec.tenant_column]])
            if spec.tenant_column in col_idx and len(vals) > col_idx[spec.tenant_column]
            else ""
        )
        svc_inh = (
            clean_text(vals[col_idx[spec.service_inheritance_column]])
            if spec.service_inheritance_column in col_idx
            and len(vals) > col_idx[spec.service_inheritance_column]
            else ""
        )
        tenant_inh = (
            clean_text(vals[col_idx[spec.tenant_inheritance_column]])
            if spec.tenant_inheritance_column in col_idx
            and len(vals) > col_idx[spec.tenant_inheritance_column]
            else ""
        )

        if svc_val or tenant_val:
            ctrl = {
                "control_id": cid,
                "name": clean_text(vals[1]) if len(vals) > 1 else "",
                "baseline": clean_text(vals[2]) if len(vals) > 2 else "",
                "fcs_cloud_control_type": clean_text(vals[5]) if len(vals) > 5 else "",
                "implementation_status": clean_text(vals[6]) if len(vals) > 6 else "",
                f"{slug}_service": svc_val,
                f"{slug}_inheritance_source": svc_inh,
                f"{slug}_tenant": tenant_val,
                f"{slug}_tenant_inheritance_source": tenant_inh,
            }
            tier_controls.append(ctrl)

    return {
        "tier": slug,
        "name": spec.tier_name,
        "description": spec.tier_description,
        "source_sheet": f"4 - FCS Inheritance Model ({spec.source_sheet_label} columns)",
        "control_count": len(tier_controls),
        "controls": tier_controls,
    }


def extract_cloned_tier(
    base_tier_data: dict[str, Any],
    slug_name: str,
    display_name: str,
    description: str,
    *,
    base_slug: str | None = None,
    source_label: str | None = None,
) -> dict[str, Any]:
    """Clone a primary managed service tier and re-key its responsibility columns."""
    src_slug = base_slug or str(base_tier_data.get("tier") or "managed-service")
    label = source_label or src_slug.upper()
    cloned_controls = []
    for c in base_tier_data.get("controls", []):
        cc = dict(c)
        s_val = cc.pop(f"{src_slug}_service", "")
        s_inh = cc.pop(f"{src_slug}_inheritance_source", "")
        t_val = cc.pop(f"{src_slug}_tenant", "")
        t_inh = cc.pop(f"{src_slug}_tenant_inheritance_source", "")

        cc[f"{slug_name}_service"] = s_val
        cc[f"{slug_name}_inheritance_source"] = s_inh
        cc[f"{slug_name}_tenant"] = t_val
        cc[f"{slug_name}_tenant_inheritance_source"] = t_inh
        cloned_controls.append(cc)

    return {
        "tier": slug_name,
        "name": display_name,
        "description": description,
        "source_sheet": (
            f"4 - FCS Inheritance Model (derived from {label} columns per CRM Overview equivalence)"
        ),
        "control_count": len(cloned_controls),
        "controls": cloned_controls,
    }


def build_vpcaas_tier(
    controls: Sequence[tuple[str, Sequence[str]]],
    col_idx: Mapping[str, int],
) -> dict[str, Any]:
    """Build VPCaaS tier (100% system specific, per the CRM Overview metrics)."""
    _ = col_idx
    vpcaas_controls = []
    for cid, vals in controls:
        ctrl = {
            "control_id": cid,
            "name": clean_text(vals[1]) if len(vals) > 1 else "",
            "baseline": clean_text(vals[2]) if len(vals) > 2 else "",
            "fcs_cloud_control_type": "System Specific",
            "implementation_status": "System Specific",
            "vpcaas_service": "",
            "vpcaas_inheritance_source": "",
            "vpcaas_tenant": clean_text(vals[9]) if len(vals) > 9 else cid,
            "vpcaas_tenant_inheritance_source": "System Specific",
        }
        vpcaas_controls.append(ctrl)

    return {
        "tier": "vpcaas",
        "name": "VPCaaS (VPC as a Service)",
        "description": "VPCaaS 100% system-specific platform controls",
        "source_sheet": "4 - FCS Inheritance Model (VPCaaS mapping)",
        "control_count": len(vpcaas_controls),
        "controls": vpcaas_controls,
    }


def _component_rule_index(comp: dict[str, Any]) -> dict[str, str]:
    """Index OSCAL component rules to descriptions."""
    rules: dict[str, str] = {}
    props = comp.get("props") or []
    descriptions: dict[str, str] = {}
    for p in props:
        name = p.get("name")
        val = p.get("value")
        remarks = p.get("remarks")
        if name == "Rule_Id" and val and remarks:
            rules[remarks] = val
        elif name == "Rule_Description" and val and remarks:
            descriptions[remarks] = val
    mapped: dict[str, str] = {}
    for remarks, rid in rules.items():
        if remarks in descriptions:
            mapped[rid] = descriptions[remarks]
    return mapped


def _get_prop_values(props: list[dict[str, Any]], name: str) -> list[str]:
    """Extract all values for a given property name."""
    if not props:
        return []
    return [str(p["value"]) for p in props if p.get("name") == name and p.get("value")]


def _render_responsibility(ir: dict[str, Any], rules: dict[str, str]) -> str:
    """Render customer responsibility from implemented requirement description and statements."""
    blocks: list[str] = []
    if ir.get("description"):
        blocks.append(clean_text(ir["description"], collapse_whitespace=False))
    stmts = ir.get("statements") or []
    if stmts:
        lines: list[str] = []
        for st in stmts:
            sid = st.get("statement-id", "").strip()
            desc = clean_text(st.get("description") or "", collapse_whitespace=False)
            rule_ids = _get_prop_values(st.get("props") or [], "Rule_Id")
            rule_notes = [
                f"[{rid}] {clean_text(rules.get(rid, ''), collapse_whitespace=False)}".strip()
                for rid in rule_ids
                if rid in rules
            ]
            head = f"- {sid}:" if sid else "-"
            body = desc or ""
            trailer = f" ({'; '.join(rule_notes)})" if rule_notes else ""
            lines.append(f"{head} {body}{trailer}".strip())
        if lines:
            blocks.append("Statements:\n" + "\n".join(lines))
    return redact("\n\n".join(b for b in blocks if b), strict_delimiters=True)


def normalize_status(raw_status: str) -> str:
    """Normalize OSCAL implementation status to standard CRM values."""
    if not raw_status:
        return "Implemented"
    status_lower = raw_status.lower().strip()
    if "partially" in status_lower:
        return "Partially Implemented"
    if "planned" in status_lower:
        return "Planned"
    if "alternative" in status_lower:
        return "Alternative Implementation"
    if "not-applicable" in status_lower or "n/a" in status_lower:
        return "N/A"
    if "not-implemented" in status_lower or "gap" in status_lower:
        return "Not Implemented"
    if "implemented" in status_lower:
        return "Implemented"
    return raw_status.title()


def map_origination(raw_origins: list[str]) -> list[str]:
    """Map raw origination keywords to standard human-readable CRM origination terms."""
    if not raw_origins:
        return ["Service Provider System Specific (cloud.gov)"]
    mapped = []
    for orig in raw_origins:
        orig_lower = orig.lower().strip()
        if "inherited" in orig_lower:
            mapped.append("Service Provider Corporate (GSA/18F)")
        elif "shared" in orig_lower or "hybrid" in orig_lower:
            mapped.append("Shared (Service Provider and Customer Responsibility)")
        elif "configured" in orig_lower:
            mapped.append("Configured by Customer (Customer System Specific)")
        elif "customer-provided" in orig_lower or "provided" in orig_lower:
            mapped.append("Provided by Customer (Customer System Specific)")
        else:
            mapped.append("Service Provider System Specific (cloud.gov)")
    return list(set(mapped))


def convert_file(
    src_path: Path,
    nist_names: dict[str, str],
    contract: CrmTierConvertersContract,
) -> Path | None:
    """Convert a single OSCAL component-definition file to a CRM tier YAML."""
    src_path = Path(src_path)
    print(f"Parsing {src_path}...")
    with open(src_path, encoding="utf-8") as f:
        data = json.load(f)

    cd = data.get("component-definition", {})
    meta_title = cd.get("metadata", {}).get("title", "")
    components = cd.get("components", []) or []
    if not components:
        print(f"No components found in {src_path}")
        return None

    comp = components[0]
    rules = _component_rule_index(comp)
    title = comp.get("title", meta_title)
    description = clean_text(comp.get("description", ""), collapse_whitespace=False)

    parent_dir_name = src_path.parent.name
    slug = parent_dir_name.replace("_", "-")

    controls: list[dict[str, Any]] = []
    for ci in comp.get("control-implementations", []) or []:
        for ir in ci.get("implemented-requirements", []) or []:
            raw_cid = ir.get("control-id", "")
            cid = normalize_oscal_control_id(raw_cid, contract.canonical_control_id)
            if not cid:
                continue

            name = nist_names.get(cid.lower(), "")
            props = ir.get("props") or []
            status_vals = _get_prop_values(props, "implementation-status")
            status = normalize_status(status_vals[0] if status_vals else "")

            orig_vals = _get_prop_values(props, "control-origination") or _get_prop_values(
                props, "origination"
            )
            origination = map_origination(orig_vals)

            can_inherit = "No"
            for o in orig_vals:
                if "inherited" in o.lower():
                    can_inherit = "Yes"
                elif "shared" in o.lower() or "hybrid" in o.lower():
                    can_inherit = "Partial"

            resp_text = _render_responsibility(ir, rules)
            controls.append(
                {
                    "control_id": cid,
                    "name": name or cid,
                    "can_be_inherited": can_inherit,
                    "customer_responsibility": resp_text,
                    "implementation_status": status,
                    "control_origination": origination,
                }
            )

    def sort_key(c: dict[str, Any]) -> tuple[str, int, int]:
        cid = c["control_id"]
        m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", cid)
        if not m:
            return (cid, 10000, 10000)
        return (m.group(1), int(m.group(2)), int(m.group(3) or 0))

    controls.sort(key=sort_key)
    reject_duplicate_controls(controls)

    tier_data = {
        "tier": slug,
        "name": title,
        "description": description,
        "source_sheet": f"OSCAL: {src_path.name}",
        "control_count": len(controls),
        "controls": controls,
    }

    tier_data_formatted = convert_to_literal_strs(tier_data, strip_trailing=True, min_len=80)

    tiers_dir = Path(contract.tiers_dir)
    output_path = tiers_dir / f"{slug}.yaml"
    tiers_dir.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as out_f:
        yaml.dump(
            tier_data_formatted,
            out_f,
            default_flow_style=False,
            allow_unicode=True,
            width=120,
            sort_keys=False,
        )
    print(f"Success! Wrote {len(controls)} controls to {output_path}")
    return output_path


def run_cloudgov_paas_cli(
    contract: CrmTierConvertersContract,
    argv: list[str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(description="Extract Cloud.gov PaaS CRM from ODS file")
    parser.add_argument("input_file", help="Path to cloud.gov-CIS-Worksheet.ods")
    parser.add_argument(
        "--output-dir", "-o", default=str(contract.tiers_dir), help="Output directory"
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input_file)
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading {input_path}...")
    doc = odf_load(str(input_path))
    nist_names = load_nist_names(contract.names_json)
    tier_data = extract_paas_crm_workbook(doc, nist_names)
    write_tier_yaml(tier_data, output_dir)
    print(f"\nDone. Cloud.gov PaaS CRM written to {output_dir}/cloud-gov-paas.yaml")
    return 0


def run_crm_tiers_cli(
    contract: CrmTierConvertersContract,
    argv: list[str] | None = None,
) -> int:
    if contract.managed_tier_spec is None:
        raise ValueError("CrmTierConvertersContract.managed_tier_spec is required")
    spec = contract.managed_tier_spec
    parser = argparse.ArgumentParser(description="Extract CRM service tiers from ODS file")
    parser.add_argument("input_file", help="Path to CRM ODS workbook")
    parser.add_argument(
        "--output-dir",
        "-o",
        default=str(contract.tiers_dir),
        help="Output directory for tier YAML files",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input_file)
    if not input_path.exists():
        print(f"Error: Input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    output_dir = Path(args.output_dir)
    print(f"Loading {input_path}...")
    doc = odf_load(str(input_path))

    print("\nExtracting tiers...")
    gsa_moderate = extract_gsa_moderate_baseline(doc)
    write_tier_yaml(gsa_moderate, output_dir, verbose=True)

    fcs_core = extract_fcs_core(doc)
    write_tier_yaml(fcs_core, output_dir, verbose=True)

    raw_controls, col_idx = extract_inheritance_model_controls(doc)
    managed_tier = extract_managed_service_tier(raw_controls, col_idx, spec)
    write_tier_yaml(managed_tier, output_dir, verbose=True)

    for slug_name, display_name, description in spec.cloned_tiers:
        cloned = extract_cloned_tier(
            managed_tier,
            slug_name,
            display_name,
            description,
            base_slug=spec.tier_slug,
            source_label=spec.source_sheet_label,
        )
        write_tier_yaml(cloned, output_dir, verbose=True)

    vpcaas = build_vpcaas_tier(raw_controls, col_idx)
    write_tier_yaml(vpcaas, output_dir, verbose=True)

    total_tiers = 4 + len(spec.cloned_tiers)
    print(f"\nDone. All {total_tiers} requested service tiers written to {output_dir}/")
    return 0


def run_oscal_to_crm_cli(contract: CrmTierConvertersContract) -> int:
    nist_names = load_nist_names(contract.names_json)
    comp_def_dir = contract.comp_def_dir
    if comp_def_dir is None or not Path(comp_def_dir).exists():
        print(
            "Error: Could not locate component-definitions directory under gsa-pages sibling",
            file=sys.stderr,
        )
        sys.exit(1)

    files = list(Path(comp_def_dir).glob("**/component-definition.json"))
    if not files:
        print(
            f"No component-definition.json files found in {comp_def_dir}",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Found {len(files)} component-definition.json files in {comp_def_dir}.")
    for f in files:
        convert_file(f, nist_names, contract)
    return 0
