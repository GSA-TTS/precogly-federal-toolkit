"""Export FedRAMP CR26 Certification Package Overview (CPO) and Security Decision Record (SDR) documents.

Engine only: no repository paths, system names, provider labels or URLs. Everything a consumer owns
(repository root, build directory, system loader, control-identity canonicalizer, preferred CycloneDX
artifacts, open-risk sources and the default CPO URI template) is supplied through a required
:class:`FedrampExportContract`.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

STATUS_MAP = {
    "implemented": "Implemented",
    "verified": "Implemented",
    "planned": "Planned",
    "recommended": "Planned",
    "rejected": "Not Applicable",
}
# SDR schema 1.1.2 removed "Not Implemented"; anything not yet implemented is "Planned".
DEFAULT_STATUS = "Planned"

CPO_REQUIRED_FIELDS = (
    "provider_name",
    "service_name",
    "service_acronym",
    "service_description",
    "certification_type",
    "fed_ramp_package_id",
    "website",
    "logo",
    "service_type",
    "deployment_model",
)


@dataclass(frozen=True)
class FedrampExportContract:
    """Everything the FedRAMP export engines need from their consumer."""

    repository: Path
    build_systems: Path
    load_system: Callable[[str], Any]
    canonical_control_id: Callable[[str], str]
    cpo_uri_template: str
    preferred_cdx: Mapping[str, Path]
    open_risk_paths: Mapping[str, Path]


def load_catalog(index_path: Path) -> dict[str, dict]:
    with Path(index_path).open() as fh:
        data = yaml.safe_load(fh)
    return {s["slug"]: s for s in data["catalog"]["systems"]}


def _load_yaml(path: Path) -> dict:
    with Path(path).open() as fh:
        return yaml.safe_load(fh) or {}


def load_sidecar(slug: str, contract: FedrampExportContract, *, required: bool) -> dict:
    paths = contract.load_system(slug)
    if not paths.sidecar:
        if required:
            raise SystemExit(
                f"cpo: no sidecar for '{slug}' at data/systems/{slug}/sidecar.yaml "
                f"or data/systems/{slug}.yaml — see data/systems/README.md"
            )
        return {}
    return _load_yaml(paths.sidecar)


def build_cpo(slug: str, catalog_entry: dict, sidecar: dict) -> dict:
    cpo = sidecar.get("cpo") or {}
    contacts = sidecar.get("contacts") or []
    missing = [k for k in CPO_REQUIRED_FIELDS if not cpo.get(k)]
    if missing:
        raise SystemExit(f"cpo({slug}): sidecar missing required cpo.* fields: {missing}")

    types = {c.get("contactType") for c in contacts}
    for required_type in ("Security", "Sales"):
        if required_type not in types:
            raise SystemExit(
                f"cpo({slug}): sidecar contacts[] must contain at least one '{required_type}' entry"
            )

    doc = {
        "serviceIdentification": {
            "providerName": cpo["provider_name"],
            "serviceName": cpo["service_name"],
            "serviceAcronym": cpo["service_acronym"],
            "serviceDescription": cpo["service_description"].rstrip(),
            "certificationType": cpo["certification_type"],
            "fedRampPackageId": cpo["fed_ramp_package_id"],
            "website": cpo["website"],
            "logo": cpo["logo"],
        },
        "serviceProperties": {
            "serviceType": list(cpo["service_type"]),
            "deploymentModel": cpo["deployment_model"],
        },
        "contactInformation": [{k: v for k, v in c.items() if v is not None} for c in contacts],
    }
    if cpo.get("business_category"):
        doc["serviceProperties"]["businessCategory"] = list(cpo["business_category"])
    if cpo.get("uei_number"):
        doc["serviceIdentification"]["ueiNumber"] = cpo["uei_number"]
    return doc


def export_cpo(slug: str, catalog: dict[str, dict], contract: FedrampExportContract) -> Path:
    sidecar = load_sidecar(slug, contract, required=True)
    if slug not in catalog:
        catalog[slug] = {}
    if sidecar.get("system") not in (None, slug):
        raise SystemExit(f"cpo({slug}): sidecar 'system' key mismatch: {sidecar.get('system')!r}")
    doc = build_cpo(slug, catalog[slug], sidecar)
    out_dir = contract.build_systems / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "fedramp-cpo.json"
    out_path.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n")
    return out_path


def load_open_risk_summary(slug: str, open_risk_paths: Mapping[str, Path]) -> dict | None:
    """Return open/total open-risk item counts from a sibling OSCAL POA&M, or None."""
    path = open_risk_paths.get(slug)
    if not path or not Path(path).exists():
        return None
    try:
        with Path(path).open() as fh:
            raw = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    items = raw.get("plan-of-action-and-milestones", raw).get("poam-items", [])
    total = len(items)
    closed_statuses = {"closed", "closed - risk accepted", "completed"}
    open_items = [
        it
        for it in items
        if (
            {p["name"]: p.get("value", "") for p in (it.get("props") or {})}.get(
                "status", ""
            ).lower()
            not in closed_statuses
        )
    ]
    return {"open": len(open_items), "total": total}


def load_frr(slug: str, contract: FedrampExportContract) -> list[dict]:
    path = contract.load_system(slug).frr
    if not path or not path.exists():
        return []
    data = _load_yaml(path)
    out = []
    for item in data.get("frr_implementations", []):
        entry: dict = {"frrID": item["frr_id"]}
        if "frrImplementationStatus" in item:
            entry["frrImplementationStatus"] = item["frrImplementationStatus"]
        for key in ("frrImplementation", "frrValidation", "frrAssessment"):
            if key in item:
                entry[key] = item[key]
        out.append(entry)
    return out


def load_ksi(slug: str, contract: FedrampExportContract) -> list[dict]:
    path = contract.load_system(slug).ksi
    if not path or not path.exists():
        return []
    data = _load_yaml(path)
    out = []
    for item in data.get("ksi_implementations", []):
        entry: dict = {"ksiId": item["ksi_id"]}
        if "ksiImplementationStatus" in item:
            entry["ksiImplementationStatus"] = item["ksiImplementationStatus"]
        for key in (
            "ksiImplementation",
            "ksiValidation",
            "ksiAssessment",
            "ksiTests",
            "ksiEvidence",
        ):
            if key in item:
                entry[key] = item[key]
        out.append(entry)
    return out


def cdx_path_for(slug: str, catalog_entry: dict, contract: FedrampExportContract) -> Path:
    preferred = contract.preferred_cdx.get(slug)
    if preferred is not None and preferred.exists():
        return preferred
    artifacts = catalog_entry.get("artifacts") or {}
    if artifacts.get("cdx"):
        return contract.repository / artifacts["cdx"]
    generated_crm = contract.repository / "build" / f"{slug}-crm-threat-model.cdx.json"
    if generated_crm.exists():
        return generated_crm
    return contract.build_systems / slug / f"{slug}.cdx.json"


def get_property(properties: list, name: str) -> str | None:
    for p in properties or []:
        if p.get("name") == name:
            return p.get("value")
    return None


def canonical_cdx_control_id(properties: list, canonical: Callable[[str], str]) -> str | None:
    val = get_property(properties, "ctrl:id")
    if val:
        try:
            return canonical(val)
        except ValueError:
            pass
    return None


def collapse_status(statuses: set[str]) -> str:
    mapped = {STATUS_MAP.get(s, DEFAULT_STATUS) for s in statuses}
    applicable = mapped - {"Not Applicable"}
    if not applicable:
        return "Not Applicable"
    if applicable == {"Implemented"}:
        return "Implemented"
    if applicable == {"Planned"}:
        return "Planned"
    return "Partially Implemented"


def control_sort_key(cid: str) -> tuple:
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", cid)
    if not m:
        return (cid, 0, 0)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0))


def build_security_controls(
    cdx: dict, parameter_values: dict, canonical: Callable[[str], str]
) -> list[dict]:
    by_control: dict[str, dict] = defaultdict(
        lambda: {
            "statuses": set(),
            "descriptions": [],
            "names": [],
            "cdx_params": {},
            "origination": None,
            "providing_system": None,
        }
    )
    for c in cdx.get("controls") or []:
        props = c.get("properties") or []
        cid = canonical_cdx_control_id(props, canonical)
        if not cid:
            continue
        entry = by_control[cid]
        entry["statuses"].add((c.get("status") or "recommended").lower())
        desc = (c.get("description") or "").strip()
        if desc and desc not in entry["descriptions"]:
            entry["descriptions"].append(desc)
        nm = (c.get("name") or "").strip()
        if nm and nm not in entry["names"]:
            entry["names"].append(nm)
        for p in props:
            pname = p.get("name") or ""
            if pname.startswith("vault:param:"):
                param_id = pname[len("vault:param:") :]
                entry["cdx_params"].setdefault(param_id, p.get("value") or "")
        orig = get_property(props, "vault:origination")
        if orig and not entry["origination"]:
            entry["origination"] = orig
        prov = get_property(props, "vault:providing-system")
        if prov and not entry["providing_system"]:
            entry["providing_system"] = prov

    out = []
    for cid in sorted(by_control.keys(), key=control_sort_key):
        entry = by_control[cid]
        header = "\n\n".join(f"**{n}**" for n in entry["names"])
        body = "\n\n---\n\n".join(entry["descriptions"])
        implementation = f"{header}\n\n{body}".strip() if header else body
        orig = entry.get("origination")
        prov = entry.get("providing_system")
        if orig and prov:
            orig_header = f"**Origination:** {orig} (inherited from {prov})\n\n"
        elif orig and orig != "system-specific":
            orig_header = f"**Origination:** {orig}\n\n"
        else:
            orig_header = ""
        if orig_header:
            implementation = orig_header + implementation if implementation else orig_header.strip()
        sc = {
            "controlId": cid,
            "controlImplementationStatus": collapse_status(entry["statuses"]),
            "controlImplementationDescription": implementation or "TBD",
        }
        pv = parameter_values.get(cid) or {}
        cdx_pv = entry.get("cdx_params") or {}
        merged = {**cdx_pv, **pv}  # sidecar overwrites CDX-derived for the same key
        if merged:
            sc["parameterValues"] = [
                {"parameterId": pid, "parameterValue": str(pval)}
                for pid, pval in sorted(merged.items())
            ]
        out.append(sc)
    return out


def build_ports_and_protocols(sdr_side: dict, cdx: dict | None = None) -> list[dict]:
    raw = sdr_side.get("ports_and_protocols") or []
    out = []
    for entry in raw:
        item: dict = {}
        if entry.get("service_name"):
            item["serviceName"] = entry["service_name"]
        if entry.get("port_number") is not None:
            item["portNumber"] = str(entry["port_number"])
        if entry.get("transport_protocol"):
            item["transportProtocol"] = entry["transport_protocol"]
        if entry.get("encryption"):
            item["encryption"] = entry["encryption"]
        if entry.get("purpose"):
            item["purpose"] = entry["purpose"]
        out.append(item)
    if out or not cdx:
        return out

    flows = ((cdx.get("blueprints") or [{}])[0]).get("flows") or []
    seen: set[tuple[str, str, str, str, str]] = set()
    for flow in flows:
        props = flow.get("properties") or []
        if get_property(props, "vault:role") == "inheritance":
            continue
        protos = [str(p).strip() for p in (flow.get("protocols") or []) if str(p).strip()]
        port = (
            get_property(props, "precogly:port") or get_property(props, "owasp:port") or ""
        ).strip()
        if not protos and not port:
            continue
        service_name = (flow.get("name") or flow.get("bom-ref") or "").strip()
        purpose = (flow.get("description") or "").strip()
        transport_protocol = ", ".join(protos)
        encryption = (get_property(props, "owasp:encrypted") or "").strip()
        key = (service_name, port, transport_protocol, encryption, purpose)
        if key in seen:
            continue
        seen.add(key)
        item = {}
        if service_name:
            item["serviceName"] = service_name
        if port:
            item["portNumber"] = port
        if transport_protocol:
            item["transportProtocol"] = transport_protocol
        if encryption:
            item["encryption"] = encryption
        if purpose:
            item["purpose"] = purpose
        if item:
            out.append(item)
    return out


def build_sdr(
    slug: str, catalog_entry: dict, sidecar: dict, contract: FedrampExportContract
) -> dict:
    cdx_path = cdx_path_for(slug, catalog_entry, contract)
    if not cdx_path.exists():
        try:
            shown = cdx_path.relative_to(contract.repository)
        except ValueError:
            shown = cdx_path
        raise SystemExit(f"sdr({slug}): CDX artifact not found at {shown}")
    with cdx_path.open() as fh:
        cdx = json.load(fh)

    sdr_side = sidecar.get("sdr") or {}
    cpo_uri = sdr_side.get(
        "certification_package_overview_uri"
    ) or contract.cpo_uri_template.format(slug=slug)
    parameter_values = sdr_side.get("parameter_values") or {}

    doc: dict = {
        "certificationPackageOverviewUri": cpo_uri,
        "securityControls": build_security_controls(
            cdx, parameter_values, contract.canonical_control_id
        ),
        "fedRampRequirements": load_frr(slug, contract),
        "keySecurityIndicators": load_ksi(slug, contract),
        "portsAndProtocols": build_ports_and_protocols(sdr_side, cdx),
    }

    poam = load_open_risk_summary(slug, contract.open_risk_paths)
    if poam is not None:
        doc["planOfActionSummary"] = poam
    return doc


def export_sdr(slug: str, catalog: dict[str, dict], contract: FedrampExportContract) -> Path:
    if slug not in catalog and slug not in contract.preferred_cdx:
        try:
            contract.load_system(slug)
        except FileNotFoundError as exc:
            raise SystemExit(f"sdr({slug}): slug not present in catalog/index.yaml") from exc
    entry = catalog.get(slug) or {}
    sidecar = load_sidecar(slug, contract, required=False)
    doc = build_sdr(slug, entry, sidecar, contract)
    out_dir = contract.build_systems / slug
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "fedramp-sdr.json"
    out_path.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n")
    return out_path
