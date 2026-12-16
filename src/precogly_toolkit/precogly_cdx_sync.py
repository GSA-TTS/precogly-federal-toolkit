"""Sync CycloneDX-derived metadata into Precogly countermeasure instances.

CDX is the source of truth. The engine is idempotent: it only PATCHes when a value would change.
It syncs the control id, responsibility source, inheritance flag, providing system, POA&M id and
due date, evidence URL and the resolved implementation statement.

Engine only: no repository paths, system names, URLs or credentials. Everything a consumer owns
(where built CDX artifacts live, the primary artifact and its filter label, the control-id
canonicalizer and the baseline name-to-control map) is supplied through a required
:class:`SyncContract`. The HTTP transport is injected as a ``requests``-style session, and the
API URL and bearer token are explicit arguments, so tests run with a fake session and no network.
"""

from __future__ import annotations

import glob
import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class SyncContract:
    """Everything the CDX-to-Precogly sync needs from its consumer."""

    systems_dir: Path
    primary_cdx: Path
    primary_slug: str
    canonical_control_id: Callable[[str], str]
    baseline_control_ids: Mapping[str, str]


@dataclass(frozen=True)
class PlannedPatch:
    ic: dict
    name: str
    entry: dict
    payload: dict | None
    status: str


def login(
    api_url: str,
    session: Any,
    payload: Mapping[str, str],
    *,
    timeout: int = 10,
) -> str:
    """Exchange explicit login credentials for an access token through the injected session."""
    r = session.post(f"{api_url}/api/auth/login/", json=dict(payload), timeout=timeout)
    r.raise_for_status()
    return r.json()["access"]


class PrecoglyClient:
    """Minimal bearer-token client over an injected ``requests``-style session."""

    def __init__(self, api_url: str, token: str, session: Any, dry_run: bool = False):
        self.base = api_url.rstrip("/")
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        self.dry_run = dry_run
        self._session = session

    def get(self, path: str) -> dict | list:
        r = self._session.get(f"{self.base}{path}", headers=self.headers, timeout=30)
        r.raise_for_status()
        return r.json()

    def patch(self, path: str, data: dict) -> dict:
        if self.dry_run:
            print(f"  DRY PATCH {path} {json.dumps(data)[:120]}")
            return {}
        r = self._session.patch(f"{self.base}{path}", headers=self.headers, json=data, timeout=30)
        if not r.ok:
            print(f"  ERROR {r.status_code} PATCH {path}: {r.text[:200]}", file=sys.stderr)
            r.raise_for_status()
        return r.json()

    def list_all(self, path: str) -> list:
        url = f"{self.base}{path}"
        results = []
        while url:
            r = self._session.get(url, headers=self.headers, timeout=30)
            r.raise_for_status()
            data = r.json()
            if isinstance(data, list):
                return data
            results.extend(data.get("results", []))
            url = data.get("next")
        return results


def control_key(name: str) -> str:
    return name[:60].lower().strip()


def load_cdx_index(cdx_path: str, canonical_control_id: Callable[[str], str]) -> dict[str, dict]:
    """Return {name[:60].lower(): {nist_id, responsibility_source, implementation_statement}}."""
    with open(cdx_path, encoding="utf-8") as f:
        cdx = json.load(f)
    index: dict[str, dict] = {}
    for ctrl in cdx.get("controls", []):
        props = {p["name"]: p["value"] for p in ctrl.get("properties", [])}
        raw_nist_id = props.get("ctrl:id") or ""
        try:
            nist_id = canonical_control_id(raw_nist_id) if raw_nist_id else ""
        except ValueError:
            nist_id = ""
        # first http externalReference of type 'evidence' or 'documentation'
        evidence_url = next(
            (
                r["url"]
                for r in ctrl.get("externalReferences", [])
                if r.get("type") in ("evidence", "documentation")
                and r.get("url", "").startswith("http")
            ),
            "",
        )

        # Standardize properties layout for both CRM and vault projections
        responsibility_source = (
            props.get("crm:responsibility-source") or props.get("resp:source") or ""
        )
        providing_system = props.get("vault:providing-system") or props.get("vault:provider") or ""
        control_type = props.get("vault:control-type") or props.get("resp:control-type") or ""
        implementation_statement = ctrl.get("description", "") or props.get("resp:statement") or ""
        origination = props.get("vault:origination", "")
        is_inherited = origination in ("inherited", "shared")
        poam_id = props.get("vault:poam-id", "") or props.get("poam:id", "")
        due_date = props.get("vault:poam-due-date", "") or props.get("poam:due-date", "")

        sync_props = {
            name: value
            for name, value in props.items()
            if name.startswith(
                (
                    "crm:",
                    "resp:",
                    "vault:",
                    "poam:",
                    "evidence:",
                    "parameter:",
                    "stable:",
                    "odp:",
                )
            )
        }
        entry = {
            "nist_id": nist_id,
            "nist_family": nist_id.split("-", 1)[0] if nist_id else "",
            "cdx_bom_ref": ctrl.get("bom-ref", ""),
            "cdx_status": ctrl.get("status", ""),
            "cdx_properties": sync_props,
            "evidence_url": evidence_url,
            "responsibility_source": responsibility_source,
            "providing_system": providing_system,
            "control_type": control_type,
            "implementation_statement": implementation_statement,
            "is_inherited": is_inherited,
            "poam_id": poam_id,
            "due_date": due_date,
        }
        index[control_key(ctrl["name"])] = entry
    return index


def entry_for_countermeasure(
    ic: dict, cdx_index: dict[str, dict], baseline_control_ids: Mapping[str, str]
) -> tuple[dict, str] | tuple[None, str]:
    name = ic.get("countermeasureNameDisplay", "") or ic.get("countermeasure_name", "")
    entry = cdx_index.get(control_key(name))
    if entry is not None:
        return entry, name
    nist_id_fallback = baseline_control_ids.get(name, "")
    if nist_id_fallback:
        return {
            "nist_id": nist_id_fallback,
            "nist_family": nist_id_fallback.split("-", 1)[0],
            "cdx_bom_ref": "",
            "cdx_status": "",
            "cdx_properties": {},
            "evidence_url": "",
            "responsibility_source": "",
            "providing_system": "",
            "control_type": "",
            "implementation_statement": "",
            "is_inherited": False,
            "poam_id": "",
            "due_date": "",
        }, name
    return None, name


def build_patch_payload(ic: dict, entry: dict) -> dict | None:
    """Return a Precogly PATCH payload, or None when the IC is already current."""
    fm = ic.get("formatMetadata") or {}
    cdx_meta = fm.get("cyclonedx", {})
    poam_meta = fm.get("poam") or {}

    nist_id = entry.get("nist_id", "")
    nist_family = entry.get("nist_family", "")
    cdx_bom_ref = entry.get("cdx_bom_ref", "")
    cdx_status = entry.get("cdx_status", "")
    cdx_properties = entry.get("cdx_properties") or {}
    evidence_url = entry.get("evidence_url", "")
    responsibility_source = entry.get("responsibility_source", "")
    providing_system = entry.get("providing_system", "")
    control_type = entry.get("control_type", "")
    implementation_statement = entry.get("implementation_statement", "")
    is_inherited = bool(entry.get("is_inherited", False))
    poam_id = entry.get("poam_id", "")
    due_date = entry.get("due_date", "")

    new_cdx = dict(cdx_meta)
    if nist_id and cdx_meta.get("ctrlId", "") != nist_id:
        new_cdx["ctrlId"] = nist_id
    if nist_family and cdx_meta.get("nistFamily", "") != nist_family:
        new_cdx["nistFamily"] = nist_family
    if cdx_bom_ref and cdx_meta.get("sourceBomRef", "") != cdx_bom_ref:
        new_cdx["sourceBomRef"] = cdx_bom_ref
    if cdx_status and cdx_meta.get("status", "") != cdx_status:
        new_cdx["status"] = cdx_status
    if cdx_properties and cdx_meta.get("properties", {}) != cdx_properties:
        new_cdx["properties"] = cdx_properties
    if responsibility_source and cdx_meta.get("responsibilitySource", "") != responsibility_source:
        new_cdx["responsibilitySource"] = responsibility_source
    if providing_system and cdx_meta.get("providingSystem", "") != providing_system:
        new_cdx["providingSystem"] = providing_system
    if control_type and cdx_meta.get("controlType", "") != control_type:
        new_cdx["controlType"] = control_type
    if (
        implementation_statement
        and cdx_meta.get("implementationStatement", "") != implementation_statement
    ):
        new_cdx["implementationStatement"] = implementation_statement
    if is_inherited and not (ic.get("isInherited", False) or False):
        new_cdx["isInherited"] = True

    new_fm = dict(fm)
    if new_cdx != cdx_meta:
        new_fm["cyclonedx"] = new_cdx

    new_poam = dict(poam_meta)
    if poam_id or due_date:
        if poam_meta.get("planned") is not True:
            new_poam["planned"] = True
        if poam_meta.get("source", "") != "cdx":
            new_poam["source"] = "cdx"
    if poam_id and poam_meta.get("id", "") != poam_id:
        new_poam["id"] = poam_id
    if due_date and poam_meta.get("due_date", "") != due_date:
        new_poam["due_date"] = due_date
    if new_poam != poam_meta:
        new_fm["poam"] = new_poam

    payload: dict = {}
    if new_fm != fm:
        payload["formatMetadata"] = new_fm
    if evidence_url and (ic.get("evidenceUrl", "") or "") != evidence_url:
        payload["evidenceUrl"] = evidence_url
    if is_inherited and not (ic.get("isInherited", False) or False):
        payload["isInherited"] = True
    return payload or None


def plan_countermeasure_patches(
    ics: list[dict],
    cdx_index: dict[str, dict],
    baseline_control_ids: Mapping[str, str],
) -> list[PlannedPatch]:
    planned: list[PlannedPatch] = []
    for ic in ics:
        entry, name = entry_for_countermeasure(ic, cdx_index, baseline_control_ids)
        if entry is None:
            planned.append(
                PlannedPatch(ic=ic, name=name, entry={}, payload=None, status="no_match")
            )
            continue
        payload = build_patch_payload(ic, entry)
        planned.append(
            PlannedPatch(
                ic=ic,
                name=name,
                entry=entry,
                payload=payload,
                status="patch" if payload else "unchanged",
            )
        )
    return planned


def describe_patch(ic: dict, payload: dict) -> list[dict[str, object]]:
    """Return changed field summaries for review/dry-run output."""
    changes: list[dict[str, object]] = []
    current_fm = ic.get("formatMetadata") or {}
    current_cdx = current_fm.get("cyclonedx", {})
    current_poam = current_fm.get("poam", {})
    next_fm = payload.get("formatMetadata") or {}
    next_cdx = next_fm.get("cyclonedx", {})
    next_poam = next_fm.get("poam", {})

    for field, value in next_cdx.items():
        if current_cdx.get(field) != value:
            changes.append(
                {
                    "section": "cyclonedx",
                    "field": field,
                    "from": current_cdx.get(field, ""),
                    "to": value,
                }
            )
    for field, value in next_poam.items():
        if current_poam.get(field) != value:
            changes.append(
                {
                    "section": "poam",
                    "field": field,
                    "from": current_poam.get(field, ""),
                    "to": value,
                }
            )
    for field in ("evidenceUrl", "isInherited"):
        if field in payload and ic.get(field) != payload[field]:
            changes.append(
                {
                    "section": "instance",
                    "field": field,
                    "from": ic.get(field, ""),
                    "to": payload[field],
                }
            )
    return changes


def print_patch_details(ic: dict, entry: dict, payload: dict) -> None:
    for change in describe_patch(ic, payload):
        field = change["field"]
        if field == "implementationStatement":
            print(f"      implementationStatement: (set, {len(str(change['to']))} chars)")
        elif field == "evidenceUrl":
            print(f"      evidence_url: {str(change['to'])[:70]!r}")
        else:
            print(f"      {change['section']}.{field}: {change['from']!r} → {change['to']!r}")


def collect_cdx_files(contract: SyncContract, system: str | None) -> list[str]:
    """CDX artifacts to sync, optionally filtered by a comma-separated slug list."""
    slug_filter = (
        {s.strip().lower() for s in system.split(",")}
        if system and system.strip().lower() != "all"
        else None
    )
    cdx_files: list[str] = []
    primary = str(contract.primary_cdx)
    if (not slug_filter or contract.primary_slug in slug_filter) and os.path.exists(primary):
        cdx_files.append(primary)
    systems_dir = str(contract.systems_dir)
    if os.path.isdir(systems_dir):
        for path in sorted(glob.glob(os.path.join(systems_dir, "*", "*.cdx.json"))):
            slug = os.path.basename(os.path.dirname(path))
            if slug_filter and slug not in slug_filter:
                continue
            cdx_files.append(path)
    return cdx_files


def sidecar_threat_model(cdx_path: str, bp_name: str) -> dict | None:
    """Exact threat-model id pinned by a sidecar next to the CDX, if any."""
    sidecar_path = os.path.join(os.path.dirname(cdx_path), "sidecar.yaml")
    if not os.path.exists(sidecar_path):
        return None
    try:
        with open(sidecar_path, encoding="utf-8") as sf:
            sdata = yaml.safe_load(sf) or {}
        sid = sdata.get("threat_model", {}).get("id")
        if sid is not None:
            return {"id": int(sid), "name": bp_name}
    except Exception:  # noqa: BLE001, S110 - an unreadable sidecar falls back to name lookup
        pass
    return None


def run_sync(client: PrecoglyClient, contract: SyncContract, system: str | None = None) -> int:
    """Sync every selected CDX into Precogly; returns 1 when threat models cannot be loaded."""
    try:
        tms = client.list_all("/api/threat-models/")
        # When duplicate names exist, prefer the highest ID (most recently imported).
        tm_by_name: dict[str, dict] = {}
        for tm in sorted(tms, key=lambda t: t["id"]):
            tm_by_name[tm["name"].lower().strip()] = tm
        print(f"Precogly Threat Models loaded: {len(tm_by_name)}")
    except Exception as e:  # noqa: BLE001 - the injected transport may raise any error type
        print(f"ERROR: Failed to load threat models from Precogly: {e}", file=sys.stderr)
        return 1

    cdx_files = collect_cdx_files(contract, system)
    if not cdx_files:
        print("No matching CDX files found to sync.")
        return 0

    print(f"Found {len(cdx_files)} CDX file(s) to process.")

    for cdx_path in cdx_files:
        with open(cdx_path, encoding="utf-8") as f:
            cdx_data = json.load(f)

        blueprints = cdx_data.get("blueprints", [])
        if not blueprints:
            print(f"Skipping {os.path.basename(cdx_path)}: no blueprints found.")
            continue

        bp_name = blueprints[0]["name"]
        tm = sidecar_threat_model(cdx_path, bp_name)
        if not tm:
            tm = tm_by_name.get(bp_name.lower().strip())
        if not tm:
            print(
                f"Skipping {os.path.basename(cdx_path)}: TM named {bp_name!r} not found in Precogly."
            )
            continue

        print(f"\nSyncing TM [{tm['id']}] {bp_name}...")
        cdx_index = load_cdx_index(cdx_path, contract.canonical_control_id)
        print(f"  Loaded {len(cdx_index)} controls from CDX")

        try:
            ics = client.list_all(f"/api/countermeasures/?threat_model={tm['id']}")
            print(f"  Precogly ICs for TM: {len(ics)}")
        except Exception as e:  # noqa: BLE001 - the injected transport may raise any error type
            print(
                f"  ERROR: Failed to load countermeasures for TM {tm['id']}: {e}",
                file=sys.stderr,
            )
            continue

        plan = plan_countermeasure_patches(ics, cdx_index, contract.baseline_control_ids)
        patched = unchanged = no_match = 0
        for item in plan:
            if item.status == "no_match":
                no_match += 1
                continue
            if item.status == "unchanged":
                unchanged += 1
                continue
            try:
                client.patch(f"/api/countermeasures/{item.ic['id']}/", item.payload)
                print(f"    PATCH [{item.ic['id']}] {item.name[:55]}")
                print_patch_details(item.ic, item.entry, item.payload or {})
                patched += 1
            except Exception as e:  # noqa: BLE001 - the injected transport may raise any error type
                print(
                    f"    ERROR patching countermeasure {item.ic['id']}: {e}",
                    file=sys.stderr,
                )

        print(f"  Summary: patched={patched} unchanged={unchanged} no_match={no_match}")
    return 0
