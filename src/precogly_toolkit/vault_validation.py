"""Validate vault-projected system artifacts.

For each system directory under the configured systems root:
  * ``<slug>.cdx.json`` is well-formed CycloneDX-Precogly:
      - blueprints/assets/zones structurally consistent
      - threats/scenarios/controls cross-referenced
      - status/category values in allowed sets
      - properties carry required ``vault:`` keys
  * ``pack/*.yaml`` joins reference existing components/threats/countermeasures
  * ``import-summary.yaml`` counts match generated artifacts
  * no unredacted URL, email, or IPv4 leaks

Engine only: no repository paths, system names or policy sets. Everything a consumer owns is
supplied through a required :class:`VaultValidationContract`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from glob import glob
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class VaultValidationContract:
    """Consumer-supplied validation sets, redaction checks, and build paths."""

    cdx_optional_systems: frozenset[str]
    categories: frozenset[str]
    statuses: frozenset[str]
    risk_levels: frozenset[str]
    forbidden_patterns: Sequence[tuple[Any, Any]]
    find_ipv4_leak: Callable[[str], Any]
    bidirectional_control_threat_errors: Callable[..., list[str]]
    default_build_root: Path
    default_summary_path: Path


def fail(system: str, msg: str, failures: list[str]) -> None:
    failures.append(f"[{system}] {msg}")


def warn(system: str, msg: str, warnings: list[str]) -> None:
    warnings.append(f"[{system}] {msg}")


def strip_evidence_urls(obj: object) -> object:
    """Strip intentional evidence URLs before running the recon-leak scan."""
    if isinstance(obj, dict):
        stripped = {k: v for k, v in obj.items() if k != "externalReferences"}
        if "properties" in stripped:
            stripped["properties"] = [
                p for p in stripped["properties"] if p.get("name") != "resp:evidence-link"
            ]
        return {k: strip_evidence_urls(v) for k, v in stripped.items()}
    if isinstance(obj, list):
        return [strip_evidence_urls(i) for i in obj]
    return obj


_strip_evidence_urls = strip_evidence_urls


def _find_forbidden_match(first: Any, second: Any, text: str) -> tuple[str, str] | None:
    if hasattr(first, "search"):
        pattern, label = first, str(second)
        m = pattern.search(text)
    elif hasattr(second, "search"):
        label, pattern = str(first), second
        m = pattern.search(text)
    else:
        label, pat_str = str(first), str(second)
        m = re.search(pat_str, text)
    if m:
        return label, m.group(0)
    return None


def _format_ipv4_leak(leak: Any) -> str:
    if hasattr(leak, "group"):
        return str(leak.group(0))
    return str(leak)


def validate_cdx(
    system: str,
    cdx_path: str | Path,
    contract: VaultValidationContract,
    *,
    failures: list[str] | None = None,
    warnings: list[str] | None = None,
) -> tuple[int, int, int]:
    failures_list = failures if failures is not None else []
    warnings_list = warnings if warnings is not None else []

    with open(cdx_path, encoding="utf-8") as f:
        d = json.load(f)

    if d.get("specFormat") != "CycloneDX":
        fail(system, f"specFormat={d.get('specFormat')} (expected CycloneDX)", failures_list)

    blueprints = d.get("blueprints") or []
    if not blueprints:
        fail(system, "no blueprints[]", failures_list)
        return (0, 0, 0)
    bp = blueprints[0]

    assets = bp.get("assets", [])
    zones = bp.get("zones", [])
    flows = bp.get("flows", [])
    # Flows are addressable; threats/scenarios may reference either. Data stores are components
    # (flow endpoints and scenario targets) just like assets.
    aset = (
        {a["bom-ref"] for a in assets}
        | {s["bom-ref"] for s in bp.get("dataStores", []) if "bom-ref" in s}
        | {f["bom-ref"] for f in flows if "bom-ref" in f}
    )
    zset = {z["bom-ref"] for z in zones}

    if not aset:
        fail(system, "blueprint has no assets", failures_list)
    for flow in flows:
        for endpoint in ("source", "destination"):
            ref = flow.get(endpoint)
            if ref and ref not in aset and ref not in zset:
                fail(system, f"flow {flow.get('bom-ref')} bad {endpoint} {ref}", failures_list)
    for a in assets:
        z = a.get("zone")
        model_reference = any(
            reference.get("type") == "threat-model"
            for reference in a.get("externalReferences") or []
            if isinstance(reference, dict)
        )
        if not z and not model_reference:
            fail(system, f"asset {a['bom-ref']} has no zone", failures_list)
        elif z and z not in zset:
            fail(system, f"asset {a['bom-ref']} references missing zone {z}", failures_list)
    for s in bp.get("dataStores", []) or []:
        sz = s.get("zone")
        if sz and sz not in zset:
            fail(
                system, f"dataStore {s.get('bom-ref')} references missing zone {sz}", failures_list
            )
    populated_zones = {a.get("zone") for a in assets if a.get("zone")} | {
        s.get("zone") for s in (bp.get("dataStores", []) or []) if s.get("zone")
    }
    for z in zones:
        zref = z.get("bom-ref")
        if zref and zref not in populated_zones:
            fail(system, f"zone {zref} is empty", failures_list)

    threats = d.get("threats", {}).get("threats", [])
    scenarios = d.get("threats", {}).get("scenarios", [])
    controls = d.get("controls", [])
    tset = {t["bom-ref"] for t in threats}
    cset = {c["bom-ref"] for c in controls}

    for s in scenarios:
        threat_refs = s.get("threats") or [s.get("threat")]
        for threat_ref in threat_refs:
            if threat_ref not in tset:
                fail(
                    system,
                    f"scenario {s.get('bom-ref')} -> missing threat {threat_ref}",
                    failures_list,
                )
        level = (s.get("riskScore") or {}).get("level")
        if level and level not in contract.risk_levels:
            fail(system, f"scenario {s.get('bom-ref')} bad risk level {level}", failures_list)
        for a in s.get("affectedAssets", []):
            if a not in aset:
                fail(system, f"scenario {s.get('bom-ref')} bad asset {a}", failures_list)

    for t in threats:
        for m in t.get("mitigations", []):
            if m not in cset:
                fail(system, f"threat {t['bom-ref']} -> missing control {m}", failures_list)
        for a in t.get("affectedAssets", []):
            if a not in aset:
                fail(system, f"threat {t['bom-ref']} bad asset {a}", failures_list)
        props = {p.get("name"): p.get("value") for p in t.get("properties", [])}
        # Vault-projected: ctrl:id; ADR-005-native: ctrl:id (was crm:control-id);
        # base-DFD threats (non-CRM): resp:ctrl-ref. Accept any.
        if not any(k in props for k in ("ctrl:id", "resp:ctrl-ref")):
            warn(system, f"threat {t['bom-ref']} missing ctrl:id property", warnings_list)

    for c in controls:
        if c.get("category") not in contract.categories:
            fail(
                system,
                f"control {c['bom-ref']} bad category {c.get('category')}",
                failures_list,
            )
        if c.get("status") not in contract.statuses:
            fail(
                system,
                f"control {c['bom-ref']} bad status {c.get('status')}",
                failures_list,
            )
        for m in c.get("mitigations", []):
            if m not in tset:
                fail(system, f"control {c['bom-ref']} -> missing threat {m}", failures_list)
        props = {p.get("name"): p.get("value") for p in c.get("properties", [])}
        is_vault_style = any(k.startswith("vault:") for k in props)
        if is_vault_style:
            for required in (
                "ctrl:id",
                "vault:implementation-status",
                "vault:origination",
            ):
                if required not in props:
                    fail(
                        system,
                        f"control {c['bom-ref']} missing {required} property",
                        failures_list,
                    )
            impl_status = props.get("vault:implementation-status", "")
            if impl_status == "planned" and not (c.get("description") or "").strip():
                warn(system, f"control {c['bom-ref']} status=planned with no prose", warnings_list)
        else:
            if not any(k in props for k in ("ctrl:id", "resp:evidence-key")):
                warn(
                    system,
                    f"control {c['bom-ref']} missing ctrl:id property",
                    warnings_list,
                )

    for err in contract.bidirectional_control_threat_errors(threats, controls):
        fail(system, err, failures_list)

    raw = json.dumps(strip_evidence_urls(d))
    for first, second in contract.forbidden_patterns:
        hit = _find_forbidden_match(first, second, raw)
        if hit is not None:
            label, matched = hit
            fail(system, f"unredacted {label} in cdx: '{matched[:60]}'", failures_list)
    ipv4 = contract.find_ipv4_leak(raw)
    if ipv4:
        fail(system, f"unredacted IPv4 in cdx: '{_format_ipv4_leak(ipv4)}'", failures_list)

    return (len(threats), len(controls), len(scenarios))


def validate_pack(
    system: str,
    pack_dir: str | Path,
    contract: VaultValidationContract,
    *,
    failures: list[str] | None = None,
    warnings: list[str] | None = None,
) -> None:
    failures_list = failures if failures is not None else []
    warnings_list = warnings if warnings is not None else []

    if system in contract.cdx_optional_systems:
        return
    pack_dir_str = str(pack_dir)
    if not os.path.isdir(pack_dir_str):
        fail(system, f"pack/ directory missing: {pack_dir_str}", failures_list)
        return

    def load(name: str) -> dict[str, Any] | None:
        p = os.path.join(pack_dir_str, name)
        if not os.path.isfile(p):
            fail(system, f"pack file missing: {name}", failures_list)
            return None
        with open(p, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    pack = load("pack.yaml")
    comps = load("components.yaml")
    threats = load("threats.yaml")
    cms = load("countermeasures.yaml")
    ct = load(os.path.join("joins", "components-threats.yaml"))
    tc = load(os.path.join("joins", "threats-countermeasures.yaml"))
    fw = load(os.path.join("joins", "countermeasures-nist-800-53-r5.yaml"))

    if pack is None or comps is None or threats is None or cms is None:
        return

    cids = {c["id"] for c in comps.get("components", [])}
    tids = {t["id"] for t in threats.get("threats", [])}
    mids = {m["id"] for m in cms.get("countermeasures", [])}

    for m in cms.get("countermeasures", []):
        if not m.get("control_type"):
            fail(system, f"countermeasure {m['id']} missing control_type", failures_list)
        if not m.get("default_status"):
            warn(system, f"countermeasure {m['id']} missing default_status", warnings_list)

    if ct:
        for row in ct.get("mappings", []):
            if row.get("component") not in cids:
                fail(
                    system,
                    f"components-threats join references unknown component {row.get('component')}",
                    failures_list,
                )
            for entry in row.get("threats", []):
                if entry.get("threat") not in tids:
                    fail(
                        system,
                        f"components-threats join references unknown threat {entry.get('threat')}",
                        failures_list,
                    )

    if tc:
        for row in tc.get("mappings", []):
            if row.get("threat") not in tids:
                fail(
                    system,
                    f"threats-countermeasures join references unknown threat {row.get('threat')}",
                    failures_list,
                )
            for cm in row.get("countermeasures", []):
                if cm not in mids:
                    fail(
                        system,
                        f"threats-countermeasures join references unknown countermeasure {cm}",
                        failures_list,
                    )

    if fw:
        for row in fw.get("mappings", []):
            if row.get("countermeasure") not in mids:
                fail(
                    system,
                    f"framework join references unknown countermeasure {row.get('countermeasure')}",
                    failures_list,
                )

    for name in (
        "pack.yaml",
        "components.yaml",
        "threats.yaml",
        "countermeasures.yaml",
    ):
        p = os.path.join(pack_dir_str, name)
        with open(p, encoding="utf-8") as f:
            raw = f.read()
        for first, second in contract.forbidden_patterns:
            hit = _find_forbidden_match(first, second, raw)
            if hit is not None:
                label, matched = hit
                fail(
                    system,
                    f"unredacted {label} in pack/{name}: '{matched[:60]}'",
                    failures_list,
                )
        ipv4 = contract.find_ipv4_leak(raw)
        if ipv4:
            fail(
                system,
                f"unredacted IPv4 in pack/{name}: '{_format_ipv4_leak(ipv4)}'",
                failures_list,
            )


def validate_summary(
    system: str,
    system_dir: str | Path,
    threats: int,
    controls: int,
    scenarios: int,
    contract: VaultValidationContract,
    *,
    failures: list[str] | None = None,
    warnings: list[str] | None = None,
) -> None:
    failures_list = failures if failures is not None else []
    warnings_list = warnings if warnings is not None else []

    summary_name = contract.default_summary_path.name
    p = os.path.join(str(system_dir), summary_name)
    if not os.path.isfile(p):
        warn(system, f"{summary_name} missing", warnings_list)
        return
    with open(p, encoding="utf-8") as f:
        s = yaml.safe_load(f) or {}
    if "threats" in s and s["threats"] != threats:
        fail(system, f"summary threats={s['threats']} but cdx has {threats}", failures_list)
    if "controls" in s and s["controls"] != controls:
        fail(system, f"summary controls={s['controls']} but cdx has {controls}", failures_list)


def main(
    argv: list[str] | None = None,
    *,
    contract: VaultValidationContract,
    failures: list[str] | None = None,
    warnings: list[str] | None = None,
) -> int:
    failures_list = failures if failures is not None else []
    warnings_list = warnings if warnings is not None else []

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--systems-root",
        default=str(contract.default_build_root),
    )
    ap.add_argument("--only", help="Comma-separated list of system slugs to validate")
    args = ap.parse_args(argv)

    root = args.systems_root
    if not os.path.isdir(root):
        print(f"FAIL: systems root missing: {root}", file=sys.stderr)
        return 2

    only = set(args.only.split(",")) if args.only else None

    system_dirs = [d for d in sorted(os.listdir(root)) if os.path.isdir(os.path.join(root, d))]
    total = 0
    for slug in system_dirs:
        if only and slug not in only:
            continue
        system_dir = os.path.join(root, slug)
        cdx_files = glob(os.path.join(system_dir, "*.cdx.json"))
        if not cdx_files:
            if slug in contract.cdx_optional_systems:
                total += 1
                continue
            fail(slug, "no *.cdx.json found", failures_list)
            continue
        counts = validate_cdx(
            slug,
            cdx_files[0],
            contract,
            failures=failures_list,
            warnings=warnings_list,
        )
        validate_pack(
            slug,
            os.path.join(system_dir, "pack"),
            contract,
            failures=failures_list,
            warnings=warnings_list,
        )
        validate_summary(
            slug,
            system_dir,
            *counts,
            contract,
            failures=failures_list,
            warnings=warnings_list,
        )
        total += 1

    for w in warnings_list:
        print(f"WARN: {w}", file=sys.stderr)
    for f in failures_list:
        print(f"FAIL: {f}", file=sys.stderr)

    if failures_list:
        print(
            f"\n{len(failures_list)} failure(s) across {total} system(s).",
            file=sys.stderr,
        )
        return 1
    print(f"OK - {total} system(s) validated, {len(warnings_list)} warning(s).")
    return 0
