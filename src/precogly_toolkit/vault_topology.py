"""Typed, zoned DFD topology and React Flow canvas layout engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

ZONE_USERS = "users"
ZONE_EXTERNAL = "external"
ZONE_PLATFORM = "platform"
ZONE_APP = "application"

NODE_SIZE = {
    "process": (160, 70),
    "datastore": (170, 80),
    "humanActor": (100, 100),
    "systemActor": (130, 80),
}
PAD, GAP, HEAD = 30, 24, 40
COLUMN_ORDER = (ZONE_USERS, ZONE_EXTERNAL, ZONE_APP, ZONE_PLATFORM)


@dataclass(frozen=True, slots=True)
class VaultTopologyContract:
    """Consumer-supplied core topology primitives."""

    pps_row_cls: Callable[..., Any]
    core_build_topology: Callable[[str, str, list[Any]], Any]
    to_cyclonedx_blueprint: Callable[[Any], dict[str, list[dict[str, Any]]]]
    zones: dict[str, tuple[str, str, int, str]]


def build_topology(
    contract: VaultTopologyContract,
    system_id: str,
    display: str,
    topology: list[Any],
) -> dict[str, list[dict[str, Any]]]:
    """Return ``zones``, ``assets``, ``dataStores`` and ``flows`` for a blueprint."""
    rows = [
        contract.pps_row_cls(
            source=row.source,
            destination=row.destination,
            direction=row.direction,
            boundary_crossing=row.boundary_crossing,
            port=row.port,
            protocol=row.protocol,
            service=row.service,
            purpose=row.purpose,
            encrypted=row.encrypted,
            sensitivity=row.data_sensitivity,
        )
        for row in topology
    ]
    return contract.to_cyclonedx_blueprint(
        contract.core_build_topology(system_id, display, rows)
    )


def _node_type(item: dict[str, Any], is_store: bool) -> str:
    if is_store:
        return "datastore"
    return {"actor": "humanActor", "system": "systemActor"}.get(
        item.get("type"), "process"
    )


def build_canvas(
    display: str,
    topo: dict[str, list[dict[str, Any]]],
    *,
    zones: dict[str, tuple[str, str, int, str]] | None = None,
) -> dict[str, Any]:
    """React Flow canvas: a system scope holding one trust-zone node per zone, components inside."""
    zone_map = zones or {k: (k, k, 50, "internal") for k in COLUMN_ORDER}
    members: dict[str, list[tuple[dict[str, Any], bool]]] = {}
    for item in topo["assets"]:
        members.setdefault(item["zone"], []).append((item, False))
    for item in topo["dataStores"]:
        members.setdefault(item["zone"], []).append((item, True))

    def zone_key(zone: dict[str, Any]) -> int:
        suffix = zone["bom-ref"].rsplit("-", 1)[-1]
        names = [zone_map[k][0] for k in COLUMN_ORDER if k in zone_map]
        return names.index(suffix) if suffix in names else len(names)

    scope_id = "scope-system"
    nodes: list[dict[str, Any]] = []
    node_id: dict[str, str] = {}
    x = PAD
    tallest = 0
    for zone in sorted(topo["zones"], key=zone_key):
        items = sorted(
            members.get(zone["bom-ref"], []), key=lambda m: m[0]["name"].lower()
        )
        cols = 1 if len(items) <= 3 else 2 if len(items) <= 8 else 3
        children: list[dict[str, Any]] = []
        col_w = [0] * cols
        row_h: list[int] = []
        for i, (item, is_store) in enumerate(items):
            kind = _node_type(item, is_store)
            w, h = NODE_SIZE[kind]
            r, c = divmod(i, cols)
            if r == len(row_h):
                row_h.append(0)
            row_h[r] = max(row_h[r], h)
            col_w[c] = max(col_w[c], w)
            children.append(
                {"item": item, "kind": kind, "r": r, "c": c, "w": w, "h": h}
            )
        width = max(PAD * 2 + sum(col_w) + GAP * (cols - 1), 240)
        height = max(HEAD + PAD + sum(row_h) + GAP * max(len(row_h) - 1, 0), 140)
        zone_node = f"zone-{zone['bom-ref']}"
        props = {p["name"]: p["value"] for p in zone.get("properties", [])}
        nodes.append(
            {
                "id": zone_node,
                "type": "trustZone",
                "parentId": scope_id,
                "position": {"x": x, "y": HEAD},
                "style": {"width": width, "height": height},
                "measured": {"width": width, "height": height},
                "data": {
                    "label": zone["name"],
                    "zoneType": "trust",
                    "trustLevel": int(props.get("precogly:trust-level", 50)),
                    "bom_ref": zone["bom-ref"],
                },
            }
        )
        for ch in children:
            cx = PAD + sum(col_w[: ch["c"]]) + GAP * ch["c"]
            cy = HEAD + sum(row_h[: ch["r"]]) + GAP * ch["r"] + 10
            nid = f"node-{ch['item']['bom-ref']}"
            node_id[ch["item"]["bom-ref"]] = nid
            nodes.append(
                {
                    "id": nid,
                    "type": ch["kind"],
                    "parentId": zone_node,
                    "position": {"x": cx, "y": cy},
                    "style": {"width": ch["w"], "height": ch["h"]},
                    "measured": {"width": ch["w"], "height": ch["h"]},
                    "data": {
                        "label": ch["item"]["name"],
                        "bom_ref": ch["item"]["bom-ref"],
                    },
                }
            )
        x += width + GAP * 2
        tallest = max(tallest, height)
    scope_w, scope_h = x - GAP * 2 + PAD, tallest + HEAD + PAD
    nodes.insert(
        0,
        {
            "id": scope_id,
            "type": "systemScope",
            "position": {"x": 0, "y": 0},
            "style": {"width": scope_w, "height": scope_h},
            "measured": {"width": scope_w, "height": scope_h},
            "data": {"label": display},
        },
    )
    edges = []
    for flow in topo["flows"]:
        props = {p["name"]: p["value"] for p in flow.get("properties", [])}
        data: dict[str, Any] = {
            "label": flow["name"],
            "protocol": ", ".join(flow.get("protocols", [])),
            "encrypted": bool(flow.get("encrypted")),
            "bom_ref": flow["bom-ref"],
        }
        if "precogly:port" in props:
            data["port"] = int(props["precogly:port"])
        edges.append(
            {
                "id": f"edge-{flow['bom-ref']}",
                "type": "dataFlow",
                "source": node_id[flow["source"]],
                "target": node_id[flow["destination"]],
                "data": data,
            }
        )
    return {"nodes": nodes, "edges": edges}
