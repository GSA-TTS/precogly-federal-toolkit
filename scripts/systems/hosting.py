"""Legacy repository bindings for the installed hosting-overlay engine."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from precogly_toolkit import hosting_overlay as _core

SCHEMA_PATH = ROOT / "schemas" / "hosting-overlay.schema.json"
HostingOverlayError = _core.HostingOverlayError
HostingCompositionError = _core.HostingCompositionError
HostingOverlayPaths = _core.HostingOverlayPaths
HostingOverlay = _core.HostingOverlay
ComposedHostingSources = _core.ComposedHostingSources
discover_hosting_overlays = _core.discover_hosting_overlays
compose_hosting_overlay = _core.compose_hosting_overlay


def load_hosting_overlay(system, name):
    return _core.load_hosting_overlay(system, name, schema_path=SCHEMA_PATH)
