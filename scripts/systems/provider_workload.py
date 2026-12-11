"""Legacy repository bindings for the installed provider-workload engine."""

import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from precogly_toolkit import provider_workload as _core

try:
    from scripts.control_identity import canonical_control_id
    from scripts.precogly.add_dfd_visualization import add_visualization
    from scripts.tmbom_standards import project_nist_standard
    from scripts.tmbom_topology import project_tmbom_topology
except ModuleNotFoundError:  # Support imports from direct script invocation.
    from control_identity import canonical_control_id
    from precogly.add_dfd_visualization import add_visualization
    from tmbom_standards import project_nist_standard
    from tmbom_topology import project_tmbom_topology

from .loader import load_manifest, load_system

WORKLOAD_SCHEMA = ROOT / "schemas" / "provider-workload.schema.json"
OPTIONS_SCHEMA = ROOT / "schemas" / "example-system-options.schema.json"
TIERS = ROOT / "data" / "tiers"
BUILT_SYSTEMS = ROOT / "build" / "systems"
IDENTITY_NAMESPACE = uuid.UUID("8f247e65-96ae-4539-ad77-8aa3e8792394")
CRM_PACKAGES = {
    "gsa-pages": ("gsa-pages-ssp-2026", "gsa-pages-ssp-2026-crm"),
    "cloud-gov-paas": ("cloud-gov-v1-33", "cloud-gov-v1-33-crm"),
}
DETECTIVE_CONTROL_FAMILIES = _core.DETECTIVE_CONTROL_FAMILIES
ProviderWorkloadError = _core.ProviderWorkloadError
workload_control_status = _core.workload_control_status

CONTRACT = _core.ProviderWorkloadContract(
    workload_schema=WORKLOAD_SCHEMA,
    tiers_dir=TIERS,
    built_systems_dir=BUILT_SYSTEMS,
    identity_namespace=IDENTITY_NAMESPACE,
    crm_packages=CRM_PACKAGES,
    crm_row_keys=_core.CrmRowKeys(
        control_id=("managed-cloud-service_tenant", "control_id"),
        inheritance=("managed-cloud-service_tenant_inheritance_source", "inheritance"),
        responsibility=(
            "managed-cloud-service_tenant_responsibility",
            "what",
            "how",
        ),
    ),
    dependency_display_name="Example System data platform Core",
    load_system=load_system,
    load_manifest=load_manifest,
    canonical_control_id=canonical_control_id,
    project_nist_standard=project_nist_standard,
    project_tmbom_topology=project_tmbom_topology,
    add_visualization=add_visualization,
    tier_source_overrides={
        "data-platform": ROOT
        / "data"
        / "systems"
        / "example-system"
        / "crm"
        / "data-platform.yaml"
    },
    options_path=ROOT / "data" / "systems" / "example-system" / "options.yaml",
    options_schema=OPTIONS_SCHEMA,
)


def control_category(control_id):
    return _core.control_category(control_id, canonical_control_id=canonical_control_id)


def load_provider_workload(slug):
    return _core.load_provider_workload(slug, CONTRACT)


def build_provider_workload(slug):
    return _core.build_provider_workload(slug, CONTRACT)


def write_provider_workload(slug, out=None):
    return _core.write_provider_workload(slug, CONTRACT, out)


def validate_example_system_options():
    return _core.validate_option_membership(CONTRACT)
