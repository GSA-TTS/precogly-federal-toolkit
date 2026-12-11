# Cluster A: System/DFD contracts

This domain PR establishes explicit consumer-root contracts for system discovery,
path resolution, manifest validation and deterministic DFD formatting. Installed
APIs live under `precogly_toolkit.system_directory` and `precogly_toolkit.dfd_format`.
Legacy scripts bind repository paths and default system names; installed engines
have no implicit private consumer paths. Explicit schema requests fail if the
schema is missing or invalid; callers may omit schema validation deliberately.

This is the first dependency layer of Cluster A, not the whole domain. Remaining
scrub/rehydrate/source-validation modules currently import policy validators;
hosting/provider/profile modules assume repository schemas, tier data and an
example workload. Those dependencies must gain explicit contracts and regression
fixtures before extraction. Do not simply copy their implicit roots into src.

Consumer adoption waits for upstream merge and a validated pin advance. Keep
local system defaults/path bindings and test CLI compatibility. Legacy projection
audits must source implementation modules and preserve import/schema closure.
Full projection retirement and pack consumption remain separate acceptance items.

## Slice 2: scrub and rehydrate engines

`precogly_toolkit.dfd_scrub` and `precogly_toolkit.dfd_rehydrate` now hold the
editor-export scrub and rehydrate engines. They import no policy module and carry
no repository paths. The caller must pass `forbidden_patterns` explicitly (omitting
it is a `TypeError`; an empty list is a deliberate opt-out), and `build_report`
takes the `repository` root used to relativize report paths. The legacy
`scripts/systems/scrub_base_dfd.py` and `rehydrate_dfd.py` remain the CLIs and bind
`validate._load_forbidden` plus the system paths. Synthetic tests run against the
installed wheel (`tests/test_dfd_engines.py`).

Still open in Cluster A: `validate_sources`, the hosting, provider and profile
modules (they assume repository schemas, tier data and an example workload).

## Slice 3: hosting-overlay engine

`precogly_toolkit.hosting_overlay` holds the hosting overlay discovery, loading and
composition engine. It has no repository paths: `load_hosting_overlay` requires an
explicit `schema_path` (the schema is not packaged, so omitting it is a `TypeError`
and a missing file fails closed), and a system is any object exposing `root` and
`slug`. `scripts/systems/hosting.py` binds `schemas/hosting-overlay.schema.json` and
keeps the historical names. Tests use synthetic overlays against the installed wheel.

Still open in Cluster A: `validate_sources`, provider and profile modules.

## Slice 4: system profile engine

`precogly_toolkit.system_profile` holds the asset and user-role profile renderer and
the marked-table sync and check helpers. It has no repository paths and no CLI:
`build_profile` takes any resolved system with `slug`, `model_dfd` and
`model_architecture`. `scripts/systems/profile_report.py` stays as the CLI and binds
the repository root and system loader. Synthetic tests run against the installed wheel.

Still open in Cluster A: `provider_workload` and `validate_sources`. The former
hardcodes consumer option and CRM paths, so it needs an explicit-options contract first.

## Slice 5: provider-workload engine

`precogly_toolkit.provider_workload` builds one workload CycloneDX document from
exactly one independent provider CRM tier. It holds no consumer values. Everything the
consumer owns is passed through a required `ProviderWorkloadContract`: the workload
schema, the tiers and built-systems directories, the tier-to-package map, the CRM row
column names (`CrmRowKeys`, read in priority order), the dependency display name, the
identity namespace, per-tier source overrides, and the control and topology helpers
(`canonical_control_id`, `project_nist_standard`, `project_tmbom_topology`,
`add_visualization`) plus the system loaders. `validate_option_membership` takes the
options file and schema from the contract and raises `ValueError` if they are absent.
`scripts/systems/provider_workload.py` builds the contract and keeps the historical
function names. Tests use synthetic tiers and systems against the installed wheel.

Still open in Cluster A: `validate_sources`.

## Slice 6: source-validation engine

`precogly_toolkit.source_validation` validates source DFD blueprints, architecture
bindings, hosting overlays, response/DOCX/control-implementation contracts and
provider-workload sources before generation. It holds no consumer paths or system
names. Everything the consumer owns is passed through a required
`SourceValidationContract` (repository root, schemas directory, authentication
catalog path, forbidden-pattern loader, provider-workload callbacks and optional
options check) or explicit keyword arguments on `validate_dfd`,
`validate_architecture` and `schema_errors`. `scripts/validate_sources.py` builds
the contract and keeps the CLI and module-level helpers. Cluster A is now complete.
