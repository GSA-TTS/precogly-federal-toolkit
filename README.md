# Precogly Federal Toolkit

Reusable Precogly/CycloneDX scaffolding, packs, scripts, and guides for federal
system security plans. Designed for use from a private system repository with authorized system records.

## Navigation

| Start here                                                                       | For                                                           |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| [docs/threat-model-authoring-guide.md](docs/threat-model-authoring-guide.md)     | Authoring, exporting, and using pack libraries                |
| [docs/DATA_PIPELINE.md](docs/DATA_PIPELINE.md)                                   | Vault-projection field map and flow diagrams                  |
| [docs/redaction-guide.md](docs/redaction-guide.md)                               | What the redaction gate blocks, and which placeholders to use |
| [docs/SYNTHETIC_RECONCILIATION_PROOF.md](docs/SYNTHETIC_RECONCILIATION_PROOF.md) | The synthetic end-to-end publication/reconciliation proof     |
| [templates/generic-crm-system/](templates/generic-crm-system/)                   | Starter CRM pack template                                     |
| [templates/private-system-repository/](templates/private-system-repository/)     | Layout for a repository that holds real system content        |
| [docs/skills/](docs/skills/)                                                     | Agent skill playbooks (authoring, API, countermeasure audit)  |
| [SUBMODULE.md](SUBMODULE.md)                                                     | Converting this directory into a pinned submodule             |
| [docs/PUBLIC_RELEASE_REVIEW.md](docs/PUBLIC_RELEASE_REVIEW.md)                   | Required owner release-concurrence checklist                  |

## The toolkit boundary, as a grammar

This matters more than it looks: everything here is a **library** tool. It
requires a private system repository to supply control data, a catalog, and
authorized system records. The grammar makes explicit which inputs are
system-owned, and therefore deliberately absent from this toolkit.

```mermaid
railroad-abnf-beta
title "Toolkit pipeline - system-owned inputs are required"

run = system-inputs toolkit-stage gate artifact ;

; Supplied by the private system repository, never by this toolkit.
system-inputs = control-data catalog [ sidecars ] ;
control-data = "data/systems/<slug>/crm/*.yaml" ;
catalog = "OSCAL catalog or component-definition JSON" ;
sidecars = "authorized system records" ;

toolkit-stage = emit [ overlay ] ;
emit = "precogly_toolkit.tmbom_generation" ;
overlay = "precogly_toolkit.ideal_generation" ;

; Not optional: redaction runs before any artifact is publishable.
gate = redaction [ drift ] ;
redaction = "precogly_toolkit.tmbom_validation" ;
drift = "precogly_toolkit.tmbom_drift" ;

artifact = cdx [ fedramp ] ;
cdx = "build/threat-model.cdx.json" ;
fedramp = "precogly_toolkit.fedramp_export" ;
```

Two consequences worth stating plainly:

- `system-inputs` has **no default**. Running the `tmbom_generation` engine against
  this toolkit alone produces nothing useful, because the toolkit intentionally
  contains no system-specific source data.
- `gate` is not skippable. FedRAMP export defaults are schema-oriented
  scaffolding; a submission-ready SDR needs system-owned sidecars with real,
  authorized values and must pass the strict validator. Placeholder values are
  rejected by design.

## Quick-start — new generic CRM pack

```bash
# 1. Copy the starter template
cp -r templates/generic-crm-system my-system
cd my-system

# 2. Generate and validate the generic CRM shell.
# CATALOG: NIST 800-53 r5 catalog.json; OSCAL_SOURCES: one or more
#   component-definition.json files (see templates/generic-crm-system/README.md).
make all CATALOG=/path/to/catalog.json OSCAL_SOURCES='/path/to/component-definition.json'
```

The `tmbom_generation` and `fedramp_export` engines are library tools for a
private system repository that supplies its own `data/systems/<system-slug>/`,
catalog, and authorized system records. They are not runnable against this
public toolkit alone, which intentionally contains no system-specific source
data. Use `templates/private-system-repository/README.md` to establish that
boundary before invoking those tools.

FedRAMP export defaults are schema-oriented scaffolding. A submission-ready
SDR requires system-owned sidecars with real, authorized values and must pass
the strict FedRAMP validator; placeholder values are intentionally rejected.

## Contents

| Path                            | Purpose                                                                                                                                                                                               |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packs/`                        | Reusable Precogly technology and compliance packs (cloud.gov, Cloudflare Government boundary planning, M-26-14 CEM/THIRF starter, FCS managed cloud service, FedRAMP overlays, identity provisioning) |
| `templates/generic-crm-system/` | Starter system template with Makefile + data/ scaffold                                                                                                                                                |
| `schemas/oscal-vault-tmbom-bridge.schema.json` | Draft 2020-12 contract for a vault + OSCAL SSP to TM-BOM/CRM/countermeasure projection; fail-closed (no unsupported status promotion, mandatory human review) |
| `src/precogly_toolkit/`         | Contract-driven engines (emit, ideal-state overlay, validation, drift, FedRAMP export, catalog, vault projection). Each consumer binds its own paths and policy through a `*Contract`; there are no standalone scripts. |
| `docs/`                         | Threat-model authoring guides and agent skills                                                                                                                                                        |

## DFD template catalog

Every included federal library pack provides a composable context template under
`packs/<pack>/dfd-templates/`. Import a pack into Precogly, connect it to the
threat model, then open **Choose a Template** in the DFD editor. Templates are
component-reference backed: Precogly resolves the inserted nodes to the
components imported from that same pack.

| Pack                        | Template                                  |
| --------------------------- | ----------------------------------------- |
| `cloudgov-paas`             | Cloud.gov PaaS Web Application            |
| `fcs-managed-cloud-service` | FCS Managed Cloud Service Workload        |
| `gsa-fedramp`               | GSA Shared Services Web Application       |
| `gsa-overlay-aws`           | GSA AWS Approved Data Service             |
| `gsa-overlay-azure`         | GSA Azure Approved Analytics              |
| `gsa-overlay-gcp`           | GSA GCP Approved Data Pipeline            |
| `identity-provisioning`     | Directory, SCIM and GitOps Authorization  |
| `cloudflare-government`     | Cloudflare for Government Tenant Boundary |
| `m26-14`                    | Continuous Event Monitoring and THIRF     |

Templates model reusable topology only. They do not assert that a particular
system uses a service or that a related control is implemented.

## Submodule usage

This directory is designed to be replaced by a git submodule at the same path
once the standalone repository exists. See `SUBMODULE.md` for the conversion
workflow.

## License

Scripts and docs: Apache 2.0 (`LICENSE.APACHE`)
Pack YAML data: CC0 1.0 (`LICENSE.CC0`)
