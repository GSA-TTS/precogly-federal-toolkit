"""Engine tests for the CUI, publication, reconciliation and evidence-claim validators (synthetic data)."""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from dataclasses import FrozenInstanceError
from datetime import date
from pathlib import Path

import pytest
import yaml

from precogly_toolkit import cui_contracts as cui
from precogly_toolkit import evidence_claims as claims
from precogly_toolkit import publication_contracts as pub
from precogly_toolkit import reconciliation_contracts as rec

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
SLUG = "synthetic-system"
SOURCE_SHA = "a" * 64
MARKER = "SYNTHETIC_FORBIDDEN_MARKER"


def _forbidden(redaction_path, cui_path=None):
    rules = [(re.compile(MARKER), "synthetic marker")]
    if redaction_path:
        for entry in yaml.safe_load(Path(redaction_path).read_text()).get("forbidden_patterns", []):
            rules.append((re.compile(entry["pattern"]), entry.get("label", "system redaction")))
    return rules


def _publication_contract():
    return pub.PublicationContract(
        schema_path=SCHEMAS / "publication-concurrence.schema.json",
        load_forbidden=lambda redaction: _forbidden(redaction),
    )


def _cui_contract():
    return cui.CuiContract(
        schema_path=SCHEMAS / "cui-provenance.schema.json", load_forbidden=_forbidden
    )


def _reconciliation_contract():
    return rec.ReconciliationContract(
        publication=_publication_contract(),
        proposal_schema_path=SCHEMAS / "reconciliation-proposal.schema.json",
        evidence_schema_path=SCHEMAS / "reconciliation-evidence.schema.json",
    )


def _repo(tmp_path: Path, *, artifact_text: str = '{"synthetic": true}\n') -> Path:
    system = tmp_path / "data" / "systems" / SLUG
    (system / "reconciliation-evidence").mkdir(parents=True)
    (tmp_path / "vault").mkdir()
    artifact = tmp_path / "vault" / f"{SLUG}.canonical.json"
    artifact.write_text(artifact_text)
    digest = hashlib.sha256(artifact_text.encode()).hexdigest()
    (system / "system.yaml").write_text(f"slug: {SLUG}\n")
    (system / "cui.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "system_slug": SLUG,
                "determination_status": "approved",
                "classification": {
                    "cui_category": "not_cui",
                    "cui_marking": "not_cui",
                    "authority": "synthetic fixture",
                    "review_cadence": "annual",
                },
                "ingestion_approval": {
                    "approved_by_role": "synthetic-owner",
                    "approval_date": "2026-01-01",
                    "approval_ref": "synthetic-approval",
                },
                "source_documents": [
                    {
                        "source_doc_ref": "synthetic-source",
                        "sha256": SOURCE_SHA,
                        "source_type": "manual-source",
                    }
                ],
                "downstream_artifacts": ["build/synthetic.json"],
                "retention": {
                    "retention_period": "synthetic retention",
                    "decontrol_condition": "synthetic removal",
                },
            }
        )
    )
    (system / "publication.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "system_slug": SLUG,
                "source_sha256": SOURCE_SHA,
                "canonical_sha256": digest,
                "canonical_artifact": f"vault/{SLUG}.canonical.json",
                "cui_sidecar": f"data/systems/{SLUG}/cui.yaml",
                "redaction_status": "passed",
                "publication_scope": "internal-community",
                "concurrence": {
                    "system_owner_role": "synthetic-owner",
                    "reviewer_role": "synthetic-reviewer",
                    "decision_ref": "synthetic-decision",
                    "decision_date": "2026-01-02",
                },
                "revalidate_by": "2999-01-01",
            }
        )
    )
    (system / "reconciliation-proposal.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "proposal_id": "synthetic-proposal",
                "direction": "outbound-publication",
                "publication_manifest": f"data/systems/{SLUG}/publication.yaml",
                "source_sha256": SOURCE_SHA,
                "canonical_sha256": digest,
                "target_kind": "github-enterprise-pull-request",
                "status": "proposed",
            }
        )
    )
    (system / "reconciliation-evidence" / "decision.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "proposal": f"data/systems/{SLUG}/reconciliation-proposal.yaml",
                "proposal_id": "synthetic-proposal",
                "source_sha256": SOURCE_SHA,
                "canonical_sha256": digest,
                "validation_status": "passed",
                "decision": "approved",
                "conflict_disposition": "none",
                "break_glass_backport": "not-used",
            }
        )
    )
    return tmp_path


def _edit(path: Path, **changes):
    data = yaml.safe_load(path.read_text())
    data.update(changes)
    path.write_text(yaml.safe_dump(data))


def test_contracts_require_explicit_consumer_values():
    with pytest.raises(TypeError):
        pub.PublicationContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        cui.CuiContract()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        rec.ReconciliationContract()  # type: ignore[call-arg]
    with pytest.raises(FrozenInstanceError):
        _cui_contract().schema_path = Path("x")  # type: ignore[misc]


def test_valid_chain_passes(tmp_path):
    repo = _repo(tmp_path)
    systems = repo / "data" / "systems"
    assert rec.validate_chain(systems, _reconciliation_contract(), repository=repo) == []
    assert cui.validate_systems(systems, True, _cui_contract()) == []


def test_publication_digest_mismatch_and_redaction(tmp_path):
    repo = _repo(tmp_path, artifact_text=f'{{"leak": "{MARKER}"}}\n')
    manifest = repo / "data/systems" / SLUG / "publication.yaml"
    errors = pub.validate_manifest(manifest, _publication_contract(), repository=repo)
    assert any("forbidden synthetic marker" in e for e in errors)
    (repo / "vault" / f"{SLUG}.canonical.json").write_text("{}\n")
    errors = pub.validate_manifest(manifest, _publication_contract(), repository=repo)
    assert any("does not match canonical_artifact" in e for e in errors)


def test_publication_expiry_and_unapproved_source(tmp_path):
    repo = _repo(tmp_path)
    manifest = repo / "data/systems" / SLUG / "publication.yaml"
    errors = pub.validate_manifest(
        manifest, _publication_contract(), repository=repo, today=date(3000, 1, 1)
    )
    assert any("expired" in e for e in errors)
    _edit(manifest, source_sha256="b" * 64)
    errors = pub.validate_manifest(manifest, _publication_contract(), repository=repo)
    assert any("not approved by the CUI sidecar" in e for e in errors)


def test_artifact_must_stay_inside_vault(tmp_path):
    repo = _repo(tmp_path)
    manifest = repo / "data/systems" / SLUG / "publication.yaml"
    _edit(manifest, canonical_artifact="vault/../outside.json")
    errors = pub.validate_manifest(manifest, _publication_contract(), repository=repo)
    assert any("remain within the vault" in e for e in errors)


def test_non_as_built_workload_blocks_publication(tmp_path):
    repo = _repo(tmp_path)
    system = repo / "data/systems" / SLUG
    (system / "workload.yaml").write_text(
        yaml.safe_dump(
            {
                "lifecycle": "planned",
                "authorization_state": "proposal",
                "feasibility_status": "confirmed",
            }
        )
    )
    artifact = repo / "build" / "systems" / SLUG / f"{SLUG}.cdx.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(json.dumps({"controls": [{"bom-ref": "c1", "status": "implemented"}]}))
    errors = pub.validate_provider_workload_publication(system, repository=repo)
    assert any("not publication eligible" in e for e in errors)
    assert any("implemented/verified" in e for e in errors)


def test_proposal_digest_must_match_manifest(tmp_path):
    repo = _repo(tmp_path)
    proposal = repo / "data/systems" / SLUG / "reconciliation-proposal.yaml"
    _edit(proposal, source_sha256="c" * 64)
    errors = rec.validate_proposal(proposal, _reconciliation_contract(), repository=repo)
    assert any("must match the publication manifest" in e for e in errors)


def test_proposal_manifest_path_is_confined(tmp_path):
    repo = _repo(tmp_path)
    proposal = repo / "data/systems" / SLUG / "reconciliation-proposal.yaml"
    _edit(proposal, publication_manifest="../../outside.yaml")
    errors = rec.validate_proposal(proposal, _reconciliation_contract(), repository=repo)
    assert any("repository-relative manifest path" in e for e in errors)


def test_evidence_rules(tmp_path):
    repo = _repo(tmp_path)
    evidence = repo / "data/systems" / SLUG / "reconciliation-evidence" / "decision.yaml"
    _edit(evidence, conflict_disposition="manual-review-required")
    errors = rec.validate_evidence(evidence, _reconciliation_contract(), repository=repo)
    assert any("unresolved conflict" in e for e in errors)
    _edit(
        evidence, conflict_disposition="none", decision="rejected", break_glass_backport="completed"
    )
    errors = rec.validate_evidence(evidence, _reconciliation_contract(), repository=repo)
    assert any("requires approval" in e for e in errors)


def test_chain_detects_missing_duplicate_and_unknown_evidence(tmp_path):
    repo = _repo(tmp_path)
    systems = repo / "data/systems"
    evidence_dir = systems / SLUG / "reconciliation-evidence"
    (evidence_dir / "second.yaml").write_text((evidence_dir / "decision.yaml").read_text())
    errors = rec.validate_chain(systems, _reconciliation_contract(), repository=repo)
    assert any("duplicate decision evidence" in e for e in errors)
    (evidence_dir / "second.yaml").unlink()
    (evidence_dir / "decision.yaml").unlink()
    errors = rec.validate_chain(systems, _reconciliation_contract(), repository=repo)
    assert any("decision evidence is missing" in e for e in errors)
    assert rec.missing_evidence({"a", "b"}, {"b"}) == {"a"}


def test_pending_determination_rejects_classification(tmp_path):
    repo = _repo(tmp_path)
    sidecar = repo / "data/systems" / SLUG / "cui.yaml"
    data = yaml.safe_load(sidecar.read_text())
    data["determination_status"] = "pending"
    data.pop("ingestion_approval")
    data["classification"]["cui_category"] = "ISVI"
    sidecar.write_text(yaml.safe_dump(data))
    errors = cui.validate_sidecar(sidecar, _cui_contract())
    assert any("cui_category: prohibited" in e for e in errors)


def test_classified_sidecar_requires_redaction_policy(tmp_path):
    repo = _repo(tmp_path)
    sidecar = repo / "data/systems" / SLUG / "cui.yaml"
    data = yaml.safe_load(sidecar.read_text())
    data["classification"]["cui_category"] = "ISVI"
    data["classification"]["cui_marking"] = "CUI//ISVI"
    sidecar.write_text(yaml.safe_dump(data))
    errors = cui.validate_sidecar(sidecar, _cui_contract())
    assert any("requires" in e and "redaction.yaml" in e for e in errors)


def test_downstream_artifacts_are_scanned_including_docx(tmp_path):
    repo = _repo(tmp_path)
    sidecar = repo / "data/systems" / SLUG / "cui.yaml"
    (repo / "build").mkdir()
    with zipfile.ZipFile(repo / "build" / "synthetic.docx", "w") as archive:
        archive.writestr("word/document.xml", MARKER)
    data = yaml.safe_load(sidecar.read_text())
    data["downstream_artifacts"] = ["build/synthetic.docx"]
    sidecar.write_text(yaml.safe_dump(data))
    errors = cui.validate_sidecar(sidecar, _cui_contract())
    assert any("unredacted synthetic marker" in e for e in errors)


def test_downstream_artifact_must_be_repo_relative(tmp_path):
    repo = _repo(tmp_path)
    sidecar = repo / "data/systems" / SLUG / "cui.yaml"
    data = yaml.safe_load(sidecar.read_text())
    data["downstream_artifacts"] = ["../escape.json", "/abs/path.json"]
    sidecar.write_text(yaml.safe_dump(data))
    errors = cui.validate_sidecar(sidecar, _cui_contract())
    assert sum("repo-relative path" in e or "invalid artifact path" in e for e in errors) >= 2


def test_require_all_scope_and_coverage(tmp_path):
    systems = tmp_path
    for name, files in {
        "stub": {"sidecar.yaml": "submission_ready: false\n"},
        "seeded": {
            "seed.yaml": "components: []\n",
            "responses.yaml": "source: composed from seed.yaml + 1 component(s)\n",
        },
        "copied": {
            "seed.yaml": "components: []\n",
            "responses.yaml": "source: hand-authored\n",
        },
        "frr-sys": {"frr.yaml": "{}\n"},
    }.items():
        directory = systems / name
        directory.mkdir()
        (directory / "system.yaml").write_text(f"slug: {name}\n")
        for filename, text in files.items():
            (directory / filename).write_text(text)
    errors = cui.validate_systems(systems, True, _cui_contract())
    assert len(errors) == 2
    assert cui.validate_systems(systems, False, _cui_contract()) == []
    rows = {row.system_slug: row for row in cui.coverage_rows(systems, _cui_contract())}
    assert rows["stub"].status == "not-required"
    assert rows["copied"].status == "missing"
    assert "| `copied` |" in cui.render_coverage_markdown(list(rows.values()))


def test_evidence_claims_detects_wrapped_claims(tmp_path):
    source = tmp_path / "responses.yaml"
    source.write_text(
        "implementation: >-\n  The declared model is\n  verifiably the deployed model.\n",
        encoding="utf-8",
    )
    findings = claims.find_claims(source, tmp_path)
    assert findings and findings[0].startswith("responses.yaml:2:")
    clean = tmp_path / "clean.yaml"
    clean.write_text("implementation: runtime-verified via audit log.\n", encoding="utf-8")
    assert claims.find_claims(clean, tmp_path) == []
    assert claims.CONTROLLED_EVIDENCE_TIERS == ("declared", "CI-validated", "runtime-verified")


def test_evidence_claims_default_paths(tmp_path):
    system = tmp_path / "data" / "systems" / "s"
    system.mkdir(parents=True)
    (system / "responses.yaml").write_text("x: 1\n")
    (system / "countermeasures.yaml").write_text("x: 1\n")
    (tmp_path / "docs" / "analyses").mkdir(parents=True)
    (tmp_path / "docs" / "analyses" / "a.md").write_text("x\n")
    names = [p.name for p in claims.default_paths(tmp_path)]
    assert names == ["responses.yaml", "countermeasures.yaml", "a.md"]
