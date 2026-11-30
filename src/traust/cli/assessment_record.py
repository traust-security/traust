"""``traust reporting record``: an audit document as an assessment of the audited commit.

traust-core publishes the document (its contract schema is the gate) and records the
assessment; the same document of the same kind on the same commit at the same time is one run.
"""

from __future__ import annotations

import argparse
import re
import uuid
from datetime import UTC, date, datetime, time
from importlib.metadata import version
from pathlib import Path
from typing import Any

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import (
    ArtifactDocument,
    FuzzReportArtifact,
    IsolationReviewArtifact,
    PrivProfileArtifact,
    SecurityAuditArtifact,
    ThreatModelArtifact,
    VulnFindingsArtifact,
)
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.component_target import canonical_component_purl
from traust_core.v1.models.operations import WorkerId
from traust_core.v1.models.values import GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import SourceType

from traust.cli._doors import (
    add_branch_arg,
    add_lease_generation_arg,
    add_run_order_arg,
    parser,
    recording_order_id,
    recording_repository,
    register_commit,
    run,
    when,
)
from traust.context import load, load_recorder

# The kind of assessment each audit skill records, and its document's contract type.
RECORDS: dict[AssessmentKind, tuple[str, type[ArtifactDocument]]] = {
    AssessmentKind.CONTAINER: ("secure-container-audit", SecurityAuditArtifact),
    AssessmentKind.RPM: ("secure-rpm-audit", SecurityAuditArtifact),
    AssessmentKind.ISOLATION_REVIEW_CANONICAL: ("isolation-review", IsolationReviewArtifact),
    AssessmentKind.PRIV_PROFILE_CANONICAL: ("operator-priv-profile", PrivProfileArtifact),
    AssessmentKind.VULN_SCAN_CANONICAL: ("vuln-scan", VulnFindingsArtifact),
    AssessmentKind.SECURE_CODE_CANONICAL: ("secure-code-audit", SecurityAuditArtifact),
    AssessmentKind.THREAT_MODEL_CANONICAL: ("threat-model", ThreatModelArtifact),
    AssessmentKind.FUZZ: ("create-fuzzing", FuzzReportArtifact),
    AssessmentKind.BENCHMARK_AUDIT: ("recall-benchmark", SecurityAuditArtifact),
}


def ran_at(kind: AssessmentKind, doc: ArtifactDocument) -> datetime:
    """When the audit ran, so re-recording a document is the same run."""
    if kind in (AssessmentKind.PRIV_PROFILE_CANONICAL, AssessmentKind.FUZZ):
        return datetime.now(UTC)  # the document states no run time: each record is a new run
    if kind is AssessmentKind.ISOLATION_REVIEW_CANONICAL and (
        reviewed := when(doc.metadata.reviewed_at)
    ):
        return reviewed
    if kind is AssessmentKind.THREAT_MODEL_CANONICAL:  # schema: provenance.date, a date
        return datetime.combine(date.fromisoformat(doc.provenance.date), time(), UTC)
    if kind is AssessmentKind.VULN_SCAN_CANONICAL:
        return when(doc.scanned_at)  # schema: required, a time with a zone
    return datetime.combine(date.fromisoformat(doc.metadata.date), time(), UTC)  # schema: a date


def _stated_repository(kind: AssessmentKind, doc: Any) -> str:
    if kind is AssessmentKind.THREAT_MODEL_CANONICAL:  # "path or repo URL at a commit"
        return (getattr(getattr(doc, "provenance", None), "target", None) or "").strip()
    if kind is AssessmentKind.SECURE_CODE_CANONICAL:
        return (getattr(getattr(doc, "metadata", None), "repository", None) or "").strip()
    return ""  # another kind's free text (an image, a dist-git name) is no repository URL


def check_stated_identity(
    kind: AssessmentKind, doc: Any, url: HttpsRepoUrl, sha: GitSha, hosts: Any
) -> None:
    """The commit and repository the document says it audited must be the ones it is recorded
    against. A secure-code report's `metadata.commit` is the audited git commit (the skill's
    contract): when it is hex (a full or 7+ short SHA) it must be a prefix of `--sha`; legacy
    prose there states nothing comparable. Its `metadata.repository`, or a threat model's
    `provenance.target`, must be `--repo-url` when it parses as a repository URL. Container
    reports' `metadata.commit` is an image digest, so other kinds compare no commit. Errors
    never echo the stated value: it is untrusted and may carry a credential."""
    if kind is AssessmentKind.SECURE_CODE_CANONICAL:
        metadata = getattr(doc, "metadata", None)
        commit = (getattr(metadata, "commit", None) or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{7,64}", commit) and not str(sha).lower().startswith(commit):
            raise ValidationError(f"report metadata.commit does not name --sha {sha!s}")
    stated = _stated_repository(kind, doc)
    if not stated.lower().startswith("https://"):
        return
    try:
        parsed = HttpsRepoUrl.parse(stated, hosts)
    except (ValidationError, ValueError):
        return  # not a bare repository URL (e.g. "<url>@<sha>"): nothing to compare
    if str(parsed) != str(url):
        field = (
            "provenance.target"
            if kind is AssessmentKind.THREAT_MODEL_CANONICAL
            else ("metadata.repository")
        )
        raise ValidationError(f"report {field} does not name --repo-url {url!s}")


def stated_tag(doc: Any, args: argparse.Namespace) -> str | None:
    """The tag the document says it audited, so the record lands on the ref `assessments
    prepare` registered: a component target's `release_ref` (it takes precedence over branch
    or default-checkout provenance in `metadata.ref_kind`), else `metadata.ref` when
    `metadata.ref_kind` is `tag`. A stated tag is never dropped to a bare commit; a conflict
    with it (`--branch`, or a second tag) is refused."""
    metadata = getattr(doc, "metadata", None)
    target = getattr(metadata, "target", None)
    ref_kind = getattr(metadata, "ref_kind", None)
    named = getattr(metadata, "ref", None) if str(ref_kind or "") == "tag" else None
    if target is not None:
        release = getattr(target, "release_ref", None)
        if release is None:
            if named is not None:
                raise ValidationError(
                    f"metadata.ref names tag {named!r} but metadata.target has no release_ref: "
                    "prepare the component with --release-ref so both name the same ref"
                )
            return None
        if named is not None and named != release:
            raise ValidationError(
                f"metadata.ref names tag {named!r} but metadata.target.release_ref is {release!r}"
            )
        named = release
    if named is not None and args.branch:
        raise ValidationError(f"--branch {args.branch!r} conflicts with the audited tag {named!r}")
    return named


def main(argv: list[str] | None = None) -> int:
    ap = parser("reporting", "record", "Record an audit document as an assessment of a commit.")
    ap.add_argument("document", type=Path, help="the audit's JSON document")
    ap.add_argument("--kind", required=True, choices=[k.value for k in RECORDS])
    ap.add_argument("--repo-url", required=True, help="https URL of the audited repository")
    ap.add_argument("--sha", required=True, help="the audited commit")
    ap.add_argument("--public", action="store_true", help="the repository is public")
    ap.add_argument(
        "--purl",
        help="expected versioned component PURL; refuses recording if metadata.target.purl differs",
    )
    add_branch_arg(ap)
    add_run_order_arg(ap)
    add_lease_generation_arg(ap)
    args = ap.parse_args(argv)
    kind = AssessmentKind(args.kind)
    skill, artifact = RECORDS[kind]

    def call() -> dict:
        order_id = recording_order_id(args.run_id, args.lease_generation)
        doc = artifact.parse(args.document.read_bytes())
        core = load(args.config_home)
        url = HttpsRepoUrl.parse(args.repo_url, core.config.forge_hosts)
        sha = GitSha.parse(args.sha)
        target = getattr(getattr(doc, "metadata", None), "target", None)
        if target is not None and args.purl is None:
            raise ValidationError(
                "component report carrying metadata.target requires --purl matching target.purl"
            )
        if args.purl is not None:
            actual_purl = getattr(target, "purl", None) if target is not None else None
            if actual_purl is None:
                raise ValidationError(
                    f"report metadata.target.purl ({actual_purl!r}) does not match "
                    f"--purl {args.purl!r}"
                )
            if canonical_component_purl(actual_purl) != canonical_component_purl(args.purl):
                raise ValidationError(
                    f"report metadata.target.purl ({actual_purl!r}) does not match "
                    f"--purl {args.purl!r}"
                )
            actual_commit = (getattr(target, "commit", "") or "").strip().lower()
            if actual_commit != str(sha).lower():
                raise ValidationError(
                    f"report metadata.target.commit ({actual_commit!r}) does not match "
                    f"--sha {sha!s}"
                )
            actual_repo = (getattr(target, "repository", "") or "").strip().rstrip("/")
            if actual_repo != str(url).rstrip("/"):
                raise ValidationError(
                    f"report metadata.target.repository ({actual_repo!r}) does not match "
                    f"--repo-url {url!s}"
                )
        check_stated_identity(kind, doc, url, sha, core.config.forge_hosts)
        tag = stated_tag(doc, args)  # both refused before anything is written
        worker = WorkerId(load_recorder(core).ref) if order_id is not None else None
        services = core.services()
        with recording_repository(
            services, url, args.public, order_id, worker, args.lease_generation
        ) as repo_id:
            ref = register_commit(services, repo_id, str(sha), args.branch, tag)
            assessment = services.assessment.record(
                doc,
                ref.id,
                kind,
                f"skill:{skill}",
                version("traust"),
                Provenance(
                    run_id=order_id or uuid.uuid4(),
                    source=SourceType.VULN_SCAN_REPORT,
                    occurred_at=ran_at(kind, doc),
                ),
                run_order_id=order_id,
                worker=worker,
                lease_generation=args.lease_generation,
            )
        return assessment.model_dump(mode="json", exclude_none=True)

    return run(call)
