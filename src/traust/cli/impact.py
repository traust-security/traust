"""``traust impact find|package|sbom|symbols|analyze|adjudicate|sweep|below-range``: the
impact-analysis and dependency-watch skills' doors on traust-core.

find     an advisory as its source states it now: identity, aliases, affected packages and ranges
package  the advisories affecting one package version, as their source lists them now
sbom     a commit's manifest SBOM (CycloneDX / SPDX JSON from syft or osv-scanner), or syft over a
         checkout of the commit when no document is given
symbols  the functions the advisory's fix touched: published, or mined from its fix commits
analyze  every commit the advisory reaches (or one): evidence, classification, an `impact`
         assessment each, and a dependency finding for each `affected` commit
adjudicate  a commit's scanner matches (OSV pre-scan, grype, govulncheck) joined to its impact
         rows and filed by the D8 table: findings, not_affected entries and dependency_audit leads
sweep    which known advisories touch the recorded SBOMs at all, each with its `analyze` argv
document a registered feed source's document for one identifier (NVD, Red Hat CSAF or VEX, ...)
enrich   EPSS and KEV on the CVE-bearing items of findings/candidates artifacts, with the
         repository's product reach (an enrichment tagger: routes attention, never a severity)
below-range  evidence packets for advisories whose stated range starts above a commit's installed
         version, for review; every candidate is a packet or a coverage gap
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from traust_core.v1.context import CheckoutRequest, Context, Services
from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    TraustError,
    ValidationError,
)
from traust_core.v1.models.artifacts import BelowRangeVerdictsArtifact
from traust_core.v1.models.below_range import BelowRangeInput, BelowRangeStatus
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    ImpactAnalysis,
    MatchAdjudications,
    MatchLead,
    MatchOutcome,
    ScannerGap,
    SweepStatus,
    Version,
    parse_advisory_identifier,
)
from traust_core.v1.models.operations import (
    AssetRequest,
    DegradedKey,
    JobResult,
    OrderReason,
    WorkerId,
)
from traust_core.v1.models.values import GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import (
    Ecosystem,
    ImpactClassification,
    ScannerSeverity,
    SourceType,
)

from traust.cli._doors import (
    add_branch_arg,
    add_materializer_lease_args,
    answer,
    materialize_repository,
    parser,
    register_commit,
    run,
)
from traust.cli.groups.reporting import runtime_harness_version
from traust.context import load
from traust.ops.materializers import (
    MANUAL,
    BelowRangePacketsMaterializer,
    ManifestSbomMaterializer,
    _lease_conflict,
    _order_id,
)
from traust.paths import HARNESS_ROOT
from traust.registry.osv_urls import osv_access

UNDECIDED = (ImpactClassification.INCONCLUSIVE, ImpactClassification.LIKELY_AFFECTED)
SWEEP_EXIT = {SweepStatus.COMPLETE: 0, SweepStatus.DEGRADED: 3, SweepStatus.FAILED: 2}
BELOW_RANGE_EXIT = {BelowRangeStatus.COMPLETE: 0, BelowRangeStatus.DEGRADED: 3}


def _parser(op: str, about: str) -> argparse.ArgumentParser:
    return parser("impact", op, about)


def _core(config_home: Path | None) -> Context:
    """Core with the feeds registry's sources, so advisories come from `osv`, never from memory."""
    core = load(config_home)
    core.register_feeds()  # NEED(core: feeds registered lazily)
    return core


def _advisory_files(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--advisory-file",
        type=Path,
        action="append",
        default=[],
        help="exported OSV JSON; repeat for aliases (uses only these files, never the live API)",
    )


def _advisory_core(args: argparse.Namespace) -> Context:
    core = _core(args.config_home)
    if args.advisory_file:
        core.use_exported_advisories(args.advisory_file)
    return core


def _advisory(services: Services, identifier: str) -> AdvisoryRecord:
    record = services.exposure.find_advisory(parse_advisory_identifier(identifier))
    if record is None or record.advisory_id is None:
        raise NotFoundError(f"advisory {identifier}: its source doesn't know it; not assessed")
    return record


def find(argv: list[str] | None = None) -> int:
    ap = _parser("find", "Print an advisory as its source states it now, as JSON.")
    ap.add_argument("advisory", help="CVE-/GHSA-/MAL-/PYSEC-/GO-/RUSTSEC-/OSV- id")
    _advisory_files(ap)
    args = ap.parse_args(argv)

    def call() -> str:
        return _advisory(_advisory_core(args).services(), args.advisory).model_dump_json(indent=2)

    return run(call)


def package(argv: list[str] | None = None) -> int:
    ap = _parser("package", "Print the advisories affecting one package version, as JSON.")
    ap.add_argument("name", help="the package as its ecosystem names it")
    ap.add_argument("version")
    ap.add_argument("--ecosystem", required=True, choices=[e.value for e in Ecosystem])
    _advisory_files(ap)
    args = ap.parse_args(argv)

    def call() -> str:
        found = (
            _advisory_core(args)
            .services()
            .exposure.package_advisories(
                Ecosystem(args.ecosystem), args.name, Version(args.version)
            )
        )
        return found.model_dump_json(indent=2)

    return run(call)


def sbom(argv: list[str] | None = None) -> int:
    ap = _parser("sbom", "Record a commit's manifest SBOM (CycloneDX or SPDX JSON).")
    ap.add_argument(
        "sbom",
        type=Path,
        nargs="?",
        help="the SBOM document (default: syft over the commit's manifests)",
    )
    ap.add_argument("--repo-url", required=True, help="https URL of the repository")
    ap.add_argument("--sha", required=True, help="the commit the SBOM was read from")
    ap.add_argument("--public", action="store_true", help="the repository is public")
    add_branch_arg(ap)
    args = ap.parse_args(argv)

    def call() -> dict:
        core = _core(args.config_home)
        services = core.services()
        url = HttpsRepoUrl.parse(args.repo_url, core.config.forge_hosts)
        repo = services.portfolio.register_repository(url, args.public)
        ref = register_commit(services, repo.id, args.sha, args.branch)
        if args.sbom is not None:
            kept = services.exposure.ingest_sbom(args.sbom.read_bytes(), ref.id)
            return {"repository_ref_id": ref.id, "sbom_id": kept.id}
        kept = services.exposure.record_manifest_sbom(ref.id)
        return {"repository_ref_id": ref.id, "sbom_id": kept.id}

    return run(call)


def symbols(argv: list[str] | None = None) -> int:
    ap = _parser("symbols", "Print the functions the advisory's fix touched, as JSON.")
    ap.add_argument("advisory")
    _advisory_files(ap)
    args = ap.parse_args(argv)

    def call() -> str:
        services = _advisory_core(args).services()
        record = _advisory(services, args.advisory)
        assert record.advisory_id is not None
        return services.exposure.resolve_symbols(record.advisory_id).model_dump_json(indent=2)

    return run(call)


class _SharedCheckout:
    """One commit's checkout, made the first time an analysis needs it and released once: an
    adjudication analysing many advisories at one commit clones it (or fails to) a single time."""

    def __init__(self, core: Context, services: Services) -> None:
        self._core, self._services = core, services
        self._workspace: Any = None
        self._failed: OSError | TraustError | None = None

    def path(self, repository_url: str, sha: str) -> Path:
        if self._failed is not None:
            raise self._failed
        if self._workspace is None:
            try:
                self._workspace = self._services.checkouts.checkout(
                    CheckoutRequest(
                        repo=HttpsRepoUrl.parse(repository_url, self._core.config.forge_hosts),
                        ref=GitSha.parse(sha),
                    )
                ).data
            except (OSError, TraustError) as e:
                self._failed = e
                raise
        return Path(self._workspace.path)

    def release(self) -> None:
        if self._workspace is not None:
            self._services.checkouts.release(self._workspace)
            self._workspace = None


def _analyze_commit(
    core: Context,
    services: Services,
    advisory_id: uuid.UUID,
    ref_id: uuid.UUID,
    scan: bool,
    judged: list[str],
    feature_desc: str | None,
    checkout: _SharedCheckout | None = None,
    *,
    run_order_id: uuid.UUID | None = None,
    worker: WorkerId | None = None,
    lease_generation: int | None = None,
    record_into: list[tuple[str, str, ImpactAnalysis]] | None = None,
) -> list[tuple[str, str, ImpactAnalysis]]:
    """Analyse one commit for one advisory and record each package version Core prepared:
    with `scan`, the commits its SBOMs leave undecided are cloned and the tiers run (once per
    commit when the caller shares a checkout)."""
    exposure = services.exposure
    # the runtime's stamp, the one its reports carry (D45): never a pyproject read
    version = runtime_harness_version()
    # Core prepares every applicable package for this commit.
    prepared = exposure.prepare(advisory_id, ref_id, judged=judged)
    if scan and any(p.evidence.classification(p.package.ecosystem) in UNDECIDED for p in prepared):
        [subject] = {item.subject for item in prepared}
        own = checkout is None
        shared = checkout or _SharedCheckout(core, services)
        try:
            path = shared.path(subject.repository_url, subject.sha)
            prepared = exposure.prepare(advisory_id, ref_id, path, judged)
        finally:
            if own:
                shared.release()
    # a caller under a lease names the records made before its loss: record into its list too
    recorded: list[tuple[str, str, ImpactAnalysis]] = [] if record_into is None else record_into
    # one scope, one transaction: every member lands whole, stamped with the scope's
    # preparation time — the run's identity, which the fleet reads answer from the rows
    docs = [item.document(version, feature_desc) for item in prepared]
    done = exposure.record_scope(
        ref_id,
        prepared,
        docs,
        run_order_id=run_order_id,
        worker=worker,
        lease_generation=lease_generation,
    )
    recorded.extend(
        (item.subject.repository_url, item.subject.sha, one)
        for item, one in zip(prepared, done, strict=True)
    )
    return recorded


def analyze(argv: list[str] | None = None) -> int:
    ap = _parser("analyze", "Assess every commit an advisory reaches, or one, and record each.")
    ap.add_argument("advisory")
    _advisory_files(ap)
    ap.add_argument("--repo-url", help="assess only this repository's commit (with --sha)")
    ap.add_argument("--sha", help="the commit to assess (with --repo-url)")
    add_branch_arg(ap)
    ap.add_argument(
        "--scan",
        action="store_true",
        help="clone each commit the SBOMs leave undecided and run the analysis tiers on it",
    )
    ap.add_argument(
        "--symbols",
        default="",
        help="comma-separated vulnerable symbols read off the fix diff (join any found)",
    )
    ap.add_argument("--feature-desc", default=None, help="what capability must be in use")
    args = ap.parse_args(argv)
    if bool(args.repo_url) != bool(args.sha):
        ap.error("--repo-url and --sha go together")
    if args.branch and not args.sha:
        ap.error("--branch names the assessed commit's branch: give --repo-url and --sha")

    def call() -> dict:
        core = _advisory_core(args)
        services = core.services()
        exposure = services.exposure
        record = _advisory(services, args.advisory)
        advisory_id = record.advisory_id
        assert advisory_id is not None
        if args.repo_url:
            url = HttpsRepoUrl.parse(args.repo_url, core.config.forge_hosts)
            repo = services.portfolio.register_repository(url, False)
            commits = [register_commit(services, repo.id, args.sha, args.branch).id]
        else:
            commits = list(
                dict.fromkeys(
                    r.repository_ref_id
                    for r in exposure.affected(advisory_id)
                    if r.repository_ref_id
                )
            )
        judged = [s.strip() for s in args.symbols.split(",") if s.strip()]
        recorded = []
        for ref_id in commits:
            recorded += _analyze_commit(
                core, services, advisory_id, ref_id, args.scan, judged, args.feature_desc
            )
        return {
            "advisory": record.identifier,
            "commits": len(commits),
            "analyses": len(recorded),
            "classifications": dict(Counter(d.classification.value for *_, d in recorded)),
            "affected": [
                {"repository": url, "sha": sha, "finding_id": d.finding_id}
                for url, sha, d in recorded
                if d.classification == ImpactClassification.AFFECTED
            ],
        }

    return run(call)


def export(argv: list[str] | None = None) -> int:
    ap = _parser("export", "Export all recorded commit/package verdicts for one advisory.")
    ap.add_argument("advisory")
    ap.add_argument("-o", "--out", type=Path, help="write the JSON here instead of stdout")
    args = ap.parse_args(argv)

    def call() -> str | None:
        report = (
            load(args.config_home)
            .services()
            .exposure.export_impacts(parse_advisory_identifier(args.advisory))
        )
        text = report.model_dump_json(indent=2)
        if args.out is None:
            return text
        args.out.write_text(text + "\n", encoding="utf-8")
        return None

    return run(call)


def _read_json(path: Path | None, label: str) -> dict | None:
    if path is None:
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ValidationError(f"{label} {path}: not readable JSON ({e})") from e
    if not isinstance(doc, dict):
        raise ValidationError(f"{label} {path}: expected a JSON object")
    return doc


def adjudicate(argv: list[str] | None = None) -> int:
    ap = _parser(
        "adjudicate",
        "Join a commit's scanner matches to its impact rows and file each by the D8 table.",
    )
    ap.add_argument("--repo-url", required=True, help="the audited repository")
    ap.add_argument("--sha", required=True, help="the audited commit")
    add_branch_arg(ap)
    ap.add_argument("--osv", type=Path, help="`traust adapters osv` output (its candidates)")
    ap.add_argument("--grype", type=Path, help="grype's JSON over the commit's or image's SBOM")
    ap.add_argument("--govulncheck", type=Path, help="`traust adapters govulncheck` output")
    ap.add_argument(
        "--analyze",
        action="store_true",
        help="first analyse the commit for every matched advisory (`impact analyze --sha`)",
    )
    ap.add_argument(
        "--scan",
        action="store_true",
        help="with --analyze: clone the commit when its SBOMs leave a package undecided",
    )
    ap.add_argument(
        "--read-only",
        action="store_true",
        help="write nothing: read a commit Core already holds, keep no advisory, run no analysis",
    )
    ap.add_argument("-o", "--out", type=Path, help="write the JSON here instead of stdout")
    args = ap.parse_args(argv)
    if args.read_only and (args.analyze or args.scan):
        ap.error("--read-only writes nothing: --analyze and --scan record analyses")
    if args.scan and not args.analyze:
        ap.error("--scan runs the analysis tiers: give --analyze too")
    if not (args.osv or args.grype or args.govulncheck):
        ap.error("give at least one scanner output: --osv, --grype or --govulncheck")
    degraded = [False]

    def call() -> str | None:
        osv = _read_json(args.osv, "--osv")
        grype = _read_json(args.grype, "--grype")
        govulncheck = _read_json(args.govulncheck, "--govulncheck")
        core = _core(args.config_home)
        services = core.services()
        exposure = services.exposure
        url = HttpsRepoUrl.parse(args.repo_url, core.config.forge_hosts)
        if args.read_only:
            # read-only: the commit must already be Core's; it is never registered here
            known = services.portfolio.find_repository(url)
            if known is None or known.id is None:
                raise NotFoundError(f"{url}: not in Core, so it has no impact rows to read")
            ref_id = services.portfolio.inventory.find_ref(known.id, args.sha, args.branch).id
        else:
            repo = services.portfolio.register_repository(url, False)
            ref_id = register_commit(services, repo.id, args.sha, args.branch).id
        matches, leads, gaps = exposure.scanner_inputs(
            osv=osv, grype=grype, govulncheck=govulncheck
        )
        analyzed: list[dict[str, str]] = []
        if args.analyze:
            shared = _SharedCheckout(core, services)
            try:
                # sorted: the output is byte-identical whatever order the scanners emitted
                for identifier in sorted({m.advisory for m in matches}):
                    analyzed.append(
                        _analyze_one(core, services, identifier, ref_id, args.scan, shared)
                    )
            finally:
                # the adjudication stands: a failed release is reported beside it, never
                # instead of it (as the session checkout)
                try:
                    shared.release()
                except (OSError, TraustError) as e:
                    print(f"checkout release failed: {e}", file=sys.stderr)
        failed = [a["advisory"] for a in analyzed if a["status"].startswith("not analysed")]
        report = exposure.adjudicate(
            ref_id,
            matches,
            leads,
            unanalysed=[AdvisoryIdentifier(a) for a in failed],
            gaps=gaps,
            read_only=args.read_only,
        )
        doc = _adjudication_doc(report, analyzed if args.analyze else None)
        degraded[0] = doc["status"] == "degraded" or bool(doc["coverage_gaps"])
        for gap in doc["coverage_gaps"]:
            print(f"WARNING: {gap['tool']}: {gap['reason']}", file=sys.stderr)
        text = json.dumps(doc, indent=2)
        if args.out is None:
            return text
        args.out.write_text(text + "\n", encoding="utf-8")
        return None

    rc = run(call)
    # degraded (exit 3, as the adapters): an analysis or a scanner didn't run; never clean
    return 3 if rc == 0 and degraded[0] else rc


def _analyze_one(
    core: Context,
    services: Services,
    identifier: str,
    ref_id: uuid.UUID,
    scan: bool,
    shared: _SharedCheckout,
) -> dict[str, str]:
    """One advisory's analysis of the commit; a failure is reported, never fatal: the
    adjudication still files every match (one without a recorded analysis stays a finding)."""
    try:
        found = services.exposure.find_advisory(parse_advisory_identifier(identifier))
        if found is None or found.advisory_id is None:
            return {"advisory": identifier, "status": "not analysed: unknown advisory"}
        done = _analyze_commit(core, services, found.advisory_id, ref_id, scan, [], None, shared)
    except (OSError, TraustError) as e:
        return {"advisory": identifier, "status": f"not analysed: {e}"}
    return {"advisory": identifier, "status": f"{len(done)} recorded"}


def _adjudication_doc(report: MatchAdjudications, analyzed: list[dict[str, str]] | None) -> dict:
    """The adjudication in the report's own shapes: `findings` to file (each with its
    `finding.dependency` block), `not_affected` entries to copy into the report section,
    `dependency_audit` leads and the scanners that didn't scan (`coverage_gaps`), beside the
    full result."""
    findings, eliminated = [], []
    # an entry is the contract's shape (no extra keys), so its advisory's other names sit beside
    eliminated_aliases: dict[str, list[str]] = {}
    for r in report.results:
        dependency = r.dependency.model_dump(mode="json", exclude_none=True)
        if r.outcome == MatchOutcome.NOT_AFFECTED:
            eliminated.append({"dependency": dependency, "rationale": r.rationale})
            # every name here is the same advisory's: merged, never one result's over another's
            named = eliminated_aliases.setdefault(str(r.dependency.advisory), [])
            named[:] = sorted({*named, *r.aliases})
            continue
        findings.append(
            {
                "dependency": dependency,
                "aliases": list(r.aliases),
                "scanners": [str(s) for s in r.scanners],
                "unverified": r.unverified,
                "gap": r.gap.value if r.gap else None,
                "range_conflict": [s.model_dump(mode="json") for s in r.range_conflict],
                "govulncheck": r.govulncheck.value if r.govulncheck else None,
                "govulncheck_trace": list(r.govulncheck_trace),
                "core_finding_id": str(r.finding_id) if r.finding_id else None,
                "rationale": r.rationale,
            }
        )
    skipped = [a for a in analyzed or () if a["status"].startswith("not analysed")]
    # not_analysed (no --analyze): impact analysis was not run here, so never record it "ran";
    # degraded: an advisory's analysis failed, its matches stay findings (never eliminated)
    status = "not_analysed" if analyzed is None else "degraded" if skipped else "complete"
    return {
        "repository_ref_id": str(report.repository_ref_id),
        "status": status,
        "analyzed": analyzed or [],
        "findings": findings,
        "not_affected": eliminated,
        "not_affected_aliases": eliminated_aliases,
        # the report's dependency_audit.entries shape; `leads` keeps each in full
        "dependency_audit": [_audit_entry(lead) for lead in report.leads],
        "leads": [lead.model_dump(mode="json") for lead in report.leads],
        # the report's metadata.additional.coverage_gaps shape; `scanner_gaps` keeps each in full
        "coverage_gaps": [_coverage_gap(gap) for gap in report.coverage_gaps],
        "scanner_gaps": [gap.model_dump(mode="json") for gap in report.coverage_gaps],
    }


def _coverage_gap(gap: ScannerGap) -> dict[str, str]:
    """A scanner input that didn't scan as a report `coverage_gaps` entry: tool, system, reason."""
    return {
        "tool": gap.scanner.value,
        "system": "dependencies",
        "reason": f"{gap.gap.value}: the run did not scan (failed: {gap.failure.value}), so "
        "its advisory matches are unknown, never none",
    }


def _audit_entry(lead: MatchLead) -> dict[str, str]:
    """A lead as a report `dependency_audit` entry: package, version, status, notes."""
    facts = [
        lead.advisory or "advisory id missing",
        f"not a match: {lead.reason.value}",
        f"from {lead.scanner.value}",
    ]
    if lead.version_basis:
        facts.append(f"version basis {lead.version_basis}")
    if lead.ecosystem:
        facts.append(f"ecosystem {lead.ecosystem.value}")
    return {
        "package": lead.module or "unidentified",
        "version": lead.declared_version or "unknown",
        "status": "lead",
        "notes": "; ".join(facts),
    }


def sweep(argv: list[str] | None = None) -> int:
    ap = _parser(
        "sweep",
        "Which known advisories touch the recorded SBOMs, as JSON. Exit 0 complete, "
        "3 degraded (some package versions or advisories unanswered), 2 failed.",
    )
    ap.add_argument(
        "--min-severity",
        default="critical",
        choices=["critical", "high", "medium", "low"],
        help="the lowest severity listed (malicious packages are critical)",
    )
    ap.add_argument(
        "--deep-scan-cap",
        type=int,
        default=100,
        help="advisories reaching more commits than this get SBOM-only analyze (no --scan)",
    )
    ap.add_argument(
        "--ecosystem",
        default="all",
        help="comma list (go,npm,pypi,maven,cargo,ruby,nuget,actions) or 'all'",
    )
    ap.add_argument("--out", type=Path, help="also write the result here")
    _advisory_files(ap)
    args = ap.parse_args(argv)
    wanted = [] if args.ecosystem == "all" else args.ecosystem.lower().split(",")
    try:
        ecosystems = [Ecosystem(e.strip()) for e in wanted]
    except ValueError as e:
        ap.error(str(e))
    status: list[SweepStatus] = []

    def call() -> str:
        swept = (
            _advisory_core(args)
            .services()
            .exposure.sweep(ScannerSeverity(args.min_severity), args.deep_scan_cap, ecosystems)
        )
        status.append(swept.status)
        doc = swept.model_dump(mode="json")
        for row in doc["advisories"]:
            # argv only: run each as given, one call per array, never joined into a shell string
            row["impact_argv"] = ["python3", "-m", "traust.cli", "impact", "analyze"]
            row["impact_argv"] += [row["identifier"], *(["--scan"] if row["scan"] else [])]
            for path in args.advisory_file:
                row["impact_argv"] += ["--advisory-file", str(path.resolve())]
        text = json.dumps(doc, indent=2)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(text + "\n")
        return text

    code = run(call)
    return code or SWEEP_EXIT[status[0]]


def document(argv: list[str] | None = None) -> int:
    ap = _parser("document", "Print a feed source's document for one identifier, as served.")
    ap.add_argument("source", help="a registry feed source (nvd, redhat-csaf, vex, ...)")
    ap.add_argument("ident", help="the identifier the source is keyed by (CVE, RHSA, repo)")
    args = ap.parse_args(argv)

    def call() -> str:
        services = _core(args.config_home).services()
        raw = services.exposure.source_document(args.source, args.ident)
        return raw.decode("utf-8", errors="replace")

    return run(call)


def enrich(argv: list[str] | None = None) -> int:
    ap = _parser("enrich", "EPSS, KEV and product reach for an artifact's CVEs, as JSON.")
    ap.add_argument(
        "--in", dest="inputs", action="append", required=True, type=Path,
        help="a findings or candidates artifact (repeatable)",
    )  # fmt: skip
    ap.add_argument("--repo-url", help="https URL of the repository the artifacts are about")
    ap.add_argument(
        "--workloads", type=Path,
        help="JSON list of repository URLs running in an authorized lab cluster",
    )  # fmt: skip
    ap.add_argument("--out", type=Path, help="also write the result here")
    args = ap.parse_args(argv)

    def call() -> str:
        core = _core(args.config_home)
        hosts = core.config.forge_hosts
        url = HttpsRepoUrl.parse(args.repo_url, hosts) if args.repo_url else None
        deployed = None
        if args.workloads is not None:
            try:
                listed = json.loads(args.workloads.read_text())
            except ValueError as e:
                raise ValidationError(f"{args.workloads}: not JSON: {e}") from e
            if not isinstance(listed, list) or not all(isinstance(u, str) for u in listed):
                raise ValidationError(f"{args.workloads}: expected a JSON list of repository URLs")
            deployed = [HttpsRepoUrl.parse(u, hosts) for u in listed]
        found = core.services().exposure.exploit_context(
            {str(p): p.read_bytes() for p in args.inputs}, url, deployed
        )
        text = found.model_dump_json(indent=2)
        if args.out:
            args.out.write_text(text + "\n")
        return text

    return run(call)


def below_range(argv: list[str] | None = None) -> int:
    ap = _parser(
        "below-range",
        "Evidence packets for advisories whose stated range starts above the installed version, "
        "for the commit's recorded manifest SBOM (`traust impact sbom` first). Exit 0 complete, "
        "3 degraded (some packages or advisories unanswered), 2 refused.",
    )
    ap.add_argument("--repo-url", required=True, help="https URL of the repository")
    ap.add_argument("--sha", required=True, help="the commit whose installed packages are checked")
    add_branch_arg(ap)
    ap.add_argument("--out", type=Path, help="packet directory (default: ./<repo>-below-range)")
    ap.add_argument(
        "--ecosystems",
        default="go,pypi,npm,maven,cargo,ruby,nuget",
        help="comma list of the ecosystems to check",
    )
    ap.add_argument("--max-candidates", type=int, default=100)
    args = ap.parse_args(argv)
    try:
        ecosystems = {Ecosystem(e.strip()) for e in args.ecosystems.lower().split(",") if e.strip()}
    except ValueError as e:
        ap.error(str(e))
    status: list[BelowRangeStatus] = []

    def call() -> dict:
        _no_air_gap()
        core = _core(args.config_home)
        services = core.services()
        url = HttpsRepoUrl.parse(args.repo_url, core.config.forge_hosts)
        repo = services.portfolio.register_repository(url, False)
        ref = register_commit(services, repo.id, args.sha, args.branch)
        out = args.out or Path(f"{url.path.rsplit('/', 1)[-1]}-below-range")
        found = services.below_range.prepare(
            ref.id, out, ecosystems=ecosystems, max_candidates=args.max_candidates
        )
        status.append(found.status)
        return write_packets(found, out)

    code = run(call)
    return code or BELOW_RANGE_EXIT[status[0]]


def write_packets(
    found: BelowRangeInput, out: Path, packets_assessment_id: uuid.UUID | None = None
) -> dict:
    """What the review reads: `<case>/packet.json` and `fix.patch` beside the sources, and the
    `below-range.json` index (with the recorded packets' assessment when there is one)."""
    for packet in found.packets:
        (out / packet.case).mkdir(parents=True, exist_ok=True)
        (out / packet.case / "fix.patch").write_text(packet.patch)
        doc = packet.model_dump_json(indent=1, exclude={"patch"})
        (out / packet.case / "packet.json").write_text(doc + "\n")
    index = found.model_dump(mode="json", exclude={"packets"})
    index["packets"] = [
        {"case": p.case, "kind": p.candidate.kind, "ecosystem": p.candidate.ecosystem}
        for p in found.packets
    ]
    if packets_assessment_id is not None:
        index["packets_assessment_id"] = str(packets_assessment_id)
    out.mkdir(parents=True, exist_ok=True)
    (out / "below-range.json").write_text(json.dumps(index, indent=1) + "\n")
    return {
        "out": str(out),
        "installed_exact": found.installed_exact,
        "candidates": found.candidates,
        "packets": len(found.packets),
        "coverage_gaps": dict(Counter(g.reason.value for g in found.coverage_gaps)),
        "status": found.status.value,
    }


def _no_air_gap() -> None:
    if osv_access() == "air-gapped":
        raise ValidationError(
            "below-range needs the OSV API and the package registries; traust.yaml sets "
            "feeds.osv_access: air-gapped"
        )


def manifest_sbom(argv: list[str] | None = None) -> int:
    ap = _parser(
        "manifest-sbom",
        "The manifest_sbom asset's materializer: the dependency SBOM of each of an inventory "
        "repository's tracked heads (its attached branch lines' latest commits), from their "
        "manifests on the forge; a head that has one is a lookup. Prints the JobResult; its "
        "outcome is the exit code.",
    )
    ap.add_argument("--repo", required=True, help="https URL of an inventory repository")
    add_materializer_lease_args(ap)
    args = ap.parse_args(argv)
    core = _core(args.config_home)
    materializer = ManifestSbomMaterializer(core.services(), core.config.forge_hosts)
    return materialize_repository(args, materializer)


class ImpactEvidenceMaterializer:
    """`impact_evidence` (foundry P6): for each tracked commit of one inventory repository, the
    advisories core says it still needs an analysis verdict for (`evidence_due`), analysed at
    that commit with every ready analyzer and recorded. One checkout per commit, shared by its
    advisories; orders carry no advisory. A commit whose analysis fails degrades the order,
    never the rest; a commit with nothing due is never checked out."""

    asset = "impact_evidence"

    def __init__(self, core: Context, services: Services) -> None:
        self._core, self._services = core, services

    def materialize(
        self,
        request: AssetRequest,
        *,
        worker: WorkerId | None = None,
        lease_generation: int | None = None,
    ) -> JobResult:
        try:
            url = HttpsRepoUrl.parse(request.partition or "", self._core.config.forge_hosts)
            order_id = _order_id(request.run_id)
        except (ValidationError, ValueError) as e:
            print(f"run {request.run_id}: {OrderReason.BAD_REQUEST}: {e}", file=sys.stderr)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        portfolio, exposure = self._services.portfolio, self._services.exposure
        repo = portfolio.find_repository(url)
        if repo is None or repo.id is None:
            return JobResult.refused(OrderReason.NOT_FOUND)
        heads = portfolio.tracked_refs_of(repo.id)
        # one ask per pass: core forces a degraded head's re-analysis only when the
        # running order sits in an Investigate batch — and one ask can refuse the whole pass
        try:
            due = exposure.evidence_due(
                [head.id for head in heads if head.id is not None], run_order_id=order_id
            )
        except NotFoundError as e:
            # the lease names an order core no longer knows: nothing can record under it
            print(f"run {request.run_id}: {OrderReason.NOT_FOUND}: {e}", file=sys.stderr)
            return JobResult.refused(OrderReason.NOT_FOUND)
        except (ConfigError, ForbiddenError, ValidationError) as e:
            print(f"run {request.run_id}: {OrderReason.BAD_REQUEST}: {e}", file=sys.stderr)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        except (TraustError, OSError) as e:
            print(f"run {request.run_id}: {OrderReason.SOURCE_UNAVAILABLE}: {e}", file=sys.stderr)
            return JobResult.failed(OrderReason.SOURCE_UNAVAILABLE)
        written: list[str] = []
        failed = 0
        for head in heads:
            if head.id is None:
                continue
            due_at_head = due.get(head.id, ())
            if not due_at_head:
                continue
            checkout = _SharedCheckout(self._core, self._services)
            try:
                for identifier in due_at_head:
                    record = exposure.find_advisory(identifier)
                    if record is None or record.advisory_id is None:
                        continue
                    recorded: list[tuple[str, str, ImpactAnalysis]] = []
                    try:
                        done = _analyze_commit(
                            self._core,
                            self._services,
                            record.advisory_id,
                            head.id,
                            True,
                            [],
                            None,
                            checkout,
                            run_order_id=order_id,
                            worker=worker,
                            lease_generation=lease_generation,
                            record_into=recorded,
                        )
                    except ConflictError as e:
                        # the claim is no longer this order's: stop the run, naming every
                        # analysis this commit recorded before the loss, never recording more
                        written += [f"{identifier}@{head.sha}" for _ in recorded]
                        return _lease_conflict(request, e, written)
                    except (TraustError, OSError) as e:
                        print(f"{identifier} at {head.sha}: {e}", file=sys.stderr)
                        failed += 1
                        continue
                    written += [f"{identifier}@{head.sha}" for _ in done]
            finally:
                checkout.release()
        if failed:
            return JobResult.partly({DegradedKey.ERROR: failed}, tuple(written))
        return JobResult.succeeded(written=tuple(written))


def evidence(argv: list[str] | None = None) -> int:
    ap = _parser(
        "evidence",
        "The impact_evidence asset's materializer: every advisory each tracked commit of an "
        "inventory repository still needs an analysis verdict for, analysed there and recorded. "
        "Prints the JobResult; its outcome is the exit code.",
    )
    ap.add_argument("--repo", required=True, help="https URL of an inventory repository")
    add_materializer_lease_args(ap)
    args = ap.parse_args(argv)
    core = _core(args.config_home)
    return materialize_repository(args, ImpactEvidenceMaterializer(core, core.services()))


def below_range_scan(argv: list[str] | None = None) -> int:
    ap = _parser(
        "below-range-scan",
        "The below_range_packets asset's materializer: packets for an inventory repository's "
        "default-branch head, recorded for review. Prints the JobResult; its outcome is the "
        "exit code.",
    )
    ap.add_argument("--repo", required=True, help="https URL of an inventory repository")
    ap.add_argument("--run-id", default=MANUAL, help="the run order this scan is for")
    args = ap.parse_args(argv)
    try:
        _no_air_gap()
    except ValidationError as e:
        print(e, file=sys.stderr)
        return answer(JobResult.refused(OrderReason.BAD_REQUEST))
    core = _core(args.config_home)
    materializer = BelowRangePacketsMaterializer(core.services(), core.config.forge_hosts)
    request = AssetRequest(asset=materializer.asset, run_id=args.run_id, partition=args.repo)
    return answer(materializer.materialize(request))


def below_range_review(argv: list[str] | None = None) -> int:
    ap = _parser(
        "below-range-review",
        "Write a repository's newest recorded below-range packets for review, with each "
        "installed source refetched and checked against its recorded digest.",
    )
    ap.add_argument("--repo", required=True, help="https URL of an inventory repository")
    ap.add_argument("--out", type=Path, required=True, help="packet directory to write")
    args = ap.parse_args(argv)

    def call() -> dict:
        _no_air_gap()
        core = _core(args.config_home)
        services = core.services()
        url = HttpsRepoUrl.parse(args.repo, core.config.forge_hosts)
        repo = services.portfolio.find_repository(url)
        if repo is None or repo.id is None:
            raise NotFoundError(f"{url} is not in the inventory")
        latest = services.below_range.latest(repo.id)
        services.below_range.fetch(latest.packets, args.out)
        return {
            "packets_assessment_id": str(latest.assessment_id),
            **write_packets(latest.packets, args.out, latest.assessment_id),
        }

    return run(call)


def below_range_record(argv: list[str] | None = None) -> int:
    ap = _parser(
        "below-range-record",
        "Record a below-range review (verdicts.json): each applicable case becomes the "
        "commit's dependency finding; the rest stay in the recorded document.",
    )
    ap.add_argument("verdicts", type=Path, help="the below-range-verdicts document")
    args = ap.parse_args(argv)

    def call() -> dict:
        services = _core(args.config_home).services()
        doc = BelowRangeVerdictsArtifact.parse(args.verdicts.read_bytes())
        source = Provenance(
            run_id=uuid.uuid4(), source=SourceType.IMPACT_REPORT, occurred_at=datetime.now(UTC)
        )
        return services.below_range.record(doc, source).model_dump(mode="json")

    return run(call)


def harness_version() -> str:
    """`<version>-<short sha>` of this harness, as the impact artifact records it."""
    pyproject = (HARNESS_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject)
    version = m.group(1) if m else "0.1.0"
    sha = subprocess.run(
        ["git", "-C", str(HARNESS_ROOT), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return f"{version}-{sha}" if sha else version
