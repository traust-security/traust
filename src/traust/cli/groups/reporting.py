"""``traust reporting …`` — report validation."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from traust_core.v1.errors import TraustError, ValidationError
from traust_core.v1.models.artifacts import (
    CloudConfigAuditArtifact,
    RenderFormat,
    ReportArtifact,
    ThreatModelArtifact,
)

from traust.cli.groups._registry import OpSpec, passthrough_op
from traust.context import load


def add_validate_args(ap) -> None:
    ap.add_argument("path", help="Path to a .json file or directory containing .json files")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Enable strict mode (additional warnings)",
    )
    ap.add_argument(
        "--schema",
        default=None,
        help="Schema file to validate against (default: filename-based auto-detection)",
    )
    ap.add_argument(
        "--canonical-write",
        action="store_true",
        help="Also enforce the named schema's canonical_write contract for new output "
        "(requires --schema; omit for historical reads)",
    )
    ap.add_argument(
        "--signing-pubkey",
        type=Path,
        help="cosign public key for historical findings-layer Merkle/signature verification",
    )


def _print_result(result) -> None:
    name = Path(result.file_path).name
    if result.passed and not result.warnings:
        print(f"  PASS  {name}")
        return
    parts = [f"{len(result.errors)} error(s)"] if result.errors else []
    if result.warnings:
        parts.append(f"{len(result.warnings)} warning(s)")
    print(f"  {'PASS' if result.passed else 'FAIL'}  {name} ({', '.join(parts)})")
    for e in result.errors:
        print(f"        ERROR: {e}")
    for w in result.warnings:
        print(f"        WARN:  {w}")


def call_validate(args) -> int:
    # `--schema` names a contract schema by its file name (`triage.schema.json`) or bare name.
    schema = None if args.schema is None else Path(args.schema).name.removesuffix(".schema.json")
    try:
        results = load(args.config_home).reporting.validate_reports(
            Path(args.path),
            strict=args.strict,
            schema=schema,
            canonical_write=args.canonical_write,
            signing_pubkey=args.signing_pubkey,
        )
    except TraustError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    if not results:
        target = Path(args.path)
        if target.is_dir():
            print(f"No .json files found in {target}")
        else:
            print(f"Path not found: {target}")
        return 1

    print(f"\nValidating {len(results)} report(s)...\n")
    total_errors = 0
    total_warnings = 0
    for r in results:
        _print_result(r)
        total_errors += len(r.errors)
        total_warnings += len(r.warnings)
        print()

    print("=" * 60)
    print(f"Total: {len(results)} file(s), {total_errors} error(s), {total_warnings} warning(s)")
    failed = sum(1 for r in results if not r.passed)
    if failed:
        print(f"Result: {failed} FAILED")
    else:
        print("Result: ALL PASSED")
    return 0 if not failed else 1


VALIDATE = OpSpec(
    add_args=add_validate_args,
    call=call_validate,
    help="Validate security report JSON files against contracts schemas",
)


def add_lint_args(ap) -> None:
    ap.add_argument(
        "paths",
        nargs="+",
        help="THREAT_MODEL.md files or directories (searched recursively)",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="Promote optional gaps to warnings in the summary",
    )


def call_lint(args) -> int:
    try:
        results = load(args.config_home).reporting.lint_threat_models(
            [Path(p) for p in args.paths], strict=args.strict
        )
    except TraustError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    if not results:
        print("no THREAT_MODEL.md files found", file=sys.stderr)
        return 1
    total_errors = 0
    total_warnings = 0
    failed = 0
    for r in results:
        if r.errors or r.warnings:
            print(f"\n{r.file_path}:")
            for e in r.errors:
                print(f"  ERROR: {e}")
            for w in r.warnings:
                print(f"  WARN:  {w}")
        total_errors += len(r.errors)
        total_warnings += len(r.warnings)
        if r.errors:
            failed += 1
    print(f"\n{len(results)} file(s), {total_errors} error(s), {total_warnings} warning(s)")
    if failed:
        print(f"Result: {failed} FAILED")
        return 1
    print("Result: ALL PASSED")
    return 0


LINT = OpSpec(
    add_args=add_lint_args,
    call=call_lint,
    help="Lint THREAT_MODEL.md artifacts against schema contract",
)


def add_render_args(ap) -> None:
    ap.add_argument("report", type=Path, help="Path to a security report JSON file")
    ap.add_argument(
        "-o",
        "--out",
        type=Path,
        help="Write markdown to file (default: stdout)",
    )
    ap.add_argument(
        "--allow-section-loss",
        action="store_true",
        help="Threat models: overwrite --out even if the new rendering empties or "
        "drops a section the existing file has (an intended removal)",
    )


def call_render(args) -> int:
    """A security report or (by its `-threat-model.json` name) a threat model, as Markdown; a
    document its contract schema refuses is not rendered."""
    threat_model = args.report.name.endswith("-threat-model.json")
    artifact = ThreatModelArtifact if threat_model else ReportArtifact
    try:
        reporting = load(args.config_home).reporting
        md = reporting.render(artifact.parse(args.report.read_bytes()), RenderFormat.MARKDOWN)
    except (OSError, TraustError) as e:
        print(f"render: ERROR: {e}", file=sys.stderr)
        return 2
    if args.out:
        if threat_model and args.out.exists() and not args.allow_section_loss:
            lost = reporting.lost_sections(args.out.read_text(encoding="utf-8"), md)
            if lost:
                print(
                    f"render: refusing to overwrite {args.out}: the new rendering drops "
                    f"or empties {lost}. The JSON is missing what the Markdown has -- "
                    "complete the JSON first, or pass --allow-section-loss if the "
                    "removal is intended.",
                    file=sys.stderr,
                )
                return 1
        args.out.write_text(md, encoding="utf-8")
        print(f"render: wrote {args.out}")
    else:
        print(md, end="")
    return 0


RENDER = OpSpec(
    add_args=add_render_args,
    call=call_render,
    help="Render a validated security report JSON to Markdown",
)


def add_rate_threats_args(ap) -> None:
    ap.add_argument("model", type=Path, help="Path to a <repo>-threat-model.json artifact")
    ap.add_argument(
        "--check",
        action="store_true",
        help="Report derived values that disagree with their factors; write nothing",
    )


def call_rate_threats(args) -> int:
    """Fill each OWASP risk_rating's derived values from its factors.

    The author scores the factors (and optionally the basis and one reason
    per factor); the means, levels and severity are arithmetic, so this
    computes them with traust-core's risk_rating rather than leaving
    them to the author. Threats without a risk_rating are left alone.
    """
    from traust_core.v1.models.values import risk_rating

    document = json.loads(args.model.read_text(encoding="utf-8"))
    changed, failed = [], []
    for threat in document.get("threats") or []:
        rating = threat.get("risk_rating")
        if not rating:
            continue
        tid = threat.get("id", "?")
        impact = rating.get("impact") or {}
        try:
            rebuilt = risk_rating.rate(
                (rating.get("likelihood") or {}).get("factors") or {},
                impact.get("technical") or {},
                impact.get("business"),
                basis=impact.get("basis"),
                rationale=rating.get("rationale"),
            )
        except ValueError as exc:
            failed.append(f"{tid}: {exc}")
            continue
        if rebuilt != rating:
            changed.append(tid)
            threat["risk_rating"] = rebuilt
    for line in failed:
        print(f"rate-threats: {line}", file=sys.stderr)
    if args.check:
        for tid in changed:
            print(f"rate-threats: {tid} derived values disagree with its factors")
        return 1 if (changed or failed) else 0
    if changed and not failed:
        args.model.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(
        f"rate-threats: {len(changed)} rating(s) updated, {len(failed)} error(s)"
        + (" -- nothing written" if failed else "")
    )
    return 1 if failed else 0


RATE_THREATS = OpSpec(
    add_args=add_rate_threats_args,
    call=call_rate_threats,
    help="Fill OWASP risk ratings' scores, levels and severity from their factors",
)


def add_rate_cvss_args(ap) -> None:
    ap.add_argument(
        "report",
        nargs="?",
        type=Path,
        help="Path to a report whose findings carry cvss.vector (*-security-audit.json, "
        "*-container-audit.json)",
    )
    ap.add_argument(
        "--vector",
        help="Score one CVSS 3.x or 4.0 vector and print its score and band; reads no report",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="Report scores and severities that disagree with their vectors, and a missing or "
        "different harness_version stamp; write nothing",
    )


def _cvss_of(vector: str) -> tuple[float, str] | None:
    """The calculator's score and band for one vector: traust-core's cvss library wrapper."""
    from traust_core.v1.models.cvss import cvss_computed_score, severity_of

    score, band = cvss_computed_score(vector), severity_of(vector)
    if score is None or band is None:
        return None
    return float(score), band.value


def runtime_harness_version() -> str:
    """The runtime's harness version: the installed traust package's version (the runtime's
    VERSION), plus the payload checkout's short commit when HARNESS_ROOT is a Git checkout
    (`0.1.0-abc1234`; a runtime image without a checkout stamps `0.1.0`). A checkout whose
    commit can't be read raises ValidationError."""
    from importlib.metadata import version

    from traust import paths

    stamped = version("traust")
    if (paths.HARNESS_ROOT / ".git").exists():
        try:
            sha = subprocess.run(
                ["git", "-C", str(paths.HARNESS_ROOT), "rev-parse", "--short=7", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
        except OSError as exc:
            raise ValidationError(
                f"cannot stamp harness_version: git can't read the payload checkout: {exc}"
            ) from exc
        if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
            raise ValidationError(
                "cannot stamp harness_version: no commit for the payload checkout at "
                f"{paths.HARNESS_ROOT}"
            )
        stamped = f"{stamped}-{sha}"
    return stamped


def _stamp_harness_version(document: dict) -> str | None:
    """Set metadata.additional.harness_version to the runtime's; the change, or None when the
    report already carries it. Core's version-gated report checks read this stamp. Raises
    ValidationError when the report has no object to stamp or the version can't be read."""
    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        raise ValidationError("metadata is not an object, so harness_version can't be stamped")
    additional = metadata.get("additional", {})
    if not isinstance(additional, dict):
        raise ValidationError(
            "metadata.additional is not an object, so harness_version can't be stamped"
        )
    stamped, before = runtime_harness_version(), additional.get("harness_version")
    if before == stamped:
        return None
    metadata["additional"] = {**additional, "harness_version": stamped}
    return f"metadata.additional.harness_version: {before!r} -> {stamped!r}"


def call_rate_cvss(args) -> int:
    """Fill each finding's cvss.score and severity from its cvss.vector, and stamp the report's
    metadata.additional.harness_version from the runtime.

    The author writes the vector's metrics; the score and the band are the
    calculator's (traust-core's cvss library wrapper), never the author's.
    Findings without a cvss.vector are left alone. The harness version is the
    runtime's (`runtime_harness_version`), never typed by the author.
    """
    if args.vector:
        rated = _cvss_of(args.vector)
        if rated is None:
            print(f"rate-cvss: not a scorable CVSS 3.x/4.0 vector: {args.vector}", file=sys.stderr)
            return 1
        print(json.dumps({"vector": args.vector, "score": rated[0], "severity": rated[1]}))
        return 0
    if args.report is None:
        print("rate-cvss: give a report path or --vector", file=sys.stderr)
        return 2
    try:
        document = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"rate-cvss: cannot read {args.report}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(document, dict):
        print(f"rate-cvss: {args.report} is not a report object", file=sys.stderr)
        return 1
    if not isinstance(document.get("findings"), list):
        # a report without a findings array can't be checked; never report it as passing
        print(f"rate-cvss: {args.report} has no findings array", file=sys.stderr)
        return 1
    changed, failed = [], []
    for finding in document["findings"]:
        cvss = finding.get("cvss") if isinstance(finding, dict) else None
        vector = cvss.get("vector") if isinstance(cvss, dict) else None
        if not vector:
            continue
        fid = finding.get("id", "?")
        rated = _cvss_of(vector)
        if rated is None:
            failed.append(f"{fid}: not a scorable CVSS 3.x/4.0 vector: {vector}")
            continue
        score, band = rated
        if cvss.get("score") != score or finding.get("severity") != band:
            changed.append(
                f"{fid}: {cvss.get('score')}/{finding.get('severity')} -> {score}/{band}"
            )
            cvss["score"], finding["severity"] = score, band
    rated = bool(changed)
    try:
        stamp = _stamp_harness_version(document)
    except ValidationError as exc:
        stamp = None
        failed.append(str(exc))
    if stamp:
        changed.append(stamp)
    for line in failed:
        print(f"rate-cvss: {line}", file=sys.stderr)
    if args.check:
        for line in changed:
            print(f"rate-cvss: {line}")
        return 1 if (changed or failed) else 0
    if changed and not failed:
        if rated:
            _recount_severities(document)
        args.report.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(
        f"rate-cvss: {len(changed) - bool(stamp)} finding(s) updated, {len(failed)} error(s)"
        + (f"; {stamp}" if stamp else "")
        + (" -- nothing written" if failed else "")
    )
    return 1 if failed else 0


_SEVERITIES = ("critical", "high", "medium", "low", "informational")


def _recount_severities(document: dict) -> None:
    """Rebuild the severity counts and finding-id groups from the findings' severities, so a
    band the calculator moved still reconciles with executive_summary and findings_summary."""
    ids: dict[str, list[str]] = {level: [] for level in _SEVERITIES}
    for finding in document.get("findings") or []:
        level = str(finding.get("severity", "")).lower() if isinstance(finding, dict) else ""
        if level in ids:
            ids[level].append(finding.get("id", ""))
    summary = document.get("executive_summary")
    if isinstance(summary, dict) and isinstance(summary.get("severity_counts"), dict):
        for level in _SEVERITIES:
            summary["severity_counts"][level] = len(ids[level])
    entries = document.get("findings_summary")
    if isinstance(entries, list):
        for entry in entries:
            level = str(entry.get("severity", "")).lower() if isinstance(entry, dict) else ""
            if level in ids:
                entry["count"], entry["finding_ids"] = len(ids[level]), ids[level]


RATE_CVSS = OpSpec(
    add_args=add_rate_cvss_args,
    call=call_rate_cvss,
    help="Fill findings' CVSS scores and severities from their vectors with the CVSS calculator, "
    "and stamp metadata.additional.harness_version from the runtime",
)


def add_challenge_vector_args(ap) -> None:
    from traust.cli.challenge_vector import add_args

    add_args(ap)


def call_challenge_vector(args) -> int:
    from traust.cli.challenge_vector import call

    return call(args)


CHALLENGE_VECTOR = OpSpec(
    add_args=add_challenge_vector_args,
    call=call_challenge_vector,
    help="Build a challenged CVSS vector from cited metric changes, as Core will admit it; "
    "never a score",
)


def add_sarif_args(ap) -> None:
    ap.add_argument(
        "reports",
        nargs="*",
        type=Path,
        help="report(s): *-security-audit.json, *-container-audit.json, "
        "*-cloud-config-audit.json, or *-findings-current.json",
    )
    ap.add_argument(
        "-o",
        "--out",
        type=Path,
        help="output path (single input only; default: <input stem>.sarif alongside input)",
    )
    ap.add_argument(
        "--results-root",
        type=Path,
        help="batch sweep: walk this tree for exportable reports; requires --out-dir",
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        help="sweep output tree — .sarif files mirror reports' relative paths",
    )
    ap.add_argument("--compact", action="store_true", help="minified JSON")


def call_sarif(args) -> int:
    if bool(args.results_root) == bool(args.reports):
        print("ERROR: pass report paths OR --results-root, not both/neither", file=sys.stderr)
        return 2
    if args.results_root and not args.out_dir:
        print("ERROR: --results-root requires --out-dir", file=sys.stderr)
        return 2
    if args.out and (len(args.reports) > 1 or args.results_root):
        print("ERROR: -o/--out requires exactly one input report", file=sys.stderr)
        return 2

    reporting = load(args.config_home).reporting
    sweep_root = None
    report_paths = list(args.reports)
    if args.results_root:
        sweep_root = args.results_root.resolve()
        report_paths = reporting.sarif_reports(sweep_root)
        if not report_paths:
            print(f"no exportable reports under {sweep_root}")
            return 0

    rc = 0
    for report_path in report_paths:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"ERROR: cannot read {report_path}: {e}", file=sys.stderr)
            rc = 1
            continue
        if not isinstance(report, dict) or "findings" not in report:
            print(f"ERROR: {report_path}: not a harness report (no findings key)", file=sys.stderr)
            rc = 1
            continue
        # by content, not name: a cloud-config cumulative is a -findings-current.json
        metadata = report.get("metadata") or {}
        declared = metadata.get("assessment_mode") == "declared" or "facts_ref" in metadata
        artifact = CloudConfigAuditArtifact if declared else ReportArtifact
        try:
            sarif_doc = reporting.sarif(artifact.from_document(report))
        except ValidationError as e:
            print(f"ERROR: {report_path}: {e}", file=sys.stderr)
            rc = 1
            continue
        sarif_name = (
            report_path.name[: -len(".json")] + ".sarif"
            if report_path.name.endswith(".json")
            else report_path.name + ".sarif"
        )
        if sweep_root is not None:
            rel = report_path.resolve().parent.relative_to(sweep_root)
            out = args.out_dir / rel / sarif_name
            out.parent.mkdir(parents=True, exist_ok=True)
        else:
            out = args.out or report_path.with_name(sarif_name)
        indent = None if args.compact else 2
        out.write_text(
            json.dumps(sarif_doc, indent=indent, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        n = len(sarif_doc["runs"][0]["results"])
        print(f"wrote {out} ({n} result{'s' if n != 1 else ''})")
    return rc


SARIF = OpSpec(
    add_args=add_sarif_args,
    call=call_sarif,
    help="Export harness reports to SARIF 2.1.0",
)

RECORD = passthrough_op(
    "assessment_record", "Record an audit document as an assessment of a commit."
)
