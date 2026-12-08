"""The challenged vector (CVSS plan D13, D17): triage, live validation and fuzzing propose
changed CVSS metrics, each citing evidence its producer may cite; traust-core scores the vector.

`traust reporting challenge-vector` asks core's reporting service to build the contract's block
from cited changes and refuses what Core wouldn't admit; the admission rules are core's, tested
there. The validation emitter carries a confirmed finding's step-cited proposal and withdraws one
its run doesn't support. Recording a triage shows Core's side: a raise applies at once, a
lowering waits for a countersign, and evidence another producer owns is refused by the contract.
Recording a fuzz run shows a crasher beside a challenged vector proposes no severity (D24): Core
takes it only against a finding with a vector to challenge, and a crasher without one still states
its severity.
"""

from __future__ import annotations

import json
import sys
from argparse import Namespace
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import SecurityAuditArtifact, TriageArtifact
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.common import CodeSpan, Provenance
from traust_core.v1.models.findings import FindingCandidate
from traust_core.v1.models.values import GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import ScannerSeverity, SourceType
from traust_core.v1.services.reporting import ReportingService

from tests.test_validate_report import _canonical_report as security_audit
from traust.cli.challenge_vector import build, call
from traust.context import load

VALIDATE = Path(__file__).resolve().parents[1] / "harnessing/5-validate/validate-findings"
sys.path.insert(0, str(VALIDATE))

HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5 high
RAISED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"  # 9.1 critical
LOWERED = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N"  # 4.9 medium
CITE = {"kind": "citation", "citation": "entry.c:40"}
STEP = {"kind": "validation_step", "step_id": "step-001"}


@pytest.fixture
def door() -> ReportingService:
    return ReportingService(lints=(), sarif_tool_uri=None)


def changed(metric: str, value: str, *evidence: dict) -> dict:
    return {
        "metric": metric,
        "value": value,
        "rationale": "tied to the cited evidence under FIRST's definition",
        "evidence": list(evidence),
    }


# --- the CLI door ------------------------------------------------------------------------


def _cli(tmp_path: Path, spec: dict) -> tuple[int, Path]:
    proposal, out = tmp_path / "proposal.json", tmp_path / "block.json"
    proposal.write_text(json.dumps(spec))
    return call(Namespace(proposal=proposal, out=out, config_home=None)), out


def test_the_door_writes_the_block_or_nothing(tmp_path: Path, capsys) -> None:
    spec = {"producer": "triage", "current": HIGH, "advisory": False}
    rc, out = _cli(tmp_path, {**spec, "metrics": [changed("I", "H", CITE)]})
    assert rc == 0 and json.loads(out.read_text())["vector"] == RAISED
    out.unlink()
    rc, out = _cli(tmp_path, {**spec, "metrics": [changed("I", "H", STEP)]})
    assert rc == 1 and not out.exists()
    assert "not proposed" in capsys.readouterr().err
    # an output path it can't write is a refusal, not a traceback
    unwritable = Namespace(
        proposal=tmp_path / "proposal.json", out=tmp_path / "missing/block.json", config_home=None
    )
    (tmp_path / "proposal.json").write_text(
        json.dumps({**spec, "metrics": [changed("I", "H", CITE)]})
    )
    assert call(unwritable) == 1 and "cannot write" in capsys.readouterr().err
    # a stated score or band is never input, and `advisory` must be stated
    for bad in ({**spec, "score": 9.1, "metrics": []}, {"producer": "triage", "current": HIGH}):
        rc, out = _cli(tmp_path, bad)
        assert rc == 1 and not out.exists()


# --- the validation emitter ---------------------------------------------------------------


def _report(verdict: str, assessment: dict, extra: tuple[tuple[str, str, str], ...] = ()):
    """A report of one finding whose step-001 ended `verdict`, plus `extra` steps of the same
    finding as (step id, verb, verdict)."""
    from adapters import StepResult
    from ingest import Finding, Normalized
    from report import build_validation_json, render_markdown
    from scope import Scope

    normalized = Normalized(
        target_name="fixture",
        source_dir="opaque:source",
        source_reports=[{"kind": "triage", "path": "opaque:source", "sha256": "b" * 64}],
        findings=[Finding(id="f001", title="Bound original claim", severity="high")],
    )
    doc = build_validation_json(
        normalized,
        Scope(environment="lab"),
        [
            StepResult(
                step_id="step-001",
                adapter="k8s",
                verb="get",
                target={},
                classification="safe",
                verdict=verdict,
                observed="success",
                finding_ref="f001",
            ),
            *(
                StepResult(
                    step_id=step_id,
                    adapter="k8s",
                    verb=verb,
                    target={},
                    classification="safe",
                    verdict=step_verdict,
                    observed="",
                    finding_ref="f001",
                )
                for step_id, verb, step_verdict in extra
            ),
        ],
        [],
        [],
        audit_path="opaque:audit",
        audit_sha256="c" * 64,
        flags=[],
        approval={"mode": "interactive"},
        finding_assessments={"f001": assessment},
    )
    return doc, render_markdown(doc)


def test_a_confirmed_finding_carries_its_step_cited_challenge(door) -> None:
    block = build(door, "validation", HIGH, False, [changed("PR", "H", STEP)])
    doc, markdown = _report("confirmed", {"evidence_grade": "E1", "challenged_vector": block})
    [finding] = doc["validated_findings"]
    assert finding["challenged_vector"] == block
    assert doc["metadata"]["additional"]["validation_producer"]["challenges_withdrawn"] == []
    assert LOWERED in markdown


@pytest.mark.parametrize(
    ("verdict", "step", "why"),
    [
        ("refuted", "step-001", "not confirmed"),
        ("inconclusive", "step-001", "not confirmed"),
        ("confirmed", "step-999", "didn't confirm this finding"),
    ],
)
def test_a_challenge_the_run_does_not_support_is_withdrawn(door, verdict, step, why) -> None:
    block = build(door, "validation", HIGH, False, [changed("PR", "H", {**STEP, "step_id": step})])
    doc, _ = _report(verdict, {"challenged_vector": block})
    [finding] = doc["validated_findings"]
    assert "challenged_vector" not in finding
    [withdrawn] = doc["metadata"]["additional"]["validation_producer"]["challenges_withdrawn"]
    assert withdrawn["planner_id"] == "f001" and why in withdrawn["reason"]


@pytest.mark.parametrize(
    ("step", "verb", "verdict"),
    [
        ("step-002", "glue", "confirmed"),  # chain glue drives nothing
        ("step-002", "noop", "not_attempted"),  # a skip observed nothing
        ("step-002", "get", "refuted"),  # a refuted attempt demonstrated nothing
        ("step-002", "get", "inconclusive"),
    ],
)
def test_a_challenge_citing_a_step_that_confirmed_nothing_is_withdrawn(
    door, step, verb, verdict
) -> None:
    """Another step confirms the finding; the cited one didn't demonstrate the metric."""
    block = build(door, "validation", HIGH, False, [changed("PR", "H", {**STEP, "step_id": step})])
    doc, _ = _report("confirmed", {"challenged_vector": block}, ((step, verb, verdict),))
    [finding] = doc["validated_findings"]
    assert finding["verdict"] == "confirmed" and "challenged_vector" not in finding
    [withdrawn] = doc["metadata"]["additional"]["validation_producer"]["challenges_withdrawn"]
    assert step in withdrawn["reason"]


@pytest.mark.parametrize(
    "challenged",
    [
        {"vector": LOWERED, "metrics": [changed("PR", "H", {"kind": "validation_step"})]},
        {"vector": LOWERED, "metrics": [changed("PR", "H", {**STEP, "step_id": ""})]},
        {"vector": LOWERED, "metrics": [changed("PR", "H", {**STEP, "step_id": 7})]},
        {"vector": LOWERED, "metrics": []},
        "CVSS:3.1/AV:N",
        # the whole contract shape, not only the evidence: these failed after the live run
        {"vector": "", "metrics": [changed("PR", "H", STEP)]},
        {"vector": LOWERED, "metrics": [{"evidence": [STEP]}]},
        {"vector": LOWERED, "metrics": [{**changed("PR", "H", STEP), "rationale": "short"}]},
        {"vector": LOWERED, "metrics": [{**changed("PR", "H", STEP), "value": "high!"}]},
        {"vector": LOWERED, "metrics": [changed("PR", "H", STEP)], "score": 4.9},
    ],
)
def test_a_malformed_challenge_is_refused_before_anything_runs(challenged) -> None:
    from report import check_assessments

    with pytest.raises(ValueError, match="validation steps only"):
        check_assessments({"f001": {"challenged_vector": challenged}})


@pytest.mark.parametrize("stated", ["medium", ["proposal"], 4.9])
def test_severity_validation_is_an_object(stated) -> None:
    from report import check_assessments

    with pytest.raises(ValueError, match="severity_validation is an object"):
        check_assessments({"f001": {"severity_validation": stated}})


@pytest.mark.parametrize(
    "assessment",
    [
        # no bare severity beside a vector (D16), and no score estimate: Core scores it
        {
            "severity_validation": {
                "demonstrated": {},
                "proposal": {"severity": "medium", "rationale": "x" * 20},
            }
        },
        {"severity_validation": {"demonstrated": {}, "demonstrated_score_estimate": 4.9}},
        {"severity_validation": {"demonstrated": {}, "delta": -2.6}},
    ],
)
def test_a_challenge_states_no_severity_or_score_beside_it(door, assessment: dict) -> None:
    from report import check_assessments

    block = build(door, "validation", HIGH, False, [changed("PR", "H", STEP)])
    with pytest.raises(ValueError, match="no severity proposal or score"):
        check_assessments({"f001": {**assessment, "challenged_vector": block}})
    check_assessments({"f001": assessment})  # without a challenge the existing rule stands


def test_a_validation_challenge_never_cites_a_source_line() -> None:
    from report import check_assessments

    cited = {"vector": LOWERED, "metrics": [changed("PR", "H", CITE)]}
    with pytest.raises(ValueError, match="validation steps only"):
        check_assessments({"f001": {"challenged_vector": cited}})


# --- recording: what traust-core does with triage's proposal ------------------------------


@pytest.fixture
def recorded(tmp_path: Path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "traust.yaml").write_text(f"home: {tmp_path / 'store'}\n")
    core = load(config)
    services = core.services()
    url = "https://github.com/example/challenge-fixture"
    repo = services.portfolio.register_repository(HttpsRepoUrl.parse(url, ("github.com",)), False)
    ref = services.portfolio.register_ref(repo.id, GitSha.parse("a" * 40), None, None)
    raw = security_audit()
    raw["metadata"]["repository"] = url
    observed = services.assessment.record(
        SecurityAuditArtifact.from_document(raw),
        ref.id,
        AssessmentKind.SECURE_CODE_CANONICAL,
        "fixture",
        "1",
        Provenance(run_id=uuid4(), source=SourceType.VULN_SCAN_REPORT, occurred_at=_now()),
    )
    taken = services.findings.intake.accept(
        observed.id,
        [
            FindingCandidate(
                label="f001",
                repository_id=repo.id,
                title="Unbounded request body read",
                locations=(CodeSpan(path="entry.c", line=25),),
                reported_severity=ScannerSeverity.HIGH,
                cvss_vector=HIGH,
            )
        ],
    )
    finding_id = taken.findings["f001"]
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "entry.c").write_text("x\n" * 60)
    return services, observed.id, finding_id, checkout, url


def _now() -> datetime:
    return datetime.now(UTC)


def _triage(services, finding_id, url: str, challenged: dict) -> TriageArtifact:
    finding = services.findings.get(finding_id).finding
    return TriageArtifact.from_document(
        {
            "triage_completed": "2026-12-03",
            "triage_context": {
                "mode": "auto",
                "environment": "isolated fixture",
                "votes_per_finding": 3,
                "repo": url,
                "harness_version": "0.1.0",
            },
            "summary": {
                "input_count": 1,
                "true_positives": 1,
                "hardening": 0,
                "false_positives": 0,
                "undetermined": 0,
                "duplicates": 0,
                "by_severity": {
                    "critical": 0,
                    "high": 1,
                    "medium": 0,
                    "low": 0,
                    "informational": 0,
                },
            },
            "findings": [
                {
                    "id": "f001",
                    "title": "Unbounded request body read",
                    "verdict": "true_positive",
                    # the band of the vector it challenges, never the proposal's (D16)
                    "severity": "high",
                    "file": "entry.c",
                    "line": 25,
                    "rationale": "entry.c:25 reads the request body without a size bound.",
                    "fingerprint": finding.fingerprint,
                    "fingerprint_algo": finding.fingerprint_algo,
                    "challenged_vector": challenged,
                }
            ],
        }
    )


@pytest.mark.parametrize(
    ("metric", "value", "vector", "severity", "status"),
    [
        ("I", "H", RAISED, "critical", "applied"),  # a raise applies at once (D17)
        ("PR", "H", LOWERED, "medium", "awaiting_signoff"),  # a lowering waits for a person
    ],
)
def test_core_scores_triages_proposal_and_applies_it_by_direction(
    door, recorded, metric, value, vector, severity, status
) -> None:
    services, assessment_id, finding_id, checkout, url = recorded
    block = build(door, "triage", HIGH, False, [changed(metric, value, CITE)])
    services.findings.decisions.record(
        assessment_id,
        _triage(services, finding_id, url, block),
        Provenance(run_id=uuid4(), source=SourceType.TRIAGE_REPORT, occurred_at=_now()),
        checkout,
    )
    challenge = services.findings.get(finding_id).cvss.challenge
    assert (challenge.vector, challenge.severity, challenge.status) == (vector, severity, status)


def test_a_triage_citing_another_producers_evidence_is_refused(recorded) -> None:
    services, _, finding_id, _, url = recorded
    stolen = {"vector": LOWERED, "metrics": [changed("PR", "H", STEP)]}
    with pytest.raises(ValidationError):
        _triage(services, finding_id, url, stolen)


# --- recording: a fuzz crasher beside a challenged vector (D24, traust-core#583) -----------

REPRO = "d" * 64
CRASHED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H"  # 9.1 critical


def _crasher(
    finding_id=None,
    challenged: dict | None = None,
    severity: str | None = None,
    crasher_id: str = "FuzzParse-001",
    path: str = "entry.c",
):
    """A crasher of FuzzParse. `challenged` is its challenged vector, `severity` its
    `severity_proposal`; either may be absent."""
    crasher = {
        "id": crasher_id,
        "harness": "FuzzParse",
        "title": "parse indexes past the end of its input",
        "signature": {"crash_class": "index_out_of_range", "stack_hash": "0123456789abcdef"},
        "reproducer": {"sha256": REPRO, "path": "testdata/fuzz/FuzzParse/0123"},
        "sanitizer": None,
        "cwes": ["CWE-129"],
        "location": {"path": path, "lines": "25"},
    }
    if finding_id is not None:
        crasher["finding_id"] = str(finding_id)
    if challenged is not None:
        crasher["challenged_vector"] = challenged
    if severity is not None:
        crasher["severity_proposal"] = severity
    return crasher


def _record_fuzz(tmp_path: Path, url: str, *crashers: dict) -> tuple[int, str]:
    """`traust reporting record --kind fuzz` of a run of `crashers` on the fixture commit."""
    import contextlib
    import io

    from traust.cli import assessment_record

    report = {
        "artifact": "fuzz-report",
        "target": {
            "id": "challenge-fixture",
            "language": "go",
            "harnesses": [
                {
                    "name": "FuzzParse",
                    "engine": "go_native",
                    "path": "parse_fuzz_test.go",
                    "duration_seconds": 60,
                    "execs": 1000,
                    "outcome": "crashed",
                }
            ],
        },
        "crashers": list(crashers),
        "coverage": None,
        "gaps": [],
    }
    path = tmp_path / "fuzz-report.json"
    path.write_text(json.dumps(report))
    argv = ["--config-home", str(tmp_path / "config"), str(path), "--kind", "fuzz"]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = assessment_record.main([*argv, "--repo-url", url, "--sha", "a" * 40])
        except SystemExit as exit_:
            rc = exit_.code
    return rc, out.getvalue() + err.getvalue()


def _availability(door) -> dict:
    """The crash's challenge: A:H, citing this crasher's own reproducer."""
    reproducer = {"kind": "fuzz_reproducer", "crasher": "FuzzParse-001", "sha256": REPRO}
    return build(door, "fuzz", HIGH, False, [changed("A", "H", reproducer)])


def test_a_crasher_challenging_its_finding_records_without_a_severity_proposal(
    door, recorded, tmp_path
) -> None:
    services, _, finding_id, _, url = recorded
    rc, out = _record_fuzz(tmp_path, url, _crasher(finding_id, _availability(door)))
    assert rc == 0, out
    view = services.findings.get(finding_id)
    challenge = view.cvss.challenge
    # Core scores the crash's vector; the raise applies at once (D17)
    assert (challenge.vector, challenge.severity, challenge.status) == (
        CRASHED,
        "critical",
        "applied",
    )
    assert view.effective_severity == "critical"


@pytest.mark.parametrize("mixed", [False, True], ids=["alone", "beside-a-stating-crasher"])
def test_a_crasher_proposing_no_severity_needs_a_finding_with_a_vector(
    door, recorded, tmp_path, mixed
) -> None:
    from traust_core.v1.models.integrity import FingerprintInput

    services, assessment_id, scored, _, url = recorded
    repository_id = services.findings.get(scored).finding.repository_id
    taken = services.findings.intake.accept(
        assessment_id,
        [
            FindingCandidate(
                label="f002",
                repository_id=repository_id,
                title="Header parsed without a length check",
                locations=(CodeSpan(path="header.c", line=12),),
                reported_severity=ScannerSeverity.HIGH,
            )
        ],
    )
    unscored = taken.findings["f002"]
    before = services.findings.get(unscored)
    # beside it, a crasher stating a severity that would mint a finding of its own
    stating = _crasher(severity="medium", crasher_id="FuzzParse-002", path="decode.c")
    crashers = [_crasher(unscored, _availability(door))] + ([stating] if mixed else [])
    rc, out = _record_fuzz(tmp_path, url, *crashers)
    assert rc != 0
    assert "no CVSS vector to challenge" in out
    after = services.findings.get(unscored)
    # refused whole: the finding keeps its severity and gains no statement
    assert after.effective_severity == before.effective_severity == "high"
    assert services.findings.decisions.list_for_finding(unscored) == []
    # and no part of the run is recorded: no fuzz assessment, no finding of its other crasher
    assert services.assessment.list_for_repository(repository_id, AssessmentKind.FUZZ) == []
    minted = FingerprintInput(repo=url, cwes=("CWE-129",), locations=({"path": "decode.c"},))
    assert services.findings.intake.match(repository_id, minted) is None


def test_a_crasher_without_a_challenge_records_the_severity_it_states(recorded, tmp_path) -> None:
    from traust_core.v1.models.integrity import FingerprintInput

    services, _, finding_id, _, url = recorded
    rc, out = _record_fuzz(tmp_path, url, _crasher(severity="medium"))
    assert rc == 0, out
    repository_id = services.findings.get(finding_id).finding.repository_id
    minted = services.findings.intake.match(
        repository_id,
        FingerprintInput(repo=url, cwes=("CWE-129",), locations=({"path": "entry.c"},)),
    )
    assert minted is not None and minted != finding_id
    view = services.findings.get(minted)
    assert (view.occurrence.severity, view.effective_severity) == ("medium", "medium")
    # and a crasher with neither a challenge nor a stated severity is off the contract
    rc, out = _record_fuzz(tmp_path, url, _crasher())
    assert rc == 2 and "severity_proposal" in out


def test_the_fuzz_skill_has_a_challenging_crasher_omit_its_severity_proposal() -> None:
    """The skill builds the crasher: beside a challenged vector it states no severity (D16,
    D24), and without one it still states `severity_proposal`, which the contract requires."""
    skill = Path(__file__).resolve().parents[1] / "harnessing/6-fuzz/create-fuzzing/SKILL.md"
    text = " ".join(skill.read_text().split())
    assert "`challenged_vector` to the output verbatim and **omit its `severity_proposal`**" in text
    assert "carries no `challenged_vector` and states its `severity_proposal`" in text
    # a refused run records nothing of its own, but the manual record registers its commit first
    assert "Core records no assessment, finding or decision from any of its crashers" in text
    assert "refused whole and stores nothing" not in text


def test_the_fuzz_view_guide_keys_a_null_severity_on_a_missing_proposal() -> None:
    """The view serves `null` where a crasher recorded no proposal, not wherever it carries a
    challenge: an older run may carry both (contracts validation-fuzz `severity`)."""
    root = Path(__file__).resolve().parents[1]
    skill = root / "harnessing/validation-fuzz-dashboard/SKILL.md"
    text = " ".join(skill.read_text().split())
    assert "A crasher that recorded no `severity_proposal`" in text
    assert "keeps that proposal" in text
    assert "A crasher that challenges its finding's vector proposes no severity" not in text
    # never the old instruction: a proposal stating the challenged vector's band beside it
    assert "stays the calculator band of the vector being challenged" not in text
