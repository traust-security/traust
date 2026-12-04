"""The challenged vector (CVSS plan D13, D17): triage, live validation and fuzzing propose
changed CVSS metrics, each citing evidence its producer may cite; traust-core scores the vector.

`traust reporting challenge-vector` builds the contract's block from cited changes and refuses
what Core wouldn't admit; it never states a score. The validation emitter carries a confirmed
finding's step-cited proposal and withdraws one its run doesn't support. Recording a triage
shows Core's side: a raise applies at once, a lowering waits for a countersign, and evidence
another producer owns is refused by the contract.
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

from tests.test_validate_report import _canonical_report as security_audit
from traust.cli.challenge_vector import Refused, build, call
from traust.context import load

VALIDATE = Path(__file__).resolve().parents[1] / "harnessing/5-validate/validate-findings"
sys.path.insert(0, str(VALIDATE))

HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5 high
RAISED = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"  # 9.1 critical
LOWERED = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N"  # 4.9 medium
CITE = {"kind": "citation", "citation": "entry.c:40"}
STEP = {"kind": "validation_step", "step_id": "step-001"}
REPRO = {"kind": "fuzz_reproducer", "crasher": "c1", "sha256": "a" * 64}
ROW = {
    "kind": "impact_row",
    "impact_artifact": "6f1c2b8e-3d4a-4b5c-9d6e-7f8091a2b3c4",
    "module": "example.test/lib",
    "installed_version": "1.2.3",
}


def changed(metric: str, value: str, *evidence: dict) -> dict:
    return {
        "metric": metric,
        "value": value,
        "rationale": "tied to the cited evidence under FIRST's definition",
        "evidence": list(evidence),
    }


# --- the door builds what Core admits, and never a score ---------------------------------


def test_triage_builds_a_corrected_base_vector_in_first_order_with_no_score() -> None:
    block = build("triage", HIGH, False, [changed("I", "H", CITE)])
    assert block == {"vector": RAISED, "metrics": [changed("I", "H", CITE)]}
    assert not {"score", "severity", "band"} & set(block)


def test_an_advisory_finding_changes_environmental_metrics_over_the_published_base() -> None:
    block = build("triage", HIGH, True, [changed("MPR", "H", ROW)])
    assert block["vector"] == HIGH + "/MPR:H"
    with pytest.raises(Refused, match="published Base vector stands"):
        build("triage", HIGH, True, [changed("PR", "H", CITE)])
    with pytest.raises(Refused, match="Base metrics only"):
        build("triage", HIGH, False, [changed("MPR", "H", CITE)])


@pytest.mark.parametrize(
    ("producer", "evidence"),
    [
        ("triage", STEP),  # a validation step is validation's
        ("triage", REPRO),  # a reproducer is fuzzing's
        ("validation", CITE),  # validation records against no checkout to verify a citation in
        ("validation", ROW),
        ("fuzz", CITE),
        ("fuzz", STEP),
        ("triage", {"kind": "kev"}),  # KEV, EPSS, counts and threat-model matches never are
        ("triage", {"kind": "threat_model"}),
    ],
)
def test_each_producer_cites_only_its_own_evidence(producer: str, evidence: dict) -> None:
    with pytest.raises(Refused):
        build(producer, HIGH, False, [changed("PR", "H", evidence)])


@pytest.mark.parametrize(
    ("current", "metrics", "why"),
    [
        (None, [changed("PR", "H", CITE)], "no CVSS vector to challenge"),
        (HIGH, [], "nothing to propose"),
        (HIGH, [changed("PR", "H")], "evidence"),  # an uncited metric
        (HIGH, [changed("PR", "N", CITE)], "changes nothing"),
        (HIGH, [changed("PR", "Q", CITE)], "can't score"),
        (HIGH, [{**changed("PR", "H", CITE), "score": 4.9}], "score"),  # never a stated score
        (HIGH, [changed("PR", "H", {**ROW, "impact_artifact": "impact/row.json"})], "impact"),
        (
            HIGH,
            [changed("PR", "H", {**ROW, "impact_artifact": ROW["impact_artifact"] + "\n"})],
            "impact",
        ),
    ],
)
def test_a_proposal_core_would_refuse_is_never_built(current, metrics, why: str) -> None:
    with pytest.raises(Refused, match=why):
        build("triage", current, False, metrics)


def test_a_crash_cites_its_own_reproducer_only() -> None:
    assert build("fuzz", HIGH, False, [changed("A", "H", REPRO)])["vector"].endswith("/A:H")
    other = {**REPRO, "crasher": "c2"}
    with pytest.raises(Refused, match="one crasher"):
        build("fuzz", HIGH, False, [changed("A", "H", REPRO), changed("I", "L", other)])


def _cli(tmp_path: Path, spec: dict) -> tuple[int, Path]:
    proposal, out = tmp_path / "proposal.json", tmp_path / "block.json"
    proposal.write_text(json.dumps(spec))
    return call(Namespace(proposal=proposal, out=out)), out


def test_the_door_writes_the_block_or_nothing(tmp_path: Path, capsys) -> None:
    spec = {"producer": "triage", "current": HIGH, "advisory": False}
    rc, out = _cli(tmp_path, {**spec, "metrics": [changed("I", "H", CITE)]})
    assert rc == 0 and json.loads(out.read_text())["vector"] == RAISED
    out.unlink()
    rc, out = _cli(tmp_path, {**spec, "metrics": [changed("I", "H", STEP)]})
    assert rc == 1 and not out.exists()
    assert "not proposed" in capsys.readouterr().err
    # an output path it can't write is a refusal, not a traceback
    unwritable = Namespace(proposal=tmp_path / "proposal.json", out=tmp_path / "missing/block.json")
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


def test_a_confirmed_finding_carries_its_step_cited_challenge() -> None:
    block = build("validation", HIGH, False, [changed("PR", "H", STEP)])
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
def test_a_challenge_the_run_does_not_support_is_withdrawn(verdict, step, why) -> None:
    block = build("validation", HIGH, False, [changed("PR", "H", {**STEP, "step_id": step})])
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
def test_a_challenge_citing_a_step_that_confirmed_nothing_is_withdrawn(step, verb, verdict) -> None:
    """Another step confirms the finding; the cited one didn't demonstrate the metric."""
    block = build("validation", HIGH, False, [changed("PR", "H", {**STEP, "step_id": step})])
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
def test_a_challenge_states_no_severity_or_score_beside_it(assessment: dict) -> None:
    from report import check_assessments

    block = build("validation", HIGH, False, [changed("PR", "H", STEP)])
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
    recorded, metric, value, vector, severity, status
) -> None:
    services, assessment_id, finding_id, checkout, url = recorded
    block = build("triage", HIGH, False, [changed(metric, value, CITE)])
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
