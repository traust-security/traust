"""The advisory filing markers (traust-contracts#213): every advisory finding an audit or
vuln-scan files carries `advisory_backed: true` and the adjudicator's `dependency` block with its
`gap`; triage never refutes an undetermined filing on the row the adjudicator found unsettled."""

from __future__ import annotations

import re
import uuid

import pytest
from traust_core.v1.models.dependencies import MatchDependency

from traust.cli import impact
from traust.paths import HARNESS_ROOT, HARNESSING_DIR

REPORT_STRUCTURE = (HARNESS_ROOT / "docs" / "report-structure.md").read_text(encoding="utf-8")
TRIAGE = (HARNESSING_DIR / "4-triage" / "triage" / "SKILL.md").read_text(encoding="utf-8")
VULN_SCAN = (HARNESSING_DIR / "3-audit" / "vuln-scan" / "SKILL.md").read_text(encoding="utf-8")
AUDITS = {
    name: (HARNESSING_DIR / "3-audit" / name / "SKILL.md").read_text(encoding="utf-8")
    for name in ("secure-code-audit", "secure-container-audit", "secure-rpm-audit")
}
# the pinned traust-core's match block carries the contract's gap only once it pins
# traust-contracts#213 and the Core report-checks PR
CORE_CARRIES_GAP = "gap" in MatchDependency.model_fields


def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    nxt = text.find("\n## ", start + len(heading))
    return text[start : nxt if nxt != -1 else len(text)]


def test_the_report_structure_names_the_marker_as_a_finding_field() -> None:
    fields = _section(REPORT_STRUCTURE, "## Finding object fields")
    row = next(line for line in fields.splitlines() if line.startswith("| `advisory_backed` |"))
    assert "`dependency`" in row
    assert "code itself" in row  # a code finding omits it


def test_every_filed_advisory_finding_carries_the_marker() -> None:
    section = _flat(
        _section(REPORT_STRUCTURE, "## Dependency and advisory findings: affected or not affected")
    )
    assert "`advisory_backed: true` and a `dependency` block" in section
    # the adjudicator's findings[] entries file with the marker and the block, gap included
    assert "with `advisory_backed: true`. Its `dependency` block goes on the finding" in section
    assert "verbatim, `gap` included" in section


def test_a_vendor_elimination_drops_the_gap_the_contract_refuses_on_not_affected() -> None:
    section = _flat(
        _section(REPORT_STRUCTURE, "## Dependency and advisory findings: affected or not affected")
    )
    assert "without `gap` (the contract refuses a `not_affected` entry carrying one)" in section


@pytest.mark.parametrize("name", sorted(AUDITS))
def test_each_audit_profile_files_advisory_matches_with_the_marker(name: str) -> None:
    assert "`advisory_backed: true`" in AUDITS[name], name


def test_vuln_scan_sets_the_marker_and_copies_the_gap() -> None:
    text = _flat(VULN_SCAN)
    assert "An advisory-backed finding also carries `advisory_backed: true`" in text
    assert "verbatim, `gap` included, and set `advisory_backed: true`" in text
    assert "keep the finding with `advisory_backed: true` and the basic block" in text


def test_triage_never_refutes_an_undetermined_filing_on_its_row() -> None:
    rule = _flat(_section(TRIAGE, "## Advisory-backed findings"))
    row = next(
        line
        for line in _section(TRIAGE, "## Advisory-backed findings").splitlines()
        if '`refute_reasons: ["bound_evidence"]`' in line
    )
    # the refuting row is conditioned on the gap...
    assert "`dependency.gap` isn't `undetermined`" in row
    # ...and an undetermined filing's row sets no field: the cited votes decide
    assert "An undetermined filing is never refuted by its row." in rule
    assert "never bound evidence: it sets no field, and the cited votes decide" in rule


def test_triage_reads_the_gap_and_the_marker_from_a_report() -> None:
    rows = {
        line.split("|")[1].strip()
        for line in TRIAGE.splitlines()
        if line.startswith("| `dependency.gap`") or line.startswith("| `advisory_backed`")
    }
    assert rows == {"`dependency.gap`", "`advisory_backed`"}
    # a 2f row for an undetermined filing binds nothing, and a package-only one stays undetermined
    assert "`dependency.gap` is `undetermined` ([Advisory-backed" in TRIAGE
    assert "an undetermined filing's `version_not_in_range` or `not_imported` row" in _flat(TRIAGE)


def test_the_report_structure_triage_row_keeps_an_undetermined_filing() -> None:
    severity = _flat(_section(REPORT_STRUCTURE, "## Severity authoring"))
    assert "unless the finding's `dependency.gap` is `undetermined`" in severity


@pytest.mark.xfail(
    not CORE_CARRIES_GAP,
    strict=True,
    reason="waits for the traust-core re-pin (contracts#213 + the Core report-checks PR): "
    "the pinned MatchDependency has no gap",
)
def test_the_adjudication_keeps_the_gap_inside_the_dependency_block() -> None:
    from traust_core.v1.models.dependencies import (
        MatchAdjudication,
        MatchAdjudications,
        MatchOutcome,
        MatchScanner,
    )
    from traust_core.v1.models.vocabulary import Ecosystem, ImpactClassification

    artifact = str(uuid.uuid4())
    filed = MatchAdjudication(
        dependency=MatchDependency(
            advisory="CVE-2026-0001",
            module="example-module",
            ecosystem=Ecosystem.NPM,
            installed_version="1.0.0",
            classification=ImpactClassification.VERSION_NOT_IN_RANGE,
            impact_artifact=artifact,
            gap="undetermined",
        ),
        aliases=(),
        scanners=(MatchScanner.OSV,),
        outcome=MatchOutcome.FINDING,
        unverified=True,
        rationale="the sources' ranges disagree on the installed version",
    )
    doc = impact._adjudication_doc(
        MatchAdjudications(repository_ref_id=uuid.uuid4(), results=(filed,)), None
    )
    [finding] = doc["findings"]
    # the skills copy this block verbatim onto the filed finding: the gap must ride inside it
    assert finding["dependency"]["gap"] == "undetermined"
    assert finding["dependency"]["classification"] == "version_not_in_range"
    assert finding["dependency"]["impact_artifact"] == artifact
    assert doc["not_affected"] == []
