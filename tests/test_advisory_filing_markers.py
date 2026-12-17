"""The advisory filing markers (traust-contracts#213): every advisory finding an audit or
vuln-scan files carries `advisory_backed: true` and the adjudicator's `dependency` block with its
`gap`; triage never refutes an undetermined filing on the row the adjudicator found unsettled."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import pytest
from traust_contracts.v1.models.finding import DependencyProvenance
from traust_core.v1.models.dependencies import MatchDependency
from traust_core.v1.models.findings import TriageItem

from tests.test_impact_doors import home
from traust.cli import impact
from traust.paths import HARNESS_ROOT, HARNESSING_DIR

__all__ = ["home"]

REPORT_STRUCTURE = (HARNESS_ROOT / "docs" / "report-structure.md").read_text(encoding="utf-8")
TRIAGE = (HARNESSING_DIR / "4-triage" / "triage" / "SKILL.md").read_text(encoding="utf-8")
VULN_SCAN = (HARNESSING_DIR / "3-audit" / "vuln-scan" / "SKILL.md").read_text(encoding="utf-8")
AUDITS = {
    name: (HARNESSING_DIR / "3-audit" / name / "SKILL.md").read_text(encoding="utf-8")
    for name in ("secure-code-audit", "secure-container-audit", "secure-rpm-audit")
}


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
    assert "`dependency.gap` is `undetermined`, or whose gap is unknown" in _flat(TRIAGE)
    assert "the `version_not_in_range` or `not_imported` row of an undetermined filing" in _flat(
        TRIAGE
    )


def test_the_report_structure_triage_row_keeps_an_undetermined_filing() -> None:
    severity = _flat(_section(REPORT_STRUCTURE, "## Severity authoring"))
    assert "unless the finding's `dependency.gap` is `undetermined`" in severity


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


# --- Qodo round 1 on traust#501 -------------------------------------------------------------


def test_only_vendor_evidence_eliminates_an_undetermined_filing() -> None:
    # e67adc3c: the row alone never eliminates it, but the vendor elimination still can
    section = _flat(
        _section(REPORT_STRUCTURE, "## Dependency and advisory findings: affected or not affected")
    )
    assert "its row alone never eliminates it; only vendor evidence can" in section
    assert "never moved to `not_affected`" not in section
    assert "the block moved without `classification` and `gap`" in section


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("secure-code-audit", "- **Not affected** on impact-analysis evidence"),
        ("secure-container-audit", "A match that impact-analysis shows out of range"),
    ],
)
def test_an_audit_gate_never_eliminates_an_undetermined_filing_on_its_row(
    name: str, rule: str
) -> None:
    # a5e1a744: the audit's own not-affected routing honours the gap, not just the marker
    text = AUDITS[name]
    start = text.index(rule)
    routing = _flat(text[start : start + 400])
    assert "unless the adjudicator files" in routing, name
    assert "`dependency.gap: undetermined`" in routing, name


def test_the_component_purl_rule_never_eliminates_an_undetermined_filing() -> None:
    text = _flat(AUDITS["secure-code-audit"])
    assert (
        "`not_imported`, never on a match the adjudicator files with "
        "`dependency.gap: undetermined`;" in text
    )


def test_the_severity_table_keeps_the_audit_from_eliminating_an_undetermined_filing() -> None:
    severity = _flat(_section(REPORT_STRUCTURE, "## Severity authoring"))
    assert "except on a match the adjudicator files with `dependency.gap: undetermined`" in severity


def test_a_package_only_undetermined_filing_names_its_row_and_gap() -> None:
    # 552cde6e: two rationale branches, the no-row one and the annotation one
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert "With no row, the rationale says no source location and no bound impact row" in (
        package_only
    )
    assert (
        "with an undetermined filing's row, it cites that row as an annotation and names the "
        "`dependency.gap`" in package_only
    )


def _report_with(finding: dict) -> dict:
    from tests.test_validate_report import _valid_report

    report = _valid_report()
    report["findings"][0].update(finding)
    return report


UNDETERMINED = {
    "advisory": "CVE-2026-0001",
    "module": "example-module",
    "ecosystem": "npm",
    "installed_version": "1.0.0",
    "classification": "version_not_in_range",
    "evidence_level": "manifest",
    "impact_artifact": "0b0e6c2c-3f7e-4d0a-9d3c-7e1f2a4b5c6d",
    "gap": "undetermined",
}


def test_a_report_filing_an_undetermined_match_validates() -> None:
    # cfb1cc54: what the skills now write must pass the canonical schema once re-pinned
    from traust_core.v1.contracts import schema_errors

    report = _report_with({"advisory_backed": True, "dependency": UNDETERMINED})
    assert [m for _, m in schema_errors("report", report)] == []


def test_a_vuln_scan_filing_an_undetermined_match_validates() -> None:
    from traust_core.v1.contracts import schema_errors

    from tests.test_validate_vuln_findings import _finding, _valid_doc

    doc = _valid_doc()
    doc["findings"] = [_finding(advisory_backed=True, dependency=UNDETERMINED)]
    assert [m for _, m in schema_errors("vuln-findings", doc)] == []


def test_the_real_adjudicator_files_an_unsettled_out_of_range_match_with_its_gap(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Qodo traust#501: the gap must come from the adjudicator itself, not a prepared model.
    # An npm-and-Maven advisory whose Maven side has no coverage rule: the out-of-range npm pin's
    # row can't eliminate the match, so it is filed with the row and the gap.
    from traust_core.v1.models.dependencies import AffectedPackage, AffectedSpan, Version
    from traust_core.v1.models.vocabulary import Ecosystem
    from traust_core.v1.providers.base import Result

    from tests.test_impact_adjudicate import adjudicate, candidate, osv, scanned
    from tests.test_impact_doors import LODASH, REPO, SHA, Lookup, run

    mixed = LODASH.model_copy(
        update={
            "affected": (
                LODASH.affected[0],
                AffectedPackage(
                    ecosystem=Ecosystem.MAVEN,  # no coverage rule (Go's go.mod has one)
                    name="org.example:other-module",
                    spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.2.3")),),
                ),
            )
        }
    )
    real_record = Lookup.record

    def record(self: Lookup, identifier: Any) -> Any:
        found = real_record(self, identifier)
        return Result(mixed, found.acquisition) if found.data is not None else found

    monkeypatch.setattr(Lookup, "record", record)
    scanned(monkeypatch, tmp_path, "4.17.21")
    assert run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)[0] == 0
    rc, doc = adjudicate(home, "--osv", str(osv(tmp_path, candidate("4.17.21"))), "--analyze")
    assert rc == 0
    assert doc["not_affected"] == []
    [finding] = doc["findings"]
    assert finding["dependency"]["classification"] == "version_not_in_range"
    assert finding["dependency"]["impact_artifact"]
    assert finding["dependency"]["gap"] == "undetermined"


def test_a_dedupe_merge_never_drops_an_undetermined_gap() -> None:
    # qodo-code-review traust#501 (3): the canonical a merge keeps must carry the gap
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert "**An undetermined gap survives a merge** (here and in 2b)." in dedupe
    assert "the canonical then carries that `gap`, whichever record it is" in dedupe
    assert "Apply 2a's gap rules first, for an undetermined gap" in dedupe


def test_verify_remediation_keeps_a_filed_match_its_row_would_eliminate() -> None:
    # qodo-code-review traust#501 (1): the impact filter reads Core's open findings too
    text = _flat(
        (HARNESSING_DIR / "8-verify" / "verify-remediation" / "SKILL.md").read_text(
            encoding="utf-8"
        )
    )
    assert "not while Core holds an open finding for the advisory on that repository" in text


def test_an_inherited_gap_needs_the_same_ecosystem_and_keeps_its_source() -> None:
    # 95ade912 (ecosystem in the identity) and bb9fd7aa (the source survives Phase 3c)
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert (
        "advisory, canonical ecosystem (`ecosystem_key`), `dependency.module`, "
        "`dependency.installed_version` and working-state `fork` (1b, after 1c) are established "
        "and equal" in dedupe
    )
    assert "`gap_from: <member id>` in working state (never written to the artifact)" in dedupe
    assert "names that member beside the gap" in dedupe


# --- Owner decisions of 2026-12-07 ------------------------------------------------------------


def test_triage_reads_the_gap_from_a_prepared_item() -> None:
    # decision 1: Core carries each bound row's advisory evidence as the item's `stated`
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "the gap and the marker from the item's `stated` (traust-core#582" in normalize
    # several bound rows: any undetermined row makes the finding undetermined
    assert "`dependency.gap` = `undetermined` when **any** entry's `dependency.gap` is" in normalize
    assert "`advisory_backed` = true when any entry's `advisory_backed` is true" in normalize
    # null stated is unknown, never a known absence
    assert "A null `stated` (Core bound no report row) leaves the gap **unknown**, never" in (
        normalize
    )
    assert "keep `gap_status: unknown` in working state and write no gap anywhere" in normalize
    assert "A non-null `stated` with no undetermined entry is a known absence" in normalize


def test_cores_prepared_triage_item_carries_the_gap_the_skill_reads() -> None:
    # the shape the triage skill names must be the one Core's prepared item has:
    # items[].stated, None or a tuple of rows, each with advisory_backed and dependency.gap
    import typing

    from traust_core.v1.models.findings import TriageItem

    stated = TriageItem.model_fields.get("stated")
    assert stated is not None, "TriageItem has no `stated` for the skill to read"
    assert stated.default is None  # absent means unknown, never an empty known list

    def models(annotation: Any) -> list[Any]:
        found = [annotation] if hasattr(annotation, "model_fields") else []
        for arg in typing.get_args(annotation):
            found += models(arg)
        return found

    [row] = {m for m in models(stated.annotation)}
    assert "advisory_backed" in row.model_fields
    [block] = {m for m in models(row.model_fields["dependency"].annotation)}
    assert "gap" in block.model_fields


FORK_LAG = _flat(AUDITS["secure-code-audit"])


def test_fork_advisory_lag_findings_carry_the_marker_and_a_copied_block() -> None:
    # decision 2: a fork advisory-lag finding is advisory-backed with a dependency block
    start = FORK_LAG.index("They are advisory-backed")
    rule = FORK_LAG[start : FORK_LAG.index("3. **Judge every candidate", start)]
    # 6dcaa415: the inner block, never the wrapping entry
    assert "`advisory_backed: true` and, as its `dependency`, the inner `dependency` object" in rule
    assert (
        "`dependencies[]` entry for that upstream and advisory, verbatim (never the entry" in rule
    )
    assert "`fixed_version` for that package, and `fork: true`), never typed" in rule
    assert "carries no `classification`, `evidence_level`, `impact_artifact` or `gap`" in rule
    assert "`fork-advisory-lag:/tmp/<repo>-fork-advisory-lag.json`" in rule


def test_triage_binds_no_impact_row_to_a_fork_advisory_lag_finding() -> None:
    text = _flat(TRIAGE)
    # traust-contracts#215: the structured marker decides; the citation shape is the fallback
    # for a report that predates it (d4e6ddd5: the citation alone is never enough)
    assert (
        "So is every row for a fork: a finding whose working-state `fork` (1b, after 1c's fork "
        "check) is true" in text
    )
    assert "for a report that predates the marker, one whose `source_findings` names the" in text
    assert (
        "whose `dependency` carries no `classification`, `evidence_level`, `impact_artifact` "
        "or `gap`" in text
    )
    assert "A fork is never `not_imported`" in text
    assert "it never refutes, eliminates or lowers anything" in text


def test_the_report_structure_marker_covers_fork_advisory_lag() -> None:
    fields = _section(REPORT_STRUCTURE, "## Finding object fields")
    row = next(line for line in fields.splitlines() if line.startswith("| `advisory_backed` |"))
    assert "fork advisory-lag pre-scan" in row


def test_a_fork_advisory_lag_finding_validates() -> None:
    from traust_core.v1.contracts import schema_errors

    from traust.cli.code_facts import fork_lag_dependencies

    [first, _] = fork_lag_dependencies(_fork_fact())
    report = _report_with(
        {
            "advisory_backed": True,
            "dependency": first["dependency"],
            "source_findings": ["fork-advisory-lag:/tmp/example-fork-advisory-lag.json"],
        }
    )
    assert [m for _, m in schema_errors("report", report)] == []


def test_a_recorded_undetermined_filing_prepares_with_its_gap(tmp_path: Path) -> None:
    # Qodo 24387a7c / d8b80696: the gap must survive recording and `triage prepare`, the path
    # prepared triage actually reads, for EVERY row bound to the finding. Two report rows at
    # one location and CWE are one Core finding (two installed versions under one advisory):
    # the first settled, the second undetermined, so a Core that kept only the first row fails.
    import json

    import yaml

    from tests.test_assessment_record import run as record
    from tests.test_triage_doors import run as door
    from tests.test_validate_report import _canonical_report
    from traust.cli import triage

    config = tmp_path / "config"
    config.mkdir()
    (config / "traust.yaml").write_text(yaml.safe_dump({"home": str(tmp_path / "store")}))
    body = _canonical_report()
    settled = {k: v for k, v in UNDETERMINED.items() if k != "gap"}
    settled.update(classification="affected", installed_version="0.9.0")
    first = {**body["findings"][0], "advisory_backed": True, "dependency": settled}
    second = {
        **body["findings"][0],
        "id": body["findings"][0]["id"] + "-2",
        "advisory_backed": True,
        "dependency": UNDETERMINED,
    }
    second.pop("fingerprint", None)
    first.pop("fingerprint", None)
    body["findings"] = [first, second, *body["findings"][1:]]
    # Core's container checks: the profile, a digest-pinned image, counts that cover every row.
    body["metadata"]["audit_profile"] = "container"
    body["metadata"]["repository"] = "quay.io/example/widget-operator@sha256:" + "d" * 64
    high = [f["id"] for f in body["findings"] if f["severity"] == "high"]
    for entry in body["findings_summary"]:
        if entry["severity"] == "high":
            entry.update(count=len(high), finding_ids=high)
    body["executive_summary"]["severity_counts"]["high"] = len(high)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(body))
    rc, out = record(
        config,
        str(path),
        "--kind",
        "container",
        "--repo-url",
        "https://github.com/example/widget-operator",
        "--sha",
        "a" * 40,
    )
    assert rc == 0, out
    rc, prepared = door(triage.prepare, config, out["id"])
    assert rc == 0, prepared
    items = json.loads(prepared)["items"]
    [advisory] = [item for item in items if item["finding"]["title"] == first["title"]]
    # every bound row, in row order, each stating both markers as the report filed them
    assert [
        (row["advisory_backed"], row["dependency"]["installed_version"], row["dependency"]["gap"])
        for row in advisory["stated"]
    ] == [(True, "0.9.0", None), (True, "1.0.0", "undetermined")]
    # a code finding the report filed binds its row too: a one-row list, never null, and
    # that row states neither marker (a known absence of a gap)
    plain = [item for item in items if item["finding"]["title"] != first["title"]]
    assert plain and all(
        item["stated"] == [{"advisory_backed": None, "dependency": None}] for item in plain
    ), plain


def test_triage_keeps_source_findings_from_a_report() -> None:
    # Qodo 373e84b7: 2f's fork advisory-lag guard reads source_findings, so 1b must keep it
    assert any(
        line.startswith("| `source_findings` | `source_findings` only")
        for line in _section(TRIAGE, "### 1b. Normalize fields").splitlines()
    )


def _fork_fact() -> Any:
    from traust_core.v1.models.code_facts import ForkLagFact, ForkUpstream
    from traust_core.v1.models.dependencies import (
        AdvisoryIdentifier,
        AdvisoryRecord,
        AffectedPackage,
        AffectedSpan,
        Version,
    )
    from traust_core.v1.models.vocabulary import Ecosystem

    advisory = AdvisoryRecord(
        identifier=AdvisoryIdentifier("GO-2026-0001"),
        source="osv",
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.GO,
                name="example.org/upstream/project",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.4.2")),),
            ),
        ),
    )
    return ForkLagFact(
        upstreams=(
            ForkUpstream(
                identity="example.org/upstream/project",
                package="example.org/upstream/project",
                ecosystem=Ecosystem.GO,
                tracked_version=Version("1.4.0"),
                advisories=(advisory,),
            ),
            ForkUpstream(  # no tracked version: the block omits what it can't state
                identity="example.org/other/project",
                package="example.org/other/project",
                ecosystem=Ecosystem.GO,
                advisories=(advisory,),
            ),
        )
    )


def test_the_fork_lag_pre_scan_emits_each_findings_dependency_block() -> None:
    # decision 2 + qodo-code-review "Fork reports omit the affected range": the block is built
    # by traust-core's own range and fix helpers, never typed
    from traust.cli.code_facts import fork_lag_dependencies

    first, second = fork_lag_dependencies(_fork_fact())
    assert first == {
        "upstream": "example.org/upstream/project",
        "dependency": {
            "advisory": "GO-2026-0001",
            "module": "example.org/upstream/project",
            "ecosystem": "go",
            "installed_version": "1.4.0",
            "vulnerable_range": first["dependency"]["vulnerable_range"],
            "fixed_version": "1.4.2",
            "fork": True,
        },
    }
    assert "1.4.2" in first["dependency"]["vulnerable_range"]
    # another package the advisory doesn't name: identity only, no range or fix invented
    assert second["dependency"] == {
        "advisory": "GO-2026-0001",
        "module": "example.org/other/project",
        "ecosystem": "go",
        "fork": True,
    }
    for entry in (first, second):
        assert not {"classification", "evidence_level", "impact_artifact", "gap"} & set(
            entry["dependency"]
        )


def test_the_fork_lag_block_validates_as_a_finding_dependency() -> None:
    from traust_core.v1.contracts import schema_errors

    from traust.cli.code_facts import fork_lag_dependencies

    [first, _] = fork_lag_dependencies(_fork_fact())
    report = _report_with({"dependency": first["dependency"]})
    assert [m for _, m in schema_errors("report", report)] == []
    # the wrapping entry itself is not a dependency block: the contract refuses it
    wrapped = _report_with({"dependency": first})
    assert [m for _, m in schema_errors("report", wrapped)]


def test_the_fork_lag_cli_prints_the_dependency_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import json
    from types import SimpleNamespace

    from traust.cli import code_facts

    fact = _fork_fact()
    services = SimpleNamespace(code_facts=SimpleNamespace(fork_lag=lambda request, offline: fact))
    core = SimpleNamespace(register_feeds=lambda: None, services=lambda: services)
    monkeypatch.setattr(code_facts, "load", lambda home: core)
    assert code_facts.fork_lag([str(tmp_path)]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [d["dependency"]["module"] for d in doc["dependencies"]] == [
        "example.org/upstream/project",
        "example.org/other/project",
    ]


def test_a_prepared_rows_marker_makes_the_finding_advisory_backed() -> None:
    # qodo-code-review traust#501 "Triage ignores prepared advisory flags": the definition the
    # advisory rules (cited votes, package-only routing) key on counts the stated marker too
    definition = _flat(_section(TRIAGE, "## Advisory-backed findings"))
    assert (
        "or the 1b `advisory_backed: true` (a `stated` entry's marker) for inputs A/B/D"
        in definition
    )


def test_prepared_stated_rows_supply_only_the_identity_they_agree_on() -> None:
    # 55c84e5c: a stated row can supply the advisory and package for 2f binding, but only
    # where every row agrees and never over a field the purl or rule established
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "take each from the entries' `dependency` blocks only when every entry that has the" in (
        normalize
    )
    assert "entries that disagree (two installed versions, say) leave it unset" in normalize
    assert "Never override a field the purl or rule established." in normalize


def test_verifiers_hear_an_advisory_backed_finding_with_no_id() -> None:
    # 5a5d3efe: the marker alone still routes an unreachable vulnerable function to
    # NOT_AFFECTED, never FALSE_POSITIVE
    text = _flat(TRIAGE)
    assert '"yes, id unknown" for any advisory-backed finding (the Definition in' in text
    assert 'or its advisory-backed line above says "yes" even with the id unknown' in text


# --- traust-contracts#215: the fork marker ----------------------------------------------------


def test_triage_dedupe_keeps_a_fork_apart_from_an_imported_package() -> None:
    # qodo-for-traust-sci 8e408540 on traust-contracts#215: fork joins every dedupe key
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert "- the same `dependency.fork` (absent counts as false): a fork and an imported" in (
        dedupe
    )
    assert (
        "same advisory, ecosystem, module, installed version, (a distro package) distribution "
        "and working-state fork" in dedupe
    )
    assert "or a fork (fork: true) with an imported-package finding (fork: false)" in dedupe
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert "needs the same working-state `fork` (1b, after 1c's fork check)" in package_only


def test_triage_reads_the_fork_marker_from_reports_and_prepared_items() -> None:
    normalize = _section(TRIAGE, "### 1b. Normalize fields")
    assert any(
        line.startswith("| `dependency.fork` | `dependency.fork` only;")
        for line in normalize.splitlines()
    )
    assert (
        "`dependency.fork` = true when the item's own `fork` is true (traust-core#592's "
        "`TriageItem.fork`; Core never serializes a `finding.fork`) or any entry's "
        "`dependency.fork` is true" in _flat(normalize)
    )


def test_the_report_structure_names_the_fork_marker() -> None:
    fields = _section(REPORT_STRUCTURE, "## Finding object fields")
    row = next(line for line in fields.splitlines() if line.startswith("| `dependency` |"))
    assert "Its `fork: true` marks forked or vendored code" in row
    assert "never eliminated as `not_imported`" in row


def test_a_recorded_fork_prepares_with_its_marker(tmp_path: Path) -> None:
    # 2e631837 / qodo-code-review "Tests miss dropped fork markers": the marker must survive
    # recording and `triage prepare`, in either place the skill reads it
    import json

    import yaml

    from tests.test_assessment_record import run as record
    from tests.test_triage_doors import run as door
    from tests.test_validate_report import _canonical_report
    from traust.cli import triage
    from traust.cli.code_facts import fork_lag_dependencies

    config = tmp_path / "config"
    config.mkdir()
    (config / "traust.yaml").write_text(yaml.safe_dump({"home": str(tmp_path / "store")}))
    body = _canonical_report()
    [first, _] = fork_lag_dependencies(_fork_fact())
    body["findings"][0].update(
        {
            "advisory_backed": True,
            "dependency": first["dependency"],
            "source_findings": ["fork-advisory-lag:/tmp/example-fork-advisory-lag.json"],
        }
    )
    path = tmp_path / "report.json"
    path.write_text(json.dumps(body))
    rc, out = record(
        config,
        str(path),
        "--kind",
        "secure_code",
        "--repo-url",
        "https://github.com/example/widget-operator",
        "--sha",
        "a" * 40,
    )
    assert rc == 0, out
    rc, prepared = door(triage.prepare, config, out["id"])
    assert rc == 0, prepared
    [fork] = [
        item
        for item in json.loads(prepared)["items"]
        if item["finding"]["title"] == body["findings"][0]["title"]
    ]
    # traust-core#592 carries it on the item (`TriageItem.fork`; `Finding.fork` isn't serialized)
    assert fork.get("fork") is True or any(
        (row.get("dependency") or {}).get("fork") is True for row in fork.get("stated") or []
    ), fork


def test_triage_computes_one_fork_identity_for_every_phase() -> None:
    # d2a6600d / qodo-code-review 8: the legacy fallback is applied at 1b, so 2a, 2b and 2f
    # key on the same value; 2b sees and enforces it (ff4b26d8)
    text = _flat(TRIAGE)
    assert (
        "Record the result as `fork` in working state here, in 1b (1c's fork check may clear "
        "it), so 2a, 2b and 2f all key" in text
    )
    assert "Compare the working-state `fork` from 1b, so a pre-marker fork report counts" in text
    assert "| advisory: <id or none> | fork: <true|false> |" in text
    assert "a member whose working-state `fork` differs from the canonical's is split out" in text
    assert "a finding whose working-state `fork` (1b, after 1c's fork check) is true" in text


def test_disagreeing_stated_rows_bind_no_impact_row() -> None:
    # fa822006 / qodo-code-review 9: an ecosystem (or version) the rows disagree on never
    # widens what a row can bind
    text = _flat(TRIAGE)
    assert "it makes every impact row an annotation only in 2f" in text
    assert "or the finding carries `identity_conflict: true` (1b), the row is an annotation" in (
        text
    )


def test_the_compact_verifier_prompt_says_whether_a_finding_is_advisory_backed() -> None:
    # e7ea188a: the compact form must carry what NOT_AFFECTED depends on
    compact = TRIAGE[TRIAGE.index("use this compact form instead") :]
    compact = compact[: compact.index("Vote {k}/{N}.")]
    assert 'ADVISORY-BACKED: {advisory id; "yes, id unknown" for any advisory-backed finding' in (
        compact
    )


def test_any_disagreement_among_stated_rows_is_a_conflict() -> None:
    # 586c5ce7: a purl naming one of two installed versions doesn't hide the conflict
    text = _flat(TRIAGE)
    assert (
        "Set `identity_conflict: true` in working state whenever the entries disagree on any of"
        in text
    )
    assert "or one disagrees with a value the purl or rule established, whichever fields" in text


def test_an_identity_conflict_survives_a_merge() -> None:
    # ab3c850c
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert "`identity_conflict` (1b) survives a merge the same way: the canonical carries it" in (
        dedupe
    )


# --- Owner decisions of 2026-12-08 ------------------------------------------------------------


def test_an_unknown_gap_blocks_refutation_on_prepared_input() -> None:
    # decision 1: a null `stated` means Core bound no report row, so the gap is unknown;
    # unknown blocks a refutation on a version_not_in_range / not_imported row (fail closed, D7)
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "**An unknown gap blocks refutation exactly as `undetermined` does** (fail closed)" in (
        normalize
    )
    assert "on inputs A/B/D it is the only gap an impact row may refute" in normalize
    # an older checkpoint's prepared finding has no gap_status: it is unknown, never settled
    assert (
        "A prepared finding without `gap_status` (a checkpoint from before this rule) counts"
        in (normalize)
    )
    advisory = _section(TRIAGE, "## Advisory-backed findings")
    row = next(
        line for line in advisory.splitlines() if '`refute_reasons: ["bound_evidence"]`' in line
    )
    assert "whose gap isn't unknown (1b: on inputs A/B/D only `gap_status: none`)" in row
    rule = _flat(advisory)
    assert "**Nor is a finding whose gap is unknown.**" in rule
    assert "it sets no field, the cited votes or a person decide" in rule
    # 2f withholds the row too, and the package-only fallback names the unknown gap
    text = _flat(TRIAGE)
    assert "or whose gap is unknown (1b: on inputs A/B/D anything but `gap_status: none`)" in text
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert "or `not_imported` row of an undetermined filing or of an unknown gap" in package_only
    assert "with an unknown gap's row it names the unknown gap the same way" in package_only
    # the earlier rule let an unknown gap's row decide the finding
    assert "name it in the rationale when a bound impact row then decides the finding" not in text


def test_an_unknown_gap_survives_a_merge() -> None:
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert "and the canonical then carries `gap_status: unknown`" in dedupe


def test_report_input_never_reads_a_converted_items_stated() -> None:
    # qodo-for-traust-sci d9be1c13 (and c84dc917 / a712b4f8): prepared items go through
    # --prepared-input; a report-shaped record carrying `stated` binds no impact row
    normalize = _section(TRIAGE, "### 1b. Normalize fields")
    rows = {
        line.split("|")[1].strip(): line
        for line in normalize.splitlines()
        if line.startswith("| `dependency.gap` |") or line.startswith("| `dependency.fork` |")
    }
    assert "`stated`" not in rows["`dependency.gap`"]
    assert "`stated`" not in rows["`dependency.fork`"]
    assert "staged door item" not in rows["`dependency.fork`"]
    flat = _flat(normalize)
    assert "Input (C) never reads `stated`." in flat
    assert "set `identity_conflict: true` and `gap_status: unknown` on it" in flat


def test_compact_and_full_prompts_say_yes_for_every_advisory_backed_finding() -> None:
    # qodo-code-review c0c9c480: a native advisory link with no published id is "yes, id
    # unknown" in both prompt forms; "no" is only for a finding that isn't advisory-backed
    compact = TRIAGE[TRIAGE.index("use this compact form instead") :]
    compact = compact[: compact.index("Vote {k}/{N}.")]
    for form in (TRIAGE, compact):
        line = next(
            line for line in form.splitlines() if "advisory-backed:" in line.lower() and "{" in line
        )
        assert "a native advisory link" in line, line
        assert '"no" only for a finding that isn\'t advisory-backed' in line, line
        assert "when only the advisory_backed marker says so" not in line, line


def test_triage_checks_a_reports_fork_claim_against_the_checkout() -> None:
    # qodo-for-traust-sci d4e6ddd5: a report's own fork claim withholds an impact row only once
    # stage 1 of the fork detector, run by triage on --repo, corroborates it
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "**Fork check (input C only).**" in locate
    assert "`traust adapters fork-check <repo>`" in locate
    assert "never open a path the report names to establish a fork" in locate
    assert "`package` equals that module and whose `ecosystem` equals that canonical" in locate
    assert "set working-state `fork: false` and `fork_uncorroborated: true`" in locate
    assert "Only a check that succeeded, on a complete identity, with no matching" in locate
    assert "When the check fails, can't run or is refused, the claim stands (fail closed" in (
        locate
    )
    assert "Prepared inputs (A/B/D) carry Core's recorded fork identity" in locate
    assert "- Bash(traust adapters fork-check:*)" in TRIAGE
    assert "a finding whose working-state `fork` (1b, after 1c's fork check) is true" in _flat(
        TRIAGE
    )


def test_the_offline_fork_detector_names_what_the_fork_check_compares(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the fork check keys on upstreams[].package and .ecosystem from an offline run; a checkout
    # whose module path names another org than its remote is a fork, a plain one isn't
    import json
    import subprocess

    import yaml

    from traust.cli import code_facts

    config = tmp_path / "config"
    config.mkdir()
    (config / "traust.yaml").write_text(yaml.safe_dump({"home": str(tmp_path / "store")}))

    def checkout(name: str, module: str, remote: str) -> Path:
        root = tmp_path / name
        root.mkdir()
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "remote", "add", "origin", remote], check=True)
        (root / "go.mod").write_text(f"module {module}\n\ngo 1.22\n")
        (root / "version.go").write_text('package widget\n\nconst Version = "v1.2.0"\n')
        return root

    def upstreams(root: Path) -> list[dict[str, Any]]:
        out = tmp_path / f"{root.name}-fork-lag.json"
        assert code_facts.fork_lag([str(root), "--offline", "--out", str(out)]) == 0
        doc = json.loads(out.read_text())
        assert doc["network"] == "skipped"
        return doc["upstreams"]

    monkeypatch.setenv("TRAUST_CONFIG_HOME", str(config))
    fork = checkout(
        "widget", "example.org/upstreamorg/widget", "https://example.org/forkorg/widget.git"
    )
    plain = checkout(
        "gadget", "example.org/forkorg/gadget", "https://example.org/forkorg/gadget.git"
    )
    found = upstreams(fork)
    assert [(u["package"], u["ecosystem"]) for u in found] == [
        ("example.org/upstreamorg/widget", "go")
    ], found
    assert upstreams(plain) == []


def test_triage_reads_the_prepared_items_own_fork() -> None:
    # decision 2 (2026-12-08): the fork marker arrives on the prepared item (traust-core#592)
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "`dependency.fork` = true when the item's own `fork` is true" in normalize
    assert "when the item's `finding.fork` is true" not in normalize
    shape = _flat(_section(TRIAGE, "### 1a. Detect input shape"))
    assert "`stated` (each bound report row's `advisory_backed` and `dependency`" in shape
    assert "and `fork` (traust-core#592); 1b reads both" in shape


def test_cores_prepared_triage_item_carries_the_fork_the_skill_reads() -> None:
    # the re-pin to traust-core c75d7b8e (#622, the fork identity split out of #592) is the
    # floor: 1b reads the prepared item's own `fork`, so a Core without it fails here
    assert "fork" in TriageItem.model_fields, "re-pin traust-core to c75d7b8e or later"
    fork = TriageItem.model_fields["fork"]
    assert fork.annotation is bool
    assert fork.default is False


# --- Qodo round at d8cad01d -------------------------------------------------------------------


def test_the_fork_check_reads_stdout_and_writes_nothing() -> None:
    # qodo-code-review "Fork checks can overwrite outside files": no --out, so nothing in or
    # near the checkout can redirect a write; the grant only admits the offline form
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "reading the fork check's JSON from stdout" in locate
    assert "The door takes the checkout and nothing else and writes nothing" in locate
    assert "--out ./.triage-state" not in TRIAGE
    assert "- Bash(python3 *traust* -m traust.cli adapters fork-lag:*)" not in TRIAGE


def test_the_detector_never_writes_through_a_symlink(tmp_path: Path) -> None:
    # the adapters' shared emitter refuses a planted link at --out (O_NOFOLLOW)
    from traust.cli import code_facts

    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    link = tmp_path / "fork-lag.json"
    link.symlink_to(victim)
    with pytest.raises(OSError):
        code_facts._emit({"upstreams": []}, link)
    assert victim.read_text() == "keep"
    plain = tmp_path / "out" / "fork-lag.json"
    assert code_facts._emit({"upstreams": []}, plain) == {"wrote": str(plain), "upstreams": 0}
    assert '"upstreams": []' in plain.read_text()


def test_an_incomplete_fork_identity_keeps_the_claim() -> None:
    # qodo-code-review "Forks can be dismissed as imports" / qodo-for-traust-sci 6ece160e: a
    # legacy fork citation with no ecosystem is never cleared; its rows stay annotations
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "when either is missing, the identity is incomplete and the claim stands" in locate
    assert "the rationale names the missing field" in locate
    row = next(
        line
        for line in _section(TRIAGE, "### 1b. Normalize fields").splitlines()
        if line.startswith("| `dependency.ecosystem` |")
    )
    assert "`dependency.ecosystem` only (copied, never inferred" in row


def test_an_unknown_gap_merges_only_under_the_same_identity() -> None:
    # qodo-code-review "Unrelated gaps block valid refutations": an unknown gap only reaches a
    # member of the same advisory, ecosystem, module, installed version and fork
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert (
        "An advisory-backed finding whose gap is unknown (1b `gap_status: unknown`, or no "
        "`gap_status` on a prepared finding) follows the undetermined gap's identity rule" in dedupe
    )
    assert "the unknown gap never reaches a member of another package, distribution or version" in (
        dedupe
    )
    assert "A finding that isn't advisory-backed binds no impact row" in dedupe
    assert "for an undetermined gap and an advisory-backed unknown gap alike" in dedupe


# --- Qodo round at 46af718f -------------------------------------------------------------------


def _go_checkout(tmp_path: Path, name: str, module: str, remote: str) -> Path:
    import subprocess

    root = tmp_path / name
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "remote", "add", "origin", remote], check=True)
    (root / "go.mod").write_text(f"module {module}\n\ngo 1.22\n")
    (root / "version.go").write_text('package widget\n\nconst Version = "v1.2.0"\n')
    return root


def _config_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    import yaml

    config = tmp_path / "config"
    config.mkdir()
    (config / "traust.yaml").write_text(yaml.safe_dump({"home": str(tmp_path / "store")}))
    monkeypatch.setenv("TRAUST_CONFIG_HOME", str(config))
    return config


@pytest.mark.parametrize(
    "extra",
    [["--out", "{victim}"], ["--config-home", "{config}"], ["--offline"], ["--network"]],
)
def test_the_fork_check_door_takes_only_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    # qodo-for-traust-sci 31f88ae0 / qodo-code-review "Fork checks can overwrite files": the
    # grant's trailing wildcard admits any argument, so the door it names refuses every one but
    # the checkout; an output path is refused before anything is opened, and the file is intact
    from traust.cli import code_facts
    from traust.cli.__main__ import main

    config = _config_home(tmp_path, monkeypatch)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    checkout = tmp_path / "repo"
    checkout.mkdir()
    argv = [a.format(victim=victim, config=config) for a in extra]
    with pytest.raises(SystemExit) as refused:
        code_facts.fork_check([str(checkout), *argv])
    assert refused.value.code == 2
    with pytest.raises(SystemExit) as through_cli:
        main(["adapters", "fork-check", str(checkout), *argv])
    assert through_cli.value.code == 2
    assert victim.read_text() == "keep"


def test_the_fork_check_door_runs_the_offline_detector_on_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # the door is fork-lag's stage 1: the same upstreams[], network skipped, on stdout only
    import json

    from traust.cli import code_facts

    _config_home(tmp_path, monkeypatch)
    fork = _go_checkout(
        tmp_path,
        "widget",
        "example.org/upstreamorg/widget",
        "https://example.org/forkorg/widget.git",
    )
    plain = _go_checkout(
        tmp_path, "gadget", "example.org/forkorg/gadget", "https://example.org/forkorg/gadget.git"
    )
    # contents, not paths, with .git and the configured store included (88724853)
    before = _tree_digest(tmp_path)

    def check(root: Path) -> dict[str, Any]:
        capsys.readouterr()
        assert code_facts.fork_check([str(root)]) == 0
        return json.loads(capsys.readouterr().out)

    found = check(fork)
    assert found["network"] == "skipped"
    assert [(u["package"], u["ecosystem"]) for u in found["upstreams"]] == [
        ("example.org/upstreamorg/widget", "go")
    ], found
    assert check(plain)["upstreams"] == []
    assert _tree_digest(tmp_path) == before


def test_the_cli_and_the_grant_name_the_fork_check_door() -> None:
    from traust.cli.groups import GROUPS

    assert "fork-check" in GROUPS["adapters"]
    grants = [line.strip() for line in TRIAGE.splitlines() if "adapters fork-" in line]
    assert "- Bash(traust adapters fork-check:*)" in grants
    assert not [g for g in grants if g.startswith("- Bash(") and "fork-lag" in g], grants
    assert "adapters fork-lag --offline <repo>" not in TRIAGE


def test_the_fork_check_compares_the_reports_ecosystem_in_canonical_form() -> None:
    # qodo-code-review "Triage misclassifies real forks": a generic report's `Go` is the
    # detector's `go`; an unrecognized spelling is an incomplete identity, never a mismatch
    import json
    from importlib.resources import files

    from traust_core.v1.providers import osv

    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    canonical = normalize[normalize.index("**Canonical ecosystem (every input shape).**") :]
    enum = json.loads(
        files("traust_contracts").joinpath("enums/v1/ecosystem.json").read_text(encoding="utf-8")
    )["values"]
    listed = re.search(r"`enums/v1/ecosystem\.json`: ([^)]*)\)", canonical)
    assert listed, canonical
    assert re.findall(r"`([a-z]+)`", listed.group(1)) == enum
    assert "Lower-case the value, and map the OSV spellings" in canonical
    mapped = dict(re.findall(r"`([^`]+)` → `([a-z]+)`", canonical))
    assert {"crates.io", "RubyGems", "GitHub Actions", "Go", "PyPI"} <= set(mapped)
    for spelling, value in mapped.items():
        # the OSV spellings map the way Core's own OSV provider maps them
        assert osv._ECOSYSTEMS[spelling].value == value, spelling
        assert value in enum
    assert "A value that is still not a canonical name is unrecognized" in canonical
    assert "Working state keeps `dependency.ecosystem` as supplied, for provenance" in canonical
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "its canonical ecosystem (1b's `ecosystem_key`" in locate
    assert "An unrecognized ecosystem (1b) is incomplete the same way" in locate
    assert "whose `ecosystem` equals that canonical ecosystem" in locate


# --- Qodo round at 22235486 -------------------------------------------------------------------


def _tree_digest(root: Path) -> dict[str, str]:
    """Every entry under `root`, .git and any store included: a file's content digest, a link's
    target, or `dir`; so an in-place overwrite reads as a change (qodo-for-traust-sci 88724853)."""
    import hashlib

    out: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            out[rel] = "-> " + str(path.readlink())
        elif path.is_file():
            out[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        else:
            out[rel] = "dir"
    return out


def _documented_fork_check() -> str:
    locate = _section(TRIAGE, "### 1c. Locate the target codebase")
    commands = re.findall(r"`([^`]*adapters fork-check[^`]*)`", locate)
    assert commands == ["traust adapters fork-check <repo>"], commands
    return commands[0]


def _frontmatter() -> str:
    assert TRIAGE.startswith("---\n")
    return TRIAGE[4 : TRIAGE.index("\n---\n", 4)]


def _granted(command: str) -> bool:
    """Claude Code's `Bash(<prefix>:*)` rule: the command is the prefix, or the prefix and a
    space-separated remainder."""
    for line in _frontmatter().splitlines():
        m = re.fullmatch(r"\s*- Bash\((.*):\*\)", line)
        if m and (command == m.group(1) or command.startswith(m.group(1) + " ")):
            return True
    return False


def _run_documented_fork_check(checkout: Path, env: dict[str, str]) -> Any:
    import shlex
    import subprocess
    import sys

    argv = shlex.split(_documented_fork_check().replace("<repo>", shlex.quote(str(checkout))))
    # the installed entry point the grant names, from this interpreter's environment
    argv[0] = str(Path(sys.executable).parent / argv[0])
    return subprocess.run(argv, env=env, capture_output=True, text=True, check=False)


def _bare_env(tmp_path: Path) -> dict[str, str]:
    import os

    home = tmp_path / "home"
    home.mkdir()
    keep = {k: os.environ[k] for k in ("PATH", "LANG", "SYSTEMROOT") if k in os.environ}
    return {**keep, "HOME": str(home), "XDG_CACHE_HOME": str(home / ".cache")}


def test_the_documented_fork_check_runs_as_written_and_its_grant_admits_it(
    tmp_path: Path,
) -> None:
    # qodo-for-traust-sci 9192735b: 1c's command put a harness path before python's -m, so it
    # ran the path as a program, and the grant matched only that form. 1c now names the
    # installed entry point with the checkout as its only operand, the grant admits exactly
    # that, and the command, run as written, prints the detector's JSON
    import json

    command = _documented_fork_check()
    assert _granted(command.replace("<repo>", "/work/repo"))
    assert not _granted("python3 /work/traust/x -m traust.cli adapters fork-check /work/repo")
    fork = _go_checkout(
        tmp_path,
        "widget",
        "example.org/upstreamorg/widget",
        "https://example.org/forkorg/widget.git",
    )
    done = _run_documented_fork_check(fork, _bare_env(tmp_path))
    assert done.returncode == 0, done.stderr
    doc = json.loads(done.stdout)
    assert doc["network"] == "skipped"
    assert [(u["package"], u["ecosystem"]) for u in doc["upstreams"]] == [
        ("example.org/upstreamorg/widget", "go")
    ]


def test_the_fork_check_writes_nothing_and_needs_no_deployment_config(tmp_path: Path) -> None:
    # qodo-for-traust-sci 895e58b2: on a fresh home the check created $HOME/.traust before the
    # detector ran; qodo-code-review "Broken pricing config stops fork checks": it booted the
    # full context, so a malformed model registry stopped it. It now loads no context: a
    # fresh home, and a config home with a broken registry, are left byte for byte as found
    import json

    env = _bare_env(tmp_path)
    fork = _go_checkout(
        tmp_path,
        "widget",
        "example.org/upstreamorg/widget",
        "https://example.org/forkorg/widget.git",
    )
    before = _tree_digest(tmp_path)
    done = _run_documented_fork_check(fork, env)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["upstreams"][0]["package"] == "example.org/upstreamorg/widget"
    assert _tree_digest(tmp_path) == before
    assert not (Path(env["HOME"]) / ".traust").exists()

    config = tmp_path / "config"
    config.mkdir()
    (config / "model-registry.yaml").write_text("version: 1\nroles: not-a-mapping\n")
    before = _tree_digest(tmp_path)
    done = _run_documented_fork_check(fork, {**env, "TRAUST_CONFIG_HOME": str(config)})
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["upstreams"][0]["package"] == "example.org/upstreamorg/widget"
    assert _tree_digest(tmp_path) == before


def test_the_fork_check_describes_a_staged_answer() -> None:
    # owner decision 2026-12-08: in a worker the door prints the answer staged on the fresh
    # clone before the session, so the skill reads it as the checkout as cloned
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "its door prints that staged result for the job's checkout" in locate
    assert "describes the checkout as cloned; nothing done to the checkout since changes it" in (
        locate
    )
    assert "writes nothing (no output path, no store, no deployment config read)" in locate
    assert "(or the answer a worker staged on" in _frontmatter()


def test_dedupe_and_impact_binding_compare_the_canonical_ecosystem() -> None:
    # qodo-for-traust-sci 71fd9e0e / qodo-code-review "Triage leaves valid impact rows unbound":
    # 1c canonicalized the ecosystem only for the fork check, so after a cleared claim a
    # report's `Go` left a matching `go` row unbound and a `PyPI` package-only finding never
    # clustered with a `pypi` one. One canonical form now drives every comparison
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    canonical = normalize[normalize.index("**Canonical ecosystem (every input shape).**") :]
    assert (
        "Every comparison of a finding's ecosystem uses its canonical form, kept in working "
        "state as `ecosystem_key`: 1c's fork check, the package-only and gap identities 2a and "
        "2b merge on, and 2f's row binding" in canonical
    )
    assert (
        "1c keeps the fork claim, 2a and 2b never merge on it, 2f binds no row to it" in canonical
    )
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert "same advisory, canonical ecosystem (1b's `ecosystem_key`)" in package_only
    assert "A `PyPI` report and a `pypi` one name the same ecosystem" in package_only
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert (
        "Wherever this phase (2a and 2b) compares an ecosystem, it compares 1b's canonical "
        "`ecosystem_key`, never the supplied spelling" in dedupe
    )
    assert "advisory, canonical ecosystem (`ecosystem_key`), `dependency.module`" in dedupe
    impact = _flat(_section(TRIAGE, "### 2f. Portfolio-wide impact analysis context"))
    assert "1b's `ecosystem_key` against the row's ecosystem in the same form" in impact
    assert "a report's `Go` binds a `go` row" in impact
    assert "an unrecognized ecosystem isn't established, so its rows stay annotations" in impact
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "package its block names, comparing its `ecosystem_key`" in locate
    assert "canonical form is for this comparison only" not in locate


def test_package_only_and_gap_identities_key_on_the_resolved_fork() -> None:
    # qodo-for-traust-sci 40c45510: package-only clustering compared the raw `dependency.fork`
    # marker, so a corroborated pre-marker `Go` fork (no marker) could merge with an imported
    # `go` finding of the same advisory, module and version, and be absorbed before the
    # survivor's not_imported row refuted it. Both identities now use the working-state fork
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert (
        "the same working-state `fork` (1b, after 1c's fork check), never the raw "
        "`dependency.fork` marker" in package_only
    )
    assert "a pre-marker fork report 1c corroborated carries no marker but is a fork" in (
        package_only
    )
    assert "the same `dependency.fork` (absent counts as false)" not in package_only
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert "`dependency.installed_version` and `dependency.fork` are established" not in dedupe
    assert (
        "installed version, working-state fork and (a distro package) distribution are "
        "established" in dedupe
    )
    # a fork binds no impact row, so its not_imported row stays an annotation (2f)
    impact = _flat(_section(TRIAGE, "### 2f. Portfolio-wide impact analysis context"))
    assert "a finding whose working-state `fork` (1b, after 1c's fork check) is true" in impact
    assert "A fork is never `not_imported`" in impact


# --- Qodo round at 4284a3a9 -------------------------------------------------------------------


@pytest.mark.parametrize(
    "registry",
    [None, "version: 1\nroles: not-a-mapping\n"],
    ids=["fresh-home", "malformed-model-registry"],
)
def test_the_offline_fork_lag_door_needs_no_deployment_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: str | None
) -> None:
    # qodo-for-traust-sci 5999e623 "Worker fork checks still need config": a worker whose runtime
    # predates `adapters fork-check` stages through `fork_lag([checkout, "--offline"])`, in
    # process, and that booted the deployment context: a malformed model registry stopped it
    # (exit 2, no staged answer), and a fresh home grew a local store. Offline, fork-lag now runs
    # the same context-free stage 1 as fork-check, so either door the worker calls answers
    import json

    from traust.cli import code_facts

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("TRAUST_HOME", raising=False)
    config = tmp_path / "config"
    config.mkdir()
    if registry is not None:
        (config / "model-registry.yaml").write_text(registry)
    monkeypatch.setenv("TRAUST_CONFIG_HOME", str(config))
    fork = _go_checkout(
        tmp_path,
        "widget",
        "example.org/upstreamorg/widget",
        "https://example.org/forkorg/widget.git",
    )
    before = _tree_digest(tmp_path)
    assert code_facts.fork_lag([str(fork), "--offline"]) == 0
    assert _tree_digest(tmp_path) == before
    assert not (home / ".traust").exists()
    # the in-process caller gets the same document fork-check prints
    out = tmp_path / "out" / "fork-lag.json"
    assert code_facts.fork_lag([str(fork), "--offline", "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc == code_facts._fork_check_doc(fork)
    assert doc["network"] == "skipped"
    assert [(u["package"], u["ecosystem"]) for u in doc["upstreams"]] == [
        ("example.org/upstreamorg/widget", "go")
    ]


# --- Correlate before filing (plan update of 2026-12-10) ---------------------------------------
# Matches group by canonical advisory, ecosystem, package name, distribution (a distro package's
# purl namespace), fork marker and installed version; nothing else merges two of them.


def test_the_report_structure_states_the_correlation_key() -> None:
    rule = _flat(REPORT_STRUCTURE)
    assert (
        "group the deterministic matches by canonical advisory (an alias the advisory's record "
        "lists is that advisory), ecosystem, package name, distribution where the ecosystem has "
        "one, fork marker (`dependency.fork`), and installed version" in rule
    )
    assert "citing every contributing tool and every location it reported" in rule
    assert "A distro package's (rpm, deb, apk) namespace is its **distribution**" in rule
    assert "`pkg:rpm/distro-a/libfoo` and `pkg:rpm/distro-b/libfoo`" in rule
    assert "two CVEs matched against one `go.mod` require are two findings" in rule
    assert "**Conflicting ranges stay in the group.**" in rule
    assert "**Never infer a package or distribution from a bare advisory ID.**" in rule
    assert "it isn't the finding's identity in traust-core, which spans assessments" in rule
    # the adjudicator's key has no distribution, so its result never decides two distributions
    assert "**Its results name no distribution.**" in rule
    assert "file each distribution's match as its own finding at the published score" in rule
    # the old four-part rule is gone
    assert "ecosystem, module and installed version are one match" not in rule


def test_vuln_scan_dedupe_never_merges_two_advisories_on_one_manifest_line() -> None:
    # items 2 and 3 matched by file and weakness class, or file:line and category, so two CVEs
    # on one go.mod require collapsed into one finding
    scan = _flat(VULN_SCAN)
    assert "**Advisory-backed candidates match only on the correlation key**, in items 2 and 3" in (
        scan
    )
    assert "File, line, weakness class and category never match them" in scan
    assert "two CVEs matched against one `go.mod` line are two findings" in scan
    assert "and so are one package's copies from two distributions" in scan
    assert "a distro package without a `purl` names no distribution, so it matches nothing" in (
        scan
    )
    assert "the survivor cites both candidates' scanners and locations" in scan


def test_vuln_scan_takes_an_adjudication_result_by_ecosystem_too() -> None:
    scan = _flat(VULN_SCAN)
    assert "`ecosystem`, `module` and `installed_version`, all equal to the candidate's" in scan
    assert "takes a result only when no candidate of another distribution shares that key" in scan


def test_triage_keeps_two_distributions_packages_apart() -> None:
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "The namespace is the package's **distribution**, never part of its name" in normalize
    assert "on any of the five fields" in normalize
    assert "**Package identity (every input shape).**" in normalize
    assert "Never infer a package or a distribution from an advisory id" in normalize
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert "two distributions' copies of one package never merge" in package_only
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert "one package from two distributions, are two findings" in dedupe
    assert "two CVEs on one `go.mod` line are two findings" in dedupe
    assert "whose `distribution` is too" in dedupe  # the undetermined gap's identity
    assert "reaches a member of another package, distribution or version" in dedupe  # unknown gap
    assert "Enforce 2a's advisory and package identity yourself too" in dedupe  # 2b
    impact = _flat(_section(TRIAGE, "### 2f. Portfolio-wide impact analysis context"))
    assert "one distribution's answer never decides another's package" in impact


def _purl_examples() -> list[tuple[str, str, str | None]]:
    """Every purl example 1b states, with the module (and distribution) it says it names."""
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    found: list[tuple[str, str, str | None]] = []
    for m in re.finditer(
        r"`(pkg:[^`]+)` is (?:module )?`([^`]+)`(?:, distribution `([^`]+)`)?", normalize
    ):
        found.append((m.group(1), m.group(2), m.group(3)))
    return found


def test_triages_purl_examples_name_the_package_as_core_does() -> None:
    # traust-core keys a dependency finding by the package `canonical_package_id` names and, for
    # a distro package, the purl namespace as its distribution; triage's 1b must agree, or one
    # Core finding splits in triage (or two distributions' findings merge)
    from traust_core.v1.models.purl import Purl

    examples = _purl_examples()
    assert {p.split("/")[0] for p, _, _ in examples} >= {"pkg:maven", "pkg:rpm", "pkg:golang"}
    for purl, module, distribution in examples:
        parsed = Purl.parse(purl)
        assert parsed.package_id == module, purl
        distro = parsed.type in {"rpm", "deb", "apk"}
        assert (parsed.namespace if distro else None) == distribution, purl
    # the same name in two distributions: one module, two identities
    a, b = Purl.parse("pkg:rpm/distro-a/libfoo@1.2-3"), Purl.parse("pkg:rpm/distro-b/libfoo@1.2-3")
    assert a.package_id == b.package_id and a.namespace != b.namespace
    assert "`pkg:rpm/distro-b/libfoo@1.2-3` is the same module in another distribution" in (
        _flat(TRIAGE)
    )


def test_triages_purl_types_map_to_cores_ecosystems() -> None:
    from traust_core.v1.models.purl import PURL_ECOSYSTEMS

    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    start = normalize.index("`dependency.ecosystem` = the purl type in Core's ecosystem names:")
    stated = normalize[start : normalize.index("as written", start)]
    mapped = dict(re.findall(r"`(\w+)` → `(\w+)`", stated))
    for pair in re.findall(r"`(\w+)` and `(\w+)` → `(\w+)`", stated):
        mapped |= {pair[0]: pair[2], pair[1]: pair[2]}
    tail = stated[stated.rindex("→") :]
    mapped |= {t: t for t in re.findall(r"`(\w+)`", tail)[1:]}
    assert mapped == {k: v.value for k, v in PURL_ECOSYSTEMS.items()}


def test_two_advisories_on_one_installed_package_are_two_adjudicated_findings(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # one manifest line (lodash 4.17.20), two advisories: the deterministic correlation keeps them
    # two findings, each citing its own advisory
    import json

    from tests.test_impact_adjudicate import adjudicate, two_advisories_to_scan

    _, scans = two_advisories_to_scan(home, tmp_path, monkeypatch)
    rc, doc = adjudicate(home, "--osv", str(scans))
    assert rc == 0
    findings = doc["findings"]
    assert len(findings) == 2
    assert {
        (f["dependency"]["module"], f["dependency"]["installed_version"]) for f in findings
    } == {("lodash", "4.17.20")}
    assert len({f["dependency"]["advisory"] for f in findings}) == 2
    assert json.dumps(doc["not_affected"]) == "[]"


def test_an_advisory_and_its_alias_on_one_package_are_one_adjudicated_finding(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the other half of the key: a CVE and the GHSA that lists it as an alias are one advisory
    from datetime import UTC, datetime

    from traust_core.v1.providers.base import Acquisition, Result

    from tests.test_impact_adjudicate import adjudicate, candidate, osv, scanned
    from tests.test_impact_doors import LODASH, REPO, SHA, Lookup, run

    alias = "CVE-2099-0001"
    record = LODASH.model_copy(update={"aliases": (alias,)})

    def served(self: Any, identifier: Any) -> Any:
        found = record if identifier in {LODASH.identifier, alias} else None
        return Result(found, Acquisition(provider="osv", acquired_at=datetime.now(UTC)))

    monkeypatch.setattr(Lookup, "record", served)
    scanned(monkeypatch, tmp_path, "4.17.20")
    assert run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)[0] == 0
    by_cve = dict(candidate("4.17.20"), osv_id=alias)
    rc, doc = adjudicate(home, "--osv", str(osv(tmp_path, candidate("4.17.20"), by_cve)))
    assert rc == 0
    [finding] = doc["findings"]  # one result, whichever name it displays
    names = {finding["dependency"]["advisory"], *finding["aliases"]}
    assert {LODASH.identifier, alias} <= names


# --- Qodo round at e35853e1 (traust#501) ------------------------------------------------------


def test_a_distro_package_is_known_by_its_purl_and_binds_no_row() -> None:
    # qodo-for-traust-sci 12fcc4ee: a report naming `pkg:rpm/distro-a/libfoo` with no ecosystem
    # left `ecosystem_key` unset, so 2f's distro exclusion missed it and a distribution-blind
    # row could refute it. A purl's distro type alone makes it a distro package
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert (
        "A finding is a **distro package** when its `ecosystem_key` is `rpm`, `deb` or `apk`, or "
        "any package URL it carries" in normalize
    )
    assert "whether or not an ecosystem was supplied" in normalize
    impact = _flat(_section(TRIAGE, "### 2f. Portfolio-wide impact analysis context"))
    assert (
        "a distro package (1b's package identity: its `ecosystem_key` or any purl it carries "
        "names `rpm`, `deb` or `apk`) binds no row" in impact
    )
    assert "a finding whose `ecosystem_key` is `rpm`, `deb` or `apk` binds no row" not in impact


def test_vuln_scan_correlates_on_the_scanners_own_aliases() -> None:
    # qodo-for-traust-sci 5c6d0a17: with item 1b skipped (Core doesn't hold the commit), a
    # candidate named by its GHSA and one by its CVE alias reached the report twice
    scan = _flat(VULN_SCAN)
    assert (
        "or one in the OSV pre-scan candidate's own `aliases`, so the key holds when item 1b"
        in (scan)
    )


def test_a_distribution_blind_result_lends_no_impact_evidence() -> None:
    # qodo-for-traust-sci 96cd61d6: copying the result's block put one row's classification
    # and impact artifact under two distributions' purls
    rule = _flat(REPORT_STRUCTURE)
    assert "Its block is that match's own tool data" in rule
    assert (
        "never the result's `classification`, `evidence_level`, `impact_artifact` or `gap`" in rule
    )
    assert "file each distribution's match as its own finding at the published score" in rule
    assert "with the result's block and that distribution's `purl`" not in rule


def test_an_advisory_backed_package_merges_only_when_compared_on_both_sides() -> None:
    # qodo-for-traust-sci 9803e53e: 2b's post-check accepted a group when neither candidate
    # stated an ecosystem, so similar descriptions could drop a distinct package claim
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert (
        "the member stays in the group only when its advisory (2a's rule), canonical ecosystem, "
        "module and installed version, and (a distro package) its distribution, are established "
        "on both and equal to the canonical's" in dedupe
    )
    assert (
        "`dependency.installed_version` established on both and equal, and, for a distro "
        "package, `distribution`, established on both and equal" in dedupe
    )
    assert "an advisory-backed finding whose advisory or package can't be compared" in dedupe
    assert "each equal wherever either finding states it" not in dedupe


def test_diff_mode_never_treats_a_second_advisory_on_a_baseline_line_as_known() -> None:
    # qodo-for-traust-sci b1684153: diff mode's weakness-class dedupe ran before Step 3's key, so
    # a new advisory on a baseline finding's manifest line could be dropped as known
    diff = _flat(_section(VULN_SCAN, "### Dedupe against the baseline"))
    assert "An advisory-backed candidate is the exception: it is known only on Step 3's" in diff
    assert "a second advisory matched against a baseline finding's manifest line is new" in diff
    brief = _flat(VULN_SCAN)
    assert "a different advisory, or another package, on the same manifest line is a different" in (
        brief
    )


def test_every_adjudicator_copy_keeps_the_tools_purl() -> None:
    # qodo-code-review "Audit copies can lose the distribution": the verbatim-copy rule dropped
    # the only record of a single distro package's distribution
    rule = _flat(REPORT_STRUCTURE)
    assert (
        "add the matched tool's `purl` to each copied block, finding and `not_affected` entry "
        "alike, whenever the tool gave one" in rule
    )
    assert "plus the matched tool's `purl`: for an OS package the only record of its" in _flat(
        AUDITS["secure-container-audit"]
    )
    assert "plus grype's `purl` for the match" in _flat(AUDITS["secure-code-audit"])


def test_the_pinned_core_carries_the_filing_contract() -> None:
    # qodo-for-traust-sci 3991816d / qodo-code-review "Tests allow the old filing contract": the
    # re-pin is the floor, so a Core without the gap, the stated rows or the report's marker fails
    # here instead of turning the contract checks into expected failures
    from traust_core.v1.models.findings import TriageItem

    assert "gap" in MatchDependency.model_fields
    assert "gap" in DependencyProvenance.model_fields
    assert "stated" in TriageItem.model_fields


# --- Qodo round at c0b65279 (traust#519) ------------------------------------------------------


def test_advisory_backed_findings_merge_only_on_a_named_advisory() -> None:
    # qodo-for-traust-sci 3f5a8694 / qodo-code-review "Triage can merge unidentified advisories":
    # two advisory-backed records naming the same package but no advisory id merged in 2a
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert (
        "the advisory (as above), canonical ecosystem, `dependency.module` and "
        "`dependency.installed_version` established on both and equal" in dedupe
    )
    assert (
        "an advisory-backed record that names neither a Core advisory record nor a published id"
        in dedupe
    )


def test_vuln_scan_compares_the_adjudicated_ecosystem_in_canonical_form() -> None:
    # qodo-for-traust-sci 8c44a953: an OSV candidate's `PyPI` never took a `pypi` result
    scan = _flat(VULN_SCAN)
    assert "Compare the ecosystem in its canonical form" in scan
    assert "so an OSV candidate's `PyPI` takes a `pypi` result" in scan
    assert "`ecosystem` (canonical form, item 1b)" in scan


def test_vuln_scan_keeps_the_purl_on_a_cleared_match() -> None:
    # qodo-for-traust-sci 31f10b6e / qodo-code-review "Cleared matches lose their distribution"
    scan = _flat(VULN_SCAN)
    assert (
        "and add the candidate's `purl` to its block when the scanner gave one (for a distro "
        "package, the only record of which distribution was cleared)" in scan
    )


def test_vuln_scan_reads_the_baselines_advisory_and_package_identity() -> None:
    # qodo-for-traust-sci 526648f3 / qodo-code-review "Scans refile known advisory findings":
    # the baseline table held no package identity, so the key never matched a known advisory
    scan = _flat(VULN_SCAN)
    assert "and for an advisory finding its advisory and package identity) into a **baseline" in (
        scan
    )
    assert "comes from a `pkg:` location parsed as `/triage` 1b parses one, never from the" in scan
    assert "A baseline finding's key is the advisory and package identity Step 1 read" in scan


def test_the_impact_filter_help_names_what_it_keeps(capsys: pytest.CaptureFixture[str]) -> None:
    # qodo-code-review "Sweep help understates the worklist": the help still said
    # affected/likely_affected only
    from traust.cli import remediation

    with pytest.raises(SystemExit):
        remediation.verify_sweep(["--help"])
    help_text = _flat(capsys.readouterr().out)
    assert "affected/likely_affected" not in help_text
    assert "an open Core finding for the advisory" in help_text
    verify = _flat(
        (HARNESSING_DIR / "8-verify" / "verify-remediation" / "SKILL.md").read_text(
            encoding="utf-8"
        )
    )
    assert "any row other than `version_not_in_range` or `not_imported`, or an open Core" in verify
    reference = _flat((HARNESS_ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8"))
    assert "retaining repositories with an affected/likely row" not in reference


def test_two_native_advisories_never_merge_on_a_missing_published_id() -> None:
    # qodo-for-traust-sci 2532e867: 2a compared only the published id, so two prepared findings
    # with different `finding.advisory_id` records and no published id could merge
    dedupe = _flat(_section(TRIAGE, "## Phase 2: Deduplicate (before verification)"))
    assert (
        "both carry Core's advisory record (`finding.advisory_id`) and the two are equal, or both "
        "name the same published id" in dedupe
    )
    assert "One finding's advisory never matches another's missing one" in dedupe
    assert "the member stays in the group only when its advisory (2a's rule)" in dedupe


def test_a_report_package_url_location_is_never_a_file() -> None:
    # qodo-for-traust-sci 800ebcb2: input C mapped `locations[0].path` to `file` even when it was a
    # package URL, so a container audit's dependency findings entered source-path resolution
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "**A package URL is never a file.**" in normalize
    assert (
        "a record whose every location is a package URL leaves `file` unset and is "
        "**package-only**" in normalize
    )


_OSV_SPELLINGS = {"crates.io": "cargo", "rubygems": "ruby", "github actions": "actions"}


def _ecosystem_key(value: str) -> str:
    """1b's canonical ecosystem: lower-cased, the OSV spellings mapped."""
    lowered = value.lower()
    return _OSV_SPELLINGS.get(lowered, lowered)


def _purl_fill(record: dict[str, str], *purls: str) -> tuple[dict[str, str], bool]:
    """1b's input-C purl rule as the skill states it, with traust-core's `Purl` as the parser
    and its `stored_name` as the module's stored spelling: every field two of the record and its
    purls state must agree; agreement fills the unset fields, any disagreement fills nothing
    and flags the identity conflict."""
    from traust_core.v1.models.purl import Purl
    from traust_core.v1.services.findings.exposures import stored_name

    def parts(purl: str) -> dict[str, str]:
        parsed = Purl.parse(purl)
        found = {
            "module": parsed.package_id,
            "ecosystem": parsed.ecosystem.value if parsed.ecosystem else "",
            "installed_version": parsed.version or "",
        }
        if parsed.type in {"rpm", "deb", "apk"} and parsed.namespace:
            found["distribution"] = parsed.namespace
        return {k: v for k, v in found.items() if v}

    if any(Purl.parse(p).ecosystem is None for p in purls):  # a type 1b maps to no ecosystem
        return dict(record), True
    sources = [record, *(parts(p) for p in purls)]
    ecosystem = next((_ecosystem_key(s["ecosystem"]) for s in sources if "ecosystem" in s), "")

    def key(field: str, value: str) -> str:
        if field == "ecosystem":
            return _ecosystem_key(value)
        return stored_name(ecosystem, value) if field == "module" else value

    for field in ("module", "ecosystem", "installed_version", "distribution"):
        if len({key(field, s[field]) for s in sources if field in s}) > 1:
            return dict(record), True
    filled = dict(record)
    for source in sources[1:]:
        for field, value in source.items():
            filled.setdefault(field, value)
    return filled, False


@pytest.mark.parametrize(
    ("record", "purls", "filled", "conflict"),
    [
        # same package, no version stated: the purl's version fills it
        (
            {"module": "lodash", "ecosystem": "npm"},
            ["pkg:npm/lodash@4.17.20"],
            {"module": "lodash", "ecosystem": "npm", "installed_version": "4.17.20"},
            False,
        ),
        # no module stated: the purl's package fills it
        (
            {"ecosystem": "npm"},
            ["pkg:npm/lodash@4.17.20"],
            {"module": "lodash", "ecosystem": "npm", "installed_version": "4.17.20"},
            False,
        ),
        # the report's own spellings agree in canonical form: `PyPI` / `Example_Pkg`
        (
            {"module": "Example_Pkg", "ecosystem": "PyPI"},
            ["pkg:pypi/example-pkg@1.0"],
            {"module": "Example_Pkg", "ecosystem": "PyPI", "installed_version": "1.0"},
            False,
        ),
        # no module, but another ecosystem: a conflict, nothing filled
        ({"ecosystem": "pypi"}, ["pkg:npm/lodash@4.17.20"], {"ecosystem": "pypi"}, True),
        # same package, another version: a conflict, the record's version stands alone
        (
            {"module": "lodash", "ecosystem": "npm", "installed_version": "4.17.21"},
            ["pkg:npm/lodash@4.17.20"],
            {"module": "lodash", "ecosystem": "npm", "installed_version": "4.17.21"},
            True,
        ),
        # another package: a conflict, its version never reaches the record
        ({"module": "foo"}, ["pkg:npm/bar@2.0.0"], {"module": "foo"}, True),
        # a distro package: the namespace is the distribution, never part of the module
        (
            {"module": "libfoo"},
            ["pkg:rpm/distro-a/libfoo@1.2-3"],
            {
                "module": "libfoo",
                "ecosystem": "rpm",
                "installed_version": "1.2-3",
                "distribution": "distro-a",
            },
            False,
        ),
        # the block's purl and a location name two distributions: nothing filled
        (
            {"module": "libfoo"},
            ["pkg:rpm/distro-a/libfoo", "pkg:rpm/distro-b/libfoo@1.2-3"],
            {"module": "libfoo"},
            True,
        ),
        # two location purls name two packages: nothing filled, no row picks one
        (
            {"ecosystem": "npm"},
            ["pkg:npm/lodash@4.17.20", "pkg:npm/underscore@1.13.6"],
            {"ecosystem": "npm"},
            True,
        ),
        # a purl of a type with no ecosystem never lends its version to another purl's package
        ({}, ["pkg:npm/http", "pkg:pub/http@1.2.0"], {}, True),
    ],
    ids=[
        "fills-version",
        "fills-module",
        "canonical-spellings",
        "ecosystem-mismatch",
        "version-mismatch",
        "other-package",
        "rpm",
        "two-distributions",
        "two-location-packages",
        "unmapped-type",
    ],
)
def test_a_report_purl_fills_only_the_package_it_names(
    record: dict[str, str], purls: list[str], filled: dict[str, str], conflict: bool
) -> None:
    # qodo-for-traust-sci a4c08980, 1c73d4c1, abbc81e6, a4a6db96 / qodo-code-review "Triage can dismiss the
    # wrong package" and "Purl fill rule test only pins wording": each case the rule decides,
    # with Core's purl parser and stored package spelling
    assert _purl_fill(record, *purls) == (filled, conflict)
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert "Parse every package URL the record carries (`dependency.purl`, a top-level" in normalize
    assert (
        "Every field two of them state must agree: the module by 1b's package identity (its "
        "stored spelling), the ecosystem by `ecosystem_key`, the distribution as written"
        in normalize
    )
    assert "a record that names no module takes the purls' package" in normalize
    assert "A purl whose type 1b maps to no ecosystem names a package triage can't compare" in (
        normalize
    )
    assert "they fill nothing, `distribution` included, and `identity_conflict: true` is set" in (
        normalize
    )


# --- qodo-code-review "Tests miss fork deduplication failures" --------------------------------


_FORK_LAG_CITATION = "fork-advisory-lag:/tmp/example-fork-advisory-lag.json"


def _working_fork(record: dict[str, Any]) -> bool:
    """1b's working-state `fork` for a report record, then 1c: the marker, or the pre-marker
    citation shape (a fork-advisory-lag citation and no impact fields), cleared only by a fork
    check that ran on a complete identity and found no such upstream."""
    dependency = record["dependency"]
    pre_marker = any(s.startswith("fork-advisory-lag:") for s in record.get("source_findings", []))
    impact_fields = {"classification", "evidence_level", "impact_artifact", "gap"} & set(dependency)
    fork = dependency.get("fork") is True or (pre_marker and not impact_fields)
    return fork and not record.get("fork_uncorroborated", False)


def _package_only_key(record: dict[str, Any]) -> tuple[Any, ...]:
    """2a's package-only identity as the skill states it: advisory, canonical ecosystem, module,
    installed version and the working-state fork, never the raw marker."""
    dependency = record["dependency"]
    return (
        dependency["advisory"],
        dependency["ecosystem"].lower(),
        dependency["module"],
        dependency["installed_version"],
        _working_fork(record),
    )


_IMPORT = {
    "dependency": {
        "advisory": "GHSA-aaaa-bbbb-cccc",
        "ecosystem": "go",
        "module": "example.org/upstreamorg/widget",
        "installed_version": "v1.2.0",
    }
}


@pytest.mark.parametrize(
    ("other", "merges"),
    [
        # two imports of one package version: one finding
        ({"dependency": dict(_IMPORT["dependency"])}, True),
        # a marked fork of the same package: never merged with the import
        ({"dependency": {**_IMPORT["dependency"], "fork": True}}, False),
        # a pre-marker fork report (citation, no impact fields), spelled `Go`: still a fork
        (
            {
                "dependency": {**_IMPORT["dependency"], "ecosystem": "Go"},
                "source_findings": [_FORK_LAG_CITATION],
            },
            False,
        ),
        # a pre-marker claim 1c's fork check didn't corroborate: the import it names
        (
            {
                "dependency": dict(_IMPORT["dependency"]),
                "source_findings": [_FORK_LAG_CITATION],
                "fork_uncorroborated": True,
            },
            True,
        ),
        # a citation beside an impact row isn't the pre-marker shape: an import
        (
            {
                "dependency": {**_IMPORT["dependency"], "classification": "affected"},
                "source_findings": [_FORK_LAG_CITATION],
            },
            True,
        ),
    ],
    ids=["two-imports", "marked-fork", "pre-marker-fork", "uncorroborated", "impact-row"],
)
def test_package_only_dedupe_keeps_a_fork_apart_from_its_import(
    other: dict[str, Any], merges: bool
) -> None:
    # qodo-code-review "Tests miss fork deduplication failures": the wording pins alone would pass
    # if triage keyed on the raw marker. Each case runs the identity the skill states, so a
    # corroborated pre-marker fork never lands in the import's cluster
    assert (_package_only_key(_IMPORT) == _package_only_key(other)) is merges
    package_only = _flat(_section(TRIAGE, "### Package-only advisory findings"))
    assert "never the raw `dependency.fork` marker" in package_only
    normalize = _flat(_section(TRIAGE, "### 1b. Normalize fields"))
    assert (
        "counts as a fork when its `source_findings` names the `fork-advisory-lag` artifact and "
        "its `dependency` carries no `classification`, `evidence_level`, `impact_artifact` or "
        "`gap`" in normalize
    )
    locate = _flat(_section(TRIAGE, "### 1c. Locate the target codebase"))
    assert "set working-state `fork: false` and `fork_uncorroborated: true`" in locate
