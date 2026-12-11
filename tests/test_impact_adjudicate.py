"""`traust impact adjudicate` end to end on traust-core: a commit's scanner matches filed by its
impact rows, in the report's own shapes (CVSS plan step 4, D7, D8)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from traust_core.v1.models.dependencies import MatchDependency
from traust_core.v1.providers.base import Acquisition, Readiness, Result
from traust_core.v1.providers.forge_archive import ArchiveCheckout
from traust_core.v1.providers.mirror import MirrorCheckout
from traust_core.v1.providers.sources import CheckoutRequest, Workspace
from traust_core.v1.providers.syft import SyftSbom

from tests.test_impact_doors import LODASH, REPO, SHA, home, run, sbom
from traust.cli import impact

# the re-pin signal: a traust-core carrying traust-contracts#213 and traust-core#582, whose
# adjudicator writes dependency.gap and leaves a no-row match unclassified
CORE_CARRIES_GAP = "gap" in MatchDependency.model_fields

__all__ = ["home"]


def scanned(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, version: str) -> None:
    """The commit's manifest SBOM as a scan records it (with its coverage), lodash at
    `version`; the checkout holds no other manifest."""
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)

    def checkout(self: Any, request: CheckoutRequest) -> Result[Workspace]:
        workspace = Workspace(repo=request.repo, sha=request.ref, path=tree, provider=self.name)
        return Result(
            workspace, Acquisition(provider="forge-archive", acquired_at=datetime.now(UTC))
        )

    def acquire(self: Any, request: Any) -> Result[bytes]:
        raw = sbom(tmp_path, version).read_bytes()
        return Result(
            raw, Acquisition(provider="syft", acquired_at=datetime.now(UTC), version="1.51.1")
        )

    monkeypatch.setattr(SyftSbom, "check", lambda self: Readiness(ready=True))
    monkeypatch.setattr(SyftSbom, "acquire", acquire)
    monkeypatch.setattr(ArchiveCheckout, "checkout", checkout)
    monkeypatch.setattr(ArchiveCheckout, "release", lambda self, workspace: None)


def osv(tmp_path: Path, *candidates: dict[str, Any]) -> Path:
    path = tmp_path / "osv.json"
    path.write_text(json.dumps({"provenance": {"status": "complete"}, "candidates": candidates}))
    return path


def candidate(version: str, basis: str = "locked") -> dict[str, Any]:
    return {
        "osv_id": LODASH.identifier,
        "ecosystem": "npm",
        "package": "lodash",
        "found_version": version,
        "version_basis": basis,
    }


def adjudicate(home: Path, *argv: str) -> tuple[int, dict[str, Any]]:
    rc, out = run(impact.adjudicate, home, "--repo-url", REPO, "--sha", SHA, *argv)
    return rc, json.loads(out) if out.strip() else {}


def test_an_out_of_range_match_is_a_not_affected_entry_once_analysed(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.21")
    assert run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)[0] == 0
    scans = osv(tmp_path, candidate("4.17.21"))
    rc, before = adjudicate(home, "--osv", str(scans))
    assert (rc, before["status"]) == (0, "not_analysed")  # never recorded as an analysis that ran
    [finding] = before["findings"]  # no recorded analysis yet: never eliminated
    assert finding["unverified"] is True and before["not_affected"] == []
    rc, after = adjudicate(home, "--osv", str(scans), "--analyze")
    assert rc == 0
    assert after["analyzed"] == [{"advisory": LODASH.identifier, "status": "1 recorded"}]
    [entry] = after["not_affected"]
    # the entry is the contract's shape; its advisory's other names sit beside it
    assert set(entry) == {"dependency", "rationale"}
    assert entry["dependency"]["advisory"] in after["not_affected_aliases"]
    assert after["findings"] == []
    assert entry["dependency"]["classification"] == "version_not_in_range"
    assert entry["dependency"]["impact_artifact"]
    assert entry["dependency"]["installed_version"] == "4.17.21"
    assert entry["rationale"]


def test_an_in_range_match_is_an_unverified_finding_and_a_floor_is_a_lead(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    scans = osv(tmp_path, candidate("4.17.20"), candidate("4.0.0", "manifest-floor"))
    rc, doc = adjudicate(home, "--osv", str(scans), "--analyze")
    assert rc == 0
    [finding] = doc["findings"]
    assert finding["dependency"]["classification"] == "likely_affected"
    assert finding["dependency"]["fixed_version"] == "4.17.21"
    assert (finding["unverified"], finding["scanners"]) == (True, ["osv-scanner"])
    [lead] = doc["leads"]
    assert (lead["version_basis"], lead["declared_version"], lead["reason"]) == (
        "manifest-floor",
        "4.0.0",
        "no_installed_version",
    )
    # the report's own dependency_audit entry shape, nothing more
    [entry] = doc["dependency_audit"]
    assert set(entry) == {"package", "version", "status", "notes"}
    assert (entry["package"], entry["version"]) == ("lodash", "4.0.0")
    assert "no_installed_version" in entry["notes"]


def test_an_sbom_given_as_a_document_leaves_coverage_unknown(home: Path, tmp_path: Path) -> None:
    run(impact.sbom, home, str(sbom(tmp_path, "4.17.21")), "--repo-url", REPO, "--sha", SHA)
    rc, doc = adjudicate(home, "--osv", str(osv(tmp_path, candidate("4.17.21"))), "--analyze")
    assert rc == 0
    [finding] = doc["findings"]
    assert finding["gap"] == "coverage_unknown"  # no scan's coverage: never read as clean


def test_the_command_refuses_without_a_scanner_output_or_with_scan_alone(home: Path) -> None:
    with pytest.raises(SystemExit):
        run(impact.adjudicate, home, "--repo-url", REPO, "--sha", SHA)
    with pytest.raises(SystemExit):
        run(impact.adjudicate, home, "--repo-url", REPO, "--sha", SHA, "--osv", "x", "--scan")


def test_an_analysis_that_cannot_run_degrades_the_run_but_files_every_match(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    unknown = dict(candidate("4.17.20"), osv_id="GHSA-zzzz-zzzz-zzzz")
    rc, doc = adjudicate(
        home, "--osv", str(osv(tmp_path, candidate("4.17.20"), unknown)), "--analyze"
    )
    assert rc == 3  # degraded, as the adapters
    assert doc["status"] == "degraded"
    assert {a["advisory"]: a["status"].split(":")[0] for a in doc["analyzed"]} == {
        LODASH.identifier: "1 recorded",
        "GHSA-zzzz-zzzz-zzzz": "not analysed",
    }
    assert len(doc["findings"]) == 2  # the unanalysed match is still a finding


def test_a_failing_analysis_never_loses_the_adjudication(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)

    def fails(*_: object, **__: object) -> list[Any]:
        raise OSError("the forge refused the clone")

    monkeypatch.setattr(impact, "_analyze_commit", fails)
    rc, doc = adjudicate(home, "--osv", str(osv(tmp_path, candidate("4.17.20"))), "--analyze")
    assert rc == 3
    [finding] = doc["findings"]
    assert finding["unverified"] is True
    assert "forge refused" in doc["analyzed"][0]["status"]


def two_advisories_to_scan(
    home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    clone_fails: bool = False,
    release_fails: bool = False,
) -> tuple[list[str], Path]:
    """Two advisories on lodash 4.17.20 that the SBOM leaves undecided, so `--scan` checks the
    commit out; returns the checkouts attempted and the scanner output."""
    from tests.test_impact_doors import Lookup

    other = LODASH.model_copy(update={"identifier": "GHSA-aaaa-bbbb-cccc"})
    served = {LODASH.identifier: LODASH, other.identifier: other}

    def record(self: Any, identifier: str) -> Any:
        when = datetime.now(UTC)
        return Result(served.get(identifier), Acquisition(provider="osv", acquired_at=when))

    monkeypatch.setattr(Lookup, "record", record)
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    clones: list[str] = []
    tree = tmp_path / "scan-tree"
    tree.mkdir()

    def counted(self: Any, request: CheckoutRequest) -> Any:
        clones.append(str(request.ref))
        if clone_fails:
            raise OSError("the forge timed out")
        workspace = Workspace(repo=request.repo, sha=request.ref, path=tree, provider=self.name)
        return Result(workspace, Acquisition(provider="mirror", acquired_at=datetime.now(UTC)))

    def release(self: Any, workspace: Any) -> None:
        if release_fails:
            raise OSError("workspace busy")

    for provider in (ArchiveCheckout, MirrorCheckout):
        monkeypatch.setattr(provider, "checkout", counted)
        monkeypatch.setattr(provider, "release", release)
    second = dict(candidate("4.17.20"), osv_id=other.identifier)
    return clones, osv(tmp_path, candidate("4.17.20"), second)


def test_scan_clones_the_commit_once_for_every_advisory(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clones, scans = two_advisories_to_scan(home, tmp_path, monkeypatch)
    rc, doc = adjudicate(home, "--osv", str(scans), "--analyze", "--scan")
    assert [a["status"] for a in doc["analyzed"]] == ["1 recorded", "1 recorded"], doc["analyzed"]
    assert rc == 0
    assert clones == [SHA]  # one checkout for both advisories


def test_a_failed_clone_is_tried_once_for_every_advisory(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clones, scans = two_advisories_to_scan(home, tmp_path, monkeypatch, clone_fails=True)
    rc, doc = adjudicate(home, "--osv", str(scans), "--analyze", "--scan")
    assert (rc, doc["status"]) == (3, "degraded")
    assert clones == [SHA]  # the second advisory reuses the failure, never re-clones
    assert all("timed out" in a["status"] for a in doc["analyzed"])


def test_a_failed_release_never_loses_the_adjudication(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, scans = two_advisories_to_scan(home, tmp_path, monkeypatch, release_fails=True)
    rc, doc = adjudicate(home, "--osv", str(scans), "--analyze", "--scan")
    assert (rc, doc["status"]) == (0, "complete")
    assert len(doc["findings"]) == 2
    assert "release failed" in capsys.readouterr().err


def test_a_failed_analysis_never_eliminates_on_what_was_recorded_before(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.21")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    scans = str(osv(tmp_path, candidate("4.17.21")))
    assert adjudicate(home, "--osv", scans, "--analyze")[1]["not_affected"]

    def fails(*_: object, **__: object) -> list[Any]:
        raise OSError("recording the second package failed")

    monkeypatch.setattr(impact, "_analyze_commit", fails)
    rc, doc = adjudicate(home, "--osv", scans, "--analyze")
    assert (rc, doc["status"], doc["not_affected"]) == (3, "degraded", [])
    [finding] = doc["findings"]
    assert (finding["unverified"], finding["gap"]) == (True, "undetermined")


def _store_counts(home: Path) -> tuple[int, int, bool]:
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

    from traust.context import load

    with SqlTraustUnitOfWork(load(home).database) as uow:
        repo = uow.repositories.find_by_url(REPO)
        refs = len(uow.repository_refs.list_for(repo.id)) if repo and repo.id else 0
        return (
            (1 if repo else 0),
            refs,
            uow.advisories.find_by_identifier(LODASH.identifier) is not None,
        )


def test_read_only_files_a_held_commits_matches_and_writes_nothing(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    before = _store_counts(home)
    rc, doc = adjudicate(home, "--read-only", "--osv", str(osv(tmp_path, candidate("4.17.20"))))
    assert (rc, doc["status"]) == (0, "not_analysed")
    [finding] = doc["findings"]
    if CORE_CARRIES_GAP:
        # traust-core#582: no impact row, no classification (docs/report-structure.md)
        assert "classification" not in finding["dependency"]
    else:  # the pinned Core still files a no-row match at the manifest's likely_affected
        assert finding["dependency"]["classification"] == "likely_affected"
    assert _store_counts(home) == before == (1, 1, False)  # no repo, ref or advisory kept


def test_read_only_never_registers_a_commit_core_does_not_hold(home: Path, tmp_path: Path) -> None:
    rc, doc = adjudicate(home, "--read-only", "--osv", str(osv(tmp_path, candidate("4.17.20"))))
    assert rc != 0 and doc == {}
    assert _store_counts(home) == (0, 0, False)


def test_read_only_refuses_to_analyse(home: Path, tmp_path: Path) -> None:
    scans = str(osv(tmp_path, candidate("4.17.20")))
    for flags in (["--analyze"], ["--analyze", "--scan"]):
        with pytest.raises(SystemExit):
            run(
                impact.adjudicate,
                home,
                "--repo-url",
                REPO,
                "--sha",
                SHA,
                "--read-only",
                "--osv",
                scans,
                *flags,
            )


def test_an_eliminated_match_names_its_advisorys_aliases_beside_the_entry() -> None:
    import uuid

    from traust_core.v1.models.dependencies import (
        MatchAdjudication,
        MatchAdjudications,
        MatchDependency,
        MatchOutcome,
        MatchScanner,
    )
    from traust_core.v1.models.vocabulary import Ecosystem, ImpactClassification

    eliminated = MatchAdjudication(
        dependency=MatchDependency(
            advisory="CVE-2023-30861",
            module="flask",
            ecosystem=Ecosystem.PYPI,
            installed_version="3.0.0",
            classification=ImpactClassification.VERSION_NOT_IN_RANGE,
            impact_artifact=str(uuid.uuid4()),
        ),
        aliases=("GHSA-m2qf-hxjv-5gpq",),
        scanners=(MatchScanner.OSV,),
        outcome=MatchOutcome.NOT_AFFECTED,
        unverified=False,
        rationale="outside the range",
    )
    doc = impact._adjudication_doc(
        MatchAdjudications(repository_ref_id=uuid.uuid4(), results=(eliminated,)), None
    )
    [entry] = doc["not_affected"]
    assert set(entry) == {"dependency", "rationale"}  # copied verbatim into the contract's entry
    # a candidate naming the GHSA finds the CVE-named elimination
    assert doc["not_affected_aliases"] == {"CVE-2023-30861": ["GHSA-m2qf-hxjv-5gpq"]}


def test_the_same_scans_in_any_order_emit_byte_identical_output(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # what the audits copy into a recorded report must be byte-stable across retries
    _, scans = two_advisories_to_scan(home, tmp_path, monkeypatch)
    doc = json.loads(scans.read_text())
    doc["candidates"].append(candidate("4.0.0", "manifest-floor"))
    assert adjudicate(home, "--osv", str(scans), "--analyze")[0] == 0  # analyses recorded once
    outputs = []
    for order in (doc["candidates"], list(reversed(doc["candidates"]))):
        path = tmp_path / f"osv-{len(outputs)}.json"
        path.write_text(json.dumps({**doc, "candidates": order}))
        out = tmp_path / f"adj-{len(outputs)}.json"
        assert adjudicate(home, "--osv", str(path), "-o", str(out))[0] == 0
        outputs.append(out.read_bytes())
    first, second = outputs
    assert len(json.loads(first)["findings"]) == 2
    assert first == second


def test_analyses_run_in_advisory_order_whatever_order_the_scans_list_them(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, scans = two_advisories_to_scan(home, tmp_path, monkeypatch)
    doc = json.loads(scans.read_text())
    scans.write_text(json.dumps({**doc, "candidates": list(reversed(doc["candidates"]))}))
    rc, out = adjudicate(home, "--osv", str(scans), "--analyze")
    assert rc == 0
    names = [a["advisory"] for a in out["analyzed"]]
    assert names == sorted(names) and len(names) == 2


def test_two_eliminations_of_one_advisory_keep_every_alias() -> None:
    import uuid

    from traust_core.v1.models.dependencies import (
        MatchAdjudication,
        MatchAdjudications,
        MatchDependency,
        MatchOutcome,
        MatchScanner,
    )
    from traust_core.v1.models.vocabulary import Ecosystem, ImpactClassification

    def eliminated(module: str, aliases: tuple[str, ...]) -> MatchAdjudication:
        return MatchAdjudication(
            dependency=MatchDependency(
                advisory="CVE-2026-0001",
                module=module,
                ecosystem=Ecosystem.NPM,
                installed_version="1.0.0",
                classification=ImpactClassification.VERSION_NOT_IN_RANGE,
                impact_artifact=str(uuid.uuid4()),
            ),
            aliases=aliases,
            scanners=(MatchScanner.OSV,),
            outcome=MatchOutcome.NOT_AFFECTED,
            unverified=False,
            rationale="outside the range",
        )

    results = (eliminated("a", ("GHSA-aaaa-aaaa-aaaa",)), eliminated("b", ("GHSA-bbbb-bbbb-bbbb",)))
    doc = impact._adjudication_doc(
        MatchAdjudications(repository_ref_id=uuid.uuid4(), results=results), None
    )
    assert doc["not_affected_aliases"] == {
        "CVE-2026-0001": ["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"]
    }


def failed_osv(tmp_path: Path) -> Path:
    """`traust adapters osv` over a lockfile-less checkout: the run found nothing to scan."""
    path = tmp_path / "osv-failed.json"
    failure = {"status": "coverage_unknown", "detail": "no package source (exit 128)"}
    path.write_text(
        json.dumps({"metadata": {"status": "failed", "failure": failure}, "candidates": []})
    )
    return path


def grype(tmp_path: Path, version: str) -> Path:
    path = tmp_path / "grype.json"
    match = {
        "vulnerability": {"id": LODASH.identifier},
        "artifact": {"purl": f"pkg:npm/lodash@{version}"},
    }
    path.write_text(json.dumps({"matches": [match]}))
    return path


def test_a_failed_osv_scan_is_a_coverage_gap_and_the_other_scanners_are_still_filed(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    rc, doc = adjudicate(
        home, "--osv", str(failed_osv(tmp_path)), "--grype", str(grype(tmp_path, "4.17.20"))
    )
    assert rc == 3  # never clean, never refused
    [finding] = doc["findings"]
    assert finding["scanners"] == ["sbom-grype"] and finding["unverified"] is True
    [gap] = doc["coverage_gaps"]
    assert set(gap) == {"tool", "system", "reason"}  # the report's coverage_gaps entry
    assert gap["tool"] == "osv-scanner" and gap["reason"].startswith("coverage_unknown: ")
    assert doc["scanner_gaps"] == [
        {"scanner": "osv-scanner", "gap": "coverage_unknown", "failure": "coverage_unknown"}
    ]


def test_a_failed_osv_scan_alone_is_its_gap_never_zero_findings(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    rc, doc = adjudicate(home, "--read-only", "--osv", str(failed_osv(tmp_path)))
    assert (rc, doc["findings"], len(doc["coverage_gaps"])) == (3, [], 1)
    rc, clean = adjudicate(home, "--read-only", "--osv", str(osv(tmp_path, candidate("4.17.20"))))
    assert (rc, clean["coverage_gaps"], clean["scanner_gaps"]) == (0, [], [])


def test_a_scanner_gap_beside_analyses_that_all_ran_is_a_complete_usable_output(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanned(monkeypatch, tmp_path, "4.17.20")
    run(impact.sbom, home, "--repo-url", REPO, "--sha", SHA)
    out = tmp_path / "adjudication.json"
    rc, _ = adjudicate(
        home,
        "--osv",
        str(failed_osv(tmp_path)),
        "--grype",
        str(grype(tmp_path, "4.17.20")),
        "--analyze",
        "-o",
        str(out),
    )
    doc = json.loads(out.read_text())
    assert (rc, doc["status"]) == (3, "complete")  # every analysis ran; the OSV input didn't
    assert doc["analyzed"] == [{"advisory": LODASH.identifier, "status": "1 recorded"}]
    [finding] = doc["findings"]
    assert finding["scanners"] == ["sbom-grype"]
    assert [g["tool"] for g in doc["coverage_gaps"]] == ["osv-scanner"]
