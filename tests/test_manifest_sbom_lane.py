"""The `manifest_sbom` asset: its materializer's answer to each door outcome, and the CLI end to
end on traust-core (SQLite) with the forge archive and syft stubbed."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from traust_core.v1.errors import ConfigError, ConflictError, ServiceError, ValidationError
from traust_core.v1.models.assessment import Assessment, AssessmentKind
from traust_core.v1.models.inventory import RepositoryRef
from traust_core.v1.models.operations import AssetRequest, JobResult, OrderReason, WorkerId
from traust_core.v1.models.values import HttpsRepoUrl
from traust_core.v1.providers.base import Acquisition, Readiness, Result
from traust_core.v1.providers.forge_archive import ArchiveCheckout
from traust_core.v1.providers.sources import CheckoutRequest, Workspace
from traust_core.v1.providers.syft import SyftSbom
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

from tests.test_impact_doors import REPO, SHA, home, run, sbom
from traust.cli import impact
from traust.context import load
from traust.ops.materializers import ManifestSbomMaterializer

__all__ = ["home"]

HOSTS = ("github.com",)
SBOM_ID = UUID(int=9)
ORDER = UUID(int=10)
WORKER = WorkerId("worker:snapshot")


class Exposure:
    def __init__(self, outcome: Exception | None = None) -> None:
        self.outcome, self.asked = outcome, []

    def manifest_scan_due(self, refs: Any) -> set[UUID]:
        # core's answer, for a fake with no coverage records: what has no SBOM yet, plus what a
        # test marks as recorded by an older probe
        return {r.id for r in refs if r.manifest_sbom_id is None or getattr(r, "old_probe", False)}

    def record_manifest_sbom(self, repository_ref_id: UUID, **claim: Any) -> Any:
        self.asked.append((repository_ref_id, claim))
        if self.outcome is not None:
            raise self.outcome
        return type("Sbom", (), {"id": SBOM_ID})


class Portfolio:
    def __init__(self, known: bool = True, observed: bool = True) -> None:
        self.known, self.observed = known, observed

    def find_repository(self, url: HttpsRepoUrl) -> Any:
        return type("Repo", (), {"id": UUID(int=7)}) if self.known else None

    def tracked_refs_of(self, repository_id: UUID) -> list[Any]:
        return (
            [type("Head", (), {"id": UUID(int=8), "manifest_sbom_id": None})]
            if self.observed
            else []
        )


class Services:
    def __init__(self, exposure: Exposure, **portfolio: bool) -> None:
        self.exposure, self.portfolio = exposure, Portfolio(**portfolio)


def materialize(services: Services, partition: str = REPO) -> JobResult:
    materializer = ManifestSbomMaterializer(services, HOSTS)  # type: ignore[arg-type]
    return materializer.materialize(
        AssetRequest(asset="manifest_sbom", run_id=str(ORDER), partition=partition),
        worker=WORKER,
        lease_generation=17,
    )


@pytest.mark.parametrize(
    ("outcome", "want"),
    [
        (None, JobResult.succeeded(written=(str(SBOM_ID),))),
        (ServiceError("archive: HTTP 404", status=404), JobResult.partly({"unreachable": 1})),
        (
            ServiceError("archive: HTTP 401", status=401),
            JobResult.failed(OrderReason.SOURCE_UNAVAILABLE),
        ),
        (
            ServiceError("the kept files exceed the workspace cap"),
            JobResult.failed(OrderReason.SOURCE_UNAVAILABLE),
        ),
        (
            ConfigError("forge_tokens.github.com names unset variable"),
            JobResult.failed(OrderReason.BAD_REQUEST),
        ),
        (
            ValidationError("unsafe archive member '/etc/x'"),
            JobResult.partly({"error": 1}),
        ),
        (ConflictError("stale lease generation"), JobResult.failed(OrderReason.RUNNER_CRASHED)),
    ],
    ids=[
        "recorded",
        "gone",
        "no access",
        "over cap",
        "not configured",
        "unsafe archive",
        "lost lease",
    ],
)
def test_the_materializer_answers_each_door_outcome(
    outcome: Exception | None, want: JobResult
) -> None:
    exposure = Exposure(outcome)
    assert materialize(Services(exposure)) == want
    assert exposure.asked == [
        (UUID(int=8), {"run_order_id": ORDER, "worker": WORKER, "lease_generation": 17})
    ]


@pytest.mark.parametrize(
    ("partition", "portfolio", "want"),
    [
        (REPO, {"known": False}, JobResult.refused(OrderReason.NOT_FOUND)),
        (REPO, {"observed": False}, JobResult.refused(OrderReason.NOT_FOUND)),
        ("https://x.io/a/b", {}, JobResult.failed(OrderReason.BAD_REQUEST)),
    ],
    ids=["outside the inventory", "head never observed", "unknown host"],
)
def test_the_materializer_refuses_before_fetching(
    partition: str, portfolio: dict[str, bool], want: JobResult
) -> None:
    exposure = Exposure()
    assert materialize(Services(exposure, **portfolio), partition) == want
    assert exposure.asked == []


def test_the_cli_records_the_observed_heads_sbom_once(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = load(home)
    services = core.services()
    repo = services.portfolio.register_repository(HttpsRepoUrl.parse(REPO, HOSTS), False)
    assert repo.id is not None
    with SqlTraustUnitOfWork(core.database) as uow:
        head = uow.repository_refs.add(
            RepositoryRef(
                repository_id=repo.id, name="main", kind="branch", is_default=True, sha=SHA
            )
        )
        assert head.id is not None
        uow.assessments.add(  # its observation: what makes it the observed head
            Assessment(
                repository_ref_id=head.id,
                kind=AssessmentKind.REPO_STATE,
                status="completed",
                assessor="test",
                assessor_version="1",
                occurred_at=datetime.now(UTC),
            )
        )
        uow.commit()
    fetched: list[CheckoutRequest] = []

    def checkout(self: Any, request: CheckoutRequest) -> Result[Workspace]:
        fetched.append(request)
        workspace = Workspace(repo=request.repo, sha=request.ref, path=tmp_path, provider=self.name)
        return Result(
            workspace, Acquisition(provider="forge-archive", acquired_at=datetime.now(UTC))
        )

    def acquire(self: Any, request: Any) -> Result[bytes]:
        raw = sbom(tmp_path, "4.17.20").read_bytes()
        return Result(
            raw, Acquisition(provider="syft", acquired_at=datetime.now(UTC), version="1.0.0")
        )

    monkeypatch.setattr(SyftSbom, "check", lambda self: Readiness(ready=True))
    monkeypatch.setattr(SyftSbom, "acquire", acquire)
    monkeypatch.setattr(ArchiveCheckout, "checkout", checkout)
    monkeypatch.setattr(ArchiveCheckout, "release", lambda self, workspace: None)
    first = run(impact.manifest_sbom, home, "--repo", REPO)
    again = run(impact.manifest_sbom, home, "--repo", REPO)
    assert first[0] == again[0] == 0
    assert json.loads(first[1])["outcome"] == "succeeded"
    assert len(fetched) == 1  # the head has its SBOM: the second run is a lookup
    with SqlTraustUnitOfWork(core.database) as uow:
        assert uow.repository_refs.get(head.id).manifest_sbom_id is not None  # type: ignore[arg-type]


def test_the_cli_records_every_tracked_heads_sbom(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = load(home)
    services = core.services()
    repo = services.portfolio.register_repository(HttpsRepoUrl.parse(REPO, HOSTS), False)
    assert repo.id is not None
    with SqlTraustUnitOfWork(core.database) as uow:
        for name in ("main", "release-4.16"):
            uow.repository_refs.add(
                RepositoryRef(
                    repository_id=repo.id,
                    name=name,
                    kind="branch",
                    is_default=name == "main",
                    sha=SHA,
                )
            )
        uow.commit()
    fetched: list[CheckoutRequest] = []

    def checkout(self: Any, request: CheckoutRequest) -> Result[Workspace]:
        fetched.append(request)
        workspace = Workspace(repo=request.repo, sha=request.ref, path=tmp_path, provider=self.name)
        return Result(
            workspace, Acquisition(provider="forge-archive", acquired_at=datetime.now(UTC))
        )

    def acquire(self: Any, request: Any) -> Result[bytes]:
        raw = sbom(tmp_path, "4.17.20").read_bytes()
        return Result(
            raw, Acquisition(provider="syft", acquired_at=datetime.now(UTC), version="1.0.0")
        )

    monkeypatch.setattr(SyftSbom, "check", lambda self: Readiness(ready=True))
    monkeypatch.setattr(SyftSbom, "acquire", acquire)
    monkeypatch.setattr(ArchiveCheckout, "checkout", checkout)
    monkeypatch.setattr(ArchiveCheckout, "release", lambda self, workspace: None)
    first = run(impact.manifest_sbom, home, "--repo", REPO)
    again = run(impact.manifest_sbom, home, "--repo", REPO)
    assert first[0] == again[0] == 0
    assert json.loads(first[1])["outcome"] == "succeeded"
    assert len(fetched) == 2  # one archive per tracked line; re-runs are lookups
    with SqlTraustUnitOfWork(core.database) as uow:
        heads = uow.repository_refs.list_lines(repo.id)
    assert all(head.manifest_sbom_id is not None for head in heads)


def test_a_bad_head_archive_degrades_that_head_not_the_walk() -> None:
    heads = [
        type("Head", (), {"id": UUID(int=1), "manifest_sbom_id": None}),
        type("Head", (), {"id": UUID(int=2), "manifest_sbom_id": None}),
    ]

    class TwoHeadPortfolio(Portfolio):
        def tracked_refs_of(self, repository_id: UUID) -> list[Any]:
            return heads

    bad_archive = ValidationError("unsafe archive member '/etc/x'")

    class FirstHeadFails(Exposure):
        def record_manifest_sbom(self, repository_ref_id: UUID, **claim: Any) -> Any:
            if repository_ref_id == UUID(int=1):
                raise bad_archive
            return super().record_manifest_sbom(repository_ref_id, **claim)

    failing = FirstHeadFails()
    services = Services(failing)  # type: ignore[arg-type]
    services.portfolio = TwoHeadPortfolio()  # type: ignore[assignment]
    result = ManifestSbomMaterializer(services, HOSTS).materialize(  # type: ignore[arg-type]
        AssetRequest(asset="manifest_sbom", run_id=str(ORDER), partition=REPO),
        worker=WORKER,
        lease_generation=17,
    )
    assert result == JobResult.partly({"error": 1}, (str(SBOM_ID),))
    # the walk continued: head 2 recorded after head 1, under the order's claim
    assert failing.asked == [
        (UUID(int=2), {"run_order_id": ORDER, "worker": WORKER, "lease_generation": 17})
    ]


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (ServiceError("archive: HTTP 401", status=401), OrderReason.SOURCE_UNAVAILABLE),
        (ConfigError("forge_tokens.github.com names unset variable"), OrderReason.BAD_REQUEST),
        (ConflictError("stale lease generation"), OrderReason.RUNNER_CRASHED),
    ],
    ids=["source unavailable", "not configured", "lost lease"],
)
def test_a_failed_walk_still_names_the_sboms_it_recorded(
    error: Exception, reason: OrderReason
) -> None:
    # Head 1 is recorded before head 2 fails: the failed result keeps naming head 1's SBOM.
    heads = [
        type("Head", (), {"id": UUID(int=1), "manifest_sbom_id": None}),
        type("Head", (), {"id": UUID(int=2), "manifest_sbom_id": None}),
    ]

    class TwoHeadPortfolio(Portfolio):
        def tracked_refs_of(self, repository_id: UUID) -> list[Any]:
            return heads

    class SecondHeadFails(Exposure):
        def record_manifest_sbom(self, repository_ref_id: UUID, **claim: Any) -> Any:
            if repository_ref_id == UUID(int=2):
                raise error
            return super().record_manifest_sbom(repository_ref_id, **claim)

    services = Services(SecondHeadFails())  # type: ignore[arg-type]
    services.portfolio = TwoHeadPortfolio()  # type: ignore[assignment]
    result = materialize(services)
    assert (result.outcome, result.reason, result.written) == (
        JobResult.failed(reason).outcome,
        reason,
        (str(SBOM_ID),),
    )


def test_a_head_an_older_probe_scanned_is_rescanned_and_a_current_one_is_not() -> None:
    heads = [
        type("Head", (), {"id": UUID(int=1), "manifest_sbom_id": SBOM_ID, "old_probe": True}),
        type("Head", (), {"id": UUID(int=2), "manifest_sbom_id": SBOM_ID}),
    ]

    class TwoHeadPortfolio(Portfolio):
        def tracked_refs_of(self, repository_id: UUID) -> list[Any]:
            return heads

    services = Services(Exposure())
    services.portfolio = TwoHeadPortfolio()
    assert materialize(services) == JobResult.succeeded(written=(str(SBOM_ID),))
    assert [ref for ref, _ in services.exposure.asked] == [UUID(int=1)]


def test_a_head_that_moves_mid_pass_reads_stale_until_the_next_pass(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # foundry P10: the pass records the head it walked; a head observed while the archive was
    # being read is the line's new head, without an SBOM: the read calls it stale, and the next
    # pass records it
    core = load(home)
    services = core.services()
    repo = services.portfolio.register_repository(HttpsRepoUrl.parse(REPO, HOSTS), False)
    assert repo.id is not None
    with SqlTraustUnitOfWork(core.database) as uow:
        walked = uow.repository_refs.add(
            RepositoryRef(
                repository_id=repo.id, name="main", kind="branch", is_default=True, sha=SHA
            )
        )
        uow.commit()
    moved: list[RepositoryRef] = []
    fetched: list[str] = []

    def checkout(self: Any, request: CheckoutRequest) -> Result[Workspace]:
        fetched.append(str(request.ref))
        if not moved:  # repo_state observes a push while the first archive is read
            moved.append(services.portfolio.name_line_head(repo.id, "b" * 40, "main"))  # type: ignore[arg-type]
        workspace = Workspace(repo=request.repo, sha=request.ref, path=tmp_path, provider=self.name)
        return Result(
            workspace, Acquisition(provider="forge-archive", acquired_at=datetime.now(UTC))
        )

    def acquire(self: Any, request: Any) -> Result[bytes]:
        raw = sbom(tmp_path, "4.17.20").read_bytes()
        return Result(
            raw, Acquisition(provider="syft", acquired_at=datetime.now(UTC), version="1.0.0")
        )

    monkeypatch.setattr(SyftSbom, "check", lambda self: Readiness(ready=True))
    monkeypatch.setattr(SyftSbom, "acquire", acquire)
    monkeypatch.setattr(ArchiveCheckout, "checkout", checkout)
    monkeypatch.setattr(ArchiveCheckout, "release", lambda self, workspace: None)

    assert run(impact.manifest_sbom, home, "--repo", REPO)[0] == 0
    assert fetched == [SHA]  # the walked head, never the one observed mid-pass
    with SqlTraustUnitOfWork(core.database) as uow:
        assert uow.repository_refs.get(walked.id).manifest_sbom_id is not None  # type: ignore[arg-type]
        assert uow.repository_refs.get(moved[0].id).manifest_sbom_id is None  # type: ignore[arg-type]
    scanned = services.portfolio.scanned_lines([repo.id])
    assert (repo.id, "main") in scanned  # its line has an SBOM at the earlier commit: stale
    assert moved[0].id in services.portfolio.line_heads([repo.id])

    assert run(impact.manifest_sbom, home, "--repo", REPO)[0] == 0
    assert fetched == [SHA, "b" * 40]  # the next pass heals it
