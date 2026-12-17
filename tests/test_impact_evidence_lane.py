"""The impact_evidence asset's materializer (foundry P6): each tracked commit's due advisories,
analysed once per commit checkout, orders carrying no advisory."""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest
from traust_core.v1.errors import ConflictError, NotFoundError, ServiceError
from traust_core.v1.models.operations import (
    AssetRequest,
    JobResult,
    OrderReason,
    Outcome,
    WorkerId,
)
from traust_core.v1.models.vocabulary import Ecosystem, ImpactClassification
from traust_core.v1.services.exposure import ExposureService

from traust.cli import impact
from traust.cli.impact import ImpactEvidenceMaterializer

REPO = "https://github.com/org/repo"
DUE, NOTHING, ORDER = UUID(int=1), UUID(int=2), UUID(int=3)


class Record:
    def __init__(self, identifier: str) -> None:
        self.identifier, self.advisory_id = identifier, UUID(int=hash(identifier) % 1000 + 10)


class Exposure:
    def __init__(self) -> None:
        self.due = {DUE: ("GHSA-aaaa", "GHSA-bbbb"), NOTHING: ()}
        self.due_calls: list[tuple[list[UUID], UUID | None]] = []
        self.absent_order: UUID | None = None

    def evidence_due(
        self, ref_ids: list[UUID], *, run_order_id: UUID | None = None
    ) -> dict[UUID, tuple[str, ...]]:
        self.due_calls.append((list(ref_ids), run_order_id))
        if run_order_id is not None and run_order_id == self.absent_order:
            raise NotFoundError(f"run order {run_order_id}: core doesn't know it")
        return {ref_id: self.due.get(ref_id, ()) for ref_id in ref_ids}

    def find_advisory(self, identifier: str) -> Record:
        return Record(identifier)


class Prepared:
    """A prepared package its SBOM already decides: no clone, only the record."""

    package = SimpleNamespace(ecosystem=Ecosystem.GO)
    evidence = SimpleNamespace(classification=lambda ecosystem: ImpactClassification.AFFECTED)
    subject = SimpleNamespace(repository_url=REPO, sha="a" * 40)

    def document(self, version: str, feature_desc: str | None) -> dict[str, str]:
        return {}


class Portfolio:
    known = True

    def find_repository(self, url: Any) -> Any:
        return type("Repo", (), {"id": UUID(int=7)}) if self.known else None

    def tracked_refs_of(self, repository_id: UUID) -> list[Any]:
        return [
            type("Head", (), {"id": DUE, "sha": "a" * 40}),
            type("Head", (), {"id": NOTHING, "sha": "b" * 40}),
        ]


class Services:
    def __init__(self) -> None:
        self.exposure, self.portfolio = Exposure(), Portfolio()


class Core:
    config = type("Config", (), {"forge_hosts": ("github.com",)})


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[Any]]:
    seen: dict[str, list[Any]] = {"analyzed": [], "checkouts": [], "released": []}

    class Checkout:
        def __init__(self, core: Any, services: Any) -> None:
            seen["checkouts"].append(self)

        def release(self) -> None:
            seen["released"].append(self)

    def analyze(  # type: ignore[no-untyped-def]
        core,
        services,
        advisory_id,
        ref_id,
        scan,
        judged,
        desc,
        checkout,
        *,
        run_order_id=None,
        worker=None,
        lease_generation=None,
        record_into=None,
    ):
        seen["analyzed"].append((advisory_id, ref_id, scan, checkout))
        if getattr(services, "fail", None) == advisory_id:
            raise ServiceError("clone failed")
        return ["one analysis"]

    monkeypatch.setattr(impact, "_SharedCheckout", Checkout)
    monkeypatch.setattr(impact, "_analyze_commit", analyze)
    return seen


def materialize(
    services: Services,
    *,
    run_id: str = "manual",
    worker: str | None = None,
    lease_generation: int | None = None,
) -> JobResult:
    materializer = ImpactEvidenceMaterializer(Core(), services)  # type: ignore[arg-type]
    return materializer.materialize(
        AssetRequest(asset="impact_evidence", run_id=run_id, partition=REPO),
        worker=WorkerId(worker) if worker else None,
        lease_generation=lease_generation,
    )


def test_each_due_advisory_is_analysed_at_its_commit_sharing_one_checkout(
    calls: dict[str, list[Any]],
) -> None:
    result = materialize(Services())
    assert result == JobResult.succeeded(written=(f"GHSA-aaaa@{'a' * 40}", f"GHSA-bbbb@{'a' * 40}"))
    assert [(ref, scan) for _, ref, scan, _ in calls["analyzed"]] == [(DUE, True), (DUE, True)]
    # one checkout for the commit with work, shared and released; none for the idle commit
    assert len(calls["checkouts"]) == 1 and calls["released"] == calls["checkouts"]
    assert {id(c) for *_, c in calls["analyzed"]} == {id(calls["checkouts"][0])}


def test_a_failing_analysis_degrades_the_order_not_the_rest(calls: dict[str, list[Any]]) -> None:
    services = Services()
    services.fail = Record("GHSA-aaaa").advisory_id  # type: ignore[attr-defined]
    result = materialize(services)
    assert result == JobResult.partly({"error": 1}, (f"GHSA-bbbb@{'a' * 40}",))
    assert calls["released"] == calls["checkouts"]


def test_an_unknown_repository_is_refused(calls: dict[str, list[Any]]) -> None:
    services = Services()
    services.portfolio.known = False
    assert materialize(services) == JobResult.refused(OrderReason.NOT_FOUND)
    assert calls["analyzed"] == []


def test_one_pass_calls_evidence_due_once_with_every_tracked_commit(
    calls: dict[str, list[Any]],
) -> None:
    services = Services()
    materialize(services)
    materialize(services, run_id=str(ORDER), worker="w", lease_generation=2)
    # both passes ask once, for every tracked head; a manual run forces nothing
    assert services.exposure.due_calls == [([DUE, NOTHING], None), ([DUE, NOTHING], ORDER)]


class Recorder:
    """Every record_scope call (one scope: a commit's prepared packages of one advisory),
    numbered; the `conflict_on`-th raises the lease loss and lands nothing."""

    def __init__(self, conflict_on: int | None = None) -> None:
        self.conflict_on, self.calls = conflict_on, []

    def __call__(  # type: ignore[no-untyped-def]
        self, ref_id, prepared, docs, *, run_order_id=None, worker=None, lease_generation=None
    ) -> list[object]:
        self.calls.append((ref_id, run_order_id, worker, lease_generation))
        if self.conflict_on == len(self.calls):
            raise ConflictError("stale lease generation")
        return [object() for _ in prepared]


def recording_services(recorder: Recorder, prepared: int = 1) -> Services:
    """The lease tests' shared pass stub: decided prepared packages, no clone, record captured."""
    services = Services()
    services.exposure.prepare = lambda advisory_id, ref_id, *a, **k: [Prepared()] * prepared
    services.exposure.record_scope = recorder
    return services


def test_the_lease_trio_reaches_every_record() -> None:
    recorder = Recorder()
    result = materialize(
        recording_services(recorder), run_id=str(ORDER), worker="w", lease_generation=1
    )
    assert result == JobResult.succeeded(written=(f"GHSA-aaaa@{'a' * 40}", f"GHSA-bbbb@{'a' * 40}"))
    assert recorder.calls == [(DUE, ORDER, WorkerId("w"), 1)] * 2


def test_a_stale_lease_ends_the_run_without_recording_more() -> None:
    recorder = Recorder(conflict_on=1)
    result = materialize(
        recording_services(recorder), run_id=str(ORDER), worker="w", lease_generation=1
    )
    assert result == JobResult.failed(OrderReason.RUNNER_CRASHED)
    assert [ref for ref, *_ in recorder.calls] == [DUE]


def test_a_lease_lost_on_a_later_scope_names_the_scopes_recorded_before_it() -> None:
    recorder = Recorder(conflict_on=2)
    result = materialize(
        recording_services(recorder, prepared=2), run_id=str(ORDER), worker="w", lease_generation=1
    )
    # the first advisory's scope landed whole (both packages); the second lost the lease and
    # landed nothing: a scope is recorded whole or not at all
    assert (result.outcome, result.reason, result.written) == (
        Outcome.FAILED,
        OrderReason.RUNNER_CRASHED,
        (f"GHSA-aaaa@{'a' * 40}",) * 2,
    )
    assert len(recorder.calls) == 2  # the loss ended the pass: nothing after it started


def test_an_unknown_order_ends_the_run_refused_not_crashed(
    calls: dict[str, list[Any]],
) -> None:
    services = Services()
    services.exposure.absent_order = ORDER
    assert materialize(services, run_id=str(ORDER), worker="w", lease_generation=1) == (
        JobResult.refused(OrderReason.NOT_FOUND)
    )
    assert calls["analyzed"] == []


def test_the_pinned_core_carries_the_lease_bound_exposure_doors() -> None:
    """A pin to a core without the impact-groups doors fails here, not in a scheduled run."""
    due = inspect.signature(ExposureService.evidence_due).parameters
    assert "repository_ref_ids" in due
    assert due["run_order_id"].kind is inspect.Parameter.KEYWORD_ONLY
    record = inspect.signature(ExposureService.record_scope).parameters
    assert all(
        record[name].kind is inspect.Parameter.KEYWORD_ONLY
        for name in ("run_order_id", "worker", "lease_generation")
    )
