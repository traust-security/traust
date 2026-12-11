"""The impact_evidence asset's materializer (foundry P6): each tracked commit's due advisories,
analysed once per commit checkout, orders carrying no advisory."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import pytest
from traust_core.v1.errors import ServiceError
from traust_core.v1.models.operations import AssetRequest, JobResult, OrderReason

from traust.cli import impact
from traust.cli.impact import ImpactEvidenceMaterializer

REPO = "https://github.com/org/repo"
DUE, NOTHING = UUID(int=1), UUID(int=2)


class Record:
    def __init__(self, identifier: str) -> None:
        self.identifier, self.advisory_id = identifier, UUID(int=hash(identifier) % 1000 + 10)


class Exposure:
    def __init__(self) -> None:
        self.due = {DUE: ("GHSA-aaaa", "GHSA-bbbb"), NOTHING: ()}

    def evidence_due(self, ref_id: UUID) -> tuple[str, ...]:
        return self.due[ref_id]

    def find_advisory(self, identifier: str) -> Record:
        return Record(identifier)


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

    def analyze(core, services, advisory_id, ref_id, scan, judged, desc, checkout):  # type: ignore[no-untyped-def]
        seen["analyzed"].append((advisory_id, ref_id, scan, checkout))
        if getattr(services, "fail", None) == advisory_id:
            raise ServiceError("clone failed")
        return ["one analysis"]

    monkeypatch.setattr(impact, "_SharedCheckout", Checkout)
    monkeypatch.setattr(impact, "_analyze_commit", analyze)
    return seen


def materialize(services: Services) -> JobResult:
    materializer = ImpactEvidenceMaterializer(Core(), services)  # type: ignore[arg-type]
    return materializer.materialize(
        AssetRequest(asset="impact_evidence", run_id="manual", partition=REPO)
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
