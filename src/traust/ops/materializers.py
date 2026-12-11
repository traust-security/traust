"""Materializers: one pack asset, one traust-core service call, its outcome as a JobResult."""

from __future__ import annotations

import logging
import tempfile
from collections import Counter
from collections.abc import Iterable, Sequence
from http import HTTPStatus
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from traust_core.v1.context import Services
from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    ForbiddenError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ServiceError,
    TraustError,
    ValidationError,
)
from traust_core.v1.models.below_range import BelowRangeStatus
from traust_core.v1.models.dependencies import FeedName
from traust_core.v1.models.feed_documents import AdvisoryCvssNotBuilt, AdvisoryDocumentsRefresh
from traust_core.v1.models.insight import RenderedView, ViewFilter, ViewName
from traust_core.v1.models.inventory import LinesReport
from traust_core.v1.models.observation import ComparisonStatus
from traust_core.v1.models.operations import (
    AssetRequest,
    DegradedKey,
    JobResult,
    OrderReason,
    WorkerId,
)
from traust_core.v1.models.values import GitSha, HttpsRepoUrl

log = logging.getLogger(__name__)

# The forge answered, or there was nothing to ask; any other status is a gap, never green.
ANSWERED = frozenset(
    {ComparisonStatus.OK, ComparisonStatus.NO_PINNED_SHA, ComparisonStatus.NEVER_AUDITED}
)


def _repo_url(raw: str) -> HttpsRepoUrl:
    """Structurally validate a repository URL without treating forge support as policy."""
    try:
        hostname = urlsplit(raw).hostname or ""
        return HttpsRepoUrl.parse(raw, (hostname,))
    except (ValueError, ValidationError):
        raise ValidationError("invalid repository URL") from None


class RepoStateMaterializer:
    """`repo_state`: observe one inventory repository at its forge — the default line's facts,
    then each attached branch line's current head — and keep what it answered."""

    asset = "repo_state"

    def __init__(self, services: Services) -> None:
        self._portfolio = services.portfolio
        self._sync = services.sync

    def materialize(
        self,
        request: AssetRequest,
        *,
        worker: WorkerId | None = None,
        lease_generation: int | None = None,
    ) -> JobResult:
        try:
            url = _repo_url(request.partition or "")
            order_id = _order_id(request.run_id)
        except (ValidationError, ValueError) as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        repo = self._portfolio.find_repository(url)
        if repo is None or repo.id is None:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.NOT_FOUND, url)
            return JobResult.refused(OrderReason.NOT_FOUND)
        try:
            facts = self._portfolio.record_forge_facts(
                repo_url=str(url),
                run_order_id=order_id,
                worker=worker,
                lease_generation=lease_generation,
            )
            # A deferred comparison means the quota bucket is spent: the line walks draw the
            # same bucket, so they wait for the next tick rather than draining the reserve.
            lines = (
                LinesReport()
                if facts.status == ComparisonStatus.QUOTA_DEFERRED
                else self._sync.observe_lines(repo.id, url)
            )
        except NotFoundError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.NOT_FOUND, e)
            return JobResult.refused(OrderReason.NOT_FOUND)
        except ConflictError as e:
            return _lease_conflict(request, e)
        except ServiceError as e:
            # The forge would not answer the observation itself: core's source error names the
            # comparison it couldn't make (a named gap, never a crash). Any other service error
            # is the source being unavailable.
            status = getattr(e, "observation_status", None)
            if not isinstance(status, ComparisonStatus):
                log.warning("run %s: %s: %s", request.run_id, OrderReason.SOURCE_UNAVAILABLE, e)
                return JobResult.failed(OrderReason.SOURCE_UNAVAILABLE)
            log.warning("run %s: observation refused: %s", request.run_id, e)
            return JobResult.partly({status.value: 1})
        except (ConfigError, ForbiddenError, ValidationError) as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        degraded: dict[str, int] = {} if facts.status in ANSWERED else {facts.status.value: 1}
        if lines.unobserved:
            # The default line's own unreachable status and the unobserved lines share a key:
            # they add, never replace.
            degraded[DegradedKey.UNREACHABLE] = degraded.get(DegradedKey.UNREACHABLE, 0) + len(
                lines.unobserved
            )
        return JobResult.succeeded() if not degraded else JobResult.partly(degraded)


def _lease_conflict(
    request: AssetRequest, error: ConflictError, written: Sequence[str] = ()
) -> JobResult:
    """Core refused the write because this claim is no longer the order's (a stale or
    reassigned lease generation): a lost lease, as event_validate reports it, not bad input.
    What was already written stays named."""
    log.warning("run %s: lease conflict: %s: %s", request.run_id, OrderReason.RUNNER_CRASHED, error)
    return _failed(OrderReason.RUNNER_CRASHED, written)


def _failed(reason: OrderReason, written: Sequence[str] = ()) -> JobResult:
    """A failed result that still names what the run recorded before it failed: core's
    `failed` constructor carries no outputs, so they are set on the result itself."""
    result = JobResult.failed(reason)
    return result.model_copy(update={"written": tuple(written)}) if written else result


class ManifestSbomMaterializer:
    """`manifest_sbom`: the dependency SBOM of each of one inventory repository's tracked commits
    — its branch lines' latest commits and every commit its releases ship — from their manifests
    on the forge. A commit whose current scan stands is a no-op (a lookup, not a fetch); one an
    older coverage probe recorded is rescanned; a repository with no tracked commit is refused.
    A commit whose archive the forge won't give degrades the order, never the rest."""

    asset = "manifest_sbom"

    def __init__(self, services: Services, hosts: Iterable[str]) -> None:
        self._portfolio = services.portfolio
        self._exposure = services.exposure
        self._hosts = tuple(hosts)

    def materialize(
        self,
        request: AssetRequest,
        *,
        worker: WorkerId | None = None,
        lease_generation: int | None = None,
    ) -> JobResult:
        try:
            url = HttpsRepoUrl.parse(request.partition or "", self._hosts)
            order_id = _order_id(request.run_id)
        except (ValidationError, ValueError) as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        repo = self._portfolio.find_repository(url)
        heads = self._portfolio.tracked_refs_of(repo.id) if repo and repo.id else []
        if not any(head.id for head in heads):
            log.warning(
                "run %s: %s: no tracked head for %s",
                request.run_id,
                OrderReason.NOT_FOUND,
                url,
            )
            return JobResult.refused(OrderReason.NOT_FOUND)
        written: list[str] = []
        unreachable = 0
        bad_archives = 0
        # due: no SBOM yet, or one an older coverage probe recorded (core decides); a current
        # scan or an SBOM given as a document is a lookup, never a fetch
        due = self._exposure.manifest_scan_due(heads)
        for head in heads:
            if head.id is None or head.id not in due:
                continue
            try:
                sbom = self._exposure.record_manifest_sbom(
                    head.id,
                    run_order_id=order_id,
                    worker=worker,
                    lease_generation=lease_generation,
                )
            except ConflictError as e:
                # The claim is no longer this order's: stop the walk, record nothing more.
                return _lease_conflict(request, e, written)
            except ValidationError as e:
                # One branch's archive is unreadable (an unsafe member, an over-cap tree):
                # that head degrades, and the walk keeps the repository's other lines.
                log.warning(
                    "run %s: %s: head %s: %s", request.run_id, OrderReason.BAD_REQUEST, head.id, e
                )
                bad_archives += 1
                continue
            except (ConfigError, ForbiddenError) as e:
                log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
                return _failed(OrderReason.BAD_REQUEST, written)
            except ServiceError as e:
                if e.status != HTTPStatus.NOT_FOUND:
                    log.warning("run %s: %s: %s", request.run_id, OrderReason.SOURCE_UNAVAILABLE, e)
                    return _failed(OrderReason.SOURCE_UNAVAILABLE, written)
                log.warning(
                    "run %s: %s: head gone at the forge: %s",
                    request.run_id,
                    OrderReason.NOT_FOUND,
                    e,
                )
                unreachable += 1
                continue
            written.append(str(sbom.id))
        degraded: dict[str, int] = {}
        if unreachable:
            degraded[DegradedKey.UNREACHABLE] = unreachable
        if bad_archives:
            degraded[DegradedKey.ERROR] = bad_archives
        if degraded:
            return JobResult.partly(degraded, tuple(written))
        return JobResult.succeeded(written=tuple(written))


class RepoCheckoutRefreshMaterializer:
    """`repo_checkout_refresh`: fetch one inventory repository's git mirror to its observed
    default head, but only when repo_state says the head moved (pushed since its last audit) —
    a pre-warm for the lanes' checkouts, so a mirror is never seeded for a repository at rest
    (a headless one included: no work, no head needed)."""

    asset = "repo_checkout_refresh"

    def __init__(self, services: Services, states: Any, hosts: Iterable[str]) -> None:
        self._portfolio = services.portfolio
        self._checkouts = services.checkouts
        self._states = states  # the Context's repo_state query (core's `RepoStateQuery`)
        self._hosts = tuple(hosts)

    def materialize(self, request: AssetRequest) -> JobResult:
        try:
            url = HttpsRepoUrl.parse(request.partition or "", self._hosts)
        except ValidationError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        try:
            state = self._states.repo_state(repo_url=str(url))
        except NotFoundError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.NOT_FOUND, e)
            return JobResult.refused(OrderReason.NOT_FOUND)
        if not state.push_changed:
            return JobResult.succeeded()
        head = self._portfolio.default_ref(state.repository_id)
        if head is None:
            log.warning(
                "run %s: %s: no observed default head for %s",
                request.run_id,
                OrderReason.NOT_FOUND,
                url,
            )
            return JobResult.refused(OrderReason.NOT_FOUND)
        try:
            self._checkouts.refresh(url, GitSha.parse(head.sha))
        except NotFoundError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.NOT_FOUND, e)
            return JobResult.refused(OrderReason.NOT_FOUND)
        except ServiceError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.SOURCE_UNAVAILABLE, e)
            return JobResult.failed(OrderReason.SOURCE_UNAVAILABLE)
        return JobResult.succeeded(written=(head.sha,))


# A mirror no checkout has touched in this many days is dropped; only a checkout (or the seed)
# touches its last-use marker, so a mirror refreshed but never used is reclaim, not cache.
EVICT_IDLE_DAYS = 30


class MirrorEvictMaterializer:
    """`mirror_evict`: drop every git mirror no checkout has touched in the eviction window;
    the repos dropped are the run's record."""

    asset = "mirror_evict"

    def __init__(self, services: Services) -> None:
        self._checkouts = services.checkouts

    def materialize(self, request: AssetRequest) -> JobResult:
        try:
            dropped = self._checkouts.evict(EVICT_IDLE_DAYS)
        except ServiceError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.SOURCE_UNAVAILABLE, e)
            return JobResult.failed(OrderReason.SOURCE_UNAVAILABLE)
        return JobResult.succeeded(written=tuple(map(str, dropped)))


# A run by hand, not for an engine order.
MANUAL = "manual"


def _order_id(run_id: str) -> UUID | None:
    return None if run_id == MANUAL else UUID(run_id)


# The partition that refreshes only the advisory documents (no whole-file feed).
ADVISORY_DOCUMENTS = "advisory-documents"


class FeedsCacheMaterializer:
    """`feeds_cache`: snapshot every security feed, then keep every linked advisory's documents
    (CVE List, NVD, GHSA, Red Hat); ``partition`` narrows it to one feed, or to the documents."""

    asset = "feeds_cache"

    def __init__(self, services: Services) -> None:
        self._exposure = services.exposure

    def materialize(self, request: AssetRequest) -> JobResult:
        try:
            order = _order_id(request.run_id)
        except ValueError:
            log.warning(
                "run %s: %s: run id is not an order id", request.run_id, OrderReason.BAD_REQUEST
            )
            return JobResult.failed(OrderReason.BAD_REQUEST)
        documents_only = request.partition == ADVISORY_DOCUMENTS
        feeds = None if request.partition is None else [FeedName(request.partition)]
        try:
            statuses = [] if documents_only else self._exposure.refresh_feeds(feeds, order)
        except ConfigError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        failed = [s for s in statuses if s.last_error]
        for status in failed:
            log.warning("run %s feed %s: %s", request.run_id, status.name, status.last_error)
        degraded = {s.name: 1 for s in failed}
        if request.partition is None or documents_only:
            # before the snapshot check: a feed that never snapshotted doesn't stop the documents
            degraded |= self._documents(request.run_id, order)
        if any(s.fetched_at is None for s in failed):
            # failed, still naming every source that didn't answer (the documents' included)
            return JobResult.failed(OrderReason.SNAPSHOT_UNAVAILABLE).model_copy(
                update={"degraded": degraded}
            )
        return JobResult.partly(degraded).model_copy(
            update={"reason": OrderReason.SOURCE_UNAVAILABLE if degraded else None}
        )

    def _documents(self, run_id: str, order: UUID | None) -> dict[str, int]:
        """The advisory documents' refresh and the CVSS build it ends with. A failed source, or a
        failed build, counts as `error` (the contracts' degraded-key vocabulary); each is logged."""
        try:
            outcomes = self._exposure.refresh_advisory_documents(order)
        except (
            AdvisoryCvssNotBuilt
        ) as e:  # the documents refreshed; ranking them failed on the store
            cause = type(e.__cause__).__name__ if e.__cause__ is not None else None
            log.error("run %s advisory documents: %s (cause=%s)", run_id, e, cause)
            return {DegradedKey.ERROR.value: 1 + self._failed(run_id, e.outcomes)}
        except ServiceError as e:  # every source asked failed: an outage, still only degraded
            log.warning("run %s advisory documents: %s", run_id, e)
            return {DegradedKey.ERROR.value: 1}
        except (NotFoundError, IntegrityError, RepositoryError) as e:
            # the store behind the names read failed: the feeds already snapshotted still count
            cause = type(e.__cause__).__name__ if e.__cause__ is not None else None
            log.error(
                "run %s advisory documents error_type=%s operation=%s cause=%s: %s",
                run_id, type(e).__name__, getattr(e, "operation", None), cause, e,
            )  # fmt: skip
            return {DegradedKey.ERROR.value: 1}
        failed = self._failed(run_id, outcomes)
        return {DegradedKey.ERROR.value: failed} if failed else {}

    @staticmethod
    def _failed(run_id: str, outcomes: Sequence[AdvisoryDocumentsRefresh]) -> int:
        failed = [o for o in outcomes if not o.ok]
        for outcome in failed:
            log.warning("run %s %s documents: %s", run_id, outcome.source, outcome.error)
        return len(failed)


class LedgerAuditMaterializer:
    """`ledger_audit`: verify every ledger layer. A layer that fails is `failed`; one signed but
    unverifiable here (no public key, no backend) is `unverified`; neither is ever green."""

    asset = "ledger_audit"

    def __init__(self, services: Services) -> None:
        self._ledger = services.ledger

    def materialize(self, request: AssetRequest) -> JobResult:
        if self._ledger is None:
            log.warning("run %s: no ledger configured; nothing to audit", request.run_id)
            return JobResult.refused(OrderReason.LEDGER_UNCONFIGURED)
        results = self._ledger.audit()
        failed = sum(1 for r in results if r.errors)
        unverified = sum(1 for r in results if r.warnings and not r.errors)
        return JobResult.partly(
            {
                key.value: count
                for key, count in (
                    (DegradedKey.FAILED, failed),
                    (DegradedKey.UNVERIFIED, unverified),
                )
                if count
            }
        )


def write_view(view: RenderedView, base: Path, model: bool = False) -> tuple[Path, ...]:
    """The rendered pair, `<base>.md` and `<base>.html` (its model as `<base>.json`, and its
    export table as `<base>.csv` when the view has one); core stores no view."""
    base.parent.mkdir(parents=True, exist_ok=True)
    out = {
        base.with_name(f"{base.name}.md"): view.markdown,
        base.with_name(f"{base.name}.html"): view.html,
    }
    if model:
        out[base.with_name(f"{base.name}.json")] = view.model.model_dump_json(indent=2)
    if view.csv is not None:
        out[base.with_name(f"{base.name}.csv")] = view.csv
    for path, text in out.items():
        path.write_text(text, encoding="utf-8")
    return tuple(out)


class DashboardsMaterializer:
    """`dashboards`: render every built insight view (or the one in ``partition``) to
    ``<out>/<view>/<stem>.{md,html,json}``. A view that fails is degraded; the rest are written."""

    asset = "dashboards"

    def __init__(self, services: Services, out: Path) -> None:
        self._insight = services.insight
        self._out = out

    def materialize(self, request: AssetRequest) -> JobResult:
        try:
            views = None if request.partition is None else [ViewName(request.partition)]
            result = self._insight.refresh(views, ViewFilter())
        except (ValueError, ConfigError) as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        written: list[Path] = []
        for view in result.rendered.values():
            written += write_view(view, self._out / view.view / view.stem, model=True)
        for name, why in result.failed.items():
            log.warning("run %s view %s: %s", request.run_id, name, why)
        degraded = {name.value: 1 for name in result.failed}
        return JobResult.partly(degraded, tuple(map(str, written))).model_copy(
            update={"reason": OrderReason.SOURCE_UNAVAILABLE if result.failed else None}
        )


class InsightBuildsMaterializer:
    """`insight_builds`: the dashboards lane's fast leg (performance-lane wave (d), foundry#56) —
    fold the four census views once and store them as the newest build, the artifact
    ``GET /v1/insights/{name}`` serves between builds instead of folding per request. One
    GLOBAL build serves every scope; the caller's authorization filters what it serves."""

    asset = "insight_builds"

    def __init__(self, services: Services) -> None:
        self._insight = services.insight

    def materialize(self, request: AssetRequest) -> JobResult:
        try:
            result = self._insight.record_builds()
        except (ValueError, ConfigError) as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        except TraustError as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.SOURCE_UNAVAILABLE, e)
            return JobResult.failed(OrderReason.SOURCE_UNAVAILABLE)
        return JobResult.succeeded((str(result.artifact_id),))


class BelowRangePacketsMaterializer:
    """`below_range_packets`: below-range packets for one inventory repository's default-branch
    head, recorded for review (source trees live only for the run). A commit with no head or
    no manifest SBOM is refused; a degraded scan is degraded by gap reason."""

    asset = "below_range_packets"

    def __init__(self, services: Services, hosts: Iterable[str]) -> None:
        self._portfolio = services.portfolio
        self._below_range = services.below_range
        self._hosts = tuple(hosts)

    def materialize(self, request: AssetRequest) -> JobResult:
        try:
            url = HttpsRepoUrl.parse(request.partition or "", self._hosts)
            order = _order_id(request.run_id)
        except (ValidationError, ValueError) as e:
            log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
            return JobResult.failed(OrderReason.BAD_REQUEST)
        repo = self._portfolio.find_repository(url)
        if repo is None or repo.id is None:
            log.warning(
                "run %s: %s: %s is not in the inventory", request.run_id, OrderReason.NOT_FOUND, url
            )
            return JobResult.refused(OrderReason.NOT_FOUND)
        with tempfile.TemporaryDirectory(prefix="below-range-") as workdir:
            try:
                scan = self._below_range.scan(repo.id, Path(workdir), run_order_id=order)
            except NotFoundError as e:
                log.warning("run %s: %s: %s", request.run_id, OrderReason.NOT_FOUND, e)
                return JobResult.refused(OrderReason.NOT_FOUND)
            except ConfigError as e:
                log.warning("run %s: %s: %s", request.run_id, OrderReason.BAD_REQUEST, e)
                return JobResult.failed(OrderReason.BAD_REQUEST)
        if scan.packets.status == BelowRangeStatus.COMPLETE:
            return JobResult.succeeded()
        return JobResult.partly(Counter(g.reason.value for g in scan.packets.coverage_gaps))
