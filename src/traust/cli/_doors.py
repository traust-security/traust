"""What every ``traust <group> <op>`` door on traust-core shares: its parser and how it answers."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError as ModelValidationError
from traust_core.v1.errors import NotFoundError, TraustError, ValidationError
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.component_target import DsseEnvelope
from traust_core.v1.models.inventory import Product, RefName, RepositoryRef
from traust_core.v1.models.operations import (
    MAX_TARGET_PROVENANCE_BYTES,
    AssetRequest,
    JobResult,
    OrderReason,
    Outcome,
    RecordKind,
    RunOrder,
    WorkerId,
)
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, ProductSlug
from traust_core.v1.models.vocabulary import Ecosystem, RefKind, SourceType

from traust.context import Context, add_config_home_arg, load_recorder

if TYPE_CHECKING:
    from typing import Protocol

    class RepositoryMaterializer(Protocol):
        """A pack asset that materializes one repository partition under a claim's lease."""

        asset: str

        def materialize(
            self,
            request: AssetRequest,
            *,
            worker: WorkerId | None = None,
            lease_generation: int | None = None,
        ) -> JobResult: ...


def parser(group: str, op: str, about: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=f"traust {group} {op}", description=about)
    add_config_home_arg(ap)
    return ap


def add_branch_arg(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--branch",
        help="the branch the commit was scanned on; named like the forge-observed default "
        "branch, the record is on the default line. Without it the commit is recorded bare "
        "(never guessed from the sha), on the default line only at the observed default head",
    )


# `traust session run` sets this for the agent it starts, so a record door the skill calls
# binds what it records to the order that ran it.
RUN_ORDER_ENV = "TRAUST_RUN_ID"


def add_run_order_arg(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--run-id",
        type=uuid.UUID,
        default=os.environ.get(RUN_ORDER_ENV) or None,
        help=f"the leased order this records for (default: ${RUN_ORDER_ENV}, set by session run)",
    )


def add_lease_generation_arg(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--lease-generation",
        type=int,
        help="generation returned by the original claim (required with a run order)",
    )


def add_materializer_lease_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--run-id", default="manual", help="the order id (default: manual)")
    ap.add_argument("--worker", help="the worker returned by the original claim")
    add_lease_generation_arg(ap)


def materialize_repository(args: argparse.Namespace, materializer: RepositoryMaterializer) -> int:
    """Bind deterministic repository writes as well as agent-written reports."""
    try:
        explicit = None if args.run_id == "manual" else uuid.UUID(args.run_id)
        order = recording_order_id(explicit, args.lease_generation)
        if (order is None and args.worker is not None) or (order is not None and not args.worker):
            raise ValidationError("bound repository recording requires --worker")
    except (ValueError, ValidationError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return answer(JobResult.failed(OrderReason.BAD_REQUEST))
    request = AssetRequest(
        asset=materializer.asset,
        run_id=str(order) if order is not None else "manual",
        partition=args.repo,
    )
    return answer(
        materializer.materialize(
            request,
            worker=WorkerId(args.worker) if args.worker else None,
            lease_generation=args.lease_generation,
        )
    )


def recording_order_id(
    explicit: uuid.UUID | None, lease_generation: int | None
) -> uuid.UUID | None:
    """A bound writer needs the original attempt; it cannot drop or replace an inherited order."""
    if RUN_ORDER_ENV in os.environ:
        try:
            inherited = uuid.UUID(os.environ[RUN_ORDER_ENV])
        except ValueError as error:
            raise ValidationError("invalid scheduled run order id") from error
        if explicit not in (None, inherited):
            raise ValidationError("--run-id conflicts with the scheduled run order")
        explicit = inherited
    if explicit is None:
        if lease_generation is not None:
            raise ValidationError("--lease-generation requires a run order id")
    elif type(lease_generation) is not int or lease_generation < 1:
        raise ValidationError("a bound record requires the original positive --lease-generation")
    return explicit


def report_provenance(order_id: uuid.UUID | None, source: SourceType) -> Provenance:
    """Provenance describes the event, not the lease that authorizes its recording."""
    return Provenance(
        run_id=order_id or uuid.uuid4(),
        source=source,
        occurred_at=datetime.now(UTC),
    )


def scoped_recording_order(
    core: Context,
    order_id: uuid.UUID,
    kind: RecordKind,
    source: SourceType,
    lease_generation: int | None,
) -> RunOrder:
    """Preflight a session before launching it; its writer rechecks under the lease lock."""
    recording_order_id(order_id, lease_generation)
    assert lease_generation is not None
    services = core.services()
    order = services.ops.get(order_id)
    if order.repository_id is None:
        raise ValidationError("recording needs a leased repository order")
    origin = report_provenance(order_id, source)
    order = services.ops.check_recording(
        order_id,
        load_recorder(core),
        kind,
        order.repository_id,
        origin,
        lease_generation=lease_generation,
    )
    services.findings.decisions.require_order_ledger(signed=kind is RecordKind.TRIAGE)
    return order


def register_commit(
    services: Any,
    repository_id: uuid.UUID,
    sha: str,
    branch: str | None,
    tag: str | None = None,
) -> RepositoryRef:
    """The scanned commit's ref: on its branch or tag when one is named, else bare. Core
    decides the default line from the forge-observed default branch name."""
    if branch and tag:
        raise ValidationError(f"the commit is named both branch {branch!r} and tag {tag!r}")
    name, kind = (
        (RefName(branch), RefKind.BRANCH)
        if branch
        else (RefName(tag), RefKind.TAG)
        if tag
        else (None, None)
    )
    return services.portfolio.register_ref(repository_id, GitSha.parse(sha), name, kind)


@contextmanager
def recording_repository(
    services: Any,
    url: HttpsRepoUrl,
    public: bool,
    order_id: uuid.UUID | None,
    worker: WorkerId | None,
    lease_generation: int | None,
) -> Iterator[uuid.UUID]:
    """Fence ref creation and assessment recording together; only manual runs create repos."""
    if order_id is None:
        yield services.portfolio.register_repository(url, public).id
        return
    repo = services.portfolio.find_repository(url)
    if repo is None or repo.id is None:
        raise NotFoundError(f"unregistered repository: {url}")
    assert worker is not None and lease_generation is not None
    with services.ops.bound(order_id, repo.id, worker=worker, lease_generation=lease_generation):
        yield repo.id


def interactive() -> Provenance:
    """The provenance of a document a person hands in at the command line, now."""
    return Provenance(
        run_id=uuid.uuid4(), source=SourceType.INTERACTIVE, occurred_at=datetime.now(UTC)
    )


def when(raw: str | None) -> datetime | None:
    """An ``--as-of`` style time; it must carry a zone."""
    if raw is None:
        return None
    at = datetime.fromisoformat(raw)
    if at.tzinfo is None:
        raise ValidationError(f"{raw}: give a time zone (e.g. 2026-10-23T09:00:00Z)")
    return at


def products(services: Any, slugs: list[str]) -> list[Product]:
    """Each slug's registered product, once each, in order."""
    found = []
    for slug in dict.fromkeys(slugs):
        product = services.portfolio.find_product(ProductSlug(slug))
        if product is None:
            raise NotFoundError(f"product {slug} is not registered (`traust products list`)")
        found.append(product)
    return found


def run(call: Callable[[], object], *, redact: bool = False) -> int:
    """Print the result; optionally keep submitted content out of refusal messages."""
    try:
        out = call()
    except (OSError, TraustError, ModelValidationError) as e:
        detail = type(e).__name__ if redact else str(e)
        print(f"ERROR: {detail}", file=sys.stderr)
        return 2
    if out is not None:
        print(out if isinstance(out, str) else json.dumps(out, indent=2, default=str))
    return 0


EXIT_CODES = {Outcome.SUCCEEDED: 0, Outcome.FAILED: 1, Outcome.DEGRADED: 4, Outcome.REFUSED: 5}


def answer(result: JobResult) -> int:
    """A materializer's door: print the JobResult; the exit code is its outcome."""
    print(result.model_dump_json())
    return EXIT_CODES[result.outcome]


def package_id(services: Any, ecosystem: str, name: str) -> uuid.UUID:
    """The recorded package's id by ecosystem and name (Exposure's ``find_package``)."""
    found = services.exposure.find_package(Ecosystem(ecosystem), name)
    if found is None:
        raise NotFoundError(f"no {ecosystem} package named {name} is recorded")
    return found.id


def load_provenance_json(path: Path) -> DsseEnvelope:
    """Read a size-bounded DSSE provenance envelope (Core verifies its signature and type)."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_TARGET_PROVENANCE_BYTES + 1)
    except OSError as exc:
        raise ValidationError(f"cannot read --provenance-json {path}: {exc}") from exc
    if len(raw) > MAX_TARGET_PROVENANCE_BYTES:
        raise ValidationError(
            f"--provenance-json {path} exceeds {MAX_TARGET_PROVENANCE_BYTES} bytes"
        )
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid JSON in --provenance-json {path}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise ValidationError(f"--provenance-json {path} must contain a non-empty JSON object")
    try:
        return DsseEnvelope.model_validate(data)
    except ModelValidationError as exc:
        # Name the offending fields only: pydantic's message repeats the rejected input values,
        # which are the caller's provenance content. The full error stays as the cause.
        # A location can be a caller-supplied key: escape it so it can't break the error line.
        fields = sorted(
            {
                ".".join(str(p).encode("unicode_escape").decode("ascii") for p in err["loc"])
                or "<root>"
                for err in exc.errors()
            }
        )
        raise ValidationError(
            f"--provenance-json {path} is not a DSSE envelope (invalid: {', '.join(fields)})"
        ) from exc
