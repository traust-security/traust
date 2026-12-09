"""``traust adapters route-guards|grpc-guards|llm-app|config-matrix|sanitizers|fork-lag|
priv-profile``: the deterministic pre-scans on traust-core's code facts. Each reads a checkout
and records nothing; every result is a candidate worklist the audit judges, never a finding.

route-guards    the route x guard matrix (go-http, django-drf, flask, fastapi, aiohttp,
                express, spring, jax-rs, axum, actix-web, rails, sinatra), judged rows first;
                authenticated id routes carry `ownership` (CWE-639) or name a
                `<family> ownership` coverage gap
grpc-guards     the gRPC service x interceptor matrix (Go): servers, services, diagnostic services
llm-app         whether the checkout is an LLM, agent or MCP application, and the files that use it
config-matrix   effective deployed defaults as (key, default, sink) triples
sanitizers      sanitizer-shaped Python functions (discovery only; probing executes target code
                and is `probe_sanitizers.py --run`)
fork-lag        fork / vendored-upstream signals, then the advisories whose range holds each
                tracked upstream version (unless --offline)
fork-check      triage's fork check: fork-lag's stage 1 only (offline), JSON on stdout; it takes
                the checkout and nothing else and loads no deployment context, so it writes
                nothing (no output file, no store) and no config setting can stop it
priv-profile    an operator's privilege profile (tiers 1-2): the operator-priv-profile document
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from traust_core.v1.models.code_facts import CodeFactKind, ForkLagFact
from traust_core.v1.models.common import ToolRequest

from traust.cli._doors import parser, run
from traust.cli.impact import harness_version
from traust.context import load


def _parser(op: str, about: str) -> argparse.ArgumentParser:
    ap = parser("adapters", op, about)
    ap.add_argument("checkout", type=Path, help="the checkout to read (read-only)")
    ap.add_argument("--out", type=Path, help="write the JSON here (default: stdout)")
    return ap


def _emit(doc: dict, out: Path | None) -> dict:
    if out is None:
        return doc
    out.parent.mkdir(parents=True, exist_ok=True)
    # never through a symlink: a checkout-planted link at the output path must not redirect
    # the write to another file the caller can write (O_NOFOLLOW refuses the last component)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    counts = {k: len(v) for k, v in doc.items() if isinstance(v, list)}
    return {"wrote": str(out), **counts}


def route_guards(argv: list[str] | None = None) -> int:
    ap = _parser("route-guards", "A checkout's route x guard matrix.")
    ap.add_argument(
        "--resolve-handlers",
        action="store_true",
        help="place each handler at its definition through the symbol index",
    )
    args = ap.parse_args(argv)

    def call() -> dict:
        matrix = (
            load(args.config_home)
            .services()
            .code_facts.route_guards(
                ToolRequest(workspace=args.checkout), resolve_handlers=args.resolve_handlers
            )
        )
        return _emit(matrix.model_dump(mode="json"), args.out)

    return run(call)


def grpc_guards(argv: list[str] | None = None) -> int:
    args = _parser("grpc-guards", "A checkout's gRPC service x interceptor matrix.").parse_args(
        argv
    )

    def call() -> dict:
        matrix = (
            load(args.config_home)
            .services()
            .code_facts.grpc_guards(ToolRequest(workspace=args.checkout))
        )
        return _emit(matrix.model_dump(mode="json"), args.out)

    return run(call)


def llm_app(argv: list[str] | None = None) -> int:
    args = _parser("llm-app", "Whether a checkout is an LLM, agent or MCP application.").parse_args(
        argv
    )

    def call() -> dict:
        fact = (
            load(args.config_home)
            .services()
            .code_facts.llm_app(ToolRequest(workspace=args.checkout))
        )
        return _emit(fact.model_dump(mode="json"), args.out)

    return run(call)


def config_matrix(argv: list[str] | None = None) -> int:
    ap = _parser("config-matrix", "A checkout's effective deployed defaults.")
    ap.add_argument(
        "--max-triples",
        type=int,
        help="maximum retained triples (Core's default when omitted); truncation is a coverage gap",
    )
    args = ap.parse_args(argv)

    def call() -> dict:
        [matrix] = (
            load(args.config_home)
            .services()
            .code_facts.enumerate(
                CodeFactKind.CONFIG,
                ToolRequest(
                    workspace=args.checkout,
                    params={} if args.max_triples is None else {"max_triples": args.max_triples},
                ),
            )
        )
        return _emit(
            {
                "artifact": "config-matrix",
                "repo": args.checkout.resolve().name,
                "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "harness_version": harness_version(),
                "yaml_parser": "available",
                **matrix.model_dump(mode="json", by_alias=True),
            },
            args.out,
        )

    return run(call)


def sanitizers(argv: list[str] | None = None) -> int:
    args = _parser("sanitizers", "A checkout's sanitizer-shaped functions.").parse_args(argv)

    def call() -> dict:
        found = (
            load(args.config_home)
            .services()
            .code_facts.enumerate(CodeFactKind.SANITIZER, ToolRequest(workspace=args.checkout))
        )
        return _emit({"candidates": [c.model_dump(mode="json") for c in found]}, args.out)

    return run(call)


def fork_lag_dependencies(fork: ForkLagFact) -> list[dict[str, Any]]:
    """Each in-range advisory on a detected upstream as the `finding.dependency` block the
    audit files it with (secure-code-audit, fork advisory-lag pre-scan): the advisory, the
    forked upstream's package, its ecosystem and tracked version, the advisory's own range and
    fix for that package (computed by traust-core, never typed), and the fork marker. No
    impact row stands behind it, so the block carries no classification, evidence level,
    artifact or gap."""
    out: list[dict[str, Any]] = []
    for upstream in fork.upstreams:
        for advisory in upstream.advisories:
            dependency: dict[str, Any] = {
                "advisory": str(advisory.identifier),
                "module": upstream.package,
                "ecosystem": str(upstream.ecosystem),
                # forked or vendored code, never an imported package (traust-contracts#215)
                "fork": True,
            }
            if upstream.tracked_version is not None:
                dependency["installed_version"] = str(upstream.tracked_version)
            package = next(
                (
                    p
                    for p in advisory.affected
                    if p.ecosystem == upstream.ecosystem and p.name == upstream.package
                ),
                None,
            )
            if package is not None and package.spans:
                dependency["vulnerable_range"] = package.vulnerable_range
                fixed = package.fixed_in(upstream.tracked_version)
                if fixed is not None:
                    dependency["fixed_version"] = str(fixed)
            out.append({"upstream": upstream.identity, "dependency": dependency})
    return out


def _fork_lag_doc(config_home: Path | None, checkout: Path, *, offline: bool) -> dict:
    if offline:
        # stage 1 reads nothing but the checkout, so it loads no deployment context: a worker
        # whose runtime predates `fork-check` stages through `fork-lag --offline`, and a broken
        # model registry or a fresh home must not stop it (qodo-for-traust-sci 5999e623)
        return _fork_check_doc(checkout)
    core = load(config_home)
    # advisories come from the registry's osv source. NEED(core: feeds registered lazily)
    core.register_feeds()
    fork = core.services().code_facts.fork_lag(ToolRequest(workspace=checkout), offline=offline)
    doc = fork.model_dump(mode="json")
    doc["dependencies"] = fork_lag_dependencies(fork)
    return doc


def fork_lag(argv: list[str] | None = None) -> int:
    ap = _parser("fork-lag", "A checkout's fork signals and its upstreams' in-range advisories.")
    ap.add_argument(
        "--offline",
        action="store_true",
        help="fork detection only, no advisory read; loads no deployment config",
    )
    args = ap.parse_args(argv)
    return run(
        lambda: _emit(
            _fork_lag_doc(args.config_home, args.checkout, offline=args.offline), args.out
        )
    )


def _fork_check_doc(checkout: Path) -> dict:
    """Stage 1 of the fork detector alone (``fork-check``, and ``fork-lag --offline``), through
    Core's code-facts service on a bare Context, not the deployment's. It reads no config home,
    model registry or feed, and its store is an in-memory database that is never bootstrapped,
    so nothing is written (no local store) and no deployment setting can stop it. Offline, the
    service reads nothing but the checkout."""
    from traust_core.v1.context import Config, Context

    bare = Context(Config.model_validate({"database": {"url": "sqlite://"}}))
    fork = bare.services().code_facts.fork_lag(ToolRequest(workspace=checkout), offline=True)
    doc = fork.model_dump(mode="json")
    doc["dependencies"] = fork_lag_dependencies(fork)
    return doc


def fork_check(argv: list[str] | None = None) -> int:
    """Triage's fork check: stage 1 of the fork detector on one checkout, offline, JSON on stdout.

    The door a skill grant names instead of ``fork-lag --offline``. It accepts the checkout and
    nothing else: no ``--out`` (no output path a report or checkout steers), no
    ``--config-home`` and no network flag (always offline). Any other argument is refused
    (exit 2). It reads the checkout and writes nothing: no deployment context is loaded, so no
    local store is created and no pricing or role setting is read.
    """
    ap = argparse.ArgumentParser(
        prog="traust adapters fork-check",
        description="A checkout's fork signals (offline: no network, no advisory read), on stdout.",
    )
    ap.add_argument("checkout", type=Path, help="the checkout to read (read-only)")
    args = ap.parse_args(argv)
    return run(lambda: _fork_check_doc(args.checkout))


def priv_profile(argv: list[str] | None = None) -> int:
    ap = _parser("priv-profile", "A checkout's operator privilege profile (tiers 1-2).")
    ap.add_argument("--name", required=True, help="the repository name the profile carries")
    args = ap.parse_args(argv)

    def call() -> dict:
        doc = (
            load(args.config_home)
            .services()
            .code_facts.priv_profile(ToolRequest(workspace=args.checkout), args.name)
        )
        return _emit(json.loads(doc.payload), args.out)

    return run(call)
