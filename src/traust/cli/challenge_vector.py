"""``traust reporting challenge-vector``: a challenged CVSS vector built from cited metric changes.

Triage, live validation and fuzzing may challenge a finding's CVSS vector, up or down (the
contracts ``challenged_vector``; CVSS plan D13). The producer names each metric it changes, the
new value, a one-line rationale and that metric's evidence. This door asks core's reporting
service to build the block from those changes applied to the vector they challenge, written in
FIRST's metric order, checked the way traust-core will admit it:

- the producer cites only its own evidence kinds (the contract's ``triage_challenged_vector``,
  ``validation_challenged_vector`` and ``fuzz_challenged_vector``): triage a source ``citation``
  or a bound ``impact_row``, validation a ``validation_step`` of the same run, fuzzing the
  crasher's ``fuzz_reproducer``;
- a finding with no advisory corrects Base metrics only; over an advisory's published Base
  vector only Environmental metrics change (D7, D10);
- every changed metric is listed with its evidence, and the calculator can score the vector.

It never states a score or a band (D9, D14): the block carries the vector and its cited metrics
only, and traust-core scores it with its calculator. A refused proposal prints why and exits 1
with nothing written: without admissible evidence there is no vector to propose.

Whether the evidence binds (the citation lint, the impact row's commit and version, the step's
run, the reproducer's digest) is Core's check at recording; this door checks the proposal's shape.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Protocol

from traust_core.v1.errors import ValidationError

from traust.context import load


class _ReportingDoor(Protocol):
    """Core's reporting service, which builds the block the way Core admits it."""

    def challenged_vector(
        self, producer: str, current: str, advisory: bool, metrics: list[dict[str, Any]]
    ) -> dict[str, Any]: ...


class Refused(ValueError):
    """A proposal this door won't build, and why."""


def build(
    reporting: _ReportingDoor,
    producer: str,
    current: str,
    advisory: bool,
    metrics: list[dict[str, Any]],
) -> dict[str, Any]:
    """The contract's challenged-vector block for these cited changes to `current`, the vector
    the finding stands at (the selected authority's for an advisory-backed finding, else the
    finding's own). `Refused` when traust-core wouldn't admit it."""
    try:
        return reporting.challenged_vector(producer, current, advisory, metrics)
    except ValidationError as refused:
        raise Refused(str(refused)) from None


def _read(path: Path) -> dict:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("duplicate JSON member")
        return dict(pairs)

    spec = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(spec, dict):
        raise ValueError("the proposal is a JSON object")
    if extra := sorted(set(spec) - {"producer", "current", "advisory", "metrics"}):
        # a stated score or band is never input: Core computes both (D9, D14)
        raise ValueError(f"unknown proposal field(s): {', '.join(extra)}")
    if not isinstance(spec.get("advisory"), bool):
        raise ValueError("`advisory` is true or false: is the finding advisory-backed?")
    return spec


def add_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "proposal",
        type=Path,
        help='JSON {"producer": "triage|validation|fuzz", "current": "<the vector it '
        'challenges>", "advisory": true|false, "metrics": [{"metric", "value", "rationale", '
        '"evidence": [...]}]}',
    )
    ap.add_argument("-o", "--out", type=Path, help="write the block here instead of stdout")


def call(args: argparse.Namespace) -> int:
    try:
        spec = _read(args.proposal)
        block = build(
            load(args.config_home).reporting,
            spec.get("producer"),
            spec.get("current"),
            spec["advisory"],
            spec.get("metrics"),
        )
    except (OSError, ValueError) as e:  # Refused is a ValueError
        print(f"challenge-vector: not proposed: {e}", file=sys.stderr)
        return 1
    text = json.dumps(block, indent=2)
    if args.out is None:
        print(text)
        return 0
    try:
        args.out.write_text(text + "\n", encoding="utf-8")
    except OSError as e:
        print(f"challenge-vector: cannot write {args.out}: {e.strerror or e}", file=sys.stderr)
        return 1
    return 0
