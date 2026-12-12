from __future__ import annotations

import re
from pathlib import Path

import yaml
from traust_core.v1.contracts import validate_config

from traust.paths import SECURITY_PACK_DIR

PACK = SECURITY_PACK_DIR / "assets.yaml"


def _assets() -> dict:
    """The pack's assets, after contracts' `pack` schema accepts the document."""
    raw = yaml.safe_load(PACK.read_text())
    validate_config("pack", raw)
    return raw["assets"]


def _asset_for_lane(assets: dict, lane: str) -> str:
    return next(n for n, a in assets.items() if lane in a.get("trigger", {}).get("lanes", ()))


# Assets whose orders a core door submits, never the router or the engine's planner.
DOOR_SUBMITTED = {"remediate_finding": "POST /v1/remediations"}


def test_the_security_pack_loads_and_every_source_asset_has_a_cadence() -> None:
    assets = _assets()
    sources = [
        name
        for name, asset in assets.items()
        if not asset.get("deps") and name not in DOOR_SUBMITTED
    ]
    assert {"feeds_cache", "inventory_discovery"} <= set(sources)
    assert all(assets[name]["trigger"].get("every") is not None for name in sources)


def test_due_filtered_materializers_tick_every_hour() -> None:
    """Both are due-filtered: a tick with nothing due does no fetch or checkout,
    so the hour costs at most a due-query per repository."""
    assets = _assets()
    for name in ("manifest_sbom", "impact_evidence"):
        assert assets[name]["trigger"].get("every") == "1h", name


DIRECT_PLANNED = {
    "external_report_audit": ["repo_state"],
    "external_report_validation": ["external_report_audit"],
    "methodology_audit": ["repo_state"],
    "cve_impact": ["feeds_cache"],
}


def test_below_range_review_waits_for_the_verification_packets() -> None:
    assert _assets()["below_range_review"]["deps"] == ["below_range_packets"]


def test_every_asset_has_a_trigger_freshness_and_runner_labels() -> None:
    raw = yaml.safe_load(PACK.read_text())["assets"]
    for name, asset in raw.items():
        if name in DOOR_SUBMITTED:
            assert not asset.get("trigger") and not asset.get("deps"), name
        elif name in DIRECT_PLANNED:
            assert asset.get("deps") == DIRECT_PLANNED[name]
            assert not asset.get("trigger"), name
        else:
            assert asset.get("trigger") or asset.get("deps"), name
            assert asset.get("freshness") or asset.get("trigger", {}).get("lanes"), name
        assert asset.get("runner", {}).get("labels"), name


REGISTRY = Path(__file__).resolve().parents[1] / "config" / "model-registry.yaml"
# The values traust-engine substitutes into argv when it claims an order.
RUNNER_PARAMS = {"run_id", "lease_generation", "repo_url", "role", "rule", "worker"}


def test_every_skill_session_names_a_registry_role() -> None:
    roles = set(yaml.safe_load(REGISTRY.read_text())["roles"])
    sessions = {n: a["model"]["role"] for n, a in _assets().items() if a.get("model")}
    assert sessions and set(sessions.values()) <= roles, sessions


def test_every_command_param_is_one_the_runner_fills() -> None:
    raw = yaml.safe_load(PACK.read_text())["assets"]
    for name, asset in raw.items():
        named = {m[1] for t in asset.get("run", []) if (m := re.fullmatch(r"\{(\w+)\}", t))}
        assert named <= RUNNER_PARAMS, (name, named)
        assert "repo_url" not in named or asset.get("partitions") == "dynamic:repo", name
        assert "rule" not in named or "lanes" in asset["trigger"], name


def test_only_claim_bound_doors_receive_the_original_generation() -> None:
    from traust.cli.session import BOUND_SKILLS, REPORTING_SKILLS
    from traust.ops.sessions import SESSIONS

    for name, asset in _assets().items():
        run = asset.get("run", [])
        door = tuple(run[3:5])
        needs_worker = door in {
            ("portfolio", "observe"),
            ("impact", "manifest-sbom"),
            ("impact", "evidence"),
        }
        bound = needs_worker or door == ("portfolio", "event-validate")
        if door == ("session", "run"):
            skill = run[run.index("--skill") + 1]
            mode = run[run.index("--mode") + 1] if "--mode" in run else None
            needs_worker = (skill, mode) in SESSIONS or skill in REPORTING_SKILLS
            bound = needs_worker or skill in BOUND_SKILLS
        if not bound:
            assert "--lease-generation" not in run and "{lease_generation}" not in run, name
            continue

        # Before `--`: this pair goes to the recording door, not to the skill's own arguments.
        options = run[: run.index("--")] if "--" in run else run
        assert options[options.index("--lease-generation") + 1] == "{lease_generation}", name
        assert options[options.index("--run-id") + 1] == "{run_id}", name
        if needs_worker:
            assert options[options.index("--worker") + 1] == "{worker}", name


def test_every_runnable_skill_session_starts_through_traust_session_with_its_role() -> None:
    from traust.paths import skill_dir

    for name, asset in yaml.safe_load(PACK.read_text())["assets"].items():
        if "model" not in asset or "run" not in asset:
            continue
        run = asset["run"]
        if name == "external_report_validation":
            assert run[3:5] == ["portfolio", "event-validate"] and "{role}" in run
            skill_dir("validate-findings")
        else:
            assert run[3:5] == ["session", "run"] and "{role}" in run, name
            skill_dir(run[run.index("--skill") + 1])


def test_scheduled_check_up_applies_ratings() -> None:
    """The quarterly and release-review lanes write OWASP ratings and leave everything else
    report-only (decided 2026-10-01)."""
    assets = _assets()
    rating = {"threat-model-quarterly", "threat-model-review"}
    for lane in rating:
        run = assets[_asset_for_lane(assets, lane)]["run"]
        skill = run[run.index("--skill") + 1], run[run.index("--mode") + 1]
        assert skill == ("threat-model", "review"), lane
        assert run[run.index("--") + 1 :] == ["--auto", "--apply-ratings"], lane
    others = {n for n, a in assets.items() if "--apply-ratings" in a.get("run", ())}
    assert others == {_asset_for_lane(assets, lane) for lane in rating}


def test_every_asset_runs_a_registered_traust_op() -> None:
    """An asset whose `run` names a CLI op that doesn't exist fails only when a runner claims it."""
    from traust.cli.groups import GROUPS

    for name, asset in _assets().items():
        run = asset.get("run")
        if not run:
            continue
        assert run[:3] == ["python3", "-m", "traust.cli"], name
        group, op = run[3], run[4]
        assert op in GROUPS.get(group, {}), (name, group, op)


def test_every_lane_is_taken_by_an_asset_unqueued_or_event_only() -> None:
    """The engine refuses a whole routing pass when the router names a lane no asset takes.
    Event-only lanes are planned by `rescan_event_intake` onto its own assets, never routed."""
    from traust_core.v1 import contracts

    from traust.ops.intake import RescanEventIntakeMaterializer
    from traust.ops.router import EVENT_ONLY_LANES, UNQUEUED

    assets = _assets()
    taken = {lane for a in assets.values() for lane in a.get("trigger", {}).get("lanes", ())}
    lanes = set(contracts.enum_values("work-lane"))
    assert lanes == taken | UNQUEUED | EVENT_ONLY_LANES
    assert not taken & (UNQUEUED | EVENT_ONLY_LANES)
    planned = {a for names in RescanEventIntakeMaterializer._assets.values() for a in names}
    assert planned <= set(assets)


def test_every_dashboards_lane_command_parses() -> None:
    """The pack's dashboards-lane commands must be accepted by this CLI. The claim image runs
    them from its pinned copy of the pack, and a flag the parser rejects schedules jobs that can
    only fail — found live on sci#335: `--census` at the pinned runtime 139e2fc, exit 2. `--list`
    exits after parsing, before any load or fold, so the probe is parse-only."""
    import subprocess
    import sys

    for name in ("dashboards", "insight_builds"):
        run = _assets()[name]["run"]
        assert run[:4] == ["python3", "-m", "traust.cli", "dashboard"], name
        done = subprocess.run(
            [sys.executable, "-m", "traust.cli", *run[3:], "--list"],
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, (name, done.stderr)
        assert "views" in done.stdout, (name, done.stdout)
