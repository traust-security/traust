"""A wheel install without its harness payload fails closed, naming HARNESS_ROOT.

A built wheel carries the `traust` package only; `harnessing/` and `packs/` ship separately
and `HARNESS_ROOT` names them (the runtime image sets `HARNESS_ROOT=/harness`). Without the
payload every skill lookup came back empty, and `load()` died with a bare
`KeyError: no skill named 'pqc-readiness'` far from the cause.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from traust import paths


def _run(code: str, harness_root: Path, home: Path) -> subprocess.CompletedProcess[str]:
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "TRAUST_"))},
        "HARNESS_ROOT": str(harness_root),
        "TRAUST_CONFIG_HOME": str(home),
    }
    return subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=120
    )


def test_a_missing_default_payload_raises_a_config_error_naming_harness_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "HARNESS_ROOT", tmp_path)
    monkeypatch.setattr(paths, "HARNESSING_DIR", tmp_path / "harnessing")
    with pytest.raises(paths.HarnessPayloadMissing, match="HARNESS_ROOT") as error:
        paths.skill_dir("pqc-readiness")
    assert str(tmp_path / "harnessing") in str(error.value)
    assert "uv sync" in str(error.value)


def test_an_explicit_fixture_tree_without_skills_still_enumerates_empty(tmp_path: Path) -> None:
    # Gates pass their own tree: an empty fixture is not a missing payload.
    assert paths.skill_dirs(tmp_path) == []


def test_load_without_the_payload_exits_cleanly_instead_of_a_key_error(tmp_path: Path) -> None:
    empty, home = tmp_path / "no-payload", tmp_path / "home"
    empty.mkdir()
    home.mkdir()
    run = _run("from traust.context import load; load()", empty, home)
    assert run.returncode == 2, run.stderr
    assert "Traceback" not in run.stderr
    assert "harness payload not resolvable" in run.stderr
    assert "HARNESS_ROOT" in run.stderr
    assert "ATT&CK" not in run.stderr  # the payload check comes first, not a later symptom


def test_a_gate_without_the_payload_fails_instead_of_passing_over_zero_skills(
    tmp_path: Path,
) -> None:
    empty, home = tmp_path / "no-payload", tmp_path / "home"
    empty.mkdir()
    home.mkdir()
    run = _run(
        "import sys; from traust.cli.__main__ import main;"
        " sys.exit(main(['check', 'skill-alignment']))",
        empty,
        home,
    )
    assert run.returncode == 2, run.stdout + run.stderr
    assert "Traceback" not in run.stderr
    assert "HARNESS_ROOT" in run.stderr


@pytest.mark.parametrize(
    "layout", ["empty harnessing", "skills but no packs", "packs but no skills"]
)
def test_an_empty_or_partial_payload_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, layout: str
) -> None:
    root = tmp_path / "harness"
    (root / "harnessing").mkdir(parents=True)
    if layout != "empty harnessing" and layout != "packs but no skills":
        (root / "harnessing" / "demo").mkdir()
        (root / "harnessing" / "demo" / paths.SKILL_MD).write_text("---\nname: demo\n---\n")
    if layout == "packs but no skills":
        (root / "packs" / "security").mkdir(parents=True)
    monkeypatch.setattr(paths, "HARNESS_ROOT", root)
    monkeypatch.setattr(paths, "HARNESSING_DIR", root / "harnessing")
    monkeypatch.setattr(paths, "SECURITY_PACK_DIR", root / "packs" / "security")
    with pytest.raises(paths.HarnessPayloadMissing, match="missing"):
        paths.skill_dirs()


def test_a_complete_payload_enumerates_its_skills(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "harness"
    (root / "harnessing" / "4-triage" / "demo").mkdir(parents=True)
    (root / "harnessing" / "4-triage" / "demo" / paths.SKILL_MD).write_text(
        "---\nname: demo\n---\n"
    )
    (root / "packs" / "security").mkdir(parents=True)
    monkeypatch.setattr(paths, "HARNESS_ROOT", root)
    monkeypatch.setattr(paths, "HARNESSING_DIR", root / "harnessing")
    monkeypatch.setattr(paths, "SECURITY_PACK_DIR", root / "packs" / "security")
    assert [d.name for d in paths.skill_dirs()] == ["demo"]


def test_a_skill_md_that_is_not_a_file_does_not_count_as_a_skill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "harness"
    (root / "harnessing" / "demo" / paths.SKILL_MD).mkdir(parents=True)  # a directory
    (root / "packs" / "security").mkdir(parents=True)
    monkeypatch.setattr(paths, "HARNESS_ROOT", root)
    monkeypatch.setattr(paths, "HARNESSING_DIR", root / "harnessing")
    monkeypatch.setattr(paths, "SECURITY_PACK_DIR", root / "packs" / "security")
    with pytest.raises(paths.HarnessPayloadMissing, match="at least one skill"):
        paths.skill_dirs()


def test_load_names_the_startup_assets_a_partial_payload_lacks(tmp_path: Path) -> None:
    root, home = tmp_path / "harness", tmp_path / "home"
    (root / "harnessing" / "demo").mkdir(parents=True)
    (root / "harnessing" / "demo" / paths.SKILL_MD).write_text("---\nname: demo\n---\n")
    (root / "packs" / "security").mkdir(parents=True)
    home.mkdir()
    run = _run("from traust.context import load; load()", root, home)
    assert run.returncode == 2, run.stderr
    assert "Traceback" not in run.stderr
    assert "harness payload not resolvable" in run.stderr
    assert "attack-mapping.json" in run.stderr
    assert "the pqc-readiness skill" in run.stderr


def test_a_directory_where_a_startup_file_belongs_is_named(tmp_path: Path) -> None:
    root, home = tmp_path / "harness", tmp_path / "home"
    (root / "harnessing" / "demo").mkdir(parents=True)
    (root / "harnessing" / "demo" / paths.SKILL_MD).write_text("---\nname: demo\n---\n")
    (root / "harnessing" / "attack-coverage" / "tables" / "attack-mapping.json").mkdir(parents=True)
    (root / "packs" / "security").mkdir(parents=True)
    home.mkdir()
    run = _run("from traust.context import load; load()", root, home)
    assert run.returncode == 2, run.stderr
    assert "attack-mapping.json (a file)" in run.stderr


def _home_with(tmp_path: Path, **locations: str) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    (home / "traust.yaml").write_text(
        yaml.safe_dump({"locations": {"workspace": str(tmp_path / "ws"), **locations}})
    )
    return home


def test_custom_rule_locations_need_no_bundled_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust import context

    custom_rules, custom_gitleaks = context.OPENGREP_RULES_DIR, context.GITLEAKS_CONFIG
    monkeypatch.setattr(context, "OPENGREP_RULES_DIR", tmp_path / "no-bundled-rules")
    monkeypatch.setattr(context, "GITLEAKS_CONFIG", tmp_path / "no-bundled-gitleaks.toml")
    home = _home_with(
        tmp_path, opengrep_rules=str(custom_rules), gitleaks_config=str(custom_gitleaks)
    )
    context.load(home)  # the deployment's own rules: the missing bundled ones are never read


def test_bundled_rules_are_required_when_the_deployment_uses_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from traust import context

    monkeypatch.setattr(context, "OPENGREP_RULES_DIR", tmp_path / "no-bundled-rules")
    with pytest.raises(SystemExit) as exit_:
        context.load(_home_with(tmp_path))
    assert exit_.value.code == 2
    assert "no-bundled-rules (a directory)" in capsys.readouterr().err
