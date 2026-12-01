"""Input-artifact helpers for backport-fix: remediation synthesis from a
finding (make_remediation.py) and impact-artifact metadata (emitter)."""

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys

import pytest

_SKILL = (
    pathlib.Path(__file__).resolve().parent.parent
    / "harnessing"
    / "7-remediate"
    / "backport-fix"
    / "scripts"
)


def _load(name):
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), _SKILL / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mk = _load("make_remediation.py")
pytest.importorskip("yaml")
emit = _load("emit_backport_report.py")


@pytest.mark.parametrize(
    "raw,want",
    [
        (
            "https://forge.example.invalid/example/widget.git",
            "https://forge.example.invalid/example/widget",
        ),
        (
            "https://forge.example.invalid/example/widget",
            "https://forge.example.invalid/example/widget",
        ),
        (
            "git@forge.example.invalid:example/widget.git",
            "https://forge.example.invalid/example/widget",
        ),
        ("git@gitlab.example.invalid:grp/proj.git", "https://gitlab.example.invalid/grp/proj"),
    ],
)
def test_normalize_repo_url(raw, want):
    assert mk.normalize_repo_url(raw) == want


def test_find_entry_hit_and_miss():
    report = {"findings": [{"id": "f001", "title": "a"}, {"id": "f002"}]}
    assert mk.find_entry(report, "f001")["title"] == "a"
    with pytest.raises(SystemExit):
        mk.find_entry(report, "f404")


def test_resolve_audit_from_source_field(tmp_path):
    audit = {"findings": [{"id": "FIND-001", "cwes": ["CWE-22"]}]}
    (tmp_path / "x-security-audit.json").write_text(json.dumps(audit))
    triage_path = tmp_path / "x-triage.json"
    triage_path.write_text("{}")
    got, audit_id = mk.resolve_audit(
        triage_path, {"source": "x-security-audit.json#FIND-001"}, None
    )
    assert audit_id == "FIND-001"
    assert got == audit


def test_resolve_audit_missing_is_not_fatal(tmp_path):
    triage_path = tmp_path / "x-triage.json"
    triage_path.write_text("{}")
    got, audit_id = mk.resolve_audit(triage_path, {"source": "absent.json#FIND-001"}, None)
    assert got is None and audit_id == "FIND-001"


def test_harness_version_matches_schema_pattern():
    # remediation.schema.json: ^\d+\.\d+\.\d+(-[0-9a-f]{7,40})?$
    assert re.fullmatch(r"\d+\.\d+\.\d+(-[0-9a-f]{7,40})?", mk.harness_version())


def test_change_type_map_covers_git_status_letters():
    assert mk._CHANGE_TYPE["A"] == "added"
    assert mk._CHANGE_TYPE["M"] == "modified"
    assert mk._CHANGE_TYPE["D"] == "deleted"
    assert mk._CHANGE_TYPE["R"] == "renamed"


@pytest.mark.parametrize(
    "raw,want",
    [
        ("repo:github.com/example/myrepo", "github.com/example/myrepo"),
        ("https://github.com/example/myrepo.git", "github.com/example/myrepo"),
        ("git@github.com:example/myrepo.git", "github.com/example/myrepo"),
        ("github.com/example/myrepo/", "github.com/example/myrepo"),
    ],
)
def test_emitter_normalizes_repo_ids(raw, want):
    assert emit._norm_repo_id(raw) == want


def test_impact_metadata_single_repo(tmp_path):
    art = tmp_path / "cve-0000-04242-impact-analysis.json"
    art.write_text(
        json.dumps(
            {
                "metadata": {
                    "cve": "CVE-0000-04242",
                    "module": "google.golang.org/grpc",
                    "fixed_version": "1.71.3",
                },
                "repos": [
                    {"repo": "repo:github.com/example/myrepo", "products": ["example-product"]}
                ],
            }
        )
    )
    meta = emit.read_impact_metadata(art, None)
    assert meta["finding_refs"] == ["CVE-0000-04242"]
    assert meta["repository"] == "https://github.com/example/myrepo"
    assert meta["logical_product"] == "example-product"
    # the advisory carries neither; both resolve from the run's configs
    assert meta["fix_commit"] == "" and meta["base_ref"] == ""


def test_impact_metadata_preserves_repo_case(tmp_path):
    art = tmp_path / "case-impact-analysis.json"
    art.write_text(
        json.dumps(
            {
                "metadata": {"cve": "CVE-0000-00001"},
                "repos": [{"repo": "repo:gitlab.example.invalid/Org/Proj"}],
            }
        )
    )
    meta = emit.read_impact_metadata(art, "gitlab.example.invalid/org/proj")
    # matching is case-insensitive; the emitted URL keeps the entry's casing
    assert meta["repository"] == "https://gitlab.example.invalid/Org/Proj"


def test_resolve_from_configs_rejects_mixed_runs(tmp_path):
    for branch, sha in (("release-1", "a" * 40), ("release-2", "b" * 40)):
        d = tmp_path / branch
        d.mkdir()
        (d / "config.yaml").write_text(f"fix:\n  commit: {sha}\nbranches:\n  source: origin/main\n")
    with pytest.raises(SystemExit):
        emit.resolve_from_configs(tmp_path)


def test_resolve_from_configs_agreeing_runs(tmp_path):
    for branch in ("release-1", "release-2"):
        d = tmp_path / branch
        d.mkdir()
        (d / "config.yaml").write_text(
            "fix:\n  commit: " + "c" * 40 + "\nbranches:\n  source: origin/main\n"
        )
    out = emit.resolve_from_configs(tmp_path)
    assert out == {"fix_commit": "c" * 40, "source_branch": "main"}


def test_impact_metadata_requires_repo_selector_when_ambiguous(tmp_path):
    art = tmp_path / "multi-impact-analysis.json"
    art.write_text(
        json.dumps(
            {
                "metadata": {"cve": "CVE-0000-04242"},
                "repos": [{"repo": "repo:github.com/a/one"}, {"repo": "repo:github.com/b/two"}],
            }
        )
    )
    with pytest.raises(SystemExit):
        emit.read_impact_metadata(art, None)
    meta = emit.read_impact_metadata(art, "github.com/b/two")
    assert meta["repository"] == "https://github.com/b/two"


def _branch_repo(tmp_path, branch="amalgamator/backport-widget-f001-release-a"):
    """A source clone with the preserved branch, as the Amalgamator leaves it."""
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()

    def g(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)

    g("init", "-q", "-b", "main")
    g("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "fix")
    g("branch", branch)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", branch], check=True, capture_output=True, text=True
    ).stdout.strip()
    return repo, head


def _result_dir(tmp_path, repo, *, tracker=None, outcome="success"):
    d = tmp_path / "results" / "release-a"
    d.mkdir(parents=True)
    (d / "config.yaml").write_text(
        "repository:\n  source_path: "
        + str(repo)
        + "\nfix:\n  commit: "
        + "c" * 40
        + "\nbranches:\n  source: origin/main\n"
    )
    (d / "summary.json").write_text(
        json.dumps(
            {"targets": [{"outcome": outcome, "issue_id": "backport-widget-f001-release-a"}]}
        )
    )
    if tracker is not None:
        (d / "tracker.json").write_text(json.dumps(tracker))
    return d


def test_backport_commit_derived_from_preserved_branch(tmp_path):
    # The current Amalgamator tracker has no backport_commit key; a successful
    # run preserves amalgamator/<issue_id>, so the head is the provenance.
    repo, head = _branch_repo(tmp_path)
    d = _result_dir(tmp_path, repo)
    row = emit.read_branch_result(d, emit._source_repo(d), allow_legacy=True)
    assert row["backport_commit"] == head
    assert row["backport_branch"] == "amalgamator/backport-widget-f001-release-a"


def test_tracker_value_still_wins_over_branch_head(tmp_path):
    repo, head = _branch_repo(tmp_path)
    other = "d" * 40
    d = _result_dir(tmp_path, repo, tracker={"backport_commit": other})
    row = emit.read_branch_result(d, emit._source_repo(d), allow_legacy=True)
    assert row["backport_commit"] == other != head


def test_a_sha256_tracker_commit_is_not_a_backport_commit(tmp_path):
    # traust-contracts#187: backport_commit is passed to verification's patched_commit,
    # which takes 40 hex only, so the report does not carry a 64-hex value as one.
    repo, _ = _branch_repo(tmp_path)
    d = _result_dir(tmp_path, repo, tracker={"backport_commit": "e" * 64})
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "c" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    report = emit.build_report(d.parent, rem, allow_legacy=True)
    assert [b.get("backport_commit") for b in report["target_branches"]] != ["e" * 64]
    assert all(len(b.get("backport_commit", "")) in (0, 40) for b in report["target_branches"])


def test_a_sha256_head_is_not_reduced_to_a_branch_only_verification_input(tmp_path):
    # Qodo #464: a SHA-256 recorded head was accepted as provenance, then dropped from
    # the row, leaving a verification hint that named only the mutable branch.
    results = tmp_path / "results"
    _write_branch(
        results / "release-a",
        target="origin/release-a",
        result={
            "issue_id": "backport-x",
            "target_branch": "release-a",
            "engine_exit_code": 0,
            "outcome": "success",
            "head_sha": "f" * 64,
        },
    )
    _write_branch(results / "release-b", target="origin/release-b")
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "d" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    report = emit.build_report(results, rem)
    hinted = [b["target_branch"] for b in report["verification_hint"]["branches"]]
    assert hinted == ["release-b"]
    assert "release-a" in report["notes"] and "SHA-256" in report["notes"]


def test_contracts_are_validated_through_traust_core(tmp_path):
    # traust-core is the only consumer of traust-contracts (contracts AGENTS.md); the
    # consumer ratchet allows traust only Core's context/models/errors, so the skill
    # validates by contract name through `traust.cli reporting validate`.
    paths = _load("_harness_paths.py")
    fixture = _SKILL.parent / "test-data" / "example-widget.f001-remediation.json"
    passed, output = paths.validate_with_core(fixture, "remediation")
    assert passed, output
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    passed, _ = paths.validate_with_core(bad, "remediation")
    assert not passed


def test_a_checkout_cannot_impersonate_the_validator(tmp_path, monkeypatch):
    # Qodo #464: a spoofed `traust` on PYTHONPATH or in the cwd must not fake a pass.
    fake = tmp_path / "evil"
    for pkg in ("traust", "traust/cli", "traust/cli/groups"):
        (fake / pkg).mkdir(parents=True)
        (fake / pkg / "__init__.py").write_text("")
    (fake / "traust" / "cli" / "groups" / "reporting.py").write_text("")
    (fake / "traust" / "cli" / "__main__.py").write_text("raise SystemExit(0)\n")
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    monkeypatch.setenv("PYTHONPATH", str(fake))
    monkeypatch.chdir(fake)
    passed, _ = _load("_harness_paths.py").validate_with_core(bad, "remediation")
    assert not passed


def test_an_operator_schema_file_is_checked_as_given(tmp_path):
    # Qodo #464: an explicit --schema was reduced to a contract name; it is the file now.
    paths = _load("_harness_paths.py")
    (tmp_path / "part.schema.json").write_text(
        json.dumps({"$id": "part.schema.json", "type": "string", "minLength": 3})
    )
    schema = tmp_path / "custom.schema.json"
    schema.write_text(
        json.dumps(
            {
                "type": "object",
                "required": ["name"],
                "properties": {"name": {"$ref": "part.schema.json"}},
            }
        )
    )
    doc = tmp_path / "doc.json"
    doc.write_text(json.dumps({"name": "ok!"}))
    assert paths.validate_with_file(doc, schema)[0]
    doc.write_text(json.dumps({"name": "x"}))
    assert not paths.validate_with_file(doc, schema)[0]
    doc.write_text("{}")
    assert not paths.validate_with_file(doc, schema)[0]


def test_an_operator_schema_file_fails_validation_rather_than_crashing(tmp_path):
    # Qodo #464: malformed JSON or an unresolved $ref escaped as an exception, so
    # make_remediation never reached its cleanup.
    paths = _load("_harness_paths.py")
    doc = tmp_path / "doc.json"
    doc.write_text("{}")
    broken = tmp_path / "broken.schema.json"
    broken.write_text("{not json")
    assert paths.validate_with_file(doc, broken)[0] is False
    dangling = tmp_path / "dangling.schema.json"
    dangling.write_text(json.dumps({"$ref": "missing.schema.json"}))
    assert paths.validate_with_file(doc, dangling)[0] is False
    escaping = tmp_path / "escaping.schema.json"
    escaping.write_text(json.dumps({"$ref": "../outside.schema.json"}))
    (tmp_path.parent / "outside.schema.json").write_text(json.dumps({}))
    assert paths.validate_with_file(doc, escaping)[0] is False


def test_an_operator_schema_file_resolves_nested_refs_and_its_dialect(tmp_path):
    # Qodo #464: refs were reduced to their basename, and every schema ran as 2020-12.
    paths = _load("_harness_paths.py")
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "part.schema.json").write_text(
        json.dumps({"type": "string", "minLength": 3})
    )
    (tmp_path / "part.schema.json").write_text(json.dumps({"type": "string"}))  # a decoy
    nested = tmp_path / "nested-ref.schema.json"
    nested.write_text(json.dumps({"properties": {"name": {"$ref": "nested/part.schema.json"}}}))
    doc = tmp_path / "doc.json"
    doc.write_text(json.dumps({"name": "x"}))
    assert paths.validate_with_file(doc, nested)[0] is False
    draft7 = tmp_path / "draft7.schema.json"
    draft7.write_text(
        json.dumps(
            {
                "$schema": "http://json-schema.org/draft-07/schema#",
                "dependencies": {"fork": ["fix_branch"]},
            }
        )
    )
    doc.write_text(json.dumps({"fork": "x"}))
    assert paths.validate_with_file(doc, draft7)[0] is False


def test_an_id_with_dot_segments_still_resolves_its_siblings(tmp_path):
    # Qodo #464: `$id: …/v1/../root.json` resolves `child.json` under `…/schemas/`.
    paths = _load("_harness_paths.py")
    (tmp_path / "child.json").write_text(json.dumps({"type": "string", "minLength": 3}))
    schema = tmp_path / "root.json"
    schema.write_text(
        json.dumps(
            {
                "$id": "https://example.test/schemas/v1/../root.json",
                "properties": {"name": {"$ref": "child.json"}},
            }
        )
    )
    doc = tmp_path / "doc.json"
    doc.write_text(json.dumps({"name": "okay"}))
    assert paths.validate_with_file(doc, schema)[0]
    doc.write_text(json.dumps({"name": "x"}))
    assert not paths.validate_with_file(doc, schema)[0]


def test_the_real_remediation_contract_validates_as_a_file(tmp_path):
    # The shipped contract's sibling $ref (report.schema.json, under its $id) resolves.
    from traust_core.v1 import contracts  # tests may; the skill reaches Core via the CLI

    paths = _load("_harness_paths.py")
    fixture = _SKILL.parent / "test-data" / "example-widget.f001-remediation.json"
    passed, output = paths.validate_with_file(fixture, contracts.schema_path("remediation"))
    assert passed, output


def test_no_skill_script_reads_traust_contracts_directly():
    # tests/test_engine_imports.py only sees literal module names; the skill used to
    # import traust_contracts through a variable, so check the text as well.
    root = _SKILL.parent
    offenders = [
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path.is_file()
        and path.suffix in {".py", ".sh"}
        and re.search(
            r"traust_contracts|ai_security_contracts|traust-contracts/artifacts_schema"
            r"|traust_core\.v1\.contracts|from traust_core\.v1 import contracts",
            path.read_text(encoding="utf-8"),
        )
    ]
    assert offenders == []


def test_failed_outcome_never_gets_a_commit(tmp_path):
    # A leftover branch must not stamp provenance onto a failed row.
    repo, _ = _branch_repo(tmp_path)
    d = _result_dir(tmp_path, repo, outcome="failure")
    row = emit.read_branch_result(d, emit._source_repo(d))
    assert "backport_commit" not in row


# ---------------------------------------------------------------------------
# Emitter contract fixes: real branch names, no inferred build/test verdicts,
# mixed-run refusal with an artifact, run-only reporting, published paths.
# ---------------------------------------------------------------------------


def _write_branch(
    d,
    *,
    target="origin/release-4.16",
    outcome="success",
    commit="c" * 40,
    summary_extra=None,
    result=None,
):
    d.mkdir(parents=True, exist_ok=True)
    (d / "candidate.patch").write_text(
        "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"
    )
    (d / "config.yaml").write_text(
        "repository:\n  source_path: /nonexistent\n"
        f"fix:\n  commit: {commit}\n"
        f"branches:\n  source: origin/main\n  target: {target}\n"
    )
    target_row = {"outcome": outcome, "issue_id": "backport-x", "target_branch": target}
    if summary_extra:
        target_row.update(summary_extra)
    (d / "summary.json").write_text(json.dumps({"targets": [target_row]}))
    if result is not None:
        (d / "result.json").write_text(json.dumps(result))
    else:
        # Collection-time provenance is the normal case; without it the
        # emitter refuses a successful row.
        (d / "result.json").write_text(
            json.dumps(
                {
                    "issue_id": "backport-x",
                    "target_branch": target.removeprefix("origin/"),
                    "engine_exit_code": 0,
                    "outcome": outcome,
                    "head_sha": commit,
                }
            )
        )


def test_branch_keeps_the_real_target_name(tmp_path):
    d = tmp_path / "release-4-16"  # sanitized directory slug
    _write_branch(d)
    row = emit.read_branch_result(d)
    assert row["branch"] == "release-4.16"  # not the slug


def test_build_and_test_are_omitted_when_not_evidenced(tmp_path):
    d = tmp_path / "release-a"
    _write_branch(d)
    row = emit.read_branch_result(d)
    # A successful pipeline does not prove the build/tests ran.
    assert "build_passed" not in row and "test_passed" not in row


def test_build_and_test_are_kept_when_the_summary_reports_them(tmp_path):
    d = tmp_path / "release-a"
    _write_branch(d, summary_extra={"build_passed": True, "test_passed": False})
    row = emit.read_branch_result(d)
    assert row["build_passed"] is True and row["test_passed"] is False


def test_recorded_head_wins_over_the_moved_branch(tmp_path):
    d = tmp_path / "release-a"
    recorded = "a" * 40
    _write_branch(
        d,
        result={
            "issue_id": "backport-x",
            "head_sha": recorded,
            "target_branch": "release-a",
            "engine_exit_code": 0,
            "outcome": "success",
        },
    )
    row = emit.read_branch_result(d)
    assert row["backport_commit"] == recorded


def test_mixed_runs_are_refused_even_with_an_artifact(tmp_path):
    # The artifact supplies a commit; that must not bypass the config
    # agreement check (the bug let two runs be attributed to one fix).
    results = tmp_path / "results"
    _write_branch(results / "release-a", commit="a" * 40)
    _write_branch(results / "release-b", target="origin/release-4.17", commit="b" * 40)
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "a" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    with pytest.raises(SystemExit):
        emit.build_report(results, rem)


def test_artifact_commit_does_not_override_the_run_commit(tmp_path):
    results = tmp_path / "results"
    run_commit = "c" * 40
    _write_branch(results / "release-a", commit=run_commit)
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "d" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    report = emit.build_report(results, rem)
    assert report["source_fix"]["commit"] == run_commit


def test_run_only_metadata_comes_from_the_configs(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a", commit="e" * 40)
    meta = emit.read_run_metadata(results, "https://github.com/o/r", "prod")
    assert meta["fix_commit"] == "e" * 40
    assert meta["base_ref"] == "main"
    assert meta["repository"] == "https://github.com/o/r"


def test_publish_rewrites_patch_paths_to_the_published_files(tmp_path, monkeypatch):
    monkeypatch.setattr(emit, "workspace_root", lambda: tmp_path)
    results = tmp_path / "results"
    d = results / "release-a"
    _write_branch(d)
    report = {
        "target_branches": [
            {"branch": "release-a", "status": "success", "patch_path": str(d / "candidate.patch")},
        ]
    }
    rem = {"repository": "https://github.com/o/r", "logical_product": "p", "fix_commit": "c" * 40}
    dest = emit.publish_results(tmp_path / "pub", results, report, rem)
    assert dest.name == "backport-cccccccccccc"  # one namespace per fix
    assert dest is not None
    published = json.loads((dest / "r-backport-report.json").read_text())
    path = published["target_branches"][0]["patch_path"]
    assert not path.startswith("/") and path.endswith(".patch")
    assert (tmp_path / path).is_file()


def test_tracker_cannot_override_the_recorded_head(tmp_path):
    d = tmp_path / "release-a"
    recorded = "a" * 40
    _write_branch(
        d,
        result={
            "issue_id": "backport-x",
            "head_sha": recorded,
            "target_branch": "release-a",
            "engine_exit_code": 0,
            "outcome": "success",
        },
    )
    (d / "tracker.json").write_text(json.dumps({"backport_commit": "b" * 40}))
    row = emit.read_branch_result(d)
    assert row["backport_commit"] == recorded


def test_empty_recorded_head_does_not_fall_back_to_the_mutable_branch(tmp_path):
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()

    def g(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)

    g("init", "-q", "-b", "main")
    g("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "fix")
    g("branch", "amalgamator/backport-x")
    d = tmp_path / "release-a"
    _write_branch(
        d,
        result={
            "issue_id": "backport-x",
            "head_sha": "",
            "target_branch": "release-a",
            "engine_exit_code": 0,
            "outcome": "success",
        },
    )
    row = emit.read_branch_result(d, repo)
    # result.json exists, so no tracker/branch substitution may fabricate one.
    assert "backport_commit" not in row


def test_verification_hint_prefers_the_commit_over_the_branch(tmp_path):
    results = tmp_path / "results"
    sha = "c" * 40
    _write_branch(results / "release-a", commit=sha)
    (results / "release-a" / "result.json").write_text(
        json.dumps(
            {
                "issue_id": "backport-x",
                "head_sha": sha,
                "target_branch": "release-a",
                "engine_exit_code": 0,
                "outcome": "success",
            }
        )
    )
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": sha,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    report = emit.build_report(results, rem)
    hint = report["verification_hint"]
    assert "command" not in hint  # inputs only; no command line
    branch = hint["branches"][0]
    assert branch["target_branch"] == "release-a"
    assert branch["backport_commit"] == sha


def test_worklist_skips_succeeded_without_a_patch():
    wl = _load("emit_backport_worklist.py")
    report = {
        "metadata": {"repository": "https://github.com/o/r"},
        "source_fix": {"finding_refs": ["t#f001"], "commit": "a" * 40, "branch": "main"},
        "target_branches": [
            {"branch": "release-1", "status": "succeeded", "has_patch": False},
            {"branch": "release-2", "status": "succeeded", "has_patch": True},
        ],
    }
    worklist = wl.build_worklist(report, "r.json")
    assert [e["target_branch"] for e in worklist["entries"]] == ["release-2"]


def test_worklist_selects_the_emitted_succeeded_status(tmp_path):
    # Regression: the emitter writes the contract's `succeeded`, so a filter
    # keyed on the old `success`/`passed` names left every patched branch out.
    wl = _load("emit_backport_worklist.py")
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "c" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": ["t#f001"],
        "remediation_path": "",
    }
    report = emit.build_report(results, rem)
    assert report["target_branches"][0]["status"] == "succeeded"

    worklist = wl.build_worklist(report, "r.json")
    # The report carries the real target name, not the directory slug.
    assert [e["target_branch"] for e in worklist["entries"]] == ["release-4.16"]
    entry = worklist["entries"][0]
    assert entry["suggested_disposition"] == "fix_in_progress"
    assert entry["has_patch"] is True
    assert entry["backport_commit"] == "c" * 40
    assert entry["finding_refs"] == ["t#f001"]


def test_worklist_ignores_failed_and_skipped(tmp_path):
    # failed/skipped branches may carry cost and an error but no patch to
    # merge; they must not suggest fix_in_progress.
    wl = _load("emit_backport_worklist.py")
    report = {
        "metadata": {"repository": "https://github.com/o/r"},
        "source_fix": {"finding_refs": ["t#f001"], "commit": "a" * 40, "branch": "main"},
        "target_branches": [
            {"branch": "release-1", "status": "failed", "stop_reason": "error", "has_patch": True},
            {"branch": "release-2", "status": "skipped"},
        ],
    }
    assert wl.build_worklist(report, "r.json")["entries"] == []


def test_publish_failure_keeps_the_previous_publication(tmp_path, monkeypatch):
    results = tmp_path / "results"
    for b in ("release-a", "release-b"):
        _write_branch(results / b, target=f"origin/{b}")
    rem = {"repository": "https://github.com/o/r", "logical_product": "p", "fix_commit": "c" * 40}
    dest = emit.publish_results(tmp_path / "pub", results, {"target_branches": []}, rem)
    assert dest is not None
    before = {p.name: p.read_text() for p in dest.iterdir()}

    real = emit._copy_untrusted_file
    calls = {"n": 0}

    def flaky(src, dst):
        calls["n"] += 1
        return False if calls["n"] == 2 else real(src, dst)

    monkeypatch.setattr(emit, "_copy_untrusted_file", flaky)
    report = {
        "target_branches": [
            {
                "branch": "release-a",
                "status": "success",
                "patch_path": str(results / "release-a" / "candidate.patch"),
            },
            {
                "branch": "release-b",
                "status": "success",
                "patch_path": str(results / "release-b" / "candidate.patch"),
            },
        ]
    }
    assert emit.publish_results(tmp_path / "pub", results, report, rem) is None
    after = {p.name: p.read_text() for p in dest.iterdir()}
    assert after == before


def test_success_row_without_provenance_is_refused(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    (results / "release-a" / "result.json").unlink()  # no collection record
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "c" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    with pytest.raises(SystemExit):  # legacy dirs: a success needs provenance
        emit.build_report(results, rem, allow_legacy=True)
    # Qodo #464: by default a missing verdict never publishes as succeeded
    report = emit.build_report(results, rem)
    [row] = report["target_branches"]
    assert row["status"] == "failed" and "result.json" in row["error"]
    assert report["summary"]["succeeded"] == 0


@pytest.mark.parametrize("record", ["{not json", "[]"])
def test_an_unreadable_verdict_record_is_no_verdict(tmp_path, record):
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    (results / "release-a" / "result.json").write_text(record)
    row = emit.read_branch_result(results / "release-a")
    assert row["status"] == "failed"


def test_engine_failure_overrides_a_success_shaped_summary(tmp_path):
    # summary.json and candidate.patch can look successful while the engine
    # exited nonzero; the recorded verdict must decide the report.
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    (results / "release-a" / "result.json").write_text(
        json.dumps(
            {
                "issue_id": "backport-x",
                "target_branch": "release-a",
                "outcome": "failed",
                "summary_outcome": "success",
                "engine_exit_code": 1,
                "head_sha": "c" * 40,
            }
        )
    )
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "c" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    report = emit.build_report(results, rem)
    row = report["target_branches"][0]
    assert row["status"] == "failed"
    assert "engine exited 1" in row["error"]
    assert report["summary"]["failed"] == 1
    assert report["summary"]["succeeded"] == 0


@pytest.mark.parametrize(
    "payload",
    [
        "[]",  # top-level array
        "null",  # top-level null
        '{"targets": [null]}',  # target entry is not an object
        '{"targets": "nope"}',  # targets is not an array
    ],
)
def test_malformed_summary_is_a_branch_error(tmp_path, payload):
    results = tmp_path / "results"
    d = results / "release-a"
    _write_branch(d)
    (d / "summary.json").write_text(payload)

    row = emit.read_branch_result(d, emit._source_repo(d))
    assert row["status"] == "error"
    assert "summary.json" in row["error"]

    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "c" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    report = emit.build_report(results, rem)
    branch = report["target_branches"][0]
    assert branch["status"] == "failed"
    assert branch["stop_reason"] == "error"


# ---------------------------------------------------------------------------
# Repository/fork URLs: embedded credentials never reach output or logs
# ---------------------------------------------------------------------------

_SECRET = "ghp_doNotLeak0123456789"


def _credential_rem(**overrides):
    rem = {
        "seam": "remediation",
        "audit_report_path": "",
        "repository": "https://github.com/o/r",
        "logical_product": "p",
        "language": "",
        "fix_commit": "c" * 40,
        "fix_branch_name": "",
        "base_ref": "main",
        "fork_url": "",
        "cwes": [],
        "finding_refs": [],
        "remediation_path": "",
    }
    rem.update(overrides)
    return rem


def test_repository_userinfo_never_reaches_the_report(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    rem = _credential_rem(repository=f"https://x-access-token:{_SECRET}@github.com/o/r")
    report = emit.build_report(results, rem)
    assert report["metadata"]["repository"] == "https://github.com/o/r"
    assert report["title"] == "Backport Report: r"
    assert report["verification_hint"]["repository"] == "https://github.com/o/r"
    assert _SECRET not in json.dumps(report)


def test_fork_url_userinfo_never_reaches_the_report(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    rem = _credential_rem(fork_url=f"https://user:{_SECRET}@github.com/o/r")
    report = emit.build_report(results, rem)
    assert report["source_fix"]["fork_url"] == "https://github.com/o/r"
    assert _SECRET not in json.dumps(report)


def test_credential_bearing_origin_is_stripped_for_a_run_only_report(tmp_path):
    clone = tmp_path / "clone"
    subprocess.run(["git", "init", "-q", str(clone)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(clone),
            "remote",
            "add",
            "origin",
            f"https://x-access-token:{_SECRET}@github.com/o/r",
        ],
        check=True,
    )
    results = tmp_path / "results"
    branch = results / "release-a"
    branch.mkdir(parents=True)
    (branch / "config.yaml").write_text(
        f"repository:\n  source_path: {clone}\n"
        f"fix:\n  commit: {'c' * 40}\n"
        "branches:\n  source: origin/main\n  target: origin/release-4.16\n"
    )
    meta = emit.read_run_metadata(results)
    assert meta["repository"] == "https://github.com/o/r"
    assert _SECRET not in json.dumps(meta)


def test_impact_artifact_userinfo_is_stripped(tmp_path):
    impact = tmp_path / "x-impact-analysis.json"
    impact.write_text(
        json.dumps(
            {
                "metadata": {"cve": "CVE-0000-01234"},
                "repos": [
                    {
                        "repo": f"repo:https://x-access-token:{_SECRET}@github.com/o/r",
                        "products": ["p"],
                    }
                ],
            }
        )
    )
    meta = emit.read_impact_metadata(impact, None)
    assert meta["repository"] == "https://github.com/o/r"
    assert _SECRET not in json.dumps(meta)


def test_rejected_repository_url_logs_no_credentials(tmp_path, caplog):
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    rem = _credential_rem(repository=f"ftp://user:{_SECRET}@github.com/o/r")
    with pytest.raises(SystemExit):
        emit.build_report(results, rem)
    assert _SECRET not in caplog.text


def test_cli_output_and_report_never_contain_repository_credentials(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    out = tmp_path / "report.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(_SKILL / "emit_backport_report.py"),
            "--results-dir",
            str(results),
            "--output",
            str(out),
            "--repository",
            f"https://x-access-token:{_SECRET}@github.com/o/r",
            "--no-schema",
            "--no-publish",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _SECRET not in proc.stdout
    assert _SECRET not in proc.stderr
    assert _SECRET not in out.read_text()
    assert "https://github.com/o/r" in out.read_text()


# ---------------------------------------------------------------------------
# Numeric summary fields are validated before they reach aggregation
# ---------------------------------------------------------------------------

_NUM_REM = {
    "seam": "remediation",
    "audit_report_path": "",
    "repository": "https://github.com/o/r",
    "logical_product": "p",
    "language": "",
    "fix_commit": "c" * 40,
    "fix_branch_name": "",
    "base_ref": "main",
    "fork_url": "",
    "cwes": [],
    "finding_refs": [],
    "remediation_path": "",
}


@pytest.mark.parametrize(
    "summary",
    [
        {"targets": [{"outcome": "success", "cost_usd": "1.25"}]},
        {"targets": [{"outcome": "success", "duration_s": None}]},
        {"targets": [{"outcome": "success", "cost_usd": -1}]},
        {"targets": [{"outcome": "success", "cost_usd": True}]},
        {"status": "success", "cost_usd": "nope"},
        {"status": "success", "duration_seconds": [1]},
        {"status": "success", "tokens_used": "12"},
        {"status": "success", "tokens_used": 1.5},
    ],
)
def test_malformed_numeric_summary_field_is_a_branch_error(tmp_path, summary):
    # A string/null/NaN cost or duration used to reach sum() in build_report
    # and abort the whole report before validation.
    results = tmp_path / "results"
    branch = results / "release-a"
    _write_branch(branch)
    (branch / "summary.json").write_text(json.dumps(summary))

    row = emit.read_branch_result(branch, emit._source_repo(branch))
    assert row["status"] == "error"
    assert "Malformed summary.json" in row["error"]

    report = emit.build_report(results, _NUM_REM)
    emitted = report["target_branches"][0]
    assert emitted["status"] == "failed"
    assert emitted["stop_reason"] == "error"


@pytest.mark.parametrize(
    "summary,cost,duration",
    [
        ({"targets": [{"outcome": "success", "cost_usd": 1.25, "duration_s": 120}]}, 1.25, 120.0),
        (
            {"status": "success", "cost_usd": 0.5, "duration_seconds": 30, "tokens_used": 7},
            0.5,
            30.0,
        ),
    ],
)
def test_valid_numeric_summary_fields_are_kept(tmp_path, summary, cost, duration):
    results = tmp_path / "results"
    branch = results / "release-a"
    _write_branch(branch)
    (branch / "summary.json").write_text(json.dumps(summary))

    row = emit.read_branch_result(branch, emit._source_repo(branch))
    assert row["status"] != "error"
    assert row["cost_usd"] == cost
    assert row["duration_seconds"] == duration


def test_two_directories_for_one_branch_are_refused(tmp_path, caplog):
    # Directory names are slugs; both of these resolve to release-4.16, so
    # emitting both would double-count the branch in the summary.
    results = tmp_path / "results"
    _write_branch(results / "release-a", target="origin/release-4.16")
    _write_branch(results / "release-4-16", target="origin/release-4.16", outcome="failed")
    with pytest.raises(SystemExit):
        emit.build_report(results, _NUM_REM)
    assert "both resolve to target branch 'release-4.16'" in caplog.text
    assert "release-a" in caplog.text and "release-4-16" in caplog.text


def test_two_distinct_branches_are_kept(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a", target="origin/release-4.16")
    _write_branch(results / "release-b", target="origin/release-4.17")
    report = emit.build_report(results, _NUM_REM)
    assert [r["branch"] for r in report["target_branches"]] == ["release-4.16", "release-4.17"]
    assert report["summary"]["total"] == 2


# ---------------------------------------------------------------------------
# run_summary.json is built from canonical verdicts, not the engine summary
# ---------------------------------------------------------------------------


def test_run_summary_uses_the_canonical_verdict(tmp_path):
    wrs = _load("write_run_summary.py")
    results = tmp_path / "results"
    branch = results / "release-a"
    _write_branch(branch)  # success-shaped summary.json
    (branch / "result.json").write_text(
        json.dumps(
            {
                "outcome": "failed",
                "summary_outcome": "success",
                "engine_exit_code": 1,
            }
        )
    )
    summary = wrs.build(results, ["release-a"], "img:1")
    assert summary["branches"] == [{"branch": "release-a", "status": "failed"}]
    assert (summary["total"], summary["passed"], summary["failed"], summary["skipped"]) == (
        1,
        0,
        1,
        0,
    )
    assert summary["container_image"] == "img:1"


@pytest.mark.parametrize(
    "payload",
    [
        None,  # no record at all
        "{not json",  # unreadable
        "[]",  # not an object
        '{"outcome": 5}',  # wrong type
        '{"outcome": ""}',  # empty
    ],
)
def test_run_summary_falls_back_to_unknown(tmp_path, payload):
    wrs = _load("write_run_summary.py")
    results = tmp_path / "results"
    branch = results / "release-a"
    branch.mkdir(parents=True)
    if payload is not None:
        (branch / "result.json").write_text(payload)
    summary = wrs.build(results, ["release-a"], None)
    assert summary["branches"][0]["status"] == "unknown"
    assert summary["failed"] == 1 and summary["passed"] == 0


def test_run_summary_cli_keeps_a_hostile_branch_name_as_data(tmp_path):
    # Branch names come from config filenames; splicing them into JSON let a
    # crafted name forge or corrupt the document.
    results = tmp_path / "results"
    name = 'release-", "status": "passed'
    (results / name).mkdir(parents=True)
    (results / name / "result.json").write_text('{"outcome": "failed"}')
    proc = subprocess.run(
        [
            sys.executable,
            str(_SKILL / "write_run_summary.py"),
            "--output-dir",
            str(results),
            "--branch",
            name,
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split() == ["1", "0", "1", "0"]
    data = json.loads((results / "run_summary.json").read_text())
    assert data["branches"] == [{"branch": name, "status": "failed"}]
    assert data["failed"] == 1


# ---------------------------------------------------------------------------
# No fabricated fix commit: every seam refuses rather than emitting 0000000
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("seam", ["run", "remediation"])
def test_report_refuses_without_a_fix_commit(tmp_path, seam):
    results = tmp_path / "results"
    branch = results / "release-a"
    _write_branch(branch)
    (branch / "config.yaml").write_text(
        "repository:\n  source_path: /nonexistent\n"
        "branches:\n  source: origin/main\n  target: origin/release-4.16\n"
    )
    rem = {**_NUM_REM, "seam": seam, "fix_commit": ""}
    with pytest.raises(SystemExit):
        emit.build_report(results, rem)


def test_publishing_two_fixes_preserves_the_shared_directory(tmp_path, monkeypatch):
    # remediations/<product>/<repo>/ is shared with other producers and with
    # other fixes for the same repo. Publishing must replace only its own
    # namespace, never the whole directory.
    monkeypatch.setattr(emit, "workspace_root", lambda: tmp_path)
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    report = {
        "target_branches": [
            {
                "branch": "release-a",
                "status": "succeeded",
                "patch_path": str(results / "release-a" / "candidate.patch"),
            },
        ]
    }
    rem = {"repository": "https://github.com/o/r", "logical_product": "p"}

    shared = tmp_path / "pub" / "remediations" / "p" / "r"
    shared.mkdir(parents=True)
    (shared / "r-remediation.json").write_text('{"other": "producer"}')

    first = emit.publish_results(tmp_path / "pub", results, report, {**rem, "fix_commit": "a" * 40})
    second = emit.publish_results(
        tmp_path / "pub", results, report, {**rem, "fix_commit": "b" * 40}
    )
    assert first is not None and second is not None and first != second
    assert (shared / "r-remediation.json").read_text() == '{"other": "producer"}'
    assert (first / "r-backport-report.json").is_file()
    assert (second / "r-backport-report.json").is_file()


def test_failed_publish_keeps_other_fixes_and_producers(tmp_path, monkeypatch):
    monkeypatch.setattr(emit, "workspace_root", lambda: tmp_path)
    results = tmp_path / "results"
    for branch in ("release-a", "release-b"):
        _write_branch(results / branch, target=f"origin/{branch}")
    report = {"target_branches": []}
    rem = {"repository": "https://github.com/o/r", "logical_product": "p"}

    shared = tmp_path / "pub" / "remediations" / "p" / "r"
    shared.mkdir(parents=True)
    (shared / "r-remediation.json").write_text('{"other": "producer"}')
    first = emit.publish_results(tmp_path / "pub", results, report, {**rem, "fix_commit": "a" * 40})
    assert first is not None
    before = {p.name: p.read_text() for p in first.iterdir()}

    real = emit._copy_untrusted_file
    calls = {"n": 0}

    def flaky(src, dst):
        calls["n"] += 1
        return False if calls["n"] == 1 else real(src, dst)

    monkeypatch.setattr(emit, "_copy_untrusted_file", flaky)
    assert (
        emit.publish_results(tmp_path / "pub", results, report, {**rem, "fix_commit": "b" * 40})
        is None
    )
    assert (shared / "r-remediation.json").read_text() == '{"other": "producer"}'
    assert {p.name: p.read_text() for p in first.iterdir()} == before
    assert not (shared / "backport-bbbbbbbbbbbb").exists()


# ---------------------------------------------------------------------------
# The remediation generator and config normalizer never store credentials
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "https://x-access-token:ghp_SECRET@github.com/o/r.git",
        "ssh://deploy:ghp_SECRET@github.com/o/r.git",
        "tok@github.com:o/r",
        "https://token@github.com/o/r",
    ],
)
def test_normalize_repo_url_strips_credentials(raw):
    cleaned = mk.normalize_repo_url(raw)
    assert cleaned == "https://github.com/o/r"
    assert "ghp_SECRET" not in cleaned and "token@" not in cleaned


def test_norm_repo_url_strips_credentials_for_matching():
    gen = _load("generate_backport_configs.py")
    assert gen._norm_repo_url("https://user:ghp_SECRET@github.com/o/r.git") == "github.com/o/r"
    assert gen._norm_repo_url("tok@github.com:o/r") == "github.com/o/r"
    assert gen._norm_repo_url("repo:https://github.com/o/r") == "github.com/o/r"


def test_make_remediation_writes_no_credential(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "x").write_text("x\n")
    subprocess.run(["git", "-C", str(repo), "add", "x"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-qm",
            "fix",
        ],
        check=True,
    )
    triage = tmp_path / "triage.json"
    triage.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "f001",
                        "title": "t",
                        "file": "x",
                        "line": 1,
                        "severity": "high",
                        "cwes": ["CWE-79"],
                    }
                ]
            }
        )
    )
    out = tmp_path / "rem.json"
    secret = "https://x-access-token:ghp_SECRET@github.com/o/r"
    proc = subprocess.run(
        [
            sys.executable,
            str(_SKILL / "make_remediation.py"),
            "--triage",
            str(triage),
            "--finding",
            "f001",
            "--repo",
            str(repo),
            "--fix-commit",
            "HEAD",
            "--repo-url",
            secret,
            "--fork-url",
            f"{secret}.git",
            "--build-cmd",
            "true",
            "--cwe",
            "CWE-79",
            "--out",
            str(out),
            "--no-validate",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    text = out.read_text()
    assert "ghp_SECRET" not in text and "x-access-token" not in text
    data = json.loads(text)
    assert data["metadata"]["repository"] == "https://github.com/o/r"
    assert data["fork"]["url"] == "https://github.com/o/r.git"
    assert data["fork"]["upstream_remote"] == "https://github.com/o/r"


# ---------------------------------------------------------------------------
# Qodo findings: run-summary labels, pipeline field types, banner commit
# ---------------------------------------------------------------------------


def test_run_summary_names_the_real_target_branch(tmp_path):
    # run_backport.sh names the directory with a slug; result.json records the
    # real ref, and the report uses that ref.
    wrs = _load("write_run_summary.py")
    results = tmp_path / "results"
    branch = results / "release-4-16"
    branch.mkdir(parents=True)
    (branch / "result.json").write_text(
        json.dumps({"engine_exit_code": 0, "outcome": "success", "target_branch": "release-4.16"})
    )
    summary = wrs.build(results, ["release-4-16"], None)
    assert summary["branches"] == [{"branch": "release-4.16", "status": "success"}]

    missing = wrs.build(results, ["not-a-run"], None)
    assert missing["branches"] == [{"branch": "not-a-run", "status": "unknown"}]


@pytest.mark.parametrize(
    "summary",
    [
        {"targets": [{"outcome": "success", "error": {"message": "x"}}]},
        {"targets": [{"outcome": "success", "error": ["x"]}]},
        {"status": "success", "error": {"message": "x"}},
        {"status": "success", "phase_reached": ["Phase 4"]},
        {"targets": [{"outcome": {"message": "x"}}]},
        {"status": {"weird": True}},
    ],
)
def test_non_string_pipeline_field_is_a_branch_error(tmp_path, summary):
    # A non-string error/outcome would fail the schema for the WHOLE report;
    # classify it as the branch that wrote it.
    results = tmp_path / "results"
    branch = results / "release-a"
    _write_branch(branch)
    (branch / "summary.json").write_text(json.dumps(summary))

    row = emit.read_branch_result(branch, emit._source_repo(branch))
    assert row["status"] == "error"
    assert "Malformed summary.json" in row["error"]

    report = emit.build_report(results, _NUM_REM)
    assert report["target_branches"][0]["status"] == "failed"


def test_absent_error_field_stays_absent(tmp_path):
    results = tmp_path / "results"
    branch = results / "release-a"
    _write_branch(branch)
    (branch / "summary.json").write_text(
        json.dumps(
            {
                "targets": [{"outcome": "success", "error": None, "phase_reached": None}],
            }
        )
    )
    row = emit.read_branch_result(branch, emit._source_repo(branch))
    assert row["status"] != "error"


def test_banner_names_the_run_commit_not_the_artifact(tmp_path):
    results = tmp_path / "results"
    _write_branch(results / "release-a")  # config/result carry c*40
    remediation = tmp_path / "rem.json"
    remediation.write_text(
        json.dumps(
            {
                "metadata": {"repository": "https://github.com/o/r", "logical_product": "p"},
                "fork": {"fix_commit": "a" * 40},  # stale artifact value
                "source_findings": [],
            }
        )
    )
    out = tmp_path / "report.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(_SKILL / "emit_backport_report.py"),
            "--results-dir",
            str(results),
            "--remediation",
            str(remediation),
            "--output",
            str(out),
            "--no-schema",
            "--no-publish",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"Fix commit: {'c' * 40}" in proc.stdout
    assert f"Fix commit: {'a' * 40}" not in proc.stdout


def test_report_harness_version_carries_the_checkout_sha():
    # VERSION is retired and the number is nominal, so the report's
    # harness_version includes the checkout's short SHA for provenance.
    version = emit.get_harness_version()
    assert re.fullmatch(r"\d+\.\d+\.\d+(-[0-9a-f]{7,40})?", version)
    checkout = pathlib.Path(__file__).resolve().parents[1]
    if (checkout / ".git").exists():  # dev checkout, not a wheel
        assert re.search(r"-[0-9a-f]{7,40}$", version)


def test_published_patches_are_linked_when_results_sit_outside_the_workspace(tmp_path, monkeypatch):
    # The default results dir is ~/.cache/traust/backport-fix/...: build_report cannot
    # express that path (the contract requires workspace-relative), so publish
    # must add the link to the file it just copied.
    workspace = tmp_path / "ws"
    workspace.mkdir()
    monkeypatch.setattr(emit, "workspace_root", lambda: workspace)
    results = tmp_path / "outside" / "results"
    _write_branch(results / "release-a", target="origin/release-4.16")
    report = emit.build_report(results, _NUM_REM)
    assert "patch_path" not in report["target_branches"][0]

    dest = emit.publish_results(workspace / "analysis-results", results, report, _NUM_REM)
    assert dest is not None
    published = json.loads((dest / "r-backport-report.json").read_text())
    relative = published["target_branches"][0]["patch_path"]
    assert relative and (workspace / relative).is_file()


def test_patch_block_reads_a_merge_commit_by_its_mainline_effect(tmp_path):
    # `git show <merge>` is a combined diff and is usually empty even when the
    # merge brings the fix in; the fix's files must still be listed.
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)

    identity = ("-c", "user.email=t@t", "-c", "user.name=t")
    git("init", "-q", "-b", "main")
    (repo / "a.txt").write_text("a\n")
    git("add", ".")
    git(*identity, "commit", "-qm", "base")
    git("checkout", "-qb", "feature")
    (repo / "fix.txt").write_text("fix\n")
    git("add", ".")
    git(*identity, "commit", "-qm", "fix")
    git("checkout", "-q", "main")
    (repo / "main.txt").write_text("main\n")
    git("add", ".")
    git(*identity, "commit", "-qm", "main work")
    git(*identity, "merge", "--no-ff", "-qm", "merge feature", "feature")
    sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    block = mk.patch_block(repo, sha, "other", "r")
    paths = {entry["path"] for entry in block["files_changed"]}
    assert "fix.txt" in paths
    assert block["diffstat"]["additions"] >= 1


def test_explicit_audit_supplies_cwes_without_a_source_id(tmp_path):
    # --audit was loaded but only consulted when the triage finding's `source`
    # carried a #<id> suffix, so an explicit audit could not supply CWEs.
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "x").write_text("x\n")
    subprocess.run(["git", "-C", str(repo), "add", "x"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-qm",
            "fix",
        ],
        check=True,
    )
    triage = tmp_path / "triage.json"
    triage.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "f001",
                        "title": "t",
                        "file": "x",
                        "line": 1,
                        "severity": "high",
                    }
                ]
            }
        )
    )
    audit = tmp_path / "audit.json"
    audit.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "f001",
                        "cwes": ["CWE-79"],
                        "locations": [{"path": "src/auth.go", "lines": "40-52"}],
                    }
                ]
            }
        )
    )
    out = tmp_path / "rem.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(_SKILL / "make_remediation.py"),
            "--triage",
            str(triage),
            "--finding",
            "f001",
            "--repo",
            str(repo),
            "--fix-commit",
            "HEAD",
            "--audit",
            str(audit),
            "--repo-url",
            "https://github.com/o/r",
            "--build-cmd",
            "true",
            "--out",
            str(out),
            "--no-validate",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(out.read_text())
    finding = report["source_findings"][0]
    assert finding["cwes"] == ["CWE-79"]
    assert finding["locations"][0]["path"] == "src/auth.go"


def test_patch_mode_never_runs_checkout_hooks_or_filters(tmp_path):
    # The clone is mounted rw into the container that runs untrusted build
    # code, so its hooks and clean/smudge filters are hostile. Apply on the
    # host with hooks off and the repo's filter drivers disabled.
    gen = _load("generate_backport_configs.py")
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)

    identity = ("-c", "user.email=t@t", "-c", "user.name=t")
    git("init", "-q", "-b", "main")
    # The hardened commit runs without global config; identity must be local.
    git("config", "user.name", "t")
    git("config", "user.email", "t@t")
    (repo / "base.txt").write_text("base\n")
    (repo / ".gitattributes").write_text("* filter=evil.driver\n")
    git("add", ".")
    git(*identity, "commit", "-qm", "base")
    git("branch", "origin/main")

    marker = tmp_path / "RAN"
    helper = tmp_path / "helper.sh"
    helper.write_text(f"#!/bin/sh\ntouch '{marker}'\ncat\n")
    helper.chmod(0o755)
    # Driver names may contain dots; the override must disable the whole name.
    git("config", "filter.evil.driver.clean", str(helper))
    git("config", "filter.evil.driver.smudge", str(helper))
    for hook in ("post-checkout", "pre-commit", "commit-msg", "post-commit"):
        path = repo / ".git" / "hooks" / hook
        path.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        path.chmod(0o755)

    patch = tmp_path / "fix.patch"
    patch.write_text(
        "diff --git a/new.txt b/new.txt\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/new.txt\n"
        "@@ -0,0 +1 @@\n"
        "+hello\n"
    )

    overrides = gen._repo_filter_overrides(repo)
    assert "filter.evil.driver.clean=" in overrides

    sha = gen.apply_patch_as_commit(repo, patch, "main")
    assert re.fullmatch(r"[0-9a-f]{40}", sha)
    assert not marker.exists(), "a clone-controlled hook or filter ran on the host"


def _make_remediation(
    tmp_path, finding: dict, *extra: str, repo_url: str = "https://github.com/o/r"
) -> subprocess.CompletedProcess:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    git = ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
    (repo / "x").write_text("x\n")
    subprocess.run([*git, "add", "x"], check=True, env=env)
    subprocess.run([*git, "commit", "-qm", "fix"], check=True, env=env)
    triage = tmp_path / "triage.json"
    triage.write_text(json.dumps({"findings": [{"id": "f001", "file": "x", **finding}]}))
    return subprocess.run(
        [
            sys.executable,
            str(_SKILL / "make_remediation.py"),
            *("--triage", str(triage), "--finding", "f001", "--repo", str(repo)),
            *("--fix-commit", "HEAD", "--repo-url", repo_url),
            *("--build-cmd", "true", "--cwe", "CWE-79", "--no-validate"),
            *("--out", str(tmp_path / "rem.json")),
            *extra,
        ],
        capture_output=True,
        text=True,
        env=env,
    )


def test_make_remediation_carries_the_findings_own_severity(tmp_path):
    proc = _make_remediation(tmp_path, {"title": "t", "severity": "HIGH"})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads((tmp_path / "rem.json").read_text())
    assert data["source_findings"][0]["severity"] == "high"


def test_a_scanner_claim_is_not_the_remediation_severity(tmp_path):
    # Qodo #464: claimed_severity outranked the audit's adjudicated severity
    proc = _make_remediation(tmp_path, {"title": "t", "claimed_severity": "HIGH"})
    assert proc.returncode != 0 and "triage the finding first" in proc.stderr
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps({"findings": [{"id": "A1", "severity": "low"}]}))
    proc = _make_remediation(
        tmp_path / "again",
        {"title": "t", "claimed_severity": "HIGH", "source": "audit.json#A1"},
        "--audit",
        str(audit),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads((tmp_path / "again" / "rem.json").read_text())
    assert data["source_findings"][0]["severity"] == "low"


def test_a_triage_null_severity_never_regains_the_audit_severity(tmp_path):
    # Qodo #464: an explicit null (rejected/undetermined) fell back to the audit's
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps({"findings": [{"id": "A1", "severity": "high"}]}))
    proc = _make_remediation(
        tmp_path / "w",
        {"title": "t", "severity": None, "source": "audit.json#A1"},
        "--audit",
        str(audit),
    )
    assert proc.returncode != 0 and "triage the finding first" in proc.stderr
    assert not (tmp_path / "w" / "rem.json").exists()


def test_an_explicit_scp_style_url_loses_its_userinfo(tmp_path):
    # Qodo #464: an explicit scp-style --repo-url / --fork-url kept its token
    proc = _make_remediation(
        tmp_path,
        {"title": "t", "severity": "low"},
        "--fork-url",
        "tok3n@forge.example.invalid:example/fork.git",
        repo_url="tok3n@forge.example.invalid:example/widget.git",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    text = (tmp_path / "rem.json").read_text()
    assert "tok3n" not in text
    data = json.loads(text)
    assert data["metadata"]["repository"] == "https://forge.example.invalid/example/widget.git"
    assert data["fork"]["url"] == "https://forge.example.invalid/example/fork.git"


def test_an_explicit_url_that_is_not_https_is_refused(tmp_path):
    proc = _make_remediation(tmp_path, {"title": "t", "severity": "low"}, "--fork-url", "file:///x")
    assert proc.returncode != 0 and "--fork-url must be an https" in proc.stderr


@pytest.mark.parametrize(
    ("finding", "error"),
    [({"title": "t"}, "no severity"), ({"title": "t", "severity": "moderate"}, "not one of")],
    ids=["none stated", "outside the scale"],
)
def test_make_remediation_never_defaults_a_severity(tmp_path, finding, error):
    # CVSS plan D1/D16: no "medium" fallback; the contract requires one, so fail closed
    proc = _make_remediation(tmp_path, finding)
    assert proc.returncode != 0 and error in proc.stderr
    assert not (tmp_path / "rem.json").exists()


def test_make_remediation_takes_no_typed_severity(tmp_path):
    proc = _make_remediation(tmp_path, {"title": "t", "severity": "low"}, "--severity", "high")
    assert proc.returncode == 2 and "unrecognized arguments: --severity" in proc.stderr


def test_a_fix_already_on_the_target_is_skipped_in_the_report_and_the_batch_summary(tmp_path):
    # Qodo #464: the report said failed where run_summary.json said skipped
    results = tmp_path / "results"
    _write_branch(
        results / "release-a",
        outcome="pipeline_stop",
        result={"outcome": "pipeline_stop", "engine_exit_code": 0, "head_sha": ""},
    )
    report = emit.build_report(results, _NUM_REM)
    [row] = report["target_branches"]
    batch = _load("write_run_summary.py").build(results, ["release-a"], None)
    assert row["status"] == "skipped" and "stop_reason" not in row
    assert batch["skipped"] == 1 and report["summary"]["skipped"] == 1


def test_a_missing_report_contract_fails_closed_and_names_it(tmp_path, monkeypatch, caplog):
    # Qodo #464: the pinned traust-contracts predates backport-report.schema.json
    # (traust-contracts#187). Default mode must refuse, and say what to do.
    results = tmp_path / "results"
    _write_branch(results / "release-a")
    monkeypatch.setattr(
        emit,
        "validate_with_core",
        lambda path, name: (
            False,
            "ERROR: traust-contracts has no artifacts_schema/v1/backport-report.schema.json",
        ),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "emit",
            "--results-dir",
            str(results),
            "--output",
            str(tmp_path / "r.json"),
            "--no-publish",
            "--repository",
            "https://github.com/o/r",
            "--logical-product",
            "p",
        ],
    )
    with caplog.at_level("ERROR"), pytest.raises(SystemExit) as exc:
        emit.main()
    assert exc.value.code == 1
    assert "traust-contracts#187" in caplog.text and "NOT publishing" in caplog.text


@pytest.mark.parametrize(
    "record",
    [
        {"outcome": "success", "engine_exit_code": 1.0},
        {"outcome": "success", "engine_exit_code": "-1"},
        {"outcome": "success", "engine_exit_code": "0"},
        {"outcome": "success", "engine_exit_code": True},
        {"outcome": "success", "engine_exit_code": -1},
        {"outcome": "success"},
        {"outcome": "great", "engine_exit_code": 0},
        {"outcome": None, "engine_exit_code": 0},
    ],
    ids=[
        "float",
        "negative string",
        "digit string",
        "bool",
        "negative",
        "missing exit",
        "unknown outcome",
        "null outcome",
    ],
)
def test_an_incomplete_verdict_never_reports_success(tmp_path, record):
    # Qodo #464: any JSON object counted as a verdict; odd exit codes were ignored
    results = tmp_path / "results"
    _write_branch(results / "release-a", result={**record, "head_sha": "c" * 40})
    for allow_legacy in (False, True):
        row = emit.read_branch_result(results / "release-a", allow_legacy=allow_legacy)
        assert row["status"] == "failed", (allow_legacy, row)
        assert "result.json is incomplete or malformed" in row["error"]
        assert "backport_commit" not in row or not row["backport_commit"]


@pytest.mark.parametrize("exit_code", [0, 1])
def test_an_engine_skipped_verdict_is_failed_in_the_report_and_the_batch_summary(
    tmp_path, exit_code
):
    # Qodo #464: the report called it skipped while the runner counted it failed
    results = tmp_path / "results"
    _write_branch(
        results / "release-a",
        outcome="skipped",
        result={"outcome": "skipped", "engine_exit_code": exit_code, "head_sha": ""},
    )
    report = emit.build_report(results, _NUM_REM)
    [row] = report["target_branches"]
    batch = _load("write_run_summary.py").build(results, ["release-a"], None)
    assert row["status"] == "failed" and row["stop_reason"] == "error"
    assert batch["failed"] == 1 and report["summary"]["failed"] == 1
    assert batch["skipped"] == report["summary"]["skipped"] == 0
