"""`reporting record` lands an audit on the tag its document states: the ref `assessments
prepare` registered for a component pinned by `--release-ref`, or `metadata.ref` when
`metadata.ref_kind` is `tag`. A stated tag is never dropped to a bare commit, and a
conflicting `--branch` or a document naming two tags is refused before anything is written."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from traust_core.v1.models.values import HttpsRepoUrl
from traust_core.v1.models.vocabulary import RefKind
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

from tests.test_component_purl_cli import _make_monorepo
from tests.test_validate_report import _canonical_report
from traust.cli import assessment_record, assessments
from traust.context import load

REPO_URL = "https://github.com/example-spring/spring-framework"
PURL = "pkg:maven/org.springframework/spring-beans@7.1.0"
TAG = "v7.1.0"
POMS = {
    "pom.xml": (
        "<project><modelVersion>4.0.0</modelVersion>"
        "<groupId>org.springframework</groupId>"
        "<artifactId>spring-framework-parent</artifactId>"
        "<version>7.1.0</version><packaging>pom</packaging>"
        "<modules><module>spring-beans</module></modules></project>\n"
    ),
    "spring-beans/pom.xml": (
        "<project><parent><groupId>org.springframework</groupId>"
        "<artifactId>spring-framework-parent</artifactId>"
        "<version>7.1.0</version></parent>"
        "<artifactId>spring-beans</artifactId></project>\n"
    ),
}


@pytest.fixture
def pinned(tmp_path: Path) -> dict[str, Any]:
    checkout = tmp_path / "spring"
    sha = _make_monorepo(checkout, POMS, tag=TAG)
    home = tmp_path / "cfg"  # its own store: fixture commits made in one second share a sha
    home.mkdir()
    (home / "traust.yaml").write_text(
        f"home: {tmp_path / 'store'}\nprocess:\n  allowed_binaries:\n    - git\n",
        encoding="utf-8",
    )
    core = load(home)
    repo = core.services().portfolio.register_repository(
        HttpsRepoUrl.parse(REPO_URL, core.config.forge_hosts), public=True
    )
    return {"home": home, "checkout": checkout, "sha": sha, "repo_id": repo.id}


def _prepare(pinned: dict[str, Any], tmp_path: Path) -> dict[str, Any]:
    out = tmp_path / "prepared.json"
    rc = assessments.prepare(
        [
            "--config-home",
            str(pinned["home"]),
            "--repo-url",
            REPO_URL,
            "--kind",
            "secure_code",
            "--purl",
            PURL,
            "--release-ref",
            TAG,
            "--checkout",
            str(pinned["checkout"]),
            "-o",
            str(out),
        ]
    )
    assert rc == 0
    return json.loads(out.read_text(encoding="utf-8"))


def _report(sha: str, **metadata: Any) -> dict[str, Any]:
    report = copy.deepcopy(_canonical_report())
    report["metadata"].update(repository=REPO_URL, commit=sha, **metadata)
    return report


def _record(
    pinned: dict[str, Any], tmp_path: Path, report: dict, *extra: str, kind: str = "secure_code"
) -> int:
    path = tmp_path / f"report-{len(list(tmp_path.glob('report-*.json')))}.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return assessment_record.main(
        [
            "--config-home",
            str(pinned["home"]),
            str(path),
            "--kind",
            kind,
            "--repo-url",
            REPO_URL,
            "--sha",
            pinned["sha"],
            *extra,
        ]
    )


def _refs(pinned: dict[str, Any]) -> list[Any]:
    with SqlTraustUnitOfWork(load(pinned["home"]).database) as uow:
        refs = uow.repository_refs.list_for(pinned["repo_id"])
    return [r for r in refs if r.sha == pinned["sha"]]


def test_a_component_pinned_to_a_release_tag_records_on_the_prepared_tag_ref(
    pinned, tmp_path, capsys
):
    target = _prepare(pinned, tmp_path)["component_target"]
    [prepared_ref] = _refs(pinned)
    assert (prepared_ref.name, prepared_ref.kind) == (TAG, RefKind.TAG)
    capsys.readouterr()
    report = _report(pinned["sha"], ref=TAG, ref_kind="tag", target=target)
    assert _record(pinned, tmp_path, report, "--purl", PURL) == 0
    recorded = json.loads(capsys.readouterr().out)
    assert recorded["repository_ref_id"] == str(prepared_ref.id)
    assert recorded["target_purl"] == PURL
    assert [r.id for r in _refs(pinned)] == [prepared_ref.id]  # one ref for the commit


def test_a_component_tag_is_taken_from_the_target_even_without_metadata_ref(
    pinned, tmp_path, capsys
):
    target = _prepare(pinned, tmp_path)["component_target"]
    [prepared_ref] = _refs(pinned)
    capsys.readouterr()
    assert _record(pinned, tmp_path, _report(pinned["sha"], target=target), "--purl", PURL) == 0
    assert json.loads(capsys.readouterr().out)["repository_ref_id"] == str(prepared_ref.id)


def test_a_whole_repository_tag_audit_records_on_its_tag_ref(pinned, tmp_path, capsys):
    capsys.readouterr()
    assert _record(pinned, tmp_path, _report(pinned["sha"], ref=TAG, ref_kind="tag")) == 0
    recorded = json.loads(capsys.readouterr().out)
    [ref] = _refs(pinned)
    assert (ref.name, ref.kind, str(ref.id)) == (TAG, RefKind.TAG, recorded["repository_ref_id"])


def test_a_report_stating_no_tag_still_records_the_bare_commit(pinned, tmp_path):
    assert _record(pinned, tmp_path, _report(pinned["sha"], ref="main", ref_kind="default")) == 0
    [ref] = _refs(pinned)
    assert (ref.name, ref.kind) == (None, None)


@pytest.mark.parametrize(
    ("metadata", "extra", "message"),
    [
        ({"ref": TAG, "ref_kind": "tag"}, ("--branch", "main"), "conflicts with the audited tag"),
        ({"ref": "v7.0.0", "ref_kind": "tag"}, (), "metadata.target.release_ref is"),
    ],
    ids=["branch-against-tag", "two-tags"],
)
def test_a_conflicting_ref_is_refused_before_anything_is_written(
    pinned, tmp_path, capsys, metadata, extra, message
):
    target = _prepare(pinned, tmp_path)["component_target"]
    before = [r.id for r in _refs(pinned)]
    capsys.readouterr()
    report = _report(pinned["sha"], target=target, **metadata)
    assert _record(pinned, tmp_path, report, "--purl", PURL, *extra) != 0
    assert message in capsys.readouterr().err
    assert [r.id for r in _refs(pinned)] == before


def test_a_stated_tag_without_a_target_release_ref_is_refused(pinned, tmp_path, capsys):
    target = _prepare(pinned, tmp_path)["component_target"]
    target.pop("release_ref")
    capsys.readouterr()
    report = _report(pinned["sha"], ref=TAG, ref_kind="tag", target=target)
    assert _record(pinned, tmp_path, report, "--purl", PURL) != 0
    assert "has no release_ref" in capsys.readouterr().err


@pytest.mark.parametrize("ref_kind", ["default", "branch"])
def test_a_release_tagged_target_takes_precedence_over_branch_provenance(
    pinned, tmp_path, capsys, ref_kind
):
    # the skill passes no --branch when metadata.target carries a release_ref
    target = _prepare(pinned, tmp_path)["component_target"]
    [prepared_ref] = _refs(pinned)
    capsys.readouterr()
    report = _report(pinned["sha"], ref="main", ref_kind=ref_kind, target=target)
    assert _record(pinned, tmp_path, report, "--purl", PURL) == 0
    assert json.loads(capsys.readouterr().out)["repository_ref_id"] == str(prepared_ref.id)
    assert [r.id for r in _refs(pinned)] == [prepared_ref.id]


@pytest.mark.parametrize(
    ("component", "stated", "message"),
    [
        (False, {"commit": "b" * 40}, "metadata.commit"),
        (False, {"repository": "https://github.com/example-spring/other"}, "metadata.repository"),
        (True, {"commit": "b" * 40}, "metadata.commit"),
        (True, {"repository": "https://github.com/example-spring/other"}, "metadata.repository"),
    ],
    ids=["tag-commit", "tag-repository", "component-commit", "component-repository"],
)
def test_a_report_naming_another_commit_or_repository_is_refused(
    pinned, tmp_path, capsys, component, stated, message
):
    target = _prepare(pinned, tmp_path)["component_target"] if component else None
    before = [r.id for r in _refs(pinned)]
    capsys.readouterr()
    report = _report(pinned["sha"], ref=TAG, ref_kind="tag")
    if target is not None:
        report["metadata"]["target"] = target
    report["metadata"].update(stated)
    extra = ("--purl", PURL) if component else ()
    assert _record(pinned, tmp_path, report, *extra) != 0
    assert message in capsys.readouterr().err
    assert [r.id for r in _refs(pinned)] == before


def test_a_short_stated_commit_of_the_recorded_sha_is_accepted(pinned, tmp_path):
    report = _report(pinned["sha"], ref=TAG, ref_kind="tag")
    report["metadata"]["commit"] = pinned["sha"][:7]
    assert _record(pinned, tmp_path, report) == 0


def test_a_refusal_never_echoes_the_stated_value(pinned, tmp_path, capsys):
    for stated in (
        {"repository": "https://github.com/example-spring/marker-xyzzy"},
        {"commit": "deadbeefcafe0123"},
    ):
        report = _report(pinned["sha"], ref=TAG, ref_kind="tag")
        report["metadata"].update(stated)
        capsys.readouterr()
        assert _record(pinned, tmp_path, report) != 0
        err = capsys.readouterr().err
        assert "does not name" in err
        assert "xyzzy" not in err and "deadbeef" not in err


def test_a_container_reports_image_digest_is_not_compared_with_the_source_sha(pinned, tmp_path):
    report = _report(pinned["sha"])
    report["metadata"]["audit_profile"] = "container"  # Core reads a container record's profile
    report["metadata"]["repository"] = "quay.io/example/widget-operator@sha256:" + "d" * 64
    report["metadata"]["commit"] = "sha256:" + "c" * 64
    assert _record(pinned, tmp_path, report, kind="container") == 0
    report["metadata"]["commit"] = "c" * 64
    assert _record(pinned, tmp_path, report, kind="container") == 0


def test_a_legacy_prose_commit_states_nothing_to_compare(pinned, tmp_path):
    report = _report(pinned["sha"])
    report["metadata"]["commit"] = f"audited at {pinned['sha']} on the default branch"
    assert _record(pinned, tmp_path, report) == 0


def _model(target: str) -> dict[str, Any]:
    return {
        "system": "spring-framework",
        "provenance": {"mode": "bootstrap", "date": "2026-10-01", "target": target},
        "threats": [],
    }


@pytest.mark.parametrize(
    ("target", "rc_ok"),
    [
        (REPO_URL, True),
        ("https://github.com/example-spring/other", False),
        ("spring-framework/", True),  # a path states no repository URL
    ],
    ids=["same-repository", "other-repository", "a-path"],
)
def test_a_threat_model_target_names_the_recorded_repository(
    pinned, tmp_path, capsys, target, rc_ok
):
    capsys.readouterr()
    rc = _record(pinned, tmp_path, _model(target), kind="threat_model")
    assert (rc == 0) is rc_ok, capsys.readouterr().err


@pytest.mark.parametrize(
    ("target", "rc_ok"),
    [
        ("{url} @ {short}", True),
        ("spring-framework/ @ {short}", True),
        ("{url} @ deadbee", False),
        ("spring-framework/ @ deadbee", False),
        ("https://github.com/example-spring/other @ {short}", False),
    ],
    ids=["url-at-commit", "path-at-commit", "url-other-commit", "path-other-commit", "other-repo"],
)
def test_a_commit_qualified_threat_model_target_names_the_recorded_commit(
    pinned, tmp_path, capsys, target, rc_ok
):
    stated = target.format(url=REPO_URL, short=pinned["sha"][:7])
    capsys.readouterr()
    rc = _record(pinned, tmp_path, _model(stated), kind="threat_model")
    err = capsys.readouterr().err
    assert (rc == 0) is rc_ok, err
    assert "deadbee" not in err and "other" not in err.split("--repo-url")[0]


def test_an_https_repository_this_deployment_cannot_parse_is_refused(pinned, tmp_path, capsys):
    report = _report(pinned["sha"], ref=TAG, ref_kind="tag")
    report["metadata"]["repository"] = "https://forge.example.invalid/marker-xyzzy/widget"
    capsys.readouterr()
    assert _record(pinned, tmp_path, report) != 0
    err = capsys.readouterr().err
    assert "is not a repository URL this deployment records" in err
    assert "xyzzy" not in err
