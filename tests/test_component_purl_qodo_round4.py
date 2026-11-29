"""Regression tests for the fourth Qodo round on component PURL audits (traust#451)."""

from __future__ import annotations

import json
import stat
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from traust_core.v1.context import Workspace
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.component_target import ComponentTarget, ComponentTargetVerification
from traust_core.v1.models.values import GitSha, HttpsRepoUrl
from traust_core.v1.models.vocabulary import ComponentTargetStrategy, RefKind
from traust_core.v1.providers.forge_archive import ArchiveCheckout
from traust_core.v1.providers.mirror import MirrorCheckout

from tests.test_component_purl_cli import _config_home, _make_monorepo
from traust.cli import assessments, repo, session
from traust.context import load
from traust.paths import HARNESSING_DIR

REPO_URL = "https://github.com/spring-projects/spring-framework"
BEANS = "pkg:maven/org.springframework/spring-beans@7.1.0"
SKILL = HARNESSING_DIR / "3-audit" / "secure-code-audit" / "SKILL.md"


def _spring(root: Path) -> str:
    return _make_monorepo(
        root,
        {
            "pom.xml": (
                "<project>\n  <groupId>org.springframework</groupId>\n"
                "  <artifactId>spring-framework</artifactId>\n  <version>7.1.0</version>\n"
                "</project>\n"
            ),
            "spring-beans/pom.xml": (
                "<project>\n  <parent>\n    <groupId>org.springframework</groupId>\n"
                "    <artifactId>spring-framework</artifactId>\n    <version>7.1.0</version>\n"
                "  </parent>\n  <artifactId>spring-beans</artifactId>\n</project>\n"
            ),
        },
        tag="v7.1.0",
    )


def _target(sha: str) -> ComponentTarget:
    return ComponentTarget(
        purl=BEANS,
        repository=REPO_URL,
        commit=sha,
        module_path="spring-beans",
        release_ref="v7.1.0",
        verification=ComponentTargetVerification(
            strategy=ComponentTargetStrategy.SHARED_RELEASE,
            manifest_paths=("pom.xml", "spring-beans/pom.xml"),
        ),
    )


@pytest.fixture
def spring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A registered spring checkout and a session whose child and checkout are stubbed."""
    checkout = tmp_path / "spring"
    sha = _spring(checkout)
    home = _config_home(tmp_path)
    core = load(home)
    services = core.services()
    registered = services.portfolio.register_repository(
        HttpsRepoUrl.parse(REPO_URL, core.config.forge_hosts), True
    )
    ref = services.portfolio.register_ref(registered.id, GitSha.parse(sha), "v7.1.0", RefKind.TAG)
    monkeypatch.setattr(session, "resolve_model", lambda _role: "test-model")

    @contextmanager
    def fake_checkout(url, config_home, ref=None, *, shared=False):
        yield SimpleNamespace(path=checkout)

    monkeypatch.setattr(session, "checkout", fake_checkout)
    return SimpleNamespace(checkout=checkout, sha=sha, home=home, ref=ref)


def _last(out: str) -> dict[str, object]:
    return json.loads(out.strip().splitlines()[-1])


def test_the_staged_target_is_readable_by_its_owner_only(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    modes: list[int] = []

    def fake_session(cmd, skill, env):
        tokens = cmd[-1].split()
        staged = Path(tokens[tokens.index("--target-json") + 1])
        modes.append(stat.S_IMODE(staged.stat().st_mode))
        return SimpleNamespace(returncode=0), ()

    monkeypatch.setattr(session, "session", fake_session)
    argv = ["--config-home", str(spring.home), "--skill", "secure-code-audit", "--role", "audit"]
    rc = session.run([*argv, "--repo", REPO_URL, "--purl", BEANS, "--sha", spring.sha])
    assert rc == 0
    assert modes == [0o400]


def test_a_rejected_provenance_value_never_reaches_stderr(
    spring: SimpleNamespace, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sentinel = "SENTINEL-provenance-payload-4f1c"
    bad = tmp_path / "bad-envelope.json"
    bad.write_text(
        json.dumps(
            {
                "payload": "eA==",
                "payloadType": "application/vnd.in-toto+json",
                "signatures": sentinel,  # rejected: pydantic would echo it as the input value
            }
        ),
        encoding="utf-8",
    )
    capsys.readouterr()
    rc = assessments.prepare(
        [
            "--config-home",
            str(spring.home),
            "--repo-url",
            REPO_URL,
            "--kind",
            "secure_code",
            "--purl",
            BEANS,
            "--sha",
            spring.sha,
            "--provenance-json",
            str(bad),
            "--checkout",
            str(spring.checkout),
        ]
    )
    err = capsys.readouterr().err
    assert rc != 0 and "not a DSSE envelope" in err
    assert sentinel not in err
    rc = session.run(
        [
            "--config-home",
            str(spring.home),
            "--skill",
            "secure-code-audit",
            "--role",
            "audit",
            "--repo",
            REPO_URL,
            "--purl",
            BEANS,
            "--sha",
            spring.sha,
            "--provenance-json",
            str(bad),
        ]
    )
    err = capsys.readouterr().err
    assert rc != 0 and "not a DSSE envelope" in err
    assert sentinel not in err


def test_a_component_retry_reports_only_its_new_assessment(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    order = uuid4()
    earlier = SimpleNamespace(
        id=uuid4(),
        kind=AssessmentKind.SECURE_CODE_CANONICAL,
        target_purl=BEANS,
        repository_ref_id=spring.ref.id,
    )
    recorded = [earlier]
    retry = SimpleNamespace(
        id=uuid4(),
        kind=AssessmentKind.SECURE_CODE_CANONICAL,
        target_purl=BEANS,
        repository_ref_id=spring.ref.id,
    )

    def fake_session(cmd, skill, env):
        recorded.append(retry)  # this attempt records a distinct assessment
        return SimpleNamespace(returncode=0), ()

    monkeypatch.setattr(session, "session", fake_session)
    monkeypatch.setattr(session, "_check_session_claim", lambda _order, _args: None)
    monkeypatch.setattr(session, "order_assessments", lambda _oid, _home: list(recorded))
    # The order's own target is covered by its own test; this one passes --purl directly.
    monkeypatch.setattr(session, "_ordered_component_target", lambda _o, _a: None, raising=False)
    capsys.readouterr()
    rc = session.run(
        [
            "--config-home",
            str(spring.home),
            "--skill",
            "secure-code-audit",
            "--role",
            "audit",
            "--repo",
            REPO_URL,
            "--purl",
            BEANS,
            "--sha",
            spring.sha,
            "--run-id",
            str(order),
            "--lease-generation",
            "3",
        ]
    )
    result = _last(capsys.readouterr().out)
    assert rc == 0, result
    assert result["written"] == [str(retry.id)]


class _Order:
    def __init__(self, target: ComponentTarget | None) -> None:
        self.target = target

    def ops(self) -> SimpleNamespace:
        return SimpleNamespace(
            get=lambda _oid: SimpleNamespace(
                target_purl=None if self.target is None else self.target.purl
            ),
            manifest=lambda _oid: SimpleNamespace(component_target=self.target),
        )


def test_a_scoped_order_runs_its_own_component_target(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    order = uuid4()
    commands: list[str] = []
    real_load = session.load

    def scoped_load(home):
        core = real_load(home)
        services = core.services()
        fake = SimpleNamespace(**{k: getattr(services, k) for k in ("portfolio", "assessment")})
        fake.ops = _Order(_target(spring.sha)).ops()
        fake.component_targets = SimpleNamespace(
            resolve=lambda *_a: pytest.fail("a scoped order's verified target is not re-resolved")
        )
        return SimpleNamespace(config=core.config, services=lambda: fake)

    def fake_session(cmd, skill, env):
        commands.append(cmd[-1])
        return SimpleNamespace(returncode=0), ()

    monkeypatch.setattr(session, "load", scoped_load)
    monkeypatch.setattr(session, "session", fake_session)
    monkeypatch.setattr(session, "_check_session_claim", lambda _order, _args: None)
    monkeypatch.setattr(
        session,
        "order_assessments",
        lambda _oid, _home: (
            [
                SimpleNamespace(
                    id=uuid4(),
                    kind=AssessmentKind.SECURE_CODE_CANONICAL,
                    target_purl=BEANS,
                    repository_ref_id=spring.ref.id,
                )
            ]
            if commands
            else []
        ),
    )
    pack = [
        "--config-home",
        str(spring.home),
        "--skill",
        "secure-code-audit",
        "--role",
        "audit",
        "--repo",
        REPO_URL,
        "--run-id",
        str(order),
        "--lease-generation",
        "3",
    ]  # the full_audit pack command: no target fields
    capsys.readouterr()
    assert session.run(pack) == 0, capsys.readouterr()
    assert f"--purl {BEANS}" in commands[0] and f"--commit {spring.sha}" in commands[0]
    assert "--target-json " in commands[0]
    # A command-line target that disagrees with the order is refused before any session.
    assert session.run([*pack, "--purl", BEANS.replace("7.1.0", "7.0.9"), "--sha", spring.sha])
    assert len(commands) == 1


def test_a_whole_repository_order_refuses_a_component_target(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_load = session.load

    def whole_load(home):
        core = real_load(home)
        fake = SimpleNamespace(ops=_Order(None).ops())
        return SimpleNamespace(config=core.config, services=lambda: fake)

    monkeypatch.setattr(session, "load", whole_load)
    monkeypatch.setattr(session, "_check_session_claim", lambda _order, _args: None)
    monkeypatch.setattr(session, "session", lambda *_a: pytest.fail("no session may start"))
    capsys.readouterr()
    rc = session.run(
        [
            "--config-home",
            str(spring.home),
            "--skill",
            "secure-code-audit",
            "--role",
            "audit",
            "--repo",
            REPO_URL,
            "--purl",
            BEANS,
            "--sha",
            spring.sha,
            "--run-id",
            str(uuid4()),
            "--lease-generation",
            "3",
        ]
    )
    assert rc != 0
    assert _last(capsys.readouterr().out)["reason"] == "bad_request"


def test_the_target_request_carries_the_normalized_repository(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged: list[dict[str, object]] = []

    def fake_session(cmd, skill, env):
        tokens = cmd[-1].split()
        staged.append(json.loads(Path(tokens[tokens.index("--target-json") + 1]).read_text()))
        return SimpleNamespace(returncode=0), ()

    monkeypatch.setattr(session, "session", fake_session)
    argv = ["--config-home", str(spring.home), "--skill", "secure-code-audit", "--role", "audit"]
    rc = session.run([*argv, "--repo", f"{REPO_URL}.git", "--purl", BEANS, "--sha", spring.sha])
    assert rc == 0
    assert staged[0]["repository"] == REPO_URL


def test_a_keep_checkout_releases_through_the_forge_archive(
    spring: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    released: list[Workspace] = []
    monkeypatch.setattr(ArchiveCheckout, "release", lambda self, ws: released.append(ws))
    monkeypatch.setattr(
        MirrorCheckout, "release", lambda self, ws: pytest.fail("a kept tree isn't the mirror's")
    )
    kept = tmp_path / "kept"
    kept.mkdir()
    rc = repo.release(
        [
            "--config-home",
            str(spring.home),
            REPO_URL,
            "--ref",
            spring.sha,
            "--path",
            str(kept),
            "--keep",
            "pom.xml",
        ]
    )
    assert rc == 0
    assert [w.provider for w in released] == ["forge-archive"]
    assert repo.release(
        [
            "--config-home",
            str(spring.home),
            REPO_URL,
            "--ref",
            spring.sha,
            "--path",
            str(kept),
            "--keep",
            "pom.xml",
            "--shared",
        ]
    )


def test_prepare_refuses_a_checkout_without_a_purl(
    spring: SimpleNamespace, capsys: pytest.CaptureFixture[str]
) -> None:
    capsys.readouterr()
    rc = assessments.prepare(
        [
            "--config-home",
            str(spring.home),
            "--repo-url",
            REPO_URL,
            "--kind",
            "secure_code",
            "--sha",
            spring.sha,
            "--checkout",
            str(spring.checkout),
        ]
    )
    assert rc != 0
    assert "--checkout require --purl" in capsys.readouterr().err


def test_the_audit_skill_may_release_the_checkouts_it_shares() -> None:
    header = SKILL.read_text(encoding="utf-8").split("\n---\n", 1)[0]
    assert "  - Bash(traust repo checkout:*)" in header
    assert "  - Bash(traust repo release:*)" in header


def test_component_report_names_always_carry_the_purl_hash() -> None:
    rule = next(
        line
        for line in SKILL.read_text(encoding="utf-8").splitlines()
        if "component PURL report file must be named" in line
    )
    # The slug is lossy (`@1.0+build` and `@1.0-build` normalize alike): the hash is unconditional.
    assert "**always** followed by `-<sha256(canonical_purl)[:12]>`" in rule
    assert "exceeds 64 characters" not in rule


def test_a_rejected_provenance_key_cannot_forge_an_error_line(
    spring: SimpleNamespace, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "forged-key.json"
    envelope = {
        "payload": "eA==",
        "payloadType": "application/vnd.in-toto+json",
        "signatures": [],
        "x\nERROR: forged line": 1,
    }
    bad.write_text(json.dumps(envelope), encoding="utf-8")
    capsys.readouterr()
    argv = ["--config-home", str(spring.home), "--repo-url", REPO_URL, "--kind", "secure_code"]
    rc = assessments.prepare(
        [
            *argv,
            "--purl",
            BEANS,
            "--sha",
            spring.sha,
            "--provenance-json",
            str(bad),
            "--checkout",
            str(spring.checkout),
        ]
    )
    err = capsys.readouterr().err
    assert rc != 0 and "not a DSSE envelope" in err
    assert not any(line.startswith("ERROR: forged") for line in err.splitlines())


def _scoped(spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, commands: list[str]) -> None:
    real_load = session.load

    def scoped_load(home):
        core = real_load(home)
        services = core.services()
        fake = SimpleNamespace(**{k: getattr(services, k) for k in ("portfolio", "assessment")})
        fake.ops = _Order(_target(spring.sha)).ops()
        return SimpleNamespace(config=core.config, services=lambda: fake)

    def fake_session(cmd, skill, env):
        commands.append(cmd[-1])
        return SimpleNamespace(returncode=0), ()

    monkeypatch.setattr(session, "load", scoped_load)
    monkeypatch.setattr(session, "session", fake_session)
    monkeypatch.setattr(session, "_check_session_claim", lambda _order, _args: None)


def test_an_ordered_optional_recording_skill_is_bound_to_the_order_target(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    commands: list[str] = []
    _scoped(spring, monkeypatch, commands)
    pack = [
        "--config-home",
        str(spring.home),
        "--skill",
        "threat-model",  # outside RECORDING_SKILLS
        "--role",
        "audit",
        "--repo",
        REPO_URL,
        "--run-id",
        str(uuid4()),
        "--lease-generation",
        "3",
    ]
    capsys.readouterr()
    # A conflicting command-line target is refused before any session.
    assert session.run([*pack, "--purl", BEANS.replace("7.1.0", "7.0.9"), "--sha", spring.sha])
    assert commands == []
    # An omitted target is filled from the scoped order's manifest.
    session.run(pack)
    assert len(commands) == 1 and f"--purl {BEANS}" in commands[0]


@pytest.mark.parametrize(
    "smuggled",
    [
        ["--purl", "pkg:maven/org.example/other@1.0"],
        ["--target-json=/tmp/forged.json"],
        ["--targ", "/tmp/forged.json"],
    ],
    ids=["flag", "equals form", "abbreviation"],
)
def test_a_target_after_the_skill_separator_is_refused(
    spring: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    smuggled: list[str],
) -> None:
    monkeypatch.setattr(session, "session", lambda *_a: pytest.fail("no agent may start"))
    argv = ["--config-home", str(spring.home), "--skill", "secure-code-audit", "--role", "audit"]
    capsys.readouterr()
    rc = session.run(
        [*argv, "--repo", REPO_URL, "--purl", BEANS, "--sha", spring.sha, "--", *smuggled]
    )
    assert rc != 0
    assert _last(capsys.readouterr().out)["reason"] == "bad_request"


def test_a_whole_repository_order_refuses_a_target_after_the_separator(
    spring: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_load = session.load

    def whole_load(home):
        core = real_load(home)
        return SimpleNamespace(
            config=core.config, services=lambda: SimpleNamespace(ops=_Order(None).ops())
        )

    monkeypatch.setattr(session, "load", whole_load)
    monkeypatch.setattr(session, "_check_session_claim", lambda _order, _args: None)
    monkeypatch.setattr(session, "order_assessments", lambda _oid, _home: [])
    monkeypatch.setattr(session, "session", lambda *_a: pytest.fail("no agent may start"))
    capsys.readouterr()
    rc = session.run(
        [
            "--config-home",
            str(spring.home),
            "--skill",
            "secure-code-audit",
            "--role",
            "audit",
            "--repo",
            REPO_URL,
            "--run-id",
            str(uuid4()),
            "--lease-generation",
            "3",
            "--",
            "--purl",
            BEANS,
            "--sha",
            spring.sha,
        ]
    )
    assert rc != 0
    assert _last(capsys.readouterr().out)["reason"] == "bad_request"
