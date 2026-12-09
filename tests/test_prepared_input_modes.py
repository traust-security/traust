"""`/remediate-finding` and `/verify-remediation` read Core's prepared input as Core shapes it.

Both skills' `--prepared-input` modes, and the shared reading in docs/prepared-input.md, name
the input's fields by path. Every such path must exist in Core's own `RemediationInput` /
`VerificationInput` models, and every root field of those models must be named, so a rename
or a new field in Core fails here instead of in a scheduled run that reads a field nothing
produces (verify-remediation's retired `--native-input` mode read `source_subject` and
`source_bindings`, which no producer ever wrote).
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import typing
from importlib import resources
from pathlib import Path

import pydantic
import pytest
import yaml
from traust_core.v1.models.findings import SkillInput, SubjectRef
from traust_core.v1.models.remediation import RemediationInput, VerificationInput

from traust.paths import skill_dir

REPO = Path(__file__).resolve().parents[1]
SHARED = REPO / "docs" / "prepared-input.md"
MODES = {
    "remediate-finding": RemediationInput,
    "verify-remediation": VerificationInput,
}
# The input's own roots; report fields (`fork.fix_commit`, `metadata.*`) are not paths into it.
_PATH = re.compile(
    r"`((?:subject|work_item|findings|verifications|prepared_at|items)(?:\[\])?(?:\.[A-Za-z_.\[\]]+)?)`"
)


def _skill(name: str) -> str:
    return (skill_dir(name, REPO) / "SKILL.md").read_text(encoding="utf-8")


def _frontmatter(name: str) -> dict:
    return yaml.safe_load(_skill(name).split("---", 2)[1])


def _section(name: str) -> str:
    """The skill's prepared-input section: its heading to the next heading."""
    text = _skill(name)
    start = text.index("### Read-only prepared-input mode")
    nxt = re.search(r"^#{2,3} ", text[start + 4 :], re.MULTILINE)
    assert nxt is not None
    return text[start : start + 4 + nxt.start()]


def _models(annotation: object) -> list[type[pydantic.BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, pydantic.BaseModel):
        return [annotation]
    return [m for arg in typing.get_args(annotation) for m in _models(arg)]


def _is_sequence(annotation: object) -> bool:
    if typing.get_origin(annotation) in (tuple, list):
        return True
    return any(_is_sequence(a) for a in typing.get_args(annotation) if a is not type(None))


def _resolves(path: str, root: type[pydantic.BaseModel]) -> bool:
    """`a[].b` resolves when `a` is a sequence of models with a `b`; a segment that is a
    sequence must say `[]` unless it is the last (the field itself is named)."""
    current = [root]
    segments = path.split(".")
    for i, segment in enumerate(segments):
        field = segment.removesuffix("[]")
        hits = [c.model_fields[field] for c in current if field in c.model_fields]
        if not hits:
            return False
        sequence = any(_is_sequence(f.annotation) for f in hits)
        if segment.endswith("[]") != sequence and (segment.endswith("[]") or i < len(segments) - 1):
            return False
        current = [m for f in hits for m in _models(f.annotation)]
    return True


def _paths(text: str) -> set[str]:
    return set(_PATH.findall(text))


def _input_rows(text: str) -> str:
    """The mode's input table rows: there `fork.*` names the input's fork, not the report's."""
    return "\n".join(line for line in text.splitlines() if line.startswith("| `"))


def test_the_resolver_refuses_a_path_that_misstates_an_array():
    assert _resolves("items[].finding.finding.id", VerificationInput)
    assert _resolves("work_item.finding_ids", VerificationInput)
    assert not _resolves("items[].finding[].finding.id", VerificationInput)
    assert not _resolves("items.finding.finding.id", VerificationInput)
    assert not _resolves("subject[].sha", VerificationInput)
    # a path that forgets `[]` is still extracted, so the resolver sees the typo
    assert _paths("`items.finding.finding.id`") == {"items.finding.finding.id"}


@pytest.mark.parametrize("name", sorted(MODES))
def test_each_skill_declares_the_prepared_input_mode(name):
    hint = _frontmatter(name)["argument-hint"]
    assert "--prepared-input" in hint
    assert "prepared-input.md" in _section(name)


def test_the_unproduced_native_input_shape_is_gone():
    texts = [_skill("verify-remediation"), SHARED.read_text(encoding="utf-8")]
    texts += [(REPO / "docs" / "cli-reference.md").read_text(encoding="utf-8")]
    texts += [(REPO / ".claude" / "commands" / "verify-remediation.md").read_text()]
    for text in texts:
        for retired in ("--native-input", "source_subject", "source_bindings", "--source-report"):
            assert retired not in text


@pytest.mark.parametrize("name", sorted(MODES))
def test_every_path_a_mode_reads_is_a_core_field(name):
    model = MODES[name]
    paths = _paths(_section(name))
    paths |= set(re.findall(r"`(fork\.[A-Za-z_]+)`", _input_rows(_section(name))))
    assert paths, "the mode names no input field"
    assert [p for p in sorted(paths) if not _resolves(p, model)] == []


def test_every_path_the_shared_reading_names_is_a_core_field():
    paths = _paths(SHARED.read_text(encoding="utf-8"))
    # the shared page reads both inputs: each path exists in at least one of them
    missing = [p for p in sorted(paths) if not any(_resolves(p, m) for m in MODES.values())]
    assert missing == []
    # and its envelope rows are each input's own
    envelope = {p for p in paths if p.split(".")[0].removesuffix("[]") in SkillInput.model_fields}
    assert [p for p in sorted(envelope) if not all(_resolves(p, m) for m in MODES.values())] == []


@pytest.mark.parametrize("name", sorted(MODES))
def test_every_root_field_and_subject_field_is_read(name):
    named = _paths(SHARED.read_text(encoding="utf-8")) | _paths(_section(name))
    section = _section(name)
    roots = {p.split(".")[0].removesuffix("[]") for p in named}
    # the mode-only roots (the remediation fork, branch and committer) are named bare
    roots |= {f for f in MODES[name].model_fields if f"`{f}`" in section}
    assert sorted(set(MODES[name].model_fields) - roots) == []
    subject = {p.removeprefix("subject.") for p in named if p.startswith("subject.")}
    assert sorted(set(SubjectRef.model_fields) - subject) == []


def test_verification_reads_the_patched_commit_from_the_work_item():
    section = _section("verify-remediation")
    row = re.search(r"^\| `work_item\.fix_commit` \| `metadata\.patched_commit`", section, re.M)
    assert row, "metadata.patched_commit must come from work_item.fix_commit"
    assert re.search(r"^\| `subject\.sha` \| `metadata\.original_commit`", section, re.M)
    assert "`metadata.original_report` is the staged input's own path" in section


def test_a_root_field_core_defaults_may_be_absent():
    """An SDK caller omits a defaulted field it holds empty (`verifications`); the shared
    reading must not refuse that input as a missing root field."""
    rule = SHARED.read_text(encoding="utf-8").split("2. **Identities", 1)[0]
    for model in MODES.values():
        for field, info in model.model_fields.items():
            if not info.is_required():
                assert f"`{field}`" in rule, field


def test_remediation_can_run_the_checks_it_prescribes():
    """The mode confirms HEAD with rev-parse and never lets a diff driver from the target run."""
    assert "Bash(git -C * rev-parse:*)" in _frontmatter("remediate-finding")["allowed-tools"]
    section = " ".join(_section("remediate-finding").split())
    diffs = re.findall(r"git -C <repo> diff[^`]*", section)
    assert diffs and all("--no-ext-diff --no-textconv" in d for d in diffs), diffs
    # a path is a literal pathspec, never a pattern (`routes/[id]/page.ts`)
    # every per-file diff (against HEAD) names its path as a literal pathspec, never a pattern
    per_file = [d for d in diffs if "HEAD" in d]
    assert len(per_file) >= 2 and all(" -- ':(literal)<file>'" in d for d in per_file), diffs
    assert all(
        "--untracked-files=all" in s for s in re.findall(r"git -C <repo> status[^`]*", section)
    )
    assert "run_checks.sh" in section and "Never run `run_checks.sh`" in section


def _phase(name: str, heading: str) -> str:
    """One `####` phase of a skill: its heading to the next heading of that level or above."""
    text = _skill(name)
    start = text.index(heading)
    nxt = re.search(r"^#{2,4} ", text[start + len(heading) :], re.MULTILINE)
    assert nxt is not None
    return " ".join(text[start : start + len(heading) + nxt.start()].split())


def _flat(text: str) -> str:
    return " ".join(text.split())


def _command(section: str, prefix: str) -> str:
    """The one backticked command in `section` that starts with `prefix`."""
    found = [c for c in re.findall(r"`(git -C <repo> [^`]*)`", section) if c.startswith(prefix)]
    assert len(found) == 1, found
    return found[0]


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=_GIT_ENV)
    return repo


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=_GIT_ENV
    ).stdout


_GIT_ENV = {
    "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    "HOME": "/nonexistent",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_AUTHOR_NAME": "fixture",
    "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "fixture",
    "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
}


def _run(template: str, repo: Path, **values: str) -> str:
    """The skill's command as an agent substitutes it: `<file>` escaped by the skill's rule."""
    command = template.replace("<repo>", shlex.quote(str(repo)))
    for key, value in values.items():
        if key == "file":
            value = value.replace("'", "'\\''")
        command = command.replace(f"<{key}>", value)
    return subprocess.run(
        ["bash", "-c", command], check=True, capture_output=True, text=True, env=_GIT_ENV
    ).stdout


def test_the_caller_packages_only_a_ready_report():
    """Owner decision 2026-12-08: the caller pushes only when `summary.ready_for_review` is
    true, so a rejected or failed patch is recorded and never packaged."""
    schema = json.loads(
        resources.files("traust_contracts")
        .joinpath("artifacts_schema/v1/remediation.schema.json")
        .read_text()
    )
    assert "ready_for_review" in schema["$defs"]["summary"]["properties"]
    section = _flat(_section("remediate-finding"))
    assert (
        "`summary.ready_for_review`, always written: `true` only when `summary.status` is "
        "`checks_passed` and Phase 5b answered ACCEPT, and `false` on every other path"
    ) in section
    assert "A REJECT blocks the caller's packaging as it blocks the push: write " in section
    assert "`summary.ready_for_review: false`" in section
    # the agent can't delete the files it created: the caller's reset does, so it never tries
    assert "Put every file you edited back" not in section
    assert "When `summary.ready_for_review` is `true`, the caller commits the worktree" in section
    contract = _flat(SHARED.read_text(encoding="utf-8").split("## The caller's contract", 1)[1])
    assert (
        "The caller commits, pushes and records the session's worktree only when it is `true`"
        in (contract)
    )
    assert "is `false` or absent" in contract and "pushes nothing" in contract
    assert "returns its checkout to the state before the session" in contract


def test_the_callers_git_wrapper_runs_none_of_the_targets_filters_drivers_or_attributes():
    contract = _flat(SHARED.read_text(encoding="utf-8").split("## The caller's contract", 1)[1])
    assert "**Its git wrapper disables the target's filters, drivers and attributes.**" in contract
    assert "a clean filter fires on a plain worktree `git status` or `git diff`" in contract
    section = _flat(_section("remediate-finding"))
    assert "Every git call on the checkout runs through the caller's git wrapper" in section
    assert "disables the target's filters, drivers and attributes" in section


def test_a_check_that_rewrites_an_already_changed_file_is_reviewed():
    """A file an earlier finding left dirty keeps its status line when a check rewrites it:
    only its content tells, so the mode keeps the content before the checks and compares."""
    section = _flat(_section("remediate-finding"))
    assert "Immediately before them, keep the state of every file the pre-session record" in (
        section
    )
    assert "lists and of every file you edited" in section
    assert "A check can rewrite a file an earlier finding left changed" in section


def test_a_per_file_pathspec_survives_quotes_and_brackets(tmp_path):
    """The per-file diff and numstat, substituted as the skill says, name exactly the file:
    an apostrophe stays inside the shell word and brackets stay literal."""
    section = _flat(_section("remediate-finding"))
    assert "Write each `'` in the path as `'\\''`" in section
    assert "Decode such an entry to its real name before using it" in section
    repo = _repo(tmp_path)
    names = ["it's.go", "routes/[id]/page.ts", "routes/i/page.ts", 'say "hi".txt']
    for name in names:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("before\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    for name in names:
        (repo / name).write_text("after\n")
    review = _command(section, "git -C <repo> diff --no-ext-diff --no-textconv HEAD --")
    numstat = _command(section, "git -C <repo> diff --no-ext-diff --no-textconv --numstat HEAD")
    for name in ("it's.go", "routes/[id]/page.ts", 'say "hi".txt'):
        diff = _run(review, repo, file=name)
        assert [h.rstrip("\t") for h in re.findall(r"^\+\+\+ (.*)$", diff, re.M)] == [
            '"b/say \\"hi\\".txt"' if '"' in name else f"b/{name}"
        ], diff
        rows = _run(numstat, repo, file=name).splitlines()
        assert len(rows) == 1 and rows[0].startswith("1\t1\t"), rows
    # and the status listing C-quotes the name the skill says to decode
    status = _git(repo, "status", "--porcelain", "--untracked-files=all")
    assert ' M "say \\"hi\\".txt"' in status


def test_a_declared_removal_counts_lines_as_git_does(tmp_path):
    """A declared removal's row comes from git's diff of the audited tree against the empty
    tree of the checkout's object format (`sha1`, the only one the report can carry): a text
    file's deletions, and no counts at all for a binary with newline bytes."""
    object_format = "sha1"
    section = _flat(_section("remediate-finding"))
    removal = _command(
        section, "git -C <repo> diff --no-ext-diff --no-textconv --numstat <subject.sha>"
    )
    assert "<empty-tree>" in removal
    assert "which is `sha1` (see above): `4b825dc642cb6eb9a060e54bf8d69288fbee4904`" in section
    trees = {"sha1": "4b825dc642cb6eb9a060e54bf8d69288fbee4904"}
    assert "keeps its `files_changed` entry but leaves out `additions` and `deletions`" in section
    assert "adds no lines to `diffstat`" in section
    repo = tmp_path / "repo"
    subprocess.run(
        ["git", "init", "-q", f"--object-format={object_format}", str(repo)],
        check=True,
        env=_GIT_ENV,
    )
    assert _git(repo, "rev-parse", "--show-object-format").strip() == object_format
    (repo / "notes.txt").write_text("one\ntwo\nthree\n")
    (repo / "blob.bin").write_bytes(b"\x00\x01\n\n\n\n\xff\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    sha = _git(repo, "rev-parse", "HEAD").strip()
    # the skill's empty tree for this format is git's own
    assert trees[object_format] == _git(repo, "hash-object", "-t", "tree", "/dev/null").strip()
    before = _git(repo, "status", "--porcelain")
    values = {"subject.sha": sha, "empty-tree": trees[object_format]}
    assert _run(removal, repo, file="notes.txt", **values) == "0\t3\tnotes.txt\n"
    assert _run(removal, repo, file="blob.bin", **values) == "-\t-\tblob.bin\n"
    # nothing on disk changed
    assert _git(repo, "status", "--porcelain") == before
    assert (repo / "notes.txt").exists() and (repo / "blob.bin").exists()


def test_a_staged_rename_lists_each_side_as_its_own_entry(tmp_path):
    """`status --no-renames` gives a staged rename's two paths as two entries, each its own
    (C-quoted) name, so both sides reach the review and the counts."""
    section = _flat(_section("remediate-finding"))
    status = re.findall(r"git -C <repo> status[^`]*", section)
    assert status and all("--no-renames" in s for s in status), status
    repo = _repo(tmp_path)
    (repo / 'old "name".txt').write_text("kept\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    _git(repo, "mv", 'old "name".txt', "new name.txt")
    listing = _run(status[0], repo).splitlines()
    assert sorted(listing) == ['A  "new name.txt"', 'D  "old \\"name\\".txt"'] or sorted(
        listing
    ) == [
        "A  new name.txt",
        'D  "old \\"name\\".txt"',
    ], listing
    review = _command(section, "git -C <repo> diff --no-ext-diff --no-textconv HEAD --")
    assert "deleted file mode" in _run(review, repo, file='old "name".txt')
    assert "new file mode" in _run(review, repo, file="new name.txt")


def test_a_check_that_only_flips_the_executable_bit_is_reviewed(tmp_path):
    """The kept state is content and mode: a check can flip only the executable bit of an
    already-changed file, which the caller commits, and the review diff shows it."""
    section = _flat(_section("remediate-finding"))
    assert "a kept tracked file whose listing entry or review diff differs from what you kept" in (
        section
    )
    assert "A pre-session file whose kept state is unchanged stays out of scope" in section
    repo = _repo(tmp_path)
    (repo / "run.sh").write_text("echo audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "run.sh").write_text("echo earlier finding\n")
    (repo / "run.sh").chmod(0o755)
    review = _command(section, "git -C <repo> diff --no-ext-diff --no-textconv HEAD --")
    assert "new mode 100755" in _run(review, repo, file="run.sh")


def test_framework_labels_are_the_framework_reference_first():
    """A recognized framework label (Core's `owasp-llm` taxonomy, the contracts' OWASP LLM ids)
    is the report's `evidence.framework_reference` before a CWE or scanner rule; no other
    taxonomy is accepted as one."""
    from traust_core.v1.services.findings import intake

    assert intake.OWASP_LLM == "owasp-llm"
    llm = json.loads(
        resources.files("traust_contracts").joinpath("enums/v1/owasp-llm-category.json").read_text()
    )
    assert llm["values"][0] == "LLM01" and llm["values"][-1] == "LLM10"
    section = _section("verify-remediation")
    rows = [line for line in section.splitlines() if "evidence.framework_reference" in line]
    labels = [r for r in rows if r.startswith("| `items[].finding.labels[].taxonomy`")]
    cwes = [r for r in rows if r.startswith("| `items[].finding.cwes`")]
    assert len(labels) == 1 and len(cwes) == 1, rows
    assert "only when its taxonomy is `owasp-llm`" in labels[0]
    assert "`LLM01` to `LLM10`" in labels[0]
    assert (
        "Any other taxonomy (`category`, say) is context, never a framework reference"
        in (labels[0])
    )
    assert "when the item has no framework label" in cwes[0]
    assert section.index(labels[0]) < section.index(cwes[0])


def test_a_rule_only_scanner_item_records_its_differential_as_unavailable():
    """Phase 4-pre names the prepared input's only scanner marker and never sets up a
    differential the input can't support (no scanner identity, no baseline facts)."""
    step = _phase("verify-remediation", "#### 4-pre.")
    assert "In prepared-input mode there is no report: an item is scanner-backed when" in step
    assert "`items[].finding.occurrence.rule` is set" in step
    assert "unavailable (not executed), never as a pass" in step
    # the skip is one keyed entry of the step map, never the whole field
    assert "under the step's own key in the `metadata.additional.deterministic_steps` map" in step
    assert '`"scanner-differential": "skipped: the prepared input names no scanner' in step
    assert "Never name a scanner the input doesn't" in step
    # and the regression review doesn't read the missing facts as a clean scan
    regressions = _flat(
        _skill("verify-remediation").split("### Phase 5 — Check for Regressions", 1)[1]
    )
    assert "**Start with the 4-pre differential when there is one.**" in regressions
    assert "Never read the missing facts as a clean scan" in regressions
    evidence = _phase("verify-remediation", "#### 4d.")
    assert "states its differential as unavailable (not executed)" in evidence


def test_framework_checks_apply_only_to_criteria_the_item_names():
    step = _phase("verify-remediation", "#### 4b.")
    assert "In prepared-input mode the criteria are the ones the item names" in step
    assert "apply the CWE-level check" in step
    assert "the prepared input carries no benchmark reference" in step
    assert "Never infer a benchmark item the input doesn't name" in step


def _v2_path(entry: str) -> str:
    """The whole path of one `status --porcelain=v2 --no-renames` record, C-quoting decoded."""
    fields = {"1": 8, "u": 10, "?": 1, "!": 1}[entry[0]]
    path = entry.split(" ", fields)[fields]
    if path.startswith('"'):
        raw = path[1:-1].encode("latin-1").decode("unicode_escape").encode("latin-1")
        path = raw.decode("utf-8")
    return path


def test_the_v2_path_parser_keeps_spaces_and_decodes_quotes(tmp_path):
    repo = _repo(tmp_path)
    names = ["run me.sh", 'say "hi".txt', "caf\u00e9.go"]
    for name in names:
        (repo / name).write_text("x\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    for name in names:
        (repo / name).write_text("y\n")
    (repo / "new file.txt").write_text("n\n")
    listing = _git(repo, "status", "--porcelain=v2", "--untracked-files=all", "--no-renames")
    assert sorted(_v2_path(e) for e in listing.splitlines()) == sorted([*names, "new file.txt"])


def _kept_state(section: str, repo: Path, file: str) -> tuple[str, str]:
    """The Phase 4 kept state of one tracked file: its listing entry and its review diff."""
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    review = _command(section, "git -C <repo> diff --no-ext-diff --no-textconv HEAD --")
    entries = [e for e in _run(listing, repo).splitlines() if _v2_path(e) == file]
    return "\n".join(entries), _run(review, repo, file=file)


def test_the_kept_state_is_read_through_git_never_ls(tmp_path):
    """The gateway lane runs no command but its wrappers, so the mode snapshot is git's own
    listing: it carries each changed tracked file's worktree mode, for a literal name too."""
    section = _flat(_section("remediate-finding"))
    assert "ls -l" not in section
    assert "never with `ls` (the caller's command door may run nothing but its git wrapper)" in (
        section
    )
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    assert listing.endswith("--untracked-files=all --no-renames"), listing
    repo = _repo(tmp_path)
    (repo / "-n run.sh").write_text("echo audited\n")
    (repo / "notes.txt").write_text("notes\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "-n run.sh").chmod(0o755)
    (repo / "notes.txt").unlink()
    (repo / "notes.txt").symlink_to("-n run.sh")
    (repo / "made.txt").write_text("new\n")
    entries = _run(listing, repo).splitlines()
    assert any(e.startswith("1 .M ") and " 100644 100644 100755 " in e for e in entries), entries
    assert any(e.startswith("1 .T ") and " 100644 100644 120000 " in e for e in entries), entries
    assert "? made.txt" in entries


def test_a_check_that_puts_a_mode_only_change_back_is_reviewed(tmp_path):
    """An earlier finding flips only an executable bit; a check puts it back. The HEAD diff is
    now empty, but the kept state differs, the reviewer gets the kept diff, and the report keeps
    a zero-count row for it."""
    section = _flat(_section("remediate-finding"))
    assert "an empty diff included" in section
    assert "put the file back as it is at `subject.sha`" in section
    assert "the reviewer also gets the diff you kept before your first edit" in section
    assert (
        "keep its `files_changed` entry with `additions` and `deletions` of 0, and name the "
        "reversal in `notes`"
    ) in section
    repo = _repo(tmp_path)
    (repo / "run me.sh").write_text("echo audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "run me.sh").chmod(0o755)  # the earlier finding's whole change
    kept = _kept_state(section, repo, "run me.sh")
    assert " 100644 100644 100755 " in kept[0] and "new mode 100755" in kept[1]
    (repo / "run me.sh").chmod(0o644)  # a check restores the audited mode
    after = _kept_state(section, repo, "run me.sh")
    assert after == ("", "") and after != kept


def test_a_retargeted_symlink_is_reviewed(tmp_path):
    """A check retargets an already-changed symlink to a file with the same bytes: the status
    line and the bytes behind the link stay the same, and the review diff's target text tells."""
    section = _flat(_section("remediate-finding"))
    assert "retarget a symlink to identical bytes" in section
    repo = _repo(tmp_path)
    for name in ("a", "b", "c"):
        (repo / name).write_text("a\n" if name == "a" else "same\n")
    (repo / "link").symlink_to("a")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "link").unlink()
    (repo / "link").symlink_to("b")  # the earlier finding
    kept = _kept_state(section, repo, "link")
    (repo / "link").unlink()
    (repo / "link").symlink_to("c")  # the check
    after = _kept_state(section, repo, "link")
    assert (repo / "link").read_text() == "same\n"
    assert kept[0] == after[0]  # the listing entry alone can't tell
    assert kept[1] != after[1] and "+c" in after[1]


def test_kept_reads_never_leave_the_checkout(tmp_path):
    """A check replaces a kept file, or a kept file's directory, with a symlink out of the
    checkout: git's reads give the link text or a removal, never the outside bytes."""
    section = _flat(_section("remediate-finding"))
    assert "Read a tracked file's state only through git" in section
    assert "these reads never leave the checkout" in section
    assert "Read the file back with the file tools only when the new listing or that lookup" in (
        section
    )
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "z.txt").write_text("OUTSIDE-MARKER\n")
    (outside / "k.txt").write_text("OUTSIDE-MARKER\n")
    repo = _repo(tmp_path)
    (repo / "d").mkdir()
    (repo / "d" / "z.txt").write_text("kept\n")
    (repo / "k.txt").write_text("kept\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "d" / "z.txt").write_text("earlier finding\n")
    (repo / "k.txt").write_text("earlier finding\n")
    (repo / "d" / "z.txt").unlink()
    (repo / "d").rmdir()
    (repo / "d").symlink_to(outside)
    (repo / "k.txt").unlink()
    (repo / "k.txt").symlink_to(outside / "k.txt")
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    for name in ("d/z.txt", "k.txt"):
        entry, diff = _kept_state(section, repo, name)
        assert "OUTSIDE-MARKER" not in entry + diff, (entry, diff)
    assert "deleted file mode" in _kept_state(section, repo, "d/z.txt")[1]
    assert "new mode 120000" in _kept_state(section, repo, "k.txt")[1] or (
        "new file mode 120000" in _kept_state(section, repo, "k.txt")[1]
    )
    assert "? d" in _run(listing, repo).splitlines()


@pytest.mark.parametrize("name", ["remediate-finding", "verify-remediation"])
def test_a_sha256_checkout_stops_before_its_report_cannot_validate(tmp_path, name):
    """The reports carry 40-character SHA-1 commit ids, so a SHA-256 checkout is an input
    error, not a report that fails validation."""
    remediation = json.loads(
        resources.files("traust_contracts")
        .joinpath("artifacts_schema/v1/remediation.schema.json")
        .read_text()
    )
    pattern = remediation["$defs"]["fork"]["properties"]["base_commit"]["pattern"]
    assert re.fullmatch(pattern, "a" * 40) and not re.fullmatch(pattern, "a" * 64)
    section = _flat(_section(name))
    probe = "`git -C <repo> rev-parse --show-object-format` prints anything but `sha1`"
    assert f"Stop with an input error too when {probe}" in section
    repo = tmp_path / "repo"
    subprocess.run(
        ["git", "init", "-q", "--object-format=sha256", str(repo)], check=True, env=_GIT_ENV
    )
    assert _run("git -C <repo> rev-parse --show-object-format", repo).strip() == "sha256"


def test_the_caller_restores_records_and_packages_only_what_the_review_saw():
    """The caller's contract covers a failed restore, a missing report, an untracked path's mode
    and a declared removal's raw name."""
    contract = _flat(SHARED.read_text(encoding="utf-8").split("## The caller's contract", 1)[1])
    assert "owes the skill five things" in _flat(SHARED.read_text(encoding="utf-8"))
    assert "when it can't restore the checkout, it runs no later session on it" in contract
    assert "With no report at all, it still records a `checks_failed` result" in contract
    assert "built only from facts it attests itself" in contract
    assert "**It packages only what the review could see.**" in contract
    assert "packages an untracked path only as a regular, non-executable file" in contract
    assert "symlink, executable or other non-regular file is handled like an unready" in contract
    assert "matches that name on its bytes" in contract
    assert "It never matches git's quoted form" in contract


def test_a_regression_review_without_a_differential_never_compares_missing_facts():
    """Prepared-input mode never has a scanner differential, whatever its items carry, and the
    note names the mechanical checks that did run (5d's greps) rather than denying them."""
    regressions = _flat(
        _skill("verify-remediation").split("### Phase 5 — Check for Regressions", 1)[1]
    )
    assert "Prepared-input mode never has one" in regressions
    assert "whether or not an item carries a scanner rule" in regressions
    assert "name the mechanical checks that did run, such as 5d's greps" in regressions
    assert "With a differential, any fact in the patched-checkout re-scan" in regressions
    assert "had no mechanical pass" not in regressions


def test_an_edit_that_undoes_an_earlier_patch_is_reviewed(tmp_path):
    """The starting state is kept before the first edit, so an edit of this session that puts an
    earlier finding's file back as it is at `subject.sha` reaches the reviewer and the report."""
    section = _flat(_section("remediate-finding"))
    assert "Also keep, before that first edit, the state of every file the record lists" in section
    assert "the reviewer also gets the diff you kept before your first edit" in section
    assert "a return to `subject.sha` (an empty diff now), by your edit or by a check" in section
    assert "A kept file this session put back as it is at `subject.sha`, by your edit or by a" in (
        section
    )
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "app.go").write_text("earlier finding's fix\n")
    start = _kept_state(section, repo, "app.go")
    (repo / "app.go").write_text("audited\n")  # this session's edit undoes it
    before_checks = _kept_state(section, repo, "app.go")
    assert before_checks == ("", "") and "+earlier finding's fix" in start[1]


def test_a_check_that_removes_an_earlier_added_file_blocks_packaging(tmp_path):
    """An untracked file an earlier finding added has no deletion entry when a check removes
    it: it just leaves the listing, which the report can't carry, so the patch isn't ready."""
    section = _flat(_section("remediate-finding"))
    assert "a kept untracked file that neither the new listing nor" in section
    assert "names an untracked file whatever the ignore rules say" in section
    assert "a kept untracked file only the lookup names: a check hid it with an ignore rule" in (
        section
    )
    assert "The report can't carry that loss" in section
    assert (
        "Write `summary.ready_for_review: false` and name the file in `notes`, so the caller "
        "packages nothing and restores the file with the checkout"
    ) in section
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    others = _command(section, "git -C <repo> ls-files --others")
    (repo / "added.go").write_text("earlier finding\n")
    assert _run(listing, repo).splitlines() == ["? added.go"]
    (repo / ".gitignore").write_text("added.go\n")  # a check only hides it
    assert "? added.go" not in _run(listing, repo).splitlines()
    assert _run(others, repo, file="added.go") == "added.go\n"  # still there: not a loss
    (repo / ".gitignore").unlink()
    (repo / "added.go").unlink()  # the check removes it
    assert _run(listing, repo) == ""
    assert _run(others, repo, file="added.go") == ""


def test_the_callers_file_tools_never_read_through_a_link_out_of_the_checkout():
    contract = _flat(SHARED.read_text(encoding="utf-8").split("## The caller's contract", 1)[1])
    assert "**Its file tools never read through a link out of the checkout.**" in contract
    assert (
        "resolves every path component, symlinks included, inside those roots and on their own "
        "mount at open time"
    ) in contract
    section = _flat(_section("remediate-finding"))
    assert (
        "confines the file tools' reads at open time to its checkout, staged files and the "
        "skill's own files, or refuses the session"
    ) in section


def test_an_edit_to_an_earlier_findings_untracked_file_is_reviewed(tmp_path):
    """An earlier finding's new test stays untracked; a later session edits it. Its listing entry
    can't tell, so the reviewer gets the content kept before the first edit beside the new one."""
    section = _flat(_section("remediate-finding"))
    assert (
        "For an untracked file the worktree already had before the session (an earlier "
        "finding's new test, say) that this session or a check changed, the reviewer gets the "
        "content you kept before your first edit beside its current content"
    ) in section
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "app_test.go").write_text("assert fixed\n")  # the earlier finding's test
    before = _run(listing, repo)
    (repo / "app_test.go").write_text("\n")  # a later edit drops the assertion
    assert _run(listing, repo) == before == "? app_test.go\n"


def test_a_binary_file_in_scope_is_never_ready(tmp_path):
    """Git's review diff of a binary carries no content the reviewer can read, so a binary in
    scope (other than a declared removal) leaves the report unready."""
    section = _flat(_section("remediate-finding"))
    assert (
        "A file in scope the reviewer can't read whole as text can't be reviewed: a tracked "
        "file whose diff shows only `Binary files ... differ`, other than a declared removal"
    ) in section
    review = _command(section, "git -C <repo> diff --no-ext-diff --no-textconv HEAD --")
    repo = _repo(tmp_path)
    (repo / "blob.bin").write_bytes(b"\x00audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "blob.bin").write_bytes(b"\x00earlier finding\n")
    diff = _run(review, repo, file="blob.bin")
    assert "Binary files a/blob.bin and b/blob.bin differ" in diff
    assert "earlier finding" not in diff


def test_the_callers_confinement_holds_at_the_open():
    contract = _flat(SHARED.read_text(encoding="utf-8").split("## The caller's contract", 1)[1])
    assert "The confinement holds at the open itself" in contract
    assert "a mount namespace that exposes only the allowed roots" in contract
    assert "it never crosses a mount point inside an allowed root" in contract
    assert "a mount namespace that exposes only the allowed roots, with no foreign mount" in (
        contract
    )
    assert "`openat2` with `RESOLVE_BENEATH|RESOLVE_NO_XDEV` under an allowed root" in contract
    assert "`RESOLVE_BENEATH` alone doesn't count" in contract
    assert (
        "A pre-tool hook that resolves the path, checks it against a denylist and then lets the "
        "tool open it separately doesn't count"
    ) in contract
    assert (
        "A runner that can't confine reads at open time must refuse the prepared-input session "
        "before it starts"
    ) in contract
    assert (
        "no session runs, nothing is recorded, packaged or pushed, and the run exits non-zero"
    ) in contract
    assert "It never runs the session unconfined" in contract


def test_prepared_verification_runs_the_pqc_greps_without_a_classification():
    """Core's prepared finding carries only `category` and `owasp-llm` labels, so 5d can't key on
    the audit's `pqc_classification`: it runs on every prepared diff and invents no tag."""
    from traust_core.v1.services.findings import intake

    assert (intake.CATEGORY, intake.OWASP_LLM) == ("category", "owasp-llm")
    step = _phase("verify-remediation", "#### 5d.")
    assert "In prepared-input mode the input carries no `pqc_classification`" in step
    assert "run the three greps on every prepared diff" in step
    assert "In prepared-input mode there is no original tag to restate" in step


def test_every_git_command_the_prepared_mode_runs_is_granted():
    """A headless run restricted to the frontmatter grants can run each `git -C <repo> <sub>`
    the mode prescribes, the `ls-files` lookup included, and a refused lookup is never read as
    an empty result."""
    grants = _frontmatter("remediate-finding")["allowed-tools"]
    section = _flat(_section("remediate-finding"))
    subs = set(re.findall(r"`git -C <repo> ([a-z-]+)", section))
    assert "ls-files" in subs, subs
    missing = sorted(sub for sub in subs if f"Bash(git -C * {sub}:*)" not in grants)
    assert not missing, missing
    assert "When the lookup fails or is refused" in section
    assert "the patch isn't ready: write `summary.ready_for_review: false`" in section


def test_a_check_that_rewrites_and_hides_an_earlier_file_is_still_compared(tmp_path):
    """A check rewrites an earlier finding's untracked file and adds an ignore rule for it: the
    listing drops it, the lookup still names it, and that authorizes the read that compares it."""
    section = _flat(_section("remediate-finding"))
    assert (
        "Read the file back with the file tools only when the new listing or that lookup names"
        in (section)
    )
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    lookup = _command(section, "git -C <repo> ls-files --others")
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "app_test.go").write_text("assert fixed\n")  # the earlier finding's test
    kept = (repo / "app_test.go").read_text()
    (repo / "app_test.go").write_text("\n")  # the check rewrites it ...
    (repo / ".git" / "info" / "exclude").write_text("app_test.go\n")  # ... and hides it
    assert "? app_test.go" not in _run(listing, repo).splitlines()
    assert _run(lookup, repo, file="app_test.go") == "app_test.go\n"
    assert (repo / "app_test.go").read_text() != kept


def test_an_untracked_binary_a_check_writes_is_never_ready():
    """An untracked file has no `Binary files ... differ` marker, and the lookup reads no content:
    a file the file tools can't return whole as text in one read leaves the report unready."""
    section = _flat(_section("remediate-finding"))
    assert (
        "untracked file (created by you or a check, or changed) that the file tools can't "
        "return whole as text in one read: binary content such as a NUL byte, more than one "
        "read returns, or a refused read. Write `summary.ready_for_review: false`"
    ) in section


def test_the_untracked_lookup_reads_names_never_content(tmp_path):
    """The lookup only establishes that a path exists: no `--eol`, which would read each file
    whole into git's memory and open it outside the file tools' confinement."""
    section = _flat(_section("remediate-finding"))
    lookup = _command(section, "git -C <repo> ls-files --others")
    assert lookup == "git -C <repo> ls-files --others -- ':(literal)<file>'", lookup
    assert "--eol" not in section
    assert "reads only the directory, never the file's content" in section
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "made.bin").write_bytes(b"\x00\x01binary\n")
    assert _run(lookup, repo, file="made.bin") == "made.bin\n"


def test_a_file_this_session_created_and_a_check_hid_is_never_ready(tmp_path):
    """A file this session created that a check then ignores is still on disk, but the caller's
    packaging skips an ignored file it doesn't track: the report would name a file the fix lacks."""
    section = _flat(_section("remediate-finding"))
    assert "One the worktree had before the session is an earlier finding's file" in section
    assert (
        "One this session created isn't tracked anywhere, and the caller's packaging skips an "
        "ignored file it doesn't track, so the report would name a file the fix lacks"
    ) in section
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    lookup = _command(section, "git -C <repo> ls-files --others")
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "fix_test.go").write_text("new test\n")  # this session's file
    (repo / ".gitignore").write_text("fix_test.go\n")  # the check hides it
    assert "? fix_test.go" not in _run(listing, repo).splitlines()
    assert _run(lookup, repo, file="fix_test.go") == "fix_test.go\n"
    _git(repo, "add", "-A")  # what a caller's packaging stages
    staged = _git(repo, "diff", "--cached", "--name-only").split()
    assert staged == [".gitignore"], staged


def test_the_pqc_greps_read_the_patch_lines_not_the_stat(tmp_path):
    """5d greps the added and removed lines of the full patch: a kill-switch the patch adds is in
    its hunk and absent from the `--stat` summary."""
    step = _phase("verify-remediation", "#### 5d.")
    assert "never over Phase 2c's `--stat` summary" in step
    assert "record the mechanical check as unavailable for it in `notes`, never as a pass" in step
    patch = re.findall(r"`(git -C <repo> diff [^`]*)`", step)
    assert len(patch) == 1, patch
    repo = _repo(tmp_path)
    (repo / "env.conf").write_text("A=1\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    audited = _git(repo, "rev-parse", "HEAD").strip()
    (repo / "env.conf").write_text("A=1\nGODEBUG=tlsmlkem=0\n")
    _git(repo, "commit", "-qam", "fix")
    fixed = _git(repo, "rev-parse", "HEAD").strip()
    lines = _run(
        patch[0], repo, file="env.conf", **{"original-commit": audited, "patched-commit": fixed}
    )
    assert "+GODEBUG=tlsmlkem=0" in lines
    stat = _git(repo, "diff", f"{audited}..{fixed}", "--stat")
    assert "tlsmlkem" not in stat


def test_a_pqc_regression_has_its_own_tag_and_no_resolution_field():
    """The regression schema has no `resolution` and rejects undeclared fields, so a 5d hit is a
    plain `REG-*` row; its `pqc_classification` classifies the new regression in every mode, while
    a prepared verification entry restates no original tag."""
    schema = json.loads(
        resources.files("traust_contracts")
        .joinpath("artifacts_schema/v1/verification.schema.json")
        .read_text()
    )
    regression = schema["$defs"]["regression"]
    assert regression["additionalProperties"] is False
    assert "resolution" not in regression["properties"]
    assert "pqc_classification" in regression["properties"]
    step = _phase("verify-remediation", "#### 5d.")
    assert "`resolution: regression_introduced`" not in step
    assert "The regression schema has no `resolution` field and rejects undeclared ones" in step
    assert "That tag classifies the new regression from its own evidence, in every mode" in step
    assert "the verification entry carries none" in step


def _pqc_patch(tmp_path: Path, files: dict[str, tuple[bytes, bytes]]) -> tuple[Path, dict]:
    repo = _repo(tmp_path)
    for name, (before, _) in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_bytes(before)
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    audited = _git(repo, "rev-parse", "HEAD").strip()
    for name, (_, after) in files.items():
        (repo / name).write_bytes(after)
    _git(repo, "commit", "-qam", "fix")
    fixed = _git(repo, "rev-parse", "HEAD").strip()
    return repo, {"original-commit": audited, "patched-commit": fixed}


def test_the_pqc_patch_names_each_scoped_file_literally(tmp_path):
    """One literal pathspec per scoped file: a bracketed, spaced name matches only itself."""
    step = _phase("verify-remediation", "#### 5d.")
    assert "with one single-quoted `':(literal)<file>'` word per scoped file" in step
    (patch,) = re.findall(r"`(git -C <repo> diff [^`]*)`", step)
    assert patch.endswith(" -- ':(literal)<file>'"), patch
    repo, commits = _pqc_patch(
        tmp_path,
        {
            "conf/[env] tls.cnf": (b"A=1\n", b"A=1\nGODEBUG=tlsmlkem=0\n"),
            "conf/e tls.cnf": (b"B=1\n", b"B=2\n"),
        },
    )
    lines = _run(patch, repo, file="conf/[env] tls.cnf", **commits)
    assert "+GODEBUG=tlsmlkem=0" in lines and "B=2" not in lines


def test_the_pqc_patch_shows_lines_of_a_file_git_calls_binary(tmp_path):
    """`--text` gives a config file with a NUL byte its lines, so zero hits never stand in for
    a file whose changes were omitted."""
    step = _phase("verify-remediation", "#### 5d.")
    assert "`--text` shows a file git would call binary as lines too" in step
    assert "a scoped file still shows no lines" in step
    (patch,) = re.findall(r"`(git -C <repo> diff [^`]*)`", step)
    repo, commits = _pqc_patch(
        tmp_path, {"tls.cnf": (b"\x00A=1\n", b"\x00A=1\nGODEBUG=tlsmlkem=0\n")}
    )
    lines = _run(patch, repo, file="tls.cnf", **commits)
    assert "Binary files" not in lines and "+GODEBUG=tlsmlkem=0" in lines


def test_a_removed_kill_switch_is_baseline_never_a_regression(tmp_path):
    """A grep hit is a candidate: the removed side is the baseline, so a fix that removes a kill
    switch matches on a `-` line and files nothing."""
    step = _phase("verify-remediation", "#### 5d.")
    assert "A hit is a candidate, not yet a regression" in step
    assert "A match on a removed line is the pre-patch baseline" in step
    assert "confirming that the patched side is worse in the class's own terms" in step
    assert "A hit is a regression like any other" not in step
    (patch,) = re.findall(r"`(git -C <repo> diff [^`]*)`", step)
    repo, commits = _pqc_patch(tmp_path, {"env.conf": (b"A=1\nGODEBUG=tlsmlkem=0\n", b"A=1\n")})
    lines = _run(patch, repo, file="env.conf", **commits)
    assert "-GODEBUG=tlsmlkem=0" in lines and "+GODEBUG" not in lines


def test_a_provider_downgrade_leaves_the_optional_tag_out():
    """The table maps pins and kill switches to `pqc-blocker-config` and nothing to a provider
    downgrade, and the tag is optional on a regression: a class 3 row carries none."""
    table = json.loads(
        (
            REPO / "harnessing/3-audit/pqc-readiness/notes/reference/"
            "pqc-readiness-decision-tree.json"
        ).read_text()
    )["pqc_classification_map"]
    assert table["pin-or-killswitch"] == "pqc-blocker-config"
    assert not any("downgrade" in key or "provider" in key for key in table)
    schema = json.loads(
        resources.files("traust_contracts")
        .joinpath("artifacts_schema/v1/verification.schema.json")
        .read_text()
    )
    assert "pqc_classification" not in schema["$defs"]["regression"]["required"]
    step = _phase("verify-remediation", "#### 5d.")
    assert "`pqc-blocker-config` (the table's `pin-or-killswitch`) for classes 1–2" in step
    assert (
        "The table assigns none to a class 3 provider downgrade, so that row leaves "
        "`pqc_classification` out"
    ) in step


def test_the_caller_packages_only_the_paths_the_report_names(tmp_path):
    """A file the caller's base tracks can be ignored in the checkout before the session starts:
    no listing names it, so only the caller's staged-path check against `files_changed` sees a
    check's rewrite of it."""
    contract = _flat(SHARED.read_text(encoding="utf-8").split("## The caller's contract", 1)[1])
    assert "**It packages only the paths the report names.**" in contract
    assert "compares the paths it staged with the report's `patch.files_changed`" in contract
    assert "A staged path the report doesn't name was never reviewed" in contract
    section = _flat(_section("remediate-finding"))
    assert "already ignored when the session started is in no listing at all" in section
    listing = _command(section, "git -C <repo> status --porcelain=v2")
    lookup = _command(section, "git -C <repo> ls-files --others")
    repo = _repo(tmp_path)
    (repo / "app.go").write_text("audited\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "audited")
    (repo / "fix_test.go").write_text("earlier finding's test\n")
    (repo / ".git" / "info" / "exclude").write_text("fix_test.go\n")  # hidden before the session
    assert _run(listing, repo) == ""  # the pre-session record has nothing to keep
    (repo / "fix_test.go").write_text("\n")  # a check rewrites it
    assert _run(listing, repo) == ""  # and no listing after the checks names it
    # only a lookup by a name the skill already holds would find it
    assert _run(lookup, repo, file="fix_test.go") == "fix_test.go\n"


def test_the_pqc_search_treats_the_patch_as_text(tmp_path):
    """A plain grep answers only with a binary-match notice for a NUL-bearing line; `grep -a`
    returns the kill switch, and a notice alone is unavailable, never no match."""
    step = _phase("verify-remediation", "#### 5d.")
    (search,) = re.findall(r"`(grep -a [^`]*)`", step)
    assert "or answers only with a binary-match notice" in step
    (patch,) = re.findall(r"`(git -C <repo> diff [^`]*)`", step)
    repo, commits = _pqc_patch(
        tmp_path, {"tls.cnf": (b"\x00A=1\n", b"\x00A=1\nGODEBUG=tlsmlkem=0\x00\n")}
    )
    command = patch.replace("<repo>", shlex.quote(str(repo))).replace("<file>", "tls.cnf")
    for key, value in commits.items():
        command = command.replace(f"<{key}>", value)
    raw = subprocess.run(
        ["bash", "-c", command], check=True, capture_output=True, env=_GIT_ENV
    ).stdout
    pattern = search.replace("<pattern>", "tlsmlkem=0")
    found = subprocess.run(
        ["bash", "-c", pattern], input=raw, capture_output=True, check=False, env=_GIT_ENV
    ).stdout
    assert b"+GODEBUG=tlsmlkem=0" in found
    plain = subprocess.run(
        ["bash", "-c", "grep -E 'tlsmlkem=0'"], input=raw, capture_output=True, env=_GIT_ENV
    )
    # BSD grep prints `Binary file ... matches` on stdout; GNU grep 3.5+ prints
    # `grep: ...: binary file matches` on stderr. Either way the line itself is withheld.
    notice = (plain.stdout + plain.stderr).lower()
    assert b"+godebug" not in plain.stdout.lower() and b"binary file" in notice, notice
    assert "`grep: ...: binary file matches` on stderr from GNU grep 3.5 and later" in step
