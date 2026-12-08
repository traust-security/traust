"""`/remediate-finding` and `/verify-remediation` read Core's prepared input as Core shapes it.

Both skills' `--prepared-input` modes, and the shared reading in docs/prepared-input.md, name
the input's fields by path. Every such path must exist in Core's own `RemediationInput` /
`VerificationInput` models, and every root field of those models must be named, so a rename
or a new field in Core fails here instead of in a scheduled run that reads a field nothing
produces (verify-remediation's retired `--native-input` mode read `source_subject` and
`source_bindings`, which no producer ever wrote).
"""

from __future__ import annotations

import re
import typing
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
    r"`((?:subject|work_item|findings|verifications|prepared_at|items\[\])(?:\.[A-Za-z_.\[\]]+)?)`"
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


def _resolves(path: str, root: type[pydantic.BaseModel]) -> bool:
    current = [root]
    for segment in path.split("."):
        field = segment.removesuffix("[]")
        hits = [c.model_fields[field] for c in current if field in c.model_fields]
        if not hits:
            return False
        current = [m for f in hits for m in _models(f.annotation)]
    return True


def _paths(text: str) -> set[str]:
    return set(_PATH.findall(text))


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
