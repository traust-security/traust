"""A test session leaves nothing of its own behind in the temp directory."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# The temp-dir names the suite and the code it drives create: conftest's config home and
# data tree, the stand-in core CLI, push_fix.sh's fix clone, core's checkout workspaces,
# and tempfile's default name.
SUITE_PREFIXES = (
    "traust-app-test-cfg-",
    "traust-app-test-data-",
    "core-stub-",
    "traust-fix-clone.",
    "checkout-",
)
DEFAULT_NAME = re.compile(r"^tmp[a-z0-9_]{8}$")


def _leftovers(tmp_path: Path, *tests: str) -> list[str]:
    """Run `tests` in a child session with its own TMPDIR (so other suites running at the
    same time can't show up) and name what it left there."""
    private = tmp_path / "tmpdir"
    private.mkdir()
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("PYTEST_", "COV_CORE_"))
    }
    env["TMPDIR"] = str(private)
    child = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert child.returncode == 0, child.stdout + child.stderr
    assert f"{len(tests)} passed" in child.stdout, child.stdout
    return sorted(
        p.name
        for p in private.iterdir()
        if p.name.startswith(SUITE_PREFIXES) or DEFAULT_NAME.match(p.name)
    )


def test_a_session_removes_the_conftest_dirs_and_the_descriptor_inputs(tmp_path: Path) -> None:
    """Conftest's config home and data tree, and the inventory descriptor tests' inputs."""
    assert (
        _leftovers(tmp_path, "tests/test_inventory_descriptor.py::test_kind_string_shorthand") == []
    )


@pytest.mark.requires_git
def test_a_session_removes_its_git_workspaces(tmp_path: Path) -> None:
    """push_fix.sh's fix clone and the stand-in core CLI, and core's checkout workspaces (a
    printed path, and one whose release fails): one test per source."""
    assert (
        _leftovers(
            tmp_path,
            "tests/test_remediation_deterministic_push.py::test_commit_creates_deterministic_commit",
            "tests/test_repo_checkout.py::test_the_printed_path_is_the_commits_tree",
            "tests/test_session_checkout.py"
            "::test_a_failed_release_is_reported_alongside_not_instead_of_the_session",
        )
        == []
    )
