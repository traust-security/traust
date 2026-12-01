"""Harness repo layout — skill enumeration and schema paths.

Config-owned runtime locations (workspace, analysis-results, inputs) resolve
through :mod:`traust.context` after ``load()`` at entry
points. This module holds harness-checkout layout only (harnessing/, schemas).
"""

from __future__ import annotations

import os
from pathlib import Path

from traust_core.v1.context import config_path, optional_config_path, schema_dir, schema_path
from traust_core.v1.errors import ConfigError, DeploymentConfigMissing

_PKG_ROOT = Path(__file__).resolve().parent
# A wheel install (the runtime image) has no checkout around the package: the image copies the
# harness payload elsewhere and names it in HARNESS_ROOT.
HARNESS_ROOT = Path(os.environ.get("HARNESS_ROOT") or _PKG_ROOT.parents[1])
SRC_DIR = HARNESS_ROOT / "src"
CLI_DIR = _PKG_ROOT / "cli"
HARNESSING_DIR = HARNESS_ROOT / "harnessing"
SECURITY_PACK_DIR = HARNESS_ROOT / "packs" / "security"
#: The pack's opengrep rules and gitleaks config: the defaults when traust.yaml names none.
OPENGREP_RULES_DIR = SECURITY_PACK_DIR / "detection" / "opengrep-rules"
GITLEAKS_CONFIG = SECURITY_PACK_DIR / "detection" / "gitleaks-rules" / "gitleaks-default.toml"
#: The repo's ``config/`` holds SOURCE only — shipped defaults + ``*.example.*``
#: templates + README, never read at runtime. All runtime config (including where
#: the harness reads/writes data) resolves from the one config home via
#: :func:`traust.context.load`.

__all__ = [
    "DeploymentConfigMissing",
    "HarnessPayloadMissing",
    "config_path",
    "optional_config_path",
    "require_harness_payload",
    "schema_path",
]

#: The file that makes a directory a skill (Agent Skills spec).
SKILL_MD = "SKILL.md"


class HarnessPayloadMissing(ConfigError):
    """The harness payload (``harnessing/``, ``packs/``) is not where traust looks for it.

    A wheel install carries the package only: the payload sits elsewhere and ``HARNESS_ROOT``
    names it (the runtime image sets ``HARNESS_ROOT=/harness``). Without it, every skill lookup
    would come back empty and fail far from the cause."""


def require_harness_payload(
    *, files: tuple[Path, ...] = (), dirs: tuple[Path, ...] = (), skills: tuple[str, ...] = ()
) -> Path:
    """``HARNESSING_DIR``, or :class:`HarnessPayloadMissing` naming what is missing.

    The payload is what the runtime image copies under ``HARNESS_ROOT``: ``harnessing/`` with
    its skills and ``packs/`` with the security pack. A tree with no skill (by the same rule
    :func:`skill_dirs` enumerates with) is refused, so no gate passes over zero skills; a caller
    that reads particular payload files, directories or skills at startup names them in
    ``files``, ``dirs`` and ``skills`` (each checked as that kind), so a partial or malformed
    tree fails here rather than at the first read."""
    found = _enumerate_skills(HARNESSING_DIR)
    names = {d.name for d in found}
    missing = [f"{HARNESSING_DIR} with at least one skill"] if not found else []
    if not SECURITY_PACK_DIR.is_dir():
        missing.append(str(SECURITY_PACK_DIR))
    missing += [f"the {name} skill" for name in skills if found and name not in names]
    missing += [f"{f} (a file)" for f in files if not f.is_file()]
    missing += [f"{d} (a directory)" for d in dirs if not d.is_dir()]
    if missing:
        raise HarnessPayloadMissing(
            f"no harness payload at {HARNESS_ROOT}: missing {', '.join(missing)}. "
            "Installed as a wheel, traust needs HARNESS_ROOT set to the directory that holds "
            "harnessing/ and packs/ (the runtime image sets HARNESS_ROOT=/harness); "
            "or run traust from its checkout (uv sync)."
        )
    return HARNESSING_DIR


def skill_dirs(repo: Path | None = None) -> list[Path]:
    """Every skill directory under ``harnessing/``, sorted by skill name.

    A skill is any directory holding a ``SKILL.md``. Today all 58 sit one
    level below ``harnessing/``; the skill-usability reorganization
    (progress-tracker/plans/skill-usability-reorganization-plan.md 1.2)
    nests the 34 workflow skills one level deeper under a stage directory
    — ``harnessing/4-triage/triage/`` — while the other 24 stay at the
    root. So this walks two levels and takes whichever one carries the
    ``SKILL.md``, and the move costs this function nothing.

    Enumerate through here instead of globbing ``harnessing/*/SKILL.md``:
    ten call sites baked that depth in, which is the whole reason the move
    looked expensive. The walk stops at a skill boundary, so a ``SKILL.md``
    *inside* a skill — a cloned target repo, a template — is never counted
    as a skill of its own.

    ``repo`` is a harness checkout root, so a gate can pass its own and
    resolve against a test fixture tree; it defaults to this checkout (or ``HARNESS_ROOT``),
    and a missing default payload raises :class:`HarnessPayloadMissing`.
    Order is by ``name``, not by path: names are unique (rule A6), so it is
    a total order, and gate output does not reshuffle when the stage
    directories land.
    """
    # The harness's own tree (the default, or a gate passing HARNESS_ROOT) must exist: an empty
    # enumeration there would let every gate pass over zero skills. A fixture tree may be empty.
    if repo is None:
        root = require_harness_payload()
    else:
        root = repo / "harnessing"
        if repo.resolve() == HARNESS_ROOT.resolve():
            require_harness_payload()
    return _enumerate_skills(root)


def _enumerate_skills(root: Path) -> list[Path]:
    """The skills under ``root`` at the two depths a skill may sit, by name; no payload guard."""
    if not root.is_dir():
        return []
    found: list[Path] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        if (child / SKILL_MD).is_file():
            found.append(child)
            continue
        found.extend(
            nested
            for nested in sorted(child.iterdir())
            if nested.is_dir() and (nested / SKILL_MD).is_file()
        )
    return sorted(found, key=lambda p: p.name)


def skill_dir(name: str, repo: Path | None = None) -> Path:
    """The directory of the skill called ``name``, whichever depth it sits at.

    Look a skill up through here rather than building ``harnessing/<name>``
    from parts. A composed path cannot be caught by a string sweep and, once
    a skill nests under its stage directory, silently resolves to somewhere
    that does not exist — a runtime ``FileNotFoundError`` in a script rather
    than a lint failure. This raises :class:`KeyError` at the lookup instead,
    naming the skill that is missing.
    """
    for d in skill_dirs(repo):
        if d.name == name:
            return d
    raise KeyError(f"no skill named {name!r} under harnessing/")


def skill_md_paths(repo: Path | None = None) -> list[Path]:
    """Every ``SKILL.md``, in :func:`skill_dirs` order."""
    return [d / SKILL_MD for d in skill_dirs(repo)]


def skill_scripts(repo: Path | None = None, pattern: str = "*.py") -> list[Path]:
    """Skill-local ``scripts/`` files, by skill name then filename."""
    return [script for d in skill_dirs(repo) for script in sorted((d / "scripts").glob(pattern))]


def schemas_dir() -> Path:
    return schema_dir()


SCHEMA_DIR = schemas_dir()
