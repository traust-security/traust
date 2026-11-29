"""``traust repo checkout``: a commit's files through core's checkout service — the one door —
printing the workspace path for a skill or a hand run. The workspace is the caller's to use; a
session (``traust session run --checkout``) releases its own when it ends."""

from __future__ import annotations

from pathlib import Path

from traust_core.v1.context import CheckoutRequest, Workspace
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.values import GitSha, HttpsRepoUrl, LocalRepoUrl

from traust.cli._doors import parser, run
from traust.context import load


def _history(raw: str | None) -> int | GitSha | None:
    """A depth when it reads as one, else the anchor sha the history must reach."""
    if raw is None:
        return None
    # a sha is 40/64 hex chars and may be all digits; only a shorter digit run is a depth
    return int(raw) if raw.isdigit() and len(raw) not in (40, 64) else GitSha.parse(raw)


def checkout(argv: list[str] | None = None) -> int:
    ap = parser(
        "repo",
        "checkout",
        "Print the path of a commit's checked-out workspace, through core's checkout service "
        "(the mirror cache), for skills and hand runs. Release a `--shared` workspace with "
        "`traust repo release --shared` when done (do not manually delete shared worktrees), "
        "and a `--keep` workspace with `traust repo release --keep …` (same globs); a session "
        "(`traust session run --checkout`) releases its own when it ends.",
    )
    ap.add_argument("url", help="https URL or local path of the repository")
    ap.add_argument("--ref", required=True, help="the commit's full sha")
    ap.add_argument(
        "--keep",
        action="append",
        metavar="GLOB",
        help="a glob of files to keep (repeatable): the forge archive serves kept files "
        "read-only, with no history and no writes",
    )
    ap.add_argument(
        "--history",
        help="the history the workspace must hold: a depth, or the anchor sha it must reach",
    )
    ap.add_argument("--writable", action="store_true", help="a workspace the run may write to")
    ap.add_argument(
        "--shared",
        action="store_true",
        help="reuse a ref-counted read-only worktree for this (repo, sha)",
    )
    args = ap.parse_args(argv)

    def call() -> str:
        core = load(args.config_home)
        request = CheckoutRequest(
            repo=(
                HttpsRepoUrl.parse(args.url, core.config.forge_hosts)
                if args.url.startswith("https://")
                else LocalRepoUrl.parse(args.url)
            ),
            ref=GitSha.parse(args.ref),
            history=_history(args.history),
            writable=args.writable,
            shared=args.shared,
            keep=tuple(args.keep) if args.keep else None,
        )
        return str(core.services().checkouts.checkout(request).data.path)

    return run(call)


def release(argv: list[str] | None = None) -> int:
    ap = parser(
        "repo",
        "release",
        "Release a workspace acquired through `traust repo checkout` (decrementing the "
        "ref-count for `--shared` checkouts and removing the worktree on the last release).",
    )
    ap.add_argument("url", help="https URL or local path of the repository")
    ap.add_argument("--ref", required=True, help="the commit's full sha")
    ap.add_argument("--path", required=True, type=Path, help="workspace path printed by checkout")
    ap.add_argument(
        "--shared",
        action="store_true",
        help="release a ref-counted shared read-only worktree",
    )
    ap.add_argument(
        "--keep",
        action="append",
        metavar="GLOB",
        help="the keep globs the workspace was checked out with (repeatable): a kept-files "
        "workspace came from the forge archive, so release goes there",
    )
    args = ap.parse_args(argv)

    def call() -> None:
        core = load(args.config_home)
        is_https = args.url.startswith("https://")
        repo = (
            HttpsRepoUrl.parse(args.url, core.config.forge_hosts)
            if is_https
            else LocalRepoUrl.parse(args.url)
        )
        if args.keep and args.shared:
            raise ValidationError("a --keep workspace is never shared")
        # The provider that served the checkout, by checkout's own rule: a local origin is
        # git-local, a keep set the forge archive, anything else the mirror.
        if not is_https:
            provider = "git-local"
        elif args.keep:
            provider = "forge-archive"
        else:
            provider = "git-mirror"
        workspace = Workspace(
            repo=repo,
            sha=GitSha.parse(args.ref),
            path=args.path,
            provider=provider,
            shared=args.shared,
        )
        core.services().checkouts.release(workspace)

    return run(call)
