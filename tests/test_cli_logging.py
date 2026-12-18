"""The CLI entry point installs core's logging: an operation the engine runs as a child
process logs core's decisions instead of dropping them."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from traust.cli.__main__ import main


def test_a_cli_process_logs_cores_records_to_stderr(tmp_path: Path) -> None:
    home = tmp_path / "config"
    home.mkdir()
    (home / "traust.yaml").write_text(
        f"home: {tmp_path / 'home'}\nlogging:\n  outputs: [stderr]\n  format: json\n"
    )
    script = (
        "from traust.cli.__main__ import _install_logging\n"
        f"_install_logging(['--config-home', {str(home)!r}])\n"
        "import logging\n"
        "logging.getLogger('traust_core.v1.services.exposure').info(\n"
        "    'impact scope recorded', extra={'operation': 'impact.record'}\n"
        ")\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    records = [json.loads(line) for line in done.stderr.splitlines() if line.startswith("{")]
    assert [(r["operation"], r["message"]) for r in records] == [
        ("impact.record", "impact scope recorded")
    ]
    assert done.stdout == ""  # stdout stays the job result the engine parses


def test_an_unreadable_config_leaves_the_operation_to_report_it(tmp_path: Path) -> None:
    home = tmp_path / "config"
    home.mkdir()
    (home / "traust.yaml").write_text("logging: [not, a, mapping]\n")
    script = (
        "from traust.cli.__main__ import _install_logging\n"
        f"_install_logging(['--config-home', {str(home)!r}])\n"
        "print('ran')\n"
    )
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert (done.returncode, done.stdout.strip()) == (0, "ran")


def test_an_in_process_call_never_installs_a_process_wide_handler(tmp_path: Path) -> None:
    """main(argv) runs inside its caller: a stderr handler bound to the caller's stream would
    outlive it (pytest closes its captured stderr), so only a process entry (argv from
    sys.argv) installs core's logging."""
    home = tmp_path / "config"
    home.mkdir()
    (home / "traust.yaml").write_text(f"home: {tmp_path / 'home'}\nlogging:\n  outputs: [stderr]\n")
    before = list(logging.getLogger().handlers), list(logging.getLogger("traust").handlers)
    with pytest.raises(SystemExit):
        main(["util", "redact", "--config-home", str(home), "--run-id", "r1"])
    after = list(logging.getLogger().handlers), list(logging.getLogger("traust").handlers)
    assert after == before
