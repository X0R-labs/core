from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from typer.testing import CliRunner

from x0r_core import story_demo
from x0r_core.cli import app

EXPECTED = Path(__file__).resolve().parents[1] / "docs" / "story-demo.expected.json"


def test_story_demo_json_is_stable_and_isolated(tmp_path):
    (tmp_path / ".env").write_text("X0R_MAX_TOOL_CALLS_PER_STEP=0\n", encoding="utf-8")
    workers = tmp_path / "workers"
    workers.mkdir()
    env = dict(os.environ, TMPDIR=str(workers), X0R_DATABASE_URL="invalid://unused",
               X0R_PROVIDER="invalid", X0R_ANCHOR_KEY="invalid")
    command = [sys.executable, "-I", "-m", "x0r_core.cli", "story-demo"]
    for _ in range(2):
        result = subprocess.run([*command, "--json"], cwd=tmp_path, env=env,
                                capture_output=True, check=True, timeout=30)
        assert result.stdout == EXPECTED.read_bytes()
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True,
                            check=True, timeout=30)
    assert "log verified (4 decisions, signed anchor)\ntampered row 2 detected\n" in result.stdout
    assert sorted(p.name for p in tmp_path.iterdir()) == [".env", "workers"]
    assert not list(workers.iterdir())


def test_story_demo_exits_nonzero_if_verification_misses_tampering(monkeypatch, capfd):
    def worker(command, **kwargs):
        script = """
from unittest.mock import patch
from x0r_core.story_demo import main

with patch("x0r_core.story_demo.verify_workspace", return_value=(4, True)):
    raise SystemExit(main())
"""
        return subprocess.run([*command[:command.index("-m")], "-c", script],
                              timeout=30, **kwargs)

    monkeypatch.setattr(story_demo, "subprocess", SimpleNamespace(run=worker))
    result = CliRunner().invoke(app, ["story-demo"])
    assert result.exit_code == 1
    assert "Verification accepted the tampered log" in capfd.readouterr().err
