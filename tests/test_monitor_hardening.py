"""Regression tests for hardening fixes. Every command and path here is inert test data."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from jev_monitor import rules
from jev_monitor.policy import Policy, PolicyError, load_policy
from jev_monitor.types import Call

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture()
def box(tmp_path, monkeypatch):
    home, root = tmp_path / "home", tmp_path / "proj"
    home.mkdir()
    root.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home, root


def ids(box, tool, **inp):
    _, root = box
    call = Call(tool, inp, str(root), str(root), "s1")
    return {f.rule for f in rules.check(call, Policy(), rules.Tracker())}


def test_every_launch_keeps_the_project_folder_off_sys_path(capsys):
    from jev_monitor.__main__ import main

    mod = (REPO / "claude-mod/jev-monitor/hooks/register.tsx").read_text(encoding="utf-8")
    assert "[python, '-P', '-m', 'jev_monitor', 'serve']" in mod
    assert main(["hook-snippet"]) == 0
    command = json.loads(capsys.readouterr().out)["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert command.endswith(" -P -m jev_monitor hook")
    for name in ("README.md", "docs/AGENT_MONITOR.md", "claude-mod/jev-monitor/hooks/register.tsx", "claude-mod/jev-monitor/hooks/logic.ts", "src/jev_monitor/engine.py"):
        assert "python -m jev_monitor" not in (REPO / name).read_text(encoding="utf-8"), name
