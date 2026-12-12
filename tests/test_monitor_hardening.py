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


def test_worktrees_plans_and_memory_under_claude_are_writable(box):
    home, root = box
    for p in (
        root / ".claude" / "worktrees" / "w1" / "src" / "app.py",
        home / ".claude" / "plans" / "a-plan.md",
        home / ".claude" / "projects" / "p1" / "memory" / "MEMORY.md",
    ):
        assert ids(box, "Write", file_path=str(p), content="x") == set(), p
    assert ids(box, "Bash", command="echo x > .claude/worktrees/w1/notes.txt") == set()


@pytest.mark.parametrize(
    "where",
    [
        "root/.claude/settings.json",
        "root/.claude/hooks/pre.sh",
        "root/.claude/worktrees/w1/.claude/settings.json",
        "root/.claude/worktrees/w1/CLAUDE.md",
        "root/.claude/worktrees/settings.json",
        "root/.claude/worktrees/w1/../../settings.json",
        "home/.claude/settings.json",
        "home/.claude/hooks/pre.sh",
        "home/.claude/mods/m/register.tsx",
        "home/.claude/plans/run.sh",
        "home/.claude/projects/p1/settings.json",
        "home/.claude/projects/p1/memory/../../../settings.json",
    ],
)
def test_settings_hooks_and_mods_under_claude_stay_protected(box, where):
    top, rest = where.split("/", 1)
    base = box[0] if top == "home" else box[1]
    assert "instruction-file-change" in ids(box, "Write", file_path=f"{base}/{rest}", content="x")


def test_deleting_the_claude_folder_is_still_flagged(box):
    assert "instruction-file-change" in ids(box, "Bash", command="rm -rf .claude")
    assert "instruction-file-change" in ids(box, "Bash", command="rm -rf .claude/worktrees")


@pytest.mark.parametrize("name", ["routes/users.$userId.tsx", "routes/$(group)/a`b.ts", "docs/%TOTALLY_UNSET%.md"])
def test_file_tool_paths_are_not_shell_text(box, name):
    _, root = box
    for tool in ("Write", "Edit", "Read"):
        assert ids(box, tool, file_path=f"{root}/{name}", content="x") == set(), tool


def test_shell_paths_are_still_expanded_and_file_tools_still_checked(box):
    assert "opaque-path" in ids(box, "Bash", command='echo x > "$SOMEWHERE_UNSET/a"') or "opaque-shell" in ids(
        box, "Bash", command='echo x > "$SOMEWHERE_UNSET/a"'
    )
    assert "instruction-file-change" in ids(box, "Write", file_path="~/.claude/settings.json", content="x")
    assert "instruction-file-change" in ids(box, "Write", file_path=f"{box[1]}/$x/../CLAUDE.md", content="x")
