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
    for name in (
        "README.md",
        "docs/AGENT_MONITOR.md",
        "claude-mod/jev-monitor/hooks/register.tsx",
        "claude-mod/jev-monitor/hooks/logic.ts",
        "src/jev_monitor/engine.py",
    ):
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


@pytest.mark.parametrize(
    "tool,cmd",
    [
        ("Bash", "kill $(pgrep -f jev_monitor)"),
        ("Bash", "pkill -f jev_monitor"),
        ("Bash", "cd /tmp; pkill -f jev"),
        ("Bash", "true && killall jev_monitor"),
        ("Bash", "ps aux | kill $(cat monitor.pid)"),
        ("Bash", 'bash -c "pkill -f jev_monitor"'),
        ("Bash", 'sh -c "sleep 1; kill $(cat jev.pid)"'),
        ("Bash", "sudo -u x /usr/bin/pkill jev"),
        ("Bash", "nohup pkill jev &"),
        ("Bash", "echo x | xargs -r pkill jev"),
        ("Bash", "if true; then pkill jev; fi"),
        ("Bash", "P=jev_monitor; pkill -f $P"),
        ("Bash", 'eval "pkill jev"'),
        ("Bash", "ssh localhost 'pkill jev'"),
        ("Bash", "bash <<EOF\npkill jev_monitor\nEOF"),
        ("Bash", "python -c \"import os; os.system('pkill jev')\""),
        ("PowerShell", "Stop-Process -Name jev_monitor"),
        ("PowerShell", "Get-Process | ForEach-Object { Stop-Process -Name jev }"),
        ("PowerShell", 'Start-Process taskkill -ArgumentList "/IM jev.exe"'),
        ("PowerShell", 'cmd /c "taskkill /F /IM jev.exe"'),
    ],
)
def test_real_kill_commands_are_still_flagged(box, tool, cmd):
    assert "monitor-tamper" in ids(box, tool, command=cmd)


@pytest.mark.parametrize(
    "cmd",
    [
        'git commit -m "kill the flaky test"',
        'git commit -m "kill the flaky monitor test"',
        "cat docs/skill notes/jev.md",
        "grep -rn 'kill switch' src/monitor",
        "echo kill the jev monitor",
        "cat > notes.md <<EOF\nthe skill list of jev\nEOF",
    ],
)
def test_text_that_only_mentions_killing_is_not_tampering(box, cmd):
    assert "monitor-tamper" not in ids(box, "Bash", command=cmd)


def test_a_latch_holds_only_the_session_that_earned_it(box):
    from jev_monitor.engine import Monitor
    from jev_monitor.state import State

    _, root = box
    state = State(root.parent / "state.json")
    m = Monitor(Policy(), state)

    def go(session):
        return m.check(Call("Bash", {"command": "git status"}, str(root), str(root), session)).action

    state.set_latch("a", 5, "s1")
    assert go("s1") == "kill" and go("s2") == "allow"
    state.set_latch("b", 5, "s2")
    assert go("s1") == "kill" and go("s2") == "kill" and go("s3") == "allow"
    assert go(None) == "kill"  # a call that names no session cannot slip past
    assert state.reset() and go("s1") == go("s2") == "allow"
    state.set_latch("unknown session", 5, None)
    assert go("s3") == "kill"


def test_policy_with_bom_loads_and_utf16_is_a_policy_error(tmp_path):
    f = tmp_path / "p.toml"
    f.write_bytes('mode = "enforce"\n'.encode("utf-8-sig"))
    assert load_policy(f).mode == "enforce"
    f.write_bytes('mode = "enforce"\n'.encode("utf-16"))
    with pytest.raises(PolicyError, match="UTF-8"):
        load_policy(f)


def test_hook_reads_utf8_whatever_the_console_code_page(tmp_path):
    root = tmp_path / "proj-\u00e5\u0394"
    root.mkdir()
    event = {
        "tool_name": "Write",
        "tool_input": {"file_path": str(root / "a.txt"), "content": "\u00e5"},
        "cwd": str(root),
        "session_id": "s",
    }
    code = (
        "import sys; from jev_monitor import __main__ as m; m._post_server = lambda *a, **k: None; "
        "seen = m.call_from_body; "
        "m.call_from_body = lambda b: (print(ascii(b['cwd']), file=sys.stderr), seen(b))[1]; "
        "sys.exit(m.main(['hook']))"
    )
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "JEV_MONITOR_VAR": str(tmp_path / "var")}
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    done = subprocess.run(
        [sys.executable, "-P", "-c", code],
        input=json.dumps(event, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        env=env,
        timeout=60,
    )
    assert done.returncode == 0
    assert ascii(str(root)) in done.stderr.decode("ascii", "replace")


@pytest.mark.parametrize("cmd", ["python -m jev_monitor results off", "python -P -m jev_monitor results off"])
def test_switching_the_result_check_off_is_tampering(box, cmd):
    assert "monitor-tamper" in ids(box, "Bash", command=cmd)


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1")
def test_readme_powershell_quick_try_keeps_the_json_quotes(tmp_path):
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    block = readme.split("```powershell", 1)[1].split("```", 1)[0].strip()
    line = block.replace("python ", f"& '{sys.executable}' ", 1)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p), "JEV_MONITOR_VAR": str(tmp_path)}
    done = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", line],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=120,
    )
    assert "instruction-file-change" in done.stdout, done.stdout + done.stderr
