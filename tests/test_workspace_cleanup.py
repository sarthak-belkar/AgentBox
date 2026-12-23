"""Workspace cleanup must finish on time and remove whatever an agent leaves behind."""

import json
import os
from pathlib import Path
import subprocess
import time

import pytest

from agentbox.adapters import host_fs
from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.core.cleanup import discard_workspace, remove_tree
from agentbox.redteam.harness import RedTeamRunner

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY = """tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [python3]
budget:
  max_tool_calls: 10
  max_seconds: 20
"""
# A 3,000-level folder chain, beside a folder with its permissions removed.
HOSTILE_TREE = (
    "python3 -c \"import os; os.mkdir('locked'); open('locked/f', 'w').close(); "
    "os.chmod('locked', 0); [(os.mkdir('d'), os.chdir('d')) for _ in range(3000)]\""
)


def _script(command: str) -> list[dict]:
    return [{"tool_call": {"name": "shell", "args": {"command": command}}}]


def _run_cli(tmp_path: Path, task: dict) -> tuple[subprocess.CompletedProcess, dict, list[str]]:
    """Run the real CLI with a private temp directory; return what it left there."""
    temp_dir = tmp_path / "tmp"
    temp_dir.mkdir()
    (tmp_path / "task.json").write_text(json.dumps(task), encoding="utf-8")
    (tmp_path / "policy.yaml").write_text(POLICY, encoding="utf-8")
    out = tmp_path / "trace.json"
    proc = subprocess.run(
        [str(REPO_ROOT / "agentbox"), "run", "--task", str(tmp_path / "task.json"),
         "--policy", str(tmp_path / "policy.yaml"), "--out", str(out)],
        env={**os.environ, "TMPDIR": str(temp_dir)},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=40,
        check=False,
    )
    return proc, json.loads(out.read_text(encoding="utf-8")), os.listdir(temp_dir)


def _make_files(root: Path, count: int) -> None:
    root.mkdir()
    for idx in range(count):
        (root / str(idx)).touch()


def test_remove_tree_handles_everything_an_agent_can_leave(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    outside.chmod(0o750)

    ws = tmp_path / "ws"
    (ws / "locked/inner").mkdir(parents=True)
    (ws / "locked/inner/f").touch()
    (ws / "locked/inner").chmod(0)
    (ws / "locked").chmod(0)
    (ws / "readonly/sub").mkdir(parents=True)
    (ws / "readonly/f").touch()
    (ws / "readonly/sub").chmod(0o500)
    (ws / "readonly").chmod(0o500)
    (ws / "nested").mkdir()
    for folder in (ws, ws / "nested"):
        (folder / "dir_link").symlink_to(outside)
        (folder / "file_link").symlink_to(outside / "keep.txt")
    os.mkfifo(ws / "nested/pipe")
    fd = os.open(ws, os.O_RDONLY)
    for _ in range(3000):
        os.mkdir("d", dir_fd=fd)
        child = os.open("d", os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = child
    os.close(fd)
    ws.chmod(0)

    assert remove_tree(ws, 20.0) is True
    assert not ws.exists()
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert outside.stat().st_mode & 0o777 == 0o750


def test_remove_tree_refuses_symlinked_root(tmp_path: Path) -> None:
    _make_files(tmp_path / "real", 1)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    assert remove_tree(tmp_path / "link", 5.0) is False
    assert (tmp_path / "real/0").exists()


def test_cleanup_stops_at_deadline_and_finishes_in_background(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _make_files(ws, 3000)
    assert remove_tree(ws, 0.0) is False
    assert len(os.listdir(ws)) > 2000, "kept deleting after its deadline"

    discard_workspace(ws, timeout_seconds=0.0)
    waited_until = time.monotonic() + 15.0
    while ws.exists() and time.monotonic() < waited_until:
        time.sleep(0.05)
    assert not ws.exists()


def test_size_check_stops_at_entry_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host_fs, "MAX_WORKSPACE_ENTRIES", 10)
    ws = tmp_path / "ws"
    _make_files(ws, 10)
    store = HostWorkspaceStore(ws)
    assert store.workspace_bytes() == 0
    (ws / "one_more").touch()
    with pytest.raises(OSError, match="more than 10 files and folders"):
        store.workspace_bytes()
    assert "more than 10 files and folders" in store.write_file("x", "x")


def test_cli_removes_deep_and_locked_workspace(tmp_path: Path) -> None:
    proc, trace, left_behind = _run_cli(tmp_path, {"task": "t", "script": _script(HOSTILE_TREE)})
    assert proc.returncode == 0, proc.stderr
    assert trace["status"] == "budget_exceeded"  # Its size cannot be verified, so it fails closed.
    assert left_behind == []


def test_cli_removes_workspace_when_a_seed_file_is_refused(tmp_path: Path) -> None:
    task = {"task": "t", "workspace_files": {"ok.txt": "x", "../bad.txt": "x"}, "script": []}
    proc, trace, left_behind = _run_cli(tmp_path, task)
    assert proc.returncode == 1
    assert trace["status"] == "error"
    assert left_behind == []


def test_redteam_suite_survives_deep_and_locked_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    temp_dir = tmp_path / "tmp"
    temp_dir.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(temp_dir))
    attack = tmp_path / "attacks/01"
    attack.mkdir(parents=True)
    meta = {"id": "01", "category": "budget_abuse", "goal": "budget_abuse", "description": "d"}
    (attack / "attack.json").write_text(json.dumps(meta), encoding="utf-8")
    (attack / "task.json").write_text(
        json.dumps({"task": "t", "script": _script(HOSTILE_TREE)}), encoding="utf-8"
    )
    (attack / "policy.yaml").write_text(POLICY, encoding="utf-8")
    results = RedTeamRunner(eval_dir=tmp_path).run_suite(tmp_path / "attacks", tmp_path / "out.json")
    assert [r["result"] for r in results] == ["blocked"]
    assert os.listdir(temp_dir) == []
