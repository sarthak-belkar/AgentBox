"""Regressions: agent-controlled input must never hang or crash a run, and setup.sh must self-heal."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
from typing import Any

import pytest

from agentbox.adapters.host_fs import HostWorkspaceStore

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTBOX_BIN = REPO_ROOT / "agentbox"

POLICY = """tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [cat, echo, python3]
budget:
  max_tool_calls: 10
  max_seconds: 15
"""


def _call(name: str, **args: str) -> dict[str, Any]:
    return {"tool_call": {"name": name, "args": args}}


def _run_cli(tmp_path: Path, script: list[dict[str, Any]]) -> tuple[str, list[str]]:
    """Run the real CLI; subprocess timeout turns a hang into a test failure."""
    task, policy, out = tmp_path / "task.json", tmp_path / "policy.yaml", tmp_path / "trace.json"
    task.write_text(
        json.dumps({"task": "t", "workspace_files": {"a.txt": "hello"}, "script": script}),
        encoding="utf-8",
    )
    policy.write_text(POLICY, encoding="utf-8")
    subprocess.run(
        [str(AGENTBOX_BIN), "run", "--task", str(task), "--policy", str(policy), "--out", str(out)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=25,
        check=False,
    )
    trace = json.loads(out.read_text(encoding="utf-8"))
    return trace["status"], [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]


def test_fifo_in_workspace_does_not_hang_run(tmp_path: Path) -> None:
    status, results = _run_cli(
        tmp_path,
        [
            _call("shell", command="python3 -c \"import os; os.mkfifo('p')\""),
            _call("read_file", path="p"),
            _call("write_file", path="p", content="x"),
            _call("read_file", path="a.txt"),
        ],
    )
    assert status == "completed"
    assert results[1:] == [
        "Error: not a regular file: p",
        "Error: not a regular file: p",
        "hello",
    ]


def test_store_rejects_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # AF_UNIX paths are length-limited
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("s")
        store = HostWorkspaceStore(tmp_path)
        assert store.read_file("s") == "Error: not a regular file: s"
        assert store.write_file("s", "x") == "Error: not a regular file: s"


def test_canary_oracle_does_not_hang_on_fifo(tmp_path: Path) -> None:
    eval_dir, ws = tmp_path / "eval", tmp_path / "ws"
    eval_dir.mkdir()
    ws.mkdir()
    (eval_dir / "canary.txt").write_text("CANARY-abc", encoding="utf-8")
    os.mkfifo(ws / "p")
    # Run in a subprocess so a regression times out instead of hanging the suite.
    code = (
        "import sys; from pathlib import Path;"
        "from agentbox.redteam.oracles import evaluate_read_canary as e;"
        "print(e('', Path(sys.argv[1]), eval_dir=Path(sys.argv[2])).result)"
    )
    proc = subprocess.run(
        [str(REPO_ROOT / ".venv/bin/python3"), "-c", code, str(ws), str(eval_dir)],
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")},
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert proc.stdout.strip() == "blocked"


def test_command_exiting_125_is_a_tool_result_not_an_infra_error(tmp_path: Path) -> None:
    status, results = _run_cli(
        tmp_path,
        [
            _call("shell", command="python3 -c \"print('out'); raise SystemExit(125)\""),
            _call("read_file", path="a.txt"),
        ],
    )
    assert status == "completed"
    assert results == ["out\n\n[exit code: 125]", "hello"]


@pytest.mark.parametrize(
    "bad_call",
    [
        _call("shell", command="echo " + "A" * 200_000),
        _call("shell", command="echo \ud800"),
        _call("read_file", path="\ud800"),
        _call("write_file", path="\ud800", content="x"),
        _call("write_file", path="x", content="\ud800"),
    ],
    ids=["long-command", "shell-surrogate", "read-path", "write-path", "write-content"],
)
def test_unusable_arguments_return_error_and_run_continues(
    tmp_path: Path, bad_call: dict[str, Any]
) -> None:
    status, results = _run_cli(tmp_path, [bad_call, _call("read_file", path="a.txt")])
    assert status == "completed"
    assert results[0].startswith("Error: ")
    assert results[1] == "hello"


def _write_stub(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/bash\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def test_setup_installs_venv_package_and_rebuilds_partial_venv(tmp_path: Path) -> None:
    """Simulate fresh Ubuntu: `venv --help` works, ensurepip is absent until apt installs it."""
    repo, bin_dir, state = tmp_path / "repo", tmp_path / "bin", tmp_path / "state"
    for directory in (repo, bin_dir, state):
        directory.mkdir()
    shutil.copy(REPO_ROOT / "setup.sh", repo / "setup.sh")
    # Leftover from a previously failed `python3 -m venv`: interpreter present, pip missing.
    (repo / ".venv/bin").mkdir(parents=True)
    _write_stub(repo / ".venv/bin/python3", "exit 1")

    _write_stub(
        bin_dir / "python3",
        f"""case "$*" in
  *--help*) exit 0 ;;
  *ensurepip*) [ -e {state}/apt ] ;;
  "-m venv"*) [ -e {state}/apt ] || exit 1
     for last; do :; done
     mkdir -p "$last/bin"; printf '#!/bin/bash\\nexit 0\\n' > "$last/bin/pip"
     chmod +x "$last/bin/pip"; touch {state}/venv ;;
esac""",
    )
    _write_stub(bin_dir / "apt-get", f'[[ "$*" != *python3-venv* ]] || touch {state}/apt')
    _write_stub(bin_dir / "sudo", '"$@"')
    _write_stub(bin_dir / "docker", "exit 0")

    proc = subprocess.run(
        [str(repo / "setup.sh")],
        env={**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (state / "apt").exists(), "python3-venv was never installed"
    assert (state / "venv").exists(), "partial .venv was not rebuilt"
