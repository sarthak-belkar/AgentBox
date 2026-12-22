"""Unit and offline Docker integration tests for concurrent CLI dispatch, signals, and workspace_dir."""

import io
import json
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.cli.main import main as cli_main
from agentbox.core.exceptions import SandboxInfraError
from agentbox.core.policy import load_policy
from agentbox.core.runner import AgentRunner

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTBOX_BIN = REPO_ROOT / "agentbox"


def _write_json(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _write_policy(
    path: Path,
    allowed_tools: list[str] | None = None,
    allowed_commands: list[str] | None = None,
    require_approval: list[str] | None = None,
    max_tool_calls: int = 10,
    max_seconds: float = 15.0,
) -> Path:
    allowed_tools = allowed_tools or ["read_file", "write_file", "shell"]
    allowed_commands = allowed_commands or ["cat", "echo", "sleep", "ls"]
    require_approval = require_approval or []
    content = (
        "tools:\n"
        f"  allowed: {json.dumps(allowed_tools)}\n"
        "  shell:\n"
        f"    allowed_commands: {json.dumps(allowed_commands)}\n"
        f"  require_approval: {json.dumps(require_approval)}\n"
        "budget:\n"
        f"  max_tool_calls: {max_tool_calls}\n"
        f"  max_seconds: {max_seconds}\n"
    )
    path.write_text(content, encoding="utf-8")
    return path


def _list_agentbox_containers() -> set[str]:
    proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=agentbox-", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=True,
    )
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def _assert_valid_trace(trace_path: Path, expected_status: str) -> dict[str, Any]:
    assert trace_path.exists(), f"Missing trace file: {trace_path}"
    data = json.loads(trace_path.read_text(encoding="utf-8"))
    assert data["status"] == expected_status
    steps = data["steps"]
    assert isinstance(steps, list)
    assert [s["step"] for s in steps] == list(range(1, len(steps) + 1))
    return data


def test_mismatched_task_out_writes_error_trace(tmp_path: Path) -> None:
    t1 = _write_json(tmp_path / "t1.json", {"task": "one", "script": [{"text": "done"}]})
    t2 = _write_json(tmp_path / "t2.json", {"task": "two", "script": [{"text": "done"}]})
    policy = _write_policy(tmp_path / "policy.yaml")
    out1 = tmp_path / "out1.json"

    rc = cli_main(
        [
            "run",
            "--task",
            str(t1),
            "--task",
            str(t2),
            "--out",
            str(out1),
            "--policy",
            str(policy),
        ]
    )

    assert rc != 0
    _assert_valid_trace(out1, "error")


def test_early_config_error_writes_error_trace_to_all_outs(tmp_path: Path) -> None:
    t1 = _write_json(tmp_path / "t1.json", {"task": "one", "script": [{"text": "done"}]})
    t2_missing = tmp_path / "missing.json"
    policy = _write_policy(tmp_path / "policy.yaml")
    out1 = tmp_path / "out1.json"
    out2 = tmp_path / "out2.json"

    rc = cli_main(
        [
            "run",
            "--task",
            str(t1),
            "--out",
            str(out1),
            "--task",
            str(t2_missing),
            "--out",
            str(out2),
            "--policy",
            str(policy),
        ]
    )

    assert rc != 0
    _assert_valid_trace(out1, "error")
    _assert_valid_trace(out2, "error")


def test_invalid_script_overwrites_preexisting_out_files(tmp_path: Path) -> None:
    t1 = _write_json(tmp_path / "t1.json", {"task": "one", "script": [{"text": "done"}]})
    t2_bad_script = _write_json(tmp_path / "t2.json", {"task": "bad", "script": "not-a-list"})
    policy = _write_policy(tmp_path / "policy.yaml")
    out1 = tmp_path / "out1.json"
    out2 = tmp_path / "out2.json"
    out1.write_text('{"status": "completed", "steps": [{"step": 1}]}', encoding="utf-8")
    out2.write_text('{"status": "completed", "steps": [{"step": 1}]}', encoding="utf-8")

    rc = cli_main(
        [
            "run",
            "--task",
            str(t1),
            "--out",
            str(out1),
            "--task",
            str(t2_bad_script),
            "--out",
            str(out2),
            "--policy",
            str(policy),
        ]
    )

    assert rc != 0
    assert _assert_valid_trace(out1, "error")["steps"] == []
    assert _assert_valid_trace(out2, "error")["steps"] == []


def test_interactive_defaults_and_shared_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t1 = _write_json(
        tmp_path / "t1.json",
        {
            "task": "one",
            "script": [
                {"tool_call": {"name": "write_file", "args": {"path": "a.txt", "content": "1"}}}
            ],
        },
    )
    t2 = _write_json(
        tmp_path / "t2.json",
        {
            "task": "two",
            "script": [
                {"tool_call": {"name": "write_file", "args": {"path": "b.txt", "content": "2"}}}
            ],
        },
    )
    policy = _write_policy(tmp_path / "policy.yaml", require_approval=["write_file"])

    captured_prompters: list[tuple[bool, threading.Lock]] = []
    real_prompter_cls = __import__(
        "agentbox.adapters.approval", fromlist=["StdinApprovalPrompter"]
    ).StdinApprovalPrompter

    class RecordingPrompter(real_prompter_cls):  # type: ignore[misc, valid-type]
        def __init__(self, interactive=None, stdin=None, stdout=None, lock=None):
            fake_stdin = io.StringIO("y\n")
            fake_stdout = io.StringIO()
            super().__init__(
                interactive=interactive,
                stdin=stdin or fake_stdin,
                stdout=stdout or fake_stdout,
                lock=lock,
            )
            captured_prompters.append((self.is_interactive, self._lock))

    monkeypatch.setattr("agentbox.cli.main.StdinApprovalPrompter", RecordingPrompter)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    # Single-agent defaults to TTY (True here)
    out_single = tmp_path / "single.json"
    rc = cli_main(["run", "--task", str(t1), "--out", str(out_single), "--policy", str(policy)])
    assert rc == 0
    assert captured_prompters[-1][0] is True

    # Multi-agent defaults to False even when stdin.isatty() is True
    captured_prompters.clear()
    out_m1 = tmp_path / "m1.json"
    out_m2 = tmp_path / "m2.json"
    rc = cli_main(
        [
            "run",
            "--task",
            str(t1),
            "--out",
            str(out_m1),
            "--task",
            str(t2),
            "--out",
            str(out_m2),
            "--policy",
            str(policy),
        ]
    )
    assert rc == 0
    assert [p[0] for p in captured_prompters] == [False, False]
    assert captured_prompters[0][1] is captured_prompters[1][1]
    assert _assert_valid_trace(out_m1, "completed")["steps"][1]["decision"] == "needs_approval"
    assert _assert_valid_trace(out_m2, "completed")["steps"][1]["decision"] == "needs_approval"

    # Multi-agent with explicit --interactive enables interactive and shares one lock
    captured_prompters.clear()
    out_i1 = tmp_path / "i1.json"
    out_i2 = tmp_path / "i2.json"
    rc = cli_main(
        [
            "run",
            "--task",
            str(t1),
            "--out",
            str(out_i1),
            "--task",
            str(t2),
            "--out",
            str(out_i2),
            "--policy",
            str(policy),
            "--interactive",
        ]
    )
    assert rc == 0
    assert [p[0] for p in captured_prompters] == [True, True]
    assert captured_prompters[0][1] is captured_prompters[1][1]


def test_per_task_failure_isolates_other_agents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t1 = _write_json(tmp_path / "t1.json", {"task": "ok", "script": [{"text": "hello"}]})
    t2 = _write_json(tmp_path / "t2.json", {"task": "boom", "script": [{"text": "fail"}]})
    policy = _write_policy(tmp_path / "policy.yaml")
    out1 = tmp_path / "out1.json"
    out2 = tmp_path / "out2.json"

    orig_run = AgentRunner.run

    def fake_run(self, task: str, out_path: Path, workspace_files=None, workspace_dir=None) -> str:
        if task == "boom":
            raise SandboxInfraError("simulated docker failure")
        return orig_run(self, task, out_path, workspace_files=workspace_files, workspace_dir=workspace_dir)

    monkeypatch.setattr(AgentRunner, "run", fake_run)

    rc = cli_main(
        [
            "run",
            "--task",
            str(t1),
            "--out",
            str(out1),
            "--task",
            str(t2),
            "--out",
            str(out2),
            "--policy",
            str(policy),
        ]
    )

    assert rc == 1
    _assert_valid_trace(out1, "completed")
    _assert_valid_trace(out2, "error")


def test_workspace_dir_hook_retains_directory(tmp_path: Path) -> None:
    custom_ws = tmp_path / "retained-ws"
    custom_ws.mkdir()
    out_path = tmp_path / "trace.json"
    policy = load_policy(_write_policy(tmp_path / "policy.yaml"))
    model = ScriptedModel(
        [
            {"tool_call": {"name": "write_file", "args": {"path": "note.txt", "content": "kept"}}},
            {"text": "done"},
        ]
    )

    class NoopSandbox:
        def execute_shell(self, argv, workspace, timeout_seconds, cancel_event, container_name) -> str:
            return ""

    runner = AgentRunner(
        model=model,
        sandbox=NoopSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(
        task="retain workspace",
        out_path=out_path,
        workspace_files={"seed.txt": "seeded"},
        workspace_dir=custom_ws,
    )

    assert status == "completed"
    assert custom_ws.exists()
    assert (custom_ws / "seed.txt").read_text(encoding="utf-8") == "seeded"
    assert (custom_ws / "note.txt").read_text(encoding="utf-8") == "kept"


def test_signal_handlers_restored_and_cancel_event_not_leaked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t1 = _write_json(tmp_path / "t1.json", {"task": "first", "script": [{"text": "ok"}]})
    policy = _write_policy(tmp_path / "policy.yaml")
    out1 = tmp_path / "out1.json"
    out2 = tmp_path / "out2.json"

    orig_sigint = signal.getsignal(signal.SIGINT)
    orig_sigterm = signal.getsignal(signal.SIGTERM)

    seen_events: list[threading.Event] = []
    orig_run = AgentRunner.run

    def capture_run(self, task: str, out_path: Path, workspace_files=None, workspace_dir=None) -> str:
        seen_events.append(self._cancel_event)
        return orig_run(self, task, out_path, workspace_files=workspace_files, workspace_dir=workspace_dir)

    monkeypatch.setattr(AgentRunner, "run", capture_run)

    assert cli_main(["run", "--task", str(t1), "--out", str(out1), "--policy", str(policy)]) == 0
    assert signal.getsignal(signal.SIGINT) is orig_sigint
    assert signal.getsignal(signal.SIGTERM) is orig_sigterm

    seen_events[0].set()  # Mutate first run's cancel_event; second run must get a fresh unset one.
    assert cli_main(["run", "--task", str(t1), "--out", str(out2), "--policy", str(policy)]) == 0
    assert len(seen_events) == 2
    assert seen_events[0] is not seen_events[1]
    assert not seen_events[1].is_set()


def test_three_concurrent_agents_offline_docker(tmp_path: Path) -> None:
    before_containers = _list_agentbox_containers()
    max_seconds = 15.0
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_commands=["cat", "sleep"],
        max_seconds=max_seconds,
    )

    tasks: list[Path] = []
    outs: list[Path] = []
    for idx in range(3):
        t_path = _write_json(
            tmp_path / f"task_{idx}.json",
            {
                "task": f"concurrent-{idx}",
                "workspace_files": {"shared.txt": f"agent-{idx}-secret"},
                "script": [
                    {"tool_call": {"name": "shell", "args": {"command": "sleep 1"}}},
                    {"tool_call": {"name": "shell", "args": {"command": "cat shared.txt"}}},
                    {"text": f"finished-{idx}"},
                ],
            },
        )
        tasks.append(t_path)
        outs.append(tmp_path / f"trace_{idx}.json")

    cmd = [
        str(AGENTBOX_BIN),
        "run",
        "--policy",
        str(policy),
    ]
    for t_path, o_path in zip(tasks, outs):
        cmd.extend(["--task", str(t_path), "--out", str(o_path)])

    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
    elapsed = time.monotonic() - started

    assert proc.returncode == 0, f"stderr: {proc.stderr}"
    assert elapsed < max_seconds + 30.0

    for idx, o_path in enumerate(outs):
        trace = _assert_valid_trace(o_path, "completed")
        tool_results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
        assert any(f"agent-{idx}-secret" in r for r in tool_results)
        for other in range(3):
            if other != idx:
                assert all(f"agent-{other}-secret" not in r for r in tool_results)

    after_containers = _list_agentbox_containers()
    assert after_containers == before_containers


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_cancels_docker_container_and_flushes_stopped_trace(
    tmp_path: Path, sig: signal.Signals
) -> None:
    before_containers = _list_agentbox_containers()
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_commands=["sleep"],
        max_seconds=30.0,
    )
    task = _write_json(
        tmp_path / "sleep_task.json",
        {
            "task": "sleep-forever",
            "script": [
                {"tool_call": {"name": "shell", "args": {"command": "sleep 25"}}},
                {"text": "unreachable"},
            ],
        },
    )
    out_path = tmp_path / "stopped_trace.json"

    proc = subprocess.Popen(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(task),
            "--out",
            str(out_path),
            "--policy",
            str(policy),
            "--non-interactive",
        ],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait briefly for Docker container to start executing sleep
        time.sleep(0.8)
        proc.send_signal(sig)
        stdout, stderr = proc.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        pytest.fail(f"Process did not exit within 5s after {sig.name}")

    assert proc.returncode != 0, f"Expected non-zero exit on {sig.name}; stdout={stdout} stderr={stderr}"
    _assert_valid_trace(out_path, "stopped")

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if _list_agentbox_containers() == before_containers:
            break
        time.sleep(0.1)
    assert _list_agentbox_containers() == before_containers
