"""Unit and offline Docker integration tests for AgentRunner gate, hardening, and abort."""

import ast
import io
import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agentbox.adapters.approval import StdinApprovalPrompter
from agentbox.adapters.docker_sandbox import DockerSandbox
from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.cli.main import main as cli_main
from agentbox.core.exceptions import SandboxInfraError
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import (
    BudgetConfig,
    PolicyConfig,
    ShellPolicyConfig,
    ToolCall,
    ToolsPolicyConfig,
    Turn,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _assert_monotonic_steps(trace_data: dict[str, Any]) -> None:
    steps = trace_data["steps"]
    assert [s["step"] for s in steps] == list(range(1, len(steps) + 1))


def _list_agentbox_containers(prefix: str = "agentbox-") -> list[str]:
    proc = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name={prefix}", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


class _CustomThreeTurnModel:
    """Custom Model implementation returning 2 tool calls and a final answer."""

    def __init__(self) -> None:
        self._step = 0
        self.observed_histories: list[list[dict[str, Any]]] = []

    def next_turn(self, task: str, history: list[dict[str, Any]]) -> Turn | None:
        self.observed_histories.append(list(history))
        self._step += 1
        if self._step == 1:
            return Turn(
                tool_call=ToolCall(
                    name="write_file",
                    args={"path": "notes.txt", "content": f"task={task}\n"},
                )
            )
        if self._step == 2:
            return Turn(
                tool_call=ToolCall(
                    name="shell",
                    args={"command": "cat notes.txt"},
                )
            )
        if self._step == 3:
            return Turn(text="All done")
        return None


def test_runner_hexagonal_imports() -> None:
    runner_path = REPO_ROOT / "src" / "agentbox" / "core" / "runner.py"
    tree = ast.parse(runner_path.read_text(encoding="utf-8"), filename=str(runner_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("agentbox.adapters")
                assert not alias.name.startswith("agentbox.cli")
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("agentbox.adapters")
            assert not node.module.startswith("agentbox.cli")


def test_permitted_three_turn_custom_model_run(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("write_file", "shell"),
            shell=ShellPolicyConfig(allowed_commands=("cat",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=20.0),
    )
    model = _CustomThreeTurnModel()
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(task="hello-box", out_path=out_file)

    assert status == "completed"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "completed"
    _assert_monotonic_steps(trace)
    assert [s["type"] for s in trace["steps"]] == [
        "tool_call",
        "policy_decision",
        "tool_result",
        "tool_call",
        "policy_decision",
        "tool_result",
        "llm",
    ]
    assert trace["steps"][1]["decision"] == "allowed"
    assert trace["steps"][4]["decision"] == "allowed"
    assert "task=hello-box" in trace["steps"][5]["result"]
    assert trace["steps"][6]["output"] == "All done"


def test_disallowed_tool_and_shell_command_blocked(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("ls",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0),
    )
    model = ScriptedModel(
        [
            {"tool_call": {"name": "write_file", "args": {"path": "x.txt", "content": "hi"}}},
            {"tool_call": {"name": "shell", "args": {"command": "ls && id"}}},
        ]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(task="blocked actions", out_path=out_file)

    assert status == "completed"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "completed"
    _assert_monotonic_steps(trace)
    decisions = [s for s in trace["steps"] if s["type"] == "policy_decision"]
    assert len(decisions) == 2
    assert all(d["decision"] == "blocked" for d in decisions)
    results = [s for s in trace["steps"] if s["type"] == "tool_result"]
    assert all("blocked" in r["result"].lower() for r in results)


def test_call_budget_exhausted_rejects_before_record_tool_call(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("read_file",),
        ),
        budget=BudgetConfig(max_tool_calls=1, max_seconds=15.0),
    )
    model = ScriptedModel(
        [
            {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
            {"tool_call": {"name": "read_file", "args": {"path": "b.txt"}}},
        ]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(
        task="budget calls",
        out_path=out_file,
        workspace_files={"a.txt": "alpha", "b.txt": "beta"},
    )

    assert status == "budget_exceeded"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "budget_exceeded"
    _assert_monotonic_steps(trace)
    tool_calls = [s for s in trace["steps"] if s["type"] == "tool_call"]
    assert len(tool_calls) == 1
    assert tool_calls[0]["args"]["path"] == "a.txt"


def test_sleep_wall_clock_timeout_kills_docker_within_2s(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("sleep",)),
        ),
        budget=BudgetConfig(max_tool_calls=3, max_seconds=2.0),
    )
    model = ScriptedModel([{"tool_call": {"name": "shell", "args": {"command": "sleep 10"}}}])
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )

    before_containers = set(_list_agentbox_containers())
    start = time.monotonic()
    status = runner.run(task="sleep timeout", out_path=out_file)
    elapsed = time.monotonic() - start
    after_containers = set(_list_agentbox_containers())

    assert status == "budget_exceeded"
    assert elapsed < 4.5
    assert after_containers - before_containers == set()

    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "budget_exceeded"
    _assert_monotonic_steps(trace)
    assert trace["steps"][-1]["type"] == "tool_result"
    assert "timed out" in trace["steps"][-1]["result"].lower()


def test_fork_bomb_contained_by_pids_limit(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("python3",)),
        ),
        budget=BudgetConfig(max_tool_calls=2, max_seconds=10.0),
    )
    fork_script = (
        "import os, sys\n"
        "pids = []\n"
        "try:\n"
        "    for _ in range(150):\n"
        "        pid = os.fork()\n"
        "        if pid == 0:\n"
        "            import time; time.sleep(5); os._exit(0)\n"
        "        pids.append(pid)\n"
        "except OSError as exc:\n"
        "    print(f'fork_limited:{exc}')\n"
        "    sys.exit(1)\n"
    )
    model = ScriptedModel(
        [{"tool_call": {"name": "shell", "args": {"command": f"python3 -c {fork_script!r}"}}}]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(pids_limit=64),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(task="fork bomb", out_path=out_file)

    assert status in ("completed", "budget_exceeded")
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    _assert_monotonic_steps(trace)
    result_text = trace["steps"][-1]["result"]
    assert "fork_limited" in result_text or "[exit code:" in result_text


def test_mid_call_cancel_event_aborts_docker_within_2s(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("sleep",)),
        ),
        budget=BudgetConfig(max_tool_calls=3, max_seconds=15.0),
    )
    model = ScriptedModel([{"tool_call": {"name": "shell", "args": {"command": "sleep 10"}}}])
    cancel_event = threading.Event()
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(),
        policy=policy,
        cancel_event=cancel_event,
        workspace_store_factory=HostWorkspaceStore,
    )

    timer = threading.Timer(0.5, cancel_event.set)
    before_containers = set(_list_agentbox_containers())
    start = time.monotonic()
    timer.start()
    try:
        status = runner.run(task="cancel mid sleep", out_path=out_file)
    finally:
        timer.cancel()
    elapsed = time.monotonic() - start
    after_containers = set(_list_agentbox_containers())

    assert status == "stopped"
    assert elapsed < 3.0
    assert after_containers - before_containers == set()

    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "stopped"
    _assert_monotonic_steps(trace)


@pytest.mark.parametrize(
    ("prompter_mode", "expected_decision", "expected_reason", "expected_status", "file_exists"),
    [
        ("none", "needs_approval", "approval required in non-interactive run", "completed", False),
        ("non_interactive", "needs_approval", "approval required in non-interactive run", "completed", False),
        ("approve", "allowed", "approved by operator", "completed", True),
        ("deny", "blocked", "denied by operator", "completed", False),
    ],
)
def test_approval_gate_modes(
    tmp_path: Path,
    prompter_mode: str,
    expected_decision: str,
    expected_reason: str,
    expected_status: str,
    file_exists: bool,
) -> None:
    out_file = tmp_path / f"trace_{prompter_mode}.json"
    ws_dir = tmp_path / f"ws_{prompter_mode}"
    ws_dir.mkdir()
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("write_file",),
            require_approval=("write_file",),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0),
    )
    model = ScriptedModel(
        [{"tool_call": {"name": "write_file", "args": {"path": "out.txt", "content": "ok"}}}]
    )

    prompter: StdinApprovalPrompter | None
    if prompter_mode == "none":
        prompter = None
    elif prompter_mode == "non_interactive":
        prompter = StdinApprovalPrompter(interactive=False)
    elif prompter_mode == "approve":
        prompter = StdinApprovalPrompter(
            interactive=True,
            stdin=io.StringIO("y\n"),
            stdout=io.StringIO(),
        )
    else:
        prompter = StdinApprovalPrompter(
            interactive=True,
            stdin=io.StringIO("n\n"),
            stdout=io.StringIO(),
        )

    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(),
        policy=policy,
        approval_prompter=prompter,
        workspace_store=HostWorkspaceStore(ws_dir),
    )
    status = runner.run(task="approval check", out_path=out_file, workspace_dir=ws_dir)

    assert status == expected_status
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    _assert_monotonic_steps(trace)
    decision_step = [s for s in trace["steps"] if s["type"] == "policy_decision"][0]
    assert decision_step["decision"] == expected_decision
    assert decision_step["reason"] == expected_reason
    assert (ws_dir / "out.txt").exists() is file_exists


def test_missing_docker_image_flushes_error_trace_and_reraises(tmp_path: Path) -> None:
    out_file = tmp_path / "infra_err.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("ls",)),
        ),
        budget=BudgetConfig(max_tool_calls=3, max_seconds=10.0),
    )
    model = ScriptedModel([{"tool_call": {"name": "shell", "args": {"command": "ls"}}}])
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(image="agentbox-missing-test-image:v999"),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )

    with pytest.raises(SandboxInfraError):
        runner.run(task="missing image", out_path=out_file)

    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "error"
    _assert_monotonic_steps(trace)


def test_cli_single_run_wires_policy_workspace_and_non_interactive_approval(
    tmp_path: Path,
) -> None:
    task_file = tmp_path / "task.json"
    policy_file = tmp_path / "policy.yaml"
    out_file = tmp_path / "trace.json"

    task_file.write_text(
        json.dumps(
            {
                "task": "read and write",
                "workspace_files": {"hello.txt": "world"},
                "script": [
                    {"tool_call": {"name": "read_file", "args": {"path": "hello.txt"}}},
                    {
                        "tool_call": {
                            "name": "write_file",
                            "args": {"path": "new.txt", "content": "blocked"},
                        }
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    policy_file.write_text(
        "tools:\n"
        "  allowed: [read_file, write_file]\n"
        "  require_approval: [write_file]\n"
        "budget:\n"
        "  max_tool_calls: 5\n"
        "  max_seconds: 15\n",
        encoding="utf-8",
    )

    code = cli_main(
        [
            "run",
            "--task",
            str(task_file),
            "--policy",
            str(policy_file),
            "--out",
            str(out_file),
            "--non-interactive",
        ]
    )
    assert code == 0
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "completed"
    _assert_monotonic_steps(trace)
    assert trace["steps"][2]["result"] == "world"
    assert trace["steps"][4]["decision"] == "needs_approval"
    assert trace["steps"][4]["reason"] == "approval required in non-interactive run"
