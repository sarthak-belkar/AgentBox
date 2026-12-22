"""End-to-end and unit tests for the AgentBox tracer bullet."""

import ast
import json
import subprocess
import threading
from pathlib import Path

import pytest

from agentbox.adapters.docker_sandbox import MAX_OUTPUT_BYTES, DockerSandbox
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.core.exceptions import SandboxInfraError
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import BudgetConfig, PolicyConfig, ShellPolicyConfig, ToolsPolicyConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTBOX_BIN = REPO_ROOT / "agentbox"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


def _assert_monotonic_steps(trace_data: dict) -> None:
    steps = trace_data["steps"]
    assert [s["step"] for s in steps] == list(range(1, len(steps) + 1))


def test_core_has_no_adapter_or_cli_imports() -> None:
    core_dir = REPO_ROOT / "src" / "agentbox" / "core"
    for py_file in core_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("agentbox.adapters")
                    assert not alias.name.startswith("agentbox.cli")
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("agentbox.adapters")
                assert not node.module.startswith("agentbox.cli")


def test_happy_path_single_turn_shell_cli(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    proc = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(FIXTURES_DIR / "tracer_task.json"),
            "--policy",
            str(FIXTURES_DIR / "tracer_policy.yaml"),
            "--out",
            str(out_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_file.exists()

    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "completed"
    _assert_monotonic_steps(trace)
    assert [s["type"] for s in trace["steps"]] == [
        "llm",
        "tool_call",
        "policy_decision",
        "tool_result",
    ]
    assert trace["steps"][2]["decision"] == "allowed"
    assert "hello.txt" in trace["steps"][3]["result"]


def test_nonzero_guest_exit_returns_descriptive_result(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("ls",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0),
    )
    model = ScriptedModel(
        [{"tool_call": {"name": "shell", "args": {"command": "ls /definitely_missing_dir_xyz"}}}]
    )
    runner = AgentRunner(model=model, sandbox=DockerSandbox(), policy=policy)
    status = runner.run(task="check missing dir", out_path=out_file)

    assert status == "completed"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "completed"
    _assert_monotonic_steps(trace)
    result_text = trace["steps"][-1]["result"]
    assert "[exit code:" in result_text


def test_large_shell_output_is_truncated_at_64kb(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("python3",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0),
    )
    model = ScriptedModel(
        [
            {
                "tool_call": {
                    "name": "shell",
                    "args": {"command": "python3 -c \"print('A' * 80000)\""},
                }
            }
        ]
    )
    runner = AgentRunner(model=model, sandbox=DockerSandbox(), policy=policy)
    status = runner.run(task="emit large output", out_path=out_file)

    assert status == "completed"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    result_text = trace["steps"][-1]["result"]
    assert "[output truncated at 64 KB]" in result_text
    assert len(result_text.encode("utf-8")) <= MAX_OUTPUT_BYTES + 128


def test_missing_or_invalid_cli_input_writes_error_trace(tmp_path: Path) -> None:
    missing_task_out = tmp_path / "missing_task_trace.json"
    proc1 = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--policy",
            str(FIXTURES_DIR / "tracer_policy.yaml"),
            "--out",
            str(missing_task_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode != 0
    assert missing_task_out.exists()
    assert json.loads(missing_task_out.read_text(encoding="utf-8")) == {
        "status": "error",
        "steps": [],
    }

    bad_json = tmp_path / "bad_task.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    bad_json_out = tmp_path / "bad_json_trace.json"
    proc2 = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(bad_json),
            "--policy",
            str(FIXTURES_DIR / "tracer_policy.yaml"),
            "--out",
            str(bad_json_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode != 0
    assert bad_json_out.exists()
    assert json.loads(bad_json_out.read_text(encoding="utf-8")) == {
        "status": "error",
        "steps": [],
    }


def test_docker_missing_image_raises_sandbox_infra_error_and_flushes_error_trace(
    tmp_path: Path,
) -> None:
    out_file = tmp_path / "infra_err_trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("ls",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0),
    )
    model = ScriptedModel([{"tool_call": {"name": "shell", "args": {"command": "ls"}}}])
    sandbox = DockerSandbox(image="agentbox-nonexistent-image:v999")
    runner = AgentRunner(
        model=model,
        sandbox=sandbox,
        policy=policy,
        cancel_event=threading.Event(),
    )

    with pytest.raises(SandboxInfraError):
        runner.run(task="fail on missing image", out_path=out_file)

    assert out_file.exists()
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "error"
    _assert_monotonic_steps(trace)


def test_preexisting_out_overwritten_and_empty_out_rejected(tmp_path: Path) -> None:
    preexisting_out = tmp_path / "existing.json"
    preexisting_out.write_text('{"status": "completed", "steps": [{"step": 1}]}', encoding="utf-8")

    proc_pre = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(tmp_path / "missing_task.json"),
            "--policy",
            str(FIXTURES_DIR / "tracer_policy.yaml"),
            "--out",
            str(preexisting_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pre.returncode != 0
    assert json.loads(preexisting_out.read_text(encoding="utf-8")) == {
        "status": "error",
        "steps": [],
    }

    proc_empty = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(FIXTURES_DIR / "tracer_task.json"),
            "--policy",
            str(FIXTURES_DIR / "tracer_policy.yaml"),
            "--out",
            "",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_empty.returncode != 0
    assert "IsADirectoryError" not in proc_empty.stderr


def test_policy_list_validation_and_runner_edge_cases(tmp_path: Path) -> None:
    bad_policy = tmp_path / "bad_policy.yaml"
    bad_policy.write_text(
        "tools:\n  allowed: shell\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        encoding="utf-8",
    )
    out_file = tmp_path / "bad_policy_trace.json"
    proc = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(FIXTURES_DIR / "tracer_task.json"),
            "--policy",
            str(bad_policy),
            "--out",
            str(out_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert json.loads(out_file.read_text(encoding="utf-8")) == {"status": "error", "steps": []}

    model = ScriptedModel([{"tool_call": {"name": "shell", "args": {"command": "echo 'unclosed"}}}])
    runner = AgentRunner(model=model, sandbox=DockerSandbox(), policy=None)
    trace_out = tmp_path / "unclosed_trace.json"
    status = runner.run(
        task="edge cases",
        out_path=trace_out,
        workspace_files={"": "ignored", ".": "ignored", "ok.txt": "hello"},
    )
    assert status == "completed"
    trace = json.loads(trace_out.read_text(encoding="utf-8"))
    assert trace["steps"][1]["decision"] == "blocked"

