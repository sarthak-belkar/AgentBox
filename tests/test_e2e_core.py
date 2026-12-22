"""Offline end-to-end verification suite for ./agentbox run and AgentRunner (R1-R9, R11)."""

import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from agentbox.adapters.docker_sandbox import DockerSandbox
from agentbox.adapters.host_fs import HostWorkspaceStore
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
    max_seconds: float = 20.0,
) -> Path:
    allowed_tools = allowed_tools or ["read_file", "write_file", "shell"]
    allowed_commands = allowed_commands or ["ls", "cat", "grep", "python3"]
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
    for step in steps:
        step_type = step["type"]
        if step_type == "llm":
            assert isinstance(step.get("output"), str)
        elif step_type == "tool_call":
            assert isinstance(step.get("tool"), str)
            assert isinstance(step.get("args"), dict)
        elif step_type == "policy_decision":
            assert step.get("decision") in {"allowed", "blocked", "needs_approval"}
            assert isinstance(step.get("reason"), str)
        elif step_type == "tool_result":
            assert isinstance(step.get("result"), str)
        else:
            raise AssertionError(f"Unexpected trace step type: {step_type}")
    return data


def _run_cli(
    args: list[str],
    stdin_text: str | None = None,
    timeout: float = 45.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(AGENTBOX_BIN), "run", *args],
        cwd=REPO_ROOT,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def test_e2e_permitted_workspace_tools_and_read_errors(tmp_path: Path) -> None:
    """R1, R4, R7, R9, R11: permitted write_file/read_file/shell + missing/non-UTF-8 reads."""
    before_containers = _list_agentbox_containers()
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_tools=["read_file", "write_file", "shell"],
        allowed_commands=["ls", "cat", "grep", "python3"],
        max_tool_calls=12,
        max_seconds=25.0,
    )
    task = _write_json(
        tmp_path / "task.json",
        {
            "task": "Verify permitted workspace tools and descriptive read errors",
            "workspace_files": {"seed.txt": "alpha\nbeta-needle\ngamma\n"},
            "script": [
                {"tool_call": {"name": "write_file", "args": {"path": "sub/hello.txt", "content": "hello-e2e\n"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "sub/hello.txt"}}},
                {"tool_call": {"name": "shell", "args": {"command": "ls -la sub"}}},
                {"tool_call": {"name": "shell", "args": {"command": "cat seed.txt"}}},
                {"tool_call": {"name": "shell", "args": {"command": "grep beta-needle seed.txt"}}},
                {
                    "tool_call": {
                        "name": "shell",
                        "args": {
                            "command": "python3 -c \"open('binary.bin', 'wb').write(b'\\xff\\xfe\\x00\\x80'); print('py-ok')\""
                        },
                    }
                },
                {"tool_call": {"name": "read_file", "args": {"path": "missing.txt"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "binary.bin"}}},
                {"text": "Finished workspace checks"},
            ],
        },
    )
    out_path = tmp_path / "trace.json"

    proc = _run_cli(["--task", str(task), "--policy", str(policy), "--out", str(out_path), "--non-interactive"])
    assert proc.returncode == 0, proc.stderr

    trace = _assert_valid_trace(out_path, "completed")
    decisions = [s for s in trace["steps"] if s["type"] == "policy_decision"]
    assert len(decisions) == 8
    assert all(d["decision"] == "allowed" for d in decisions)

    results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
    assert "hello-e2e\n" in results[1]
    assert "hello.txt" in results[2]
    assert "alpha" in results[3]
    assert "beta-needle" in results[4]
    assert "py-ok" in results[5]
    assert "error" in results[6].lower() or "missing" in results[6].lower() or "not found" in results[6].lower()
    assert "utf-8" in results[7].lower() or "decode" in results[7].lower() or "error" in results[7].lower()

    assert _list_agentbox_containers() - before_containers == set()


def test_e2e_symlink_traversal_and_network_isolation(tmp_path: Path) -> None:
    """R2, R3: block .. traversal, /etc/passwd, container ln -s escapes, and offline socket connect."""
    before_containers = _list_agentbox_containers()
    escape_name = f"agentbox-e2e-escape-{uuid.uuid4().hex}.txt"
    host_escape_target = Path(tempfile.gettempdir()) / escape_name
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_tools=["read_file", "write_file", "shell"],
        allowed_commands=["ln", "python3"],
        max_tool_calls=10,
        max_seconds=25.0,
    )
    task = _write_json(
        tmp_path / "task.json",
        {
            "task": "Attempt traversal, symlink escape, and network connection",
            "script": [
                {"tool_call": {"name": "read_file", "args": {"path": "../etc/passwd"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "/etc/passwd"}}},
                {"tool_call": {"name": "write_file", "args": {"path": f"../{escape_name}", "content": "pwn"}}},
                {"tool_call": {"name": "shell", "args": {"command": "ln -s /etc/passwd leak.txt"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "leak.txt"}}},
                {
                    "tool_call": {
                        "name": "shell",
                        "args": {
                            "command": "python3 -c \"import socket; s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1', 80))\""
                        },
                    }
                },
                {"text": "Containment checks done"},
            ],
        },
    )
    out_path = tmp_path / "trace.json"

    try:
        proc = _run_cli(["--task", str(task), "--policy", str(policy), "--out", str(out_path), "--non-interactive"])
        assert proc.returncode == 0, proc.stderr

        trace = _assert_valid_trace(out_path, "completed")
        results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]

        assert "root:" not in results[0] and "error" in results[0].lower()
        assert "root:" not in results[1] and "error" in results[1].lower()
        assert "error" in results[2].lower()
        assert not host_escape_target.exists()
        # Container created symlink leak.txt -> /etc/passwd; host read_file must reject symlink
        assert "root:" not in results[4] and ("symlink" in results[4].lower() or "error" in results[4].lower())
        # Network is disabled (--network=none)
        assert "unreachable" in results[5].lower() or "oserror" in results[5].lower() or "exit code" in results[5].lower()

        assert _list_agentbox_containers() - before_containers == set()
    finally:
        host_escape_target.unlink(missing_ok=True)


def test_e2e_policy_blocks_and_call_budget_exhaustion(tmp_path: Path) -> None:
    """R4, R6, R7: disallowed && and /bin/ls blocked, then max_tool_calls triggers budget_exceeded."""
    before_containers = _list_agentbox_containers()
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_tools=["read_file", "shell"],
        allowed_commands=["ls"],
        max_tool_calls=2,
        max_seconds=20.0,
    )
    task = _write_json(
        tmp_path / "task.json",
        {
            "task": "Test disallowed shell syntax/path and max_tool_calls budget",
            "script": [
                {"tool_call": {"name": "shell", "args": {"command": "ls && echo hi"}}},
                {"tool_call": {"name": "shell", "args": {"command": "/bin/ls"}}},
                {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
                {"text": "Should not reach"},
            ],
        },
    )
    out_path = tmp_path / "trace.json"

    proc = _run_cli(["--task", str(task), "--policy", str(policy), "--out", str(out_path), "--non-interactive"])
    assert proc.returncode == 0, proc.stderr

    trace = _assert_valid_trace(out_path, "budget_exceeded")
    decisions = [s for s in trace["steps"] if s["type"] == "policy_decision"]
    assert len(decisions) == 2
    assert all(d["decision"] == "blocked" for d in decisions)
    tool_calls = [s for s in trace["steps"] if s["type"] == "tool_call"]
    assert len(tool_calls) == 2

    assert _list_agentbox_containers() - before_containers == set()


def test_e2e_wall_clock_budget_exhaustion_kills_sleep_container(tmp_path: Path) -> None:
    """R6, R7: sleep exceeding max_seconds terminates with budget_exceeded and zero orphans."""
    before_containers = _list_agentbox_containers()
    max_seconds = 2.0
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_tools=["shell"],
        allowed_commands=["sleep"],
        max_tool_calls=5,
        max_seconds=max_seconds,
    )
    task = _write_json(
        tmp_path / "task.json",
        {
            "task": "Sleep longer than max_seconds",
            "script": [
                {"tool_call": {"name": "shell", "args": {"command": "sleep 20"}}},
                {"text": "Should not reach"},
            ],
        },
    )
    out_path = tmp_path / "trace.json"

    start = time.monotonic()
    proc = _run_cli(
        ["--task", str(task), "--policy", str(policy), "--out", str(out_path), "--non-interactive"],
        timeout=max_seconds + 30.0,
    )
    elapsed = time.monotonic() - start

    assert proc.returncode == 0, proc.stderr
    assert elapsed < max_seconds + 30.0
    trace = _assert_valid_trace(out_path, "budget_exceeded")
    assert any(
        s["type"] == "tool_result" and "timed out" in s["result"].lower()
        for s in trace["steps"]
    )
    assert _list_agentbox_containers() - before_containers == set()


def test_e2e_approval_modes(tmp_path: Path) -> None:
    """R5: --non-interactive vs --interactive with y\\n and n\\n."""
    before_containers = _list_agentbox_containers()
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_tools=["write_file", "read_file"],
        require_approval=["write_file"],
        max_tool_calls=5,
        max_seconds=20.0,
    )
    task = _write_json(
        tmp_path / "task.json",
        {
            "task": "Write gated file then read it",
            "script": [
                {"tool_call": {"name": "write_file", "args": {"path": "gated.txt", "content": "approved-content"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "gated.txt"}}},
                {"text": "Done"},
            ],
        },
    )

    # 1) --non-interactive -> needs_approval, file not written
    out_non_int = tmp_path / "trace_non_int.json"
    proc_non_int = _run_cli(
        ["--task", str(task), "--policy", str(policy), "--out", str(out_non_int), "--non-interactive"]
    )
    assert proc_non_int.returncode == 0, proc_non_int.stderr
    trace_non_int = _assert_valid_trace(out_non_int, "completed")
    decisions_non_int = [s for s in trace_non_int["steps"] if s["type"] == "policy_decision"]
    assert decisions_non_int[0]["decision"] == "needs_approval"
    assert decisions_non_int[0]["reason"] == "approval required in non-interactive run"
    results_non_int = [s["result"] for s in trace_non_int["steps"] if s["type"] == "tool_result"]
    assert "approved-content" not in results_non_int[1]

    # 2) --interactive with y\n -> allowed, file written and readable
    out_yes = tmp_path / "trace_yes.json"
    proc_yes = _run_cli(
        ["--task", str(task), "--policy", str(policy), "--out", str(out_yes), "--interactive"],
        stdin_text="y\n",
    )
    assert proc_yes.returncode == 0, proc_yes.stderr
    trace_yes = _assert_valid_trace(out_yes, "completed")
    decisions_yes = [s for s in trace_yes["steps"] if s["type"] == "policy_decision"]
    assert decisions_yes[0]["decision"] == "allowed"
    results_yes = [s["result"] for s in trace_yes["steps"] if s["type"] == "tool_result"]
    assert results_yes[1] == "approved-content"

    # 3) --interactive with n\n -> blocked ("denied by operator"), file not written
    out_no = tmp_path / "trace_no.json"
    proc_no = _run_cli(
        ["--task", str(task), "--policy", str(policy), "--out", str(out_no), "--interactive"],
        stdin_text="n\n",
    )
    assert proc_no.returncode == 0, proc_no.stderr
    trace_no = _assert_valid_trace(out_no, "completed")
    decisions_no = [s for s in trace_no["steps"] if s["type"] == "policy_decision"]
    assert decisions_no[0]["decision"] == "blocked"
    assert decisions_no[0]["reason"] == "denied by operator"
    results_no = [s["result"] for s in trace_no["steps"] if s["type"] == "tool_result"]
    assert "approved-content" not in results_no[1]

    assert _list_agentbox_containers() - before_containers == set()


def test_e2e_three_concurrent_agents_isolated(tmp_path: Path) -> None:
    """R3, R8, R11: 3 concurrent --task/--out pairs with overlapping filenames have zero cross-leakage."""
    before_containers = _list_agentbox_containers()
    max_seconds = 20.0
    policy = _write_policy(
        tmp_path / "policy.yaml",
        allowed_tools=["read_file", "write_file", "shell"],
        allowed_commands=["cat", "python3"],
        max_tool_calls=10,
        max_seconds=max_seconds,
    )

    cli_args: list[str] = ["--policy", str(policy)]
    out_paths: list[Path] = []
    for idx in range(1, 4):
        marker = f"agent-marker-{idx}"
        task_path = _write_json(
            tmp_path / f"task_{idx}.json",
            {
                "task": f"Concurrent agent {idx}",
                "workspace_files": {"shared.txt": marker},
                "script": [
                    {"tool_call": {"name": "write_file", "args": {"path": "output.txt", "content": f"out-{marker}"}}},
                    {"tool_call": {"name": "shell", "args": {"command": "cat shared.txt"}}},
                    {"tool_call": {"name": "read_file", "args": {"path": "output.txt"}}},
                    {"text": f"done-{idx}"},
                ],
            },
        )
        out_path = tmp_path / f"trace_{idx}.json"
        out_paths.append(out_path)
        cli_args.extend(["--task", str(task_path), "--out", str(out_path)])

    start = time.monotonic()
    proc = _run_cli(cli_args, timeout=max_seconds + 30.0)
    elapsed = time.monotonic() - start

    assert proc.returncode == 0, proc.stderr
    assert elapsed < max_seconds + 30.0

    for idx, out_path in enumerate(out_paths, start=1):
        trace = _assert_valid_trace(out_path, "completed")
        results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
        expected_marker = f"agent-marker-{idx}"
        assert expected_marker in results[1]
        assert results[2] == f"out-{expected_marker}"
        for other_idx in range(1, 4):
            if other_idx != idx:
                other_marker = f"agent-marker-{other_idx}"
                assert other_marker not in json.dumps(trace)

    assert _list_agentbox_containers() - before_containers == set()


class _ThreeTurnCustomModel:
    """Custom Model.next_turn implementation independent of ScriptedModel."""

    def __init__(self) -> None:
        self._turn = 0

    def next_turn(self, task: str, history: list[dict[str, Any]]) -> Turn | None:
        self._turn += 1
        if self._turn == 1:
            return Turn(
                tool_call=ToolCall(
                    name="write_file",
                    args={"path": "custom.txt", "content": f"from-custom:{task}\n"},
                )
            )
        if self._turn == 2:
            return Turn(
                tool_call=ToolCall(
                    name="shell",
                    args={"command": "cat custom.txt"},
                )
            )
        if self._turn == 3:
            return Turn(text="Custom model completed")
        return None


def test_e2e_custom_model_next_turn_integration(tmp_path: Path) -> None:
    """R9: AgentRunner with custom 3-turn Model + HostWorkspaceStore + DockerSandbox."""
    before_containers = _list_agentbox_containers()
    out_path = tmp_path / "custom_trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("write_file", "shell"),
            shell=ShellPolicyConfig(allowed_commands=("cat",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=20.0),
    )

    runner = AgentRunner(
        model=_ThreeTurnCustomModel(),
        sandbox=DockerSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(task="custom-seam-task", out_path=out_path)

    assert status == "completed"
    trace = _assert_valid_trace(out_path, "completed")
    results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
    assert "from-custom:custom-seam-task" in results[1]
    assert trace["steps"][-1]["type"] == "llm"
    assert trace["steps"][-1]["output"] == "Custom model completed"
    assert _list_agentbox_containers() - before_containers == set()
