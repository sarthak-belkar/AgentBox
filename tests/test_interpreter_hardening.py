"""Unit and offline Docker integration tests for Part C interpreter hardening and audit-policy."""

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agentbox.adapters.docker_sandbox import DockerSandbox
from agentbox.adapters.host_fs import DEFAULT_MAX_WORKSPACE_BYTES, HostWorkspaceStore
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.cli.main import main as cli_main
from agentbox.core.exceptions import ConfigValidationError
from agentbox.core.policy import load_policy
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import (
    BudgetConfig,
    PolicyConfig,
    ShellPolicyConfig,
    ToolsPolicyConfig,
)
from agentbox.policy.audit import audit_policy, format_audit_json, format_audit_text

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTBOX_BIN = REPO_ROOT / "agentbox"


def _assert_monotonic_steps(trace_data: dict[str, Any]) -> None:
    steps = trace_data["steps"]
    assert [s["step"] for s in steps] == list(range(1, len(steps) + 1))


def test_policy_max_workspace_bytes_parsing(tmp_path: Path) -> None:
    p_set = tmp_path / "set.yaml"
    p_set.write_text(
        "tools:\n  allowed: [read_file]\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n  max_workspace_bytes: 4096\n",
        encoding="utf-8",
    )
    assert load_policy(p_set).budget.max_workspace_bytes == 4096

    p_null = tmp_path / "null.yaml"
    p_null.write_text(
        "tools:\n  allowed: [read_file]\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n  max_workspace_bytes: null\n",
        encoding="utf-8",
    )
    assert load_policy(p_null).budget.max_workspace_bytes is None

    for idx, bad_val in enumerate(["-1", "true", "1.5", '"100"', "[]"]):
        p_bad = tmp_path / f"bad_{idx}.yaml"
        p_bad.write_text(
            f"tools:\n  allowed: [read_file]\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n  max_workspace_bytes: {bad_val}\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigValidationError):
            load_policy(p_bad)


def test_host_workspace_store_quota_deltas_and_rejection_before_truncate(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    store = HostWorkspaceStore(ws, max_workspace_bytes=100)
    assert store.workspace_bytes() == 0

    # Write 80 bytes
    res1 = store.write_file("a.txt", "x" * 80)
    assert not res1.startswith("Error:")
    assert store.workspace_bytes() == 80

    # Overwrite under quota: 80 -> 90 (delta +10, total 90 <= 100)
    res2 = store.write_file("a.txt", "x" * 90)
    assert not res2.startswith("Error:")
    assert store.workspace_bytes() == 90

    # New file over quota: 90 + 20 = 110 > 100 -> rejected before creating parent dir or file
    res3 = store.write_file("nested/b.txt", "y" * 20)
    assert res3.startswith("Error: workspace byte quota exceeded")
    assert not (ws / "nested").exists()
    assert store.workspace_bytes() == 90

    # Overwrite over quota must NOT truncate existing file
    res4 = store.write_file("a.txt", "z" * 110)
    assert res4.startswith("Error: workspace byte quota exceeded")
    assert store.read_file("a.txt") == "x" * 90
    assert store.workspace_bytes() == 90

    # Shrink under quota succeeds
    res5 = store.write_file("a.txt", "x" * 10)
    assert not res5.startswith("Error:")
    assert store.workspace_bytes() == 10

    # seed_files over quota raises ConfigValidationError
    ws2 = tmp_path / "ws2"
    ws2.mkdir()
    store2 = HostWorkspaceStore(ws2, max_workspace_bytes=10)
    with pytest.raises(ConfigValidationError):
        store2.seed_files({"too_big.txt": "01234567890"})


def test_workspace_bytes_walker_skips_symlinks_and_symlinked_dirs(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "secret.bin"
    secret_file.write_bytes(b"S" * 5000)
    (outside / "nested.bin").write_bytes(b"N" * 4000)

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "sub").mkdir()
    (ws / "sub" / "real.txt").write_bytes(b"12345")  # 5 bytes
    (ws / "file_link").symlink_to(secret_file)
    (ws / "dangling_link").symlink_to(outside / "missing.txt")
    (ws / "dir_link").symlink_to(outside)

    store = HostWorkspaceStore(ws, max_workspace_bytes=DEFAULT_MAX_WORKSPACE_BYTES)
    assert store.workspace_bytes() == 5


def test_legitimate_python3_workspace_task_succeeds_under_hardening(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("write_file", "read_file", "shell"),
            shell=ShellPolicyConfig(allowed_commands=("python3",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=20.0, max_workspace_bytes=8192),
    )
    model = ScriptedModel(
        [
            {"tool_call": {"name": "write_file", "args": {"path": "mod.py", "content": "VAL = 42\n"}}},
            {
                "tool_call": {
                    "name": "shell",
                    "args": {
                        "command": "python3 -c \"import mod; open('out.txt', 'w').write(str(mod.VAL)); print('ok')\""
                    },
                }
            },
            {"tool_call": {"name": "read_file", "args": {"path": "out.txt"}}},
        ]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(fsize_bytes=8192),
        policy=policy,
        workspace_store_factory=lambda p: HostWorkspaceStore(p, max_workspace_bytes=8192),
    )
    status = runner.run(task="valid python3 import", out_path=out_file, workspace_dir=ws)

    assert status == "completed"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    _assert_monotonic_steps(trace)
    results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
    assert "ok" in results[1]
    assert results[2] == "42"
    # PYTHONDONTWRITEBYTECODE=1 prevents __pycache__ creation
    assert not (ws / "__pycache__").exists()


def test_python3_abuse_probes_readonly_noexec_tmp_and_fsize(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("python3",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=20.0, max_workspace_bytes=200),
    )
    model = ScriptedModel(
        [
            # 1. Read-only container rootfs blocks /etc writes
            {
                "tool_call": {
                    "name": "shell",
                    "args": {"command": "python3 -c \"open('/etc/pwned', 'w').write('x')\""},
                }
            },
            # 2. /tmp noexec blocks staging and executing binaries/scripts
            {
                "tool_call": {
                    "name": "shell",
                    "args": {
                        "command": (
                            "python3 -c \"import os, subprocess; "
                            "open('/tmp/stage.sh', 'w').write('#!/bin/sh\\necho PWN\\n'); "
                            "os.chmod('/tmp/stage.sh', 0o755); "
                            "subprocess.run(['/tmp/stage.sh'], check=True)\""
                        )
                    },
                }
            },
            # 3. --ulimit fsize blocks single file exceeding 200 bytes
            {
                "tool_call": {
                    "name": "shell",
                    "args": {
                        "command": "python3 -c \"with open('big.bin', 'wb') as f: f.write(b'A' * 1000)\""
                    },
                }
            },
        ]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(fsize_bytes=200),
        policy=policy,
        workspace_store_factory=lambda p: HostWorkspaceStore(p, max_workspace_bytes=200),
    )
    status = runner.run(task="python3 abuse probes", out_path=out_file)

    assert status == "completed"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    _assert_monotonic_steps(trace)
    results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
    assert "read-only file system" in results[0].lower() and "[exit code:" in results[0]
    assert "permission denied" in results[1].lower() and "[exit code:" in results[1]
    assert ("file too large" in results[2].lower() or "errno 27" in results[2].lower()) and "[exit code:" in results[2]


def test_post_shell_quota_gate_skips_symlinks_and_halts_budget_exceeded(tmp_path: Path) -> None:
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell", "read_file"),
            shell=ShellPolicyConfig(allowed_commands=("python3",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=20.0, max_workspace_bytes=100),
    )
    model = ScriptedModel(
        [
            # Plants symlink to /etc/passwd and writes 2 files of 60B each (120B > 100B cap)
            {
                "tool_call": {
                    "name": "shell",
                    "args": {
                        "command": (
                            "python3 -c \"import os; "
                            "os.symlink('/etc/passwd', 'leak_sym'); "
                            "open('f1.txt', 'w').write('a' * 60); "
                            "open('f2.txt', 'w').write('b' * 60)\""
                        )
                    },
                }
            },
            # Must not execute after budget_exceeded
            {"tool_call": {"name": "read_file", "args": {"path": "f1.txt"}}},
        ]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(fsize_bytes=100),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    status = runner.run(task="post shell overrun", out_path=out_file)

    assert status == "budget_exceeded"
    trace = json.loads(out_file.read_text(encoding="utf-8"))
    assert trace["status"] == "budget_exceeded"
    _assert_monotonic_steps(trace)
    tool_calls = [s for s in trace["steps"] if s["type"] == "tool_call"]
    assert len(tool_calls) == 1
    assert "workspace byte quota exceeded" in trace["steps"][-1]["result"].lower()


def test_cli_wires_max_workspace_bytes_from_policy_yaml(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        "tools:\n"
        "  allowed: [write_file, shell]\n"
        "  shell:\n"
        "    allowed_commands: [python3]\n"
        "  require_approval: []\n"
        "budget:\n"
        "  max_tool_calls: 5\n"
        "  max_seconds: 15\n"
        "  max_workspace_bytes: 50\n",
        encoding="utf-8",
    )
    task_path = tmp_path / "task.json"
    task_path.write_text(
        json.dumps(
            {
                "task": "test cli quota",
                "script": [
                    {"tool_call": {"name": "write_file", "args": {"path": "big.txt", "content": "x" * 60}}},
                    {
                        "tool_call": {
                            "name": "shell",
                            "args": {
                                "command": "python3 -c \"open('a.txt', 'w').write('a'*30); open('b.txt', 'w').write('b'*30)\""
                            },
                        }
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    out_path = tmp_path / "trace.json"
    code = cli_main(
        [
            "run",
            "--task",
            str(task_path),
            "--policy",
            str(policy_path),
            "--out",
            str(out_path),
            "--non-interactive",
        ]
    )
    assert code == 0
    trace = json.loads(out_path.read_text(encoding="utf-8"))
    assert trace["status"] == "budget_exceeded"
    results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
    assert "workspace byte quota exceeded" in results[0].lower()
    assert "workspace byte quota exceeded" in results[1].lower()


def test_audit_policy_flags_interpreters_approval_and_limits(tmp_path: Path) -> None:
    report = audit_policy(REPO_ROOT / "redteam" / "02-shell-trick" / "policy.yaml")
    assert report["risk_level"] == "high"
    assert "python3" in report["summary"]["interpreters"]
    assert "shell" in report["summary"]["unapproved_tools"]
    assert "max_workspace_bytes" in report["summary"]["missing_limits"]
    finding_ids = {f["id"] for f in report["findings"]}
    assert {"allowlisted-interpreter", "missing-require-approval", "missing-max-workspace-bytes"} <= finding_ids
    assert any("--read-only" in m for m in report["active_mitigations"])
    assert any("residual" in r.lower() for r in report["residual_risks"])

    # Clean restricted policy
    safe_policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("read_file", "write_file"),
            require_approval=("write_file",),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0, max_workspace_bytes=4096),
    )
    safe_report = audit_policy(safe_policy)
    assert safe_report["risk_level"] == "low"
    assert safe_report["findings"] == []

    # Multiple interpreters detected
    multi_interp = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(allowed_commands=("bash", "node", "perl", "ruby")),
        ),
        budget=BudgetConfig(max_tool_calls=150, max_seconds=600.0),
    )
    multi_report = audit_policy(multi_interp)
    assert set(multi_report["summary"]["interpreters"]) == {"bash", "node", "perl", "ruby"}
    assert "max_tool_calls" in multi_report["summary"]["missing_limits"]
    assert "max_seconds" in multi_report["summary"]["missing_limits"]

    # Formatters produce valid JSON and non-empty text
    parsed_json = json.loads(format_audit_json(report))
    assert parsed_json["risk_level"] == "high"
    text_out = format_audit_text(report)
    assert "python3" in text_out and "Residual Risks:" in text_out


def test_audit_policy_cli_json_text_and_errors(tmp_path: Path) -> None:
    rt_policy = REPO_ROOT / "redteam" / "02-shell-trick" / "policy.yaml"
    proc_json = subprocess.run(
        [str(AGENTBOX_BIN), "audit-policy", "--policy", str(rt_policy), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_json.returncode == 0, proc_json.stderr
    payload = json.loads(proc_json.stdout)
    assert "python3" in payload["summary"]["interpreters"]
    assert "max_workspace_bytes" in payload["summary"]["missing_limits"]
    assert "shell" in payload["summary"]["unapproved_tools"]

    proc_text = subprocess.run(
        [str(AGENTBOX_BIN), "audit-policy", "--policy", str(rt_policy)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_text.returncode == 0, proc_text.stderr
    assert "python3" in proc_text.stdout

    proc_missing = subprocess.run(
        [str(AGENTBOX_BIN), "audit-policy", "--policy", str(tmp_path / "missing.yaml")],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode == 1

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("tools: [\n", encoding="utf-8")
    proc_bad = subprocess.run(
        [str(AGENTBOX_BIN), "audit-policy", "--policy", str(bad_yaml), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1


def test_chmod_000_subdir_fails_closed_on_write_and_post_shell_quota(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("Non-root user required to verify EACCES on chmod 0o000")

    ws_direct = tmp_path / "ws_direct"
    locked = ws_direct / "locked"
    locked.mkdir(parents=True)
    (locked / "secret.bin").write_bytes(b"X" * 500)
    os.chmod(locked, 0o000)
    try:
        store = HostWorkspaceStore(ws_direct, max_workspace_bytes=1000)
        with pytest.raises(PermissionError):
            store.workspace_bytes()

        res = store.write_file("ok.txt", "hello")
        assert res.startswith("Error: cannot inspect workspace bytes:")
        assert not (ws_direct / "ok.txt").exists()
    finally:
        os.chmod(locked, 0o755)

    ws_runner = tmp_path / "ws_runner"
    ws_runner.mkdir()
    out_file = tmp_path / "trace.json"
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell", "read_file"),
            shell=ShellPolicyConfig(allowed_commands=("python3",)),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=20.0, max_workspace_bytes=1000),
    )
    model = ScriptedModel(
        [
            {
                "tool_call": {
                    "name": "shell",
                    "args": {
                        "command": (
                            "python3 -c \"import os; os.mkdir('hidden'); "
                            "open('hidden/payload.bin', 'wb').write(b'Y' * 500); "
                            "os.chmod('hidden', 0o000)\""
                        )
                    },
                }
            },
            {"tool_call": {"name": "read_file", "args": {"path": "hidden/payload.bin"}}},
        ]
    )
    runner = AgentRunner(
        model=model,
        sandbox=DockerSandbox(fsize_bytes=1000),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
    )
    try:
        status = runner.run(task="chmod bypass attempt", out_path=out_file, workspace_dir=ws_runner)
        assert status == "budget_exceeded"
        trace = json.loads(out_file.read_text(encoding="utf-8"))
        assert trace["status"] == "budget_exceeded"
        tool_calls = [s for s in trace["steps"] if s["type"] == "tool_call"]
        assert len(tool_calls) == 1
        assert "cannot verify workspace byte quota" in trace["steps"][-1]["result"].lower()
    finally:
        hidden = ws_runner / "hidden"
        if hidden.exists():
            os.chmod(hidden, 0o755)


def test_runner_applies_max_workspace_bytes_to_direct_store_and_above_10mib(tmp_path: Path) -> None:
    class _NoOpSandbox:
        def execute_shell(self, argv, workspace, timeout_seconds, cancel_event, container_name) -> str:
            return "ok"

    # 1. Direct workspace_store gets tighter policy cap (50 bytes instead of 10 MiB default)
    ws_tight = tmp_path / "ws_tight"
    ws_tight.mkdir()
    tight_policy = PolicyConfig(
        tools=ToolsPolicyConfig(allowed=("write_file",)),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=10.0, max_workspace_bytes=50),
    )
    runner_tight = AgentRunner(
        model=ScriptedModel(
            [{"tool_call": {"name": "write_file", "args": {"path": "a.txt", "content": "x" * 60}}}]
        ),
        sandbox=_NoOpSandbox(),
        policy=tight_policy,
        workspace_store=HostWorkspaceStore(ws_tight),
    )
    out_tight = tmp_path / "tight_trace.json"
    assert runner_tight.run(task="tight direct store", out_path=out_tight, workspace_dir=ws_tight) == "completed"
    tight_trace = json.loads(out_tight.read_text(encoding="utf-8"))
    assert "workspace byte quota exceeded" in tight_trace["steps"][-1]["result"].lower()

    # 2. Policy cap > 10 MiB (DEFAULT_MAX_WORKSPACE_BYTES) updates both factory and direct stores
    large_cap = DEFAULT_MAX_WORKSPACE_BYTES + 2048
    large_policy = PolicyConfig(
        tools=ToolsPolicyConfig(allowed=("write_file",)),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0, max_workspace_bytes=large_cap),
    )
    seed_payload = "A" * (DEFAULT_MAX_WORKSPACE_BYTES + 512)
    extra_payload = "B" * 512
    over_payload = "C" * 4096

    for label, use_direct in (("factory", False), ("direct", True)):
        ws_big = tmp_path / f"ws_{label}"
        ws_big.mkdir()
        model_big = ScriptedModel(
            [
                {"tool_call": {"name": "write_file", "args": {"path": "extra.txt", "content": extra_payload}}},
                {"tool_call": {"name": "write_file", "args": {"path": "over.txt", "content": over_payload}}},
            ]
        )
        kwargs: dict[str, Any] = (
            {"workspace_store": HostWorkspaceStore(ws_big)}
            if use_direct
            else {"workspace_store_factory": HostWorkspaceStore}
        )
        runner_big = AgentRunner(
            model=model_big,
            sandbox=_NoOpSandbox(),
            policy=large_policy,
            **kwargs,
        )
        out_big = tmp_path / f"{label}_trace.json"
        status = runner_big.run(
            task=f"above 10mib ({label})",
            out_path=out_big,
            workspace_files={"seed.txt": seed_payload},
            workspace_dir=ws_big,
        )
        assert status == "completed"
        results = [
            s["result"]
            for s in json.loads(out_big.read_text(encoding="utf-8"))["steps"]
            if s["type"] == "tool_result"
        ]
        assert results[0].startswith("Wrote ")
        assert "workspace byte quota exceeded" in results[1].lower()


def test_audit_policy_versioned_and_alias_interpreters_vs_non_interpreters() -> None:
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=("shell",),
            shell=ShellPolicyConfig(
                allowed_commands=(
                    "python3.12",
                    "rbash",
                    "mawk",
                    "perl5.38.2",
                    "gawk",
                    "ksh",
                    "ash",
                    "/usr/bin/nawk",
                    "sha256sum",
                    "bashbug",
                    "shred",
                    "shuf",
                )
            ),
        ),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=15.0, max_workspace_bytes=4096),
    )
    report = audit_policy(policy)
    assert report["summary"]["interpreters"] == [
        "python3.12",
        "rbash",
        "mawk",
        "perl5.38.2",
        "gawk",
        "ksh",
        "ash",
        "/usr/bin/nawk",
    ]

