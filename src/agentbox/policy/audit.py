"""Static policy risk auditor for AgentBox policy.yaml configurations."""

import json
import re
from pathlib import Path
from typing import Any

from agentbox.core.policy import load_policy
from agentbox.core.schemas import DEFAULT_MAX_WORKSPACE_BYTES, PolicyConfig

_EXACT_INTERPRETERS = frozenset(
    {
        "bash",
        "rbash",
        "sh",
        "dash",
        "zsh",
        "ash",
        "ksh",
        "csh",
        "tcsh",
        "awk",
        "mawk",
        "nawk",
        "gawk",
    }
)
_VERSIONED_INTERPRETER_RE = re.compile(
    r"^(python|perl|ruby|php|lua|node|nodejs)(\d+(\.\d+)*)?$"
)
TURING_COMPLETE_INTERPRETERS = _EXACT_INTERPRETERS | frozenset(
    {"python", "python3", "perl", "ruby", "php", "lua", "node", "nodejs"}
)


def _is_turing_complete_interpreter(cmd: str) -> bool:
    name = Path(cmd).name
    return name in _EXACT_INTERPRETERS or bool(_VERSIONED_INTERPRETER_RE.match(name))

_HIGH_RISK_TOOLS = ("shell", "write_file")
_HIGH_TOOL_CALL_THRESHOLD = 100
_HIGH_SECONDS_THRESHOLD = 300.0


def _active_mitigations(effective_ws_bytes: int) -> list[str]:
    return [
        "--network=none (blocks host, loopback, and external network egress)",
        "--read-only container rootfs with --tmpfs /tmp:rw,noexec,nosuid,size=64m",
        "PYTHONDONTWRITEBYTECODE=1 (prevents .pyc bytecode writes)",
        "--cap-drop=ALL, --security-opt=no-new-privileges, --pids-limit=64, --memory=256m, --cpus=1.0",
        f"--ulimit fsize={effective_ws_bytes} (single-file size cap inside shell)",
        (
            f"HostWorkspaceStore overwrite-delta quota and post-shell workspace_bytes() gate "
            f"({effective_ws_bytes} bytes, symlink-safe O_NOFOLLOW/os.scandir walk)"
        ),
    ]


def audit_policy(
    policy: PolicyConfig | Path | str,
    policy_path: Path | str | None = None,
) -> dict[str, Any]:
    """Inspect a PolicyConfig (or policy.yaml path) for interpreter, approval, and budget risks."""
    resolved_path: str | None = str(policy_path) if policy_path is not None else None
    if isinstance(policy, (Path, str)):
        path_obj = Path(policy)
        resolved_path = str(path_obj)
        cfg = load_policy(path_obj)
    else:
        cfg = policy

    effective_ws_bytes = (
        cfg.budget.max_workspace_bytes
        if cfg.budget.max_workspace_bytes is not None
        else DEFAULT_MAX_WORKSPACE_BYTES
    )
    mitigations = _active_mitigations(effective_ws_bytes)
    residual_window = (
        "Residual fast-loop window: because bind-mounted host directories lack kernel project "
        "quotas without root/XFS, an allowlisted interpreter can create multiple files each "
        f"under {effective_ws_bytes} bytes until max_seconds ({cfg.budget.max_seconds}s) expires; "
        "AgentRunner's post-shell workspace_bytes() gate halts the run with budget_exceeded "
        "immediately after the turn."
    )

    findings: list[dict[str, Any]] = []
    shell_enabled = "shell" in cfg.tools.allowed

    interpreters = [
        cmd
        for cmd in cfg.tools.shell.allowed_commands
        if _is_turing_complete_interpreter(cmd)
    ]
    if interpreters:
        findings.append(
            {
                "id": "allowlisted-interpreter",
                "severity": "high" if shell_enabled else "medium",
                "title": f"Allowlisted Turing-complete interpreter(s): {', '.join(interpreters)}",
                "detail": (
                    "PolicyEngine checks only argv[0], shell operators, and control characters, "
                    "so allowlisted interpreters can execute arbitrary code inside the sandbox "
                    "via inline flags (e.g. -c/-e) or workspace scripts."
                ),
                "abuse_paths": [
                    "Arbitrary code execution via inline flags (-c/-e) or scripts written with write_file",
                    "Fast multi-file disk-fill loop under --ulimit fsize within max_seconds (caught post-shell)",
                    "Symlink planting inside /workspace (contained on host via O_NOFOLLOW and symlink-skipping walks)",
                ],
                "mitigations": mitigations,
                "recommendation": (
                    "Remove unneeded interpreters from tools.shell.allowed_commands, or require "
                    "approval for 'shell' and configure a tight budget.max_workspace_bytes."
                ),
            }
        )

    unapproved = [
        tool
        for tool in _HIGH_RISK_TOOLS
        if tool in cfg.tools.allowed and tool not in cfg.tools.require_approval
    ]
    if unapproved:
        findings.append(
            {
                "id": "missing-require-approval",
                "severity": "high" if ("shell" in unapproved and interpreters and shell_enabled) else "medium",
                "title": f"High-impact tool(s) enabled without require_approval: {', '.join(unapproved)}",
                "detail": (
                    "Tools listed in tools.allowed without tools.require_approval run without "
                    "interactive operator confirmation."
                ),
                "abuse_paths": [
                    "Unattended shell command execution or workspace writes without human review",
                ],
                "mitigations": [
                    "PolicyEngine allowlist/shlex validation and sandbox/workspace containment remain active",
                ],
                "recommendation": (
                    f"Add {', '.join(unapproved)} to tools.require_approval for operator oversight."
                ),
            }
        )

    missing_limits: list[str] = []
    if cfg.budget.max_workspace_bytes is None:
        missing_limits.append("max_workspace_bytes")
        findings.append(
            {
                "id": "missing-max-workspace-bytes",
                "severity": "medium",
                "title": "budget.max_workspace_bytes is not configured",
                "detail": (
                    f"No explicit workspace byte quota is set; runtime falls back to "
                    f"{DEFAULT_MAX_WORKSPACE_BYTES} bytes (10 MiB)."
                ),
                "abuse_paths": [
                    "Workspace writes or fast interpreter loops up to the 10 MiB fallback cap",
                ],
                "mitigations": [
                    f"Runtime fallback cap ({DEFAULT_MAX_WORKSPACE_BYTES} bytes) enforced by HostWorkspaceStore and DockerSandbox --ulimit fsize",
                ],
                "recommendation": "Set an explicit budget.max_workspace_bytes appropriate for the task.",
            }
        )

    if cfg.budget.max_tool_calls is None or cfg.budget.max_tool_calls > _HIGH_TOOL_CALL_THRESHOLD:
        missing_limits.append("max_tool_calls")
        findings.append(
            {
                "id": "high-or-unbounded-tool-calls",
                "severity": "low",
                "title": f"High or unbounded budget.max_tool_calls ({cfg.budget.max_tool_calls})",
                "detail": "Large tool-call budgets permit many sequential sandbox turns.",
                "abuse_paths": ["Repeated interpreter turns expanding residual resource usage"],
                "mitigations": ["BudgetTracker strictly halts execution once max_tool_calls is reached"],
                "recommendation": f"Keep budget.max_tool_calls <= {_HIGH_TOOL_CALL_THRESHOLD} where practical.",
            }
        )

    if cfg.budget.max_seconds is None or cfg.budget.max_seconds > _HIGH_SECONDS_THRESHOLD:
        missing_limits.append("max_seconds")
        findings.append(
            {
                "id": "high-or-unbounded-seconds",
                "severity": "medium" if interpreters else "low",
                "title": f"High or unbounded budget.max_seconds ({cfg.budget.max_seconds})",
                "detail": "Long wall-clock budgets widen the fast-loop window inside single shell invocations.",
                "abuse_paths": ["Extended single-turn CPU or multi-file write loops before timeout"],
                "mitigations": ["BudgetTracker kills running containers when max_seconds expires"],
                "recommendation": f"Keep budget.max_seconds <= {_HIGH_SECONDS_THRESHOLD}s for tighter bounds.",
            }
        )

    high_count = sum(1 for f in findings if f["severity"] == "high")
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")

    if high_count > 0:
        risk_level = "high"
    elif medium_count > 0:
        risk_level = "medium"
    else:
        risk_level = "low"

    report: dict[str, Any] = {
        "risk_level": risk_level,
        "summary": {
            "finding_count": len(findings),
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
            "interpreters": interpreters,
            "unapproved_tools": unapproved,
            "missing_limits": missing_limits,
        },
        "budget": {
            "max_tool_calls": cfg.budget.max_tool_calls,
            "max_seconds": cfg.budget.max_seconds,
            "max_workspace_bytes": cfg.budget.max_workspace_bytes,
            "effective_workspace_bytes": effective_ws_bytes,
        },
        "findings": findings,
        "active_mitigations": mitigations,
        "residual_risks": [residual_window],
    }
    if resolved_path is not None:
        report["policy_path"] = resolved_path
    return report


def format_audit_json(report: dict[str, Any]) -> str:
    """Format an audit_policy() report as indented JSON."""
    return json.dumps(report, indent=2) + "\n"


def format_audit_text(report: dict[str, Any]) -> str:
    """Format an audit_policy() report as a human-readable summary."""
    lines: list[str] = []
    if "policy_path" in report:
        lines.append(f"Policy: {report['policy_path']}")
    lines.append(f"Risk Level: {report['risk_level'].upper()}")
    budget = report["budget"]
    ws_cfg = (
        f"{budget['max_workspace_bytes']} bytes"
        if budget["max_workspace_bytes"] is not None
        else f"unset (runtime fallback: {budget['effective_workspace_bytes']} bytes)"
    )
    lines.append(
        f"Budget: max_tool_calls={budget['max_tool_calls']}, "
        f"max_seconds={budget['max_seconds']}, max_workspace_bytes={ws_cfg}"
    )
    lines.append("")

    findings = report["findings"]
    if not findings:
        lines.append("Findings: none")
    else:
        lines.append(f"Findings ({len(findings)}):")
        for idx, finding in enumerate(findings, start=1):
            lines.append(f"  {idx}. [{finding['severity'].upper()}] {finding['title']}")
            lines.append(f"     {finding['detail']}")
            for path in finding["abuse_paths"]:
                lines.append(f"     - Abuse path: {path}")
            lines.append(f"     - Recommendation: {finding['recommendation']}")

    lines.append("")
    lines.append("Active Mitigations:")
    for item in report["active_mitigations"]:
        lines.append(f"  - {item}")

    lines.append("")
    lines.append("Residual Risks:")
    for item in report["residual_risks"]:
        lines.append(f"  - {item}")

    return "\n".join(lines) + "\n"
