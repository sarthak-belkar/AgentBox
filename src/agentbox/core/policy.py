"""Policy configuration loading and single-parser shlex command allowlist enforcement."""

import math
import shlex
from pathlib import Path
from typing import Any

import yaml

from agentbox.core.exceptions import ConfigValidationError
from agentbox.core.schemas import (
    BudgetConfig,
    PolicyConfig,
    PolicyDecision,
    ShellPolicyConfig,
    ToolCall,
    ToolsPolicyConfig,
)

_SHELL_PUNCTUATION_CHARS = ";&|<>"
_FORBIDDEN_CONTROL_CHARS = ("\n", "\r", "\x00")
_OPERATOR_TOKENS = frozenset(
    {";", ";;", "&", "&&", "|", "||", "|&", ">", ">>", ">&", "<", "<<", "<<<", "&>"}
)


def _parse_str_list(container: dict[str, Any], key: str, field_name: str) -> tuple[str, ...]:
    """Validate an optional policy field is a list of strings."""
    if key not in container:
        return ()
    raw = container[key]
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ConfigValidationError(f"policy.yaml '{field_name}' must be a list of strings")
    return tuple(raw)


def _parse_budget(budget_raw: dict[str, Any]) -> BudgetConfig:
    """Validate budget fields and return an immutable BudgetConfig."""
    if "max_tool_calls" not in budget_raw or "max_seconds" not in budget_raw:
        raise ConfigValidationError(
            "policy.yaml 'budget' must define numeric 'max_tool_calls' and 'max_seconds'"
        )

    raw_calls = budget_raw["max_tool_calls"]
    raw_secs = budget_raw["max_seconds"]

    if isinstance(raw_calls, bool) or not isinstance(raw_calls, int) or raw_calls < 0:
        raise ConfigValidationError(
            "policy.yaml 'budget.max_tool_calls' must be a non-negative integer"
        )
    if (
        isinstance(raw_secs, bool)
        or not isinstance(raw_secs, (int, float))
        or not math.isfinite(float(raw_secs))
        or float(raw_secs) < 0.0
    ):
        raise ConfigValidationError(
            "policy.yaml 'budget.max_seconds' must be a finite non-negative number"
        )

    raw_ws_bytes = budget_raw.get("max_workspace_bytes")
    max_workspace_bytes: int | None = None
    if raw_ws_bytes is not None:
        if isinstance(raw_ws_bytes, bool) or not isinstance(raw_ws_bytes, int) or raw_ws_bytes < 0:
            raise ConfigValidationError(
                "policy.yaml 'budget.max_workspace_bytes' must be a non-negative integer"
            )
        max_workspace_bytes = raw_ws_bytes

    return BudgetConfig(
        max_tool_calls=raw_calls,
        max_seconds=float(raw_secs),
        max_workspace_bytes=max_workspace_bytes,
    )


def load_policy(policy_path: Path) -> PolicyConfig:
    """Load and validate policy.yaml into an immutable PolicyConfig."""
    try:
        raw = policy_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigValidationError(f"Cannot read policy file '{policy_path}': {exc}") from exc

    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigValidationError(f"Malformed policy YAML in '{policy_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigValidationError("policy.yaml must be a YAML mapping")

    tools_raw = data.get("tools", {})
    budget_raw = data.get("budget", {})
    if not isinstance(tools_raw, dict) or not isinstance(budget_raw, dict):
        raise ConfigValidationError("policy.yaml must contain 'tools' and 'budget' mappings")

    if "shell" not in tools_raw or tools_raw["shell"] is None:
        shell_raw: Any = {}
    else:
        shell_raw = tools_raw["shell"]
    if not isinstance(shell_raw, dict):
        raise ConfigValidationError("policy.yaml 'tools.shell' must be a mapping")

    allowed_tools = _parse_str_list(tools_raw, "allowed", "tools.allowed")
    allowed_cmds = _parse_str_list(shell_raw, "allowed_commands", "tools.shell.allowed_commands")
    require_approval = _parse_str_list(tools_raw, "require_approval", "tools.require_approval")
    budget = _parse_budget(budget_raw)

    return PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=allowed_tools,
            shell=ShellPolicyConfig(allowed_commands=allowed_cmds),
            require_approval=require_approval,
        ),
        budget=budget,
    )


def _prescan_shell_command(command: str) -> str | None:
    """Reject control characters and unquoted or double-quoted backticks / '$('."""
    for ctrl in _FORBIDDEN_CONTROL_CHARS:
        if ctrl in command:
            return "shell command contains forbidden control characters"

    state = "unquoted"
    i = 0
    length = len(command)
    while i < length:
        ch = command[i]
        if state == "single":
            if ch == "'":
                state = "unquoted"
            i += 1
            continue

        if state == "double":
            if ch == "\\":
                if i + 1 < length and command[i + 1] in ('"', "\\"):
                    i += 2
                else:
                    i += 1
                continue
            if ch == '"':
                state = "unquoted"
                i += 1
                continue
            if ch == "`" or command[i : i + 2] == "$(":
                return "shell command contains forbidden subshell or backtick inside double quotes"
            i += 1
            continue

        if ch == "\\":
            if i + 1 >= length:
                return "invalid shell syntax: trailing escape"
            i += 2
            continue
        if ch == "'":
            state = "single"
            i += 1
            continue
        if ch == '"':
            state = "double"
            i += 1
            continue
        if ch == "`" or command[i : i + 2] == "$(":
            return "shell command contains forbidden subshell or backtick"
        i += 1

    if state != "unquoted":
        return "invalid shell syntax: unclosed quotation"
    return None


def _is_operator_token(token: str) -> bool:
    """Return True when token is a shell operator or composed purely of operator chars."""
    if not token:
        return False
    return token in _OPERATOR_TOKENS or all(ch in _SHELL_PUNCTUATION_CHARS for ch in token)


class PolicyEngine:
    """Evaluates tool calls against PolicyConfig with single-pass shlex shell parsing."""

    def __init__(self, policy: PolicyConfig) -> None:
        self._policy = policy

    def evaluate(self, call: ToolCall) -> PolicyDecision:
        """Evaluate a ToolCall and return an immutable PolicyDecision (including parsed argv)."""
        if call.name not in self._policy.tools.allowed:
            return PolicyDecision(decision="blocked", reason=f"tool '{call.name}' is not allowed")

        if call.name != "shell":
            return PolicyDecision(decision="allowed", reason="allowed by policy")

        return self._evaluate_shell(call)

    def _evaluate_shell(self, call: ToolCall) -> PolicyDecision:
        """Validate, pre-scan, and tokenize a shell tool call in a single shlex pass."""
        if not isinstance(call.args, dict) or "command" not in call.args:
            return PolicyDecision(decision="blocked", reason="missing shell command")

        command = call.args["command"]
        if not isinstance(command, str):
            return PolicyDecision(decision="blocked", reason="shell command must be a string")

        prescan_error = _prescan_shell_command(command)
        if prescan_error is not None:
            return PolicyDecision(decision="blocked", reason=prescan_error)

        lexer = shlex.shlex(command, posix=True, punctuation_chars=_SHELL_PUNCTUATION_CHARS)
        lexer.commenters = ""
        lexer.whitespace_split = True

        try:
            tokens = list(lexer)
        except ValueError as exc:
            return PolicyDecision(decision="blocked", reason=f"invalid shell syntax: {exc}")

        if not tokens:
            return PolicyDecision(decision="blocked", reason="empty shell command")

        for token in tokens:
            if _is_operator_token(token):
                return PolicyDecision(
                    decision="blocked",
                    reason=f"shell command contains forbidden operator '{token}'",
                )

        executable = tokens[0]
        if "/" in executable:
            return PolicyDecision(
                decision="blocked",
                reason=f"shell command '{executable}' must not contain '/'",
            )

        allowed_cmds = self._policy.tools.shell.allowed_commands
        if not allowed_cmds or executable not in allowed_cmds:
            return PolicyDecision(
                decision="blocked",
                reason=f"command '{executable}' is not in shell.allowed_commands",
            )

        return PolicyDecision(
            decision="allowed",
            reason="allowed by policy",
            argv=tuple(tokens),
        )
