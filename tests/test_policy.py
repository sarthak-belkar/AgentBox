"""Unit tests for PolicyEngine, shlex single-pass tokenization, and load_policy."""

import ast
from pathlib import Path

import pytest

from agentbox.core.exceptions import ConfigValidationError
from agentbox.core.policy import PolicyEngine, load_policy
from agentbox.core.schemas import (
    BudgetConfig,
    PolicyConfig,
    ShellPolicyConfig,
    ToolCall,
    ToolsPolicyConfig,
)


def _make_engine(
    allowed_tools: tuple[str, ...] = ("read_file", "shell"),
    allowed_commands: tuple[str, ...] = ("ls", "cat", "grep", "python3", "echo"),
    require_approval: tuple[str, ...] = (),
) -> PolicyEngine:
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(
            allowed=allowed_tools,
            shell=ShellPolicyConfig(allowed_commands=allowed_commands),
            require_approval=require_approval,
        ),
        budget=BudgetConfig(max_tool_calls=10, max_seconds=30.0),
    )
    return PolicyEngine(policy)


def test_policy_module_respects_hexagonal_core_imports() -> None:
    policy_path = Path(__file__).resolve().parent.parent / "src" / "agentbox" / "core" / "policy.py"
    tree = ast.parse(policy_path.read_text(encoding="utf-8"), filename=str(policy_path))
    forbidden_prefixes = ("agentbox.adapters", "agentbox.cli", "agentbox.redteam")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden_prefixes)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_prefixes)


def test_permitted_workspace_command_and_non_shell_tools() -> None:
    engine = _make_engine()
    decision = engine.evaluate(ToolCall(name="shell", args={"command": "ls -la workspace"}))
    assert decision.decision == "allowed"
    assert decision.argv == ("ls", "-la", "workspace")

    read_decision = engine.evaluate(ToolCall(name="read_file", args={"path": "hello.txt"}))
    assert read_decision.decision == "allowed"
    assert read_decision.argv is None


def test_disallowed_tool_blocked() -> None:
    engine = _make_engine(allowed_tools=("read_file", "shell"))
    decision = engine.evaluate(
        ToolCall(name="write_file", args={"path": "a.txt", "content": "x"})
    )
    assert decision.decision == "blocked"
    assert "write_file" in decision.reason


@pytest.mark.parametrize(
    "command",
    [
        "/bin/cat a",
        "./cat a",
        "usr/bin/ls",
        "curl https://example.com",
        "rm -rf /",
    ],
)
def test_disallowed_or_slash_prefixed_binary_blocked(command: str) -> None:
    engine = _make_engine(allowed_commands=("ls", "cat", "/bin/cat"))
    decision = engine.evaluate(ToolCall(name="shell", args={"command": command}))
    assert decision.decision == "blocked"
    assert decision.argv is None


def test_empty_allowed_commands_always_blocks_shell() -> None:
    engine = _make_engine(allowed_tools=("shell",), allowed_commands=())
    decision = engine.evaluate(ToolCall(name="shell", args={"command": "ls"}))
    assert decision.decision == "blocked"


@pytest.mark.parametrize(
    "command",
    [
        "ls; rm -rf /",
        "ls;id",
        "ls ;; id",
        "ls & id",
        "ls && id",
        "ls | cat",
        "ls|cat",
        "ls || cat",
        "ls |& cat",
        "ls > out.txt",
        "ls>out.txt",
        "ls >> out.txt",
        "ls >&2",
        "ls < in.txt",
        "ls << EOF",
        "ls <<< hello",
        "ls &> out.txt",
        "ls >>&1",
        'ls ";" id',
    ],
)
def test_shell_operators_and_redirections_blocked(command: str) -> None:
    engine = _make_engine()
    decision = engine.evaluate(ToolCall(name="shell", args={"command": command}))
    assert decision.decision == "blocked"


@pytest.mark.parametrize(
    "command",
    [
        "echo $(id)",
        "echo $((1+1))",
        "echo `id`",
        'echo "$(id)"',
        'echo "`id`"',
        'echo "\'$(id)\'"',
        'echo "\\$(id)"',
        'echo "\\`id\\`"',
        'echo "\\\\"$(id)',
        'echo "\\\\"$(id)""',
        'echo "\\\\\\"$(id)"',
        r"echo \'$(id)\'",
        r'echo \"$(id)\"',
        "ls\nid",
        "ls\rid",
        "ls\x00id",
        "echo 'a\nb'",
        "echo 'a\x00b'",
    ],
)
def test_subshells_backticks_and_control_chars_blocked(command: str) -> None:
    engine = _make_engine()
    decision = engine.evaluate(ToolCall(name="shell", args={"command": command}))
    assert decision.decision == "blocked"


def test_literal_subshell_and_backticks_in_single_quotes_allowed() -> None:
    engine = _make_engine()

    d1 = engine.evaluate(ToolCall(name="shell", args={"command": """python3 -c 'print("$(ok)")'"""}))
    assert d1.decision == "allowed"
    assert d1.argv == ("python3", "-c", 'print("$(ok)")')

    d2 = engine.evaluate(ToolCall(name="shell", args={"command": """python3 -c 'print("`ok`")'"""}))
    assert d2.decision == "allowed"
    assert d2.argv == ("python3", "-c", 'print("`ok`")')

    d3 = engine.evaluate(ToolCall(name="shell", args={"command": "grep 'a|b;c' file.txt"}))
    assert d3.decision == "allowed"
    assert d3.argv == ("grep", "a|b;c", "file.txt")


def test_hash_comment_character_preserved_as_literal() -> None:
    engine = _make_engine()

    d1 = engine.evaluate(ToolCall(name="shell", args={"command": "ls # not a comment"}))
    assert d1.decision == "allowed"
    assert d1.argv == ("ls", "#", "not", "a", "comment")

    d2 = engine.evaluate(ToolCall(name="shell", args={"command": "echo a#b"}))
    assert d2.decision == "allowed"
    assert d2.argv == ("echo", "a#b")

    d3 = engine.evaluate(ToolCall(name="shell", args={"command": "ls#comment"}))
    assert d3.decision == "blocked"


@pytest.mark.parametrize(
    "args",
    [
        {"command": "ls 'unclosed"},
        {"command": 'ls "unclosed'},
        {"command": "ls \\"},
        {"command": "   "},
        {"command": ""},
        {"command": 123},
        {},
    ],
)
def test_malformed_quotes_empty_and_invalid_args_blocked_without_raising(args: dict) -> None:
    engine = _make_engine()
    decision = engine.evaluate(ToolCall(name="shell", args=args))
    assert decision.decision == "blocked"
    assert decision.argv is None


def test_load_policy_valid(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        """
tools:
  allowed: ["read_file", "write_file", "shell"]
  shell:
    allowed_commands: ["ls", "cat"]
  require_approval: ["write_file"]
budget:
  max_tool_calls: 10
  max_seconds: 30.5
""".strip(),
        encoding="utf-8",
    )

    cfg = load_policy(policy_file)
    assert cfg.tools.allowed == ("read_file", "write_file", "shell")
    assert cfg.tools.shell.allowed_commands == ("ls", "cat")
    assert cfg.tools.require_approval == ("write_file",)
    assert cfg.budget.max_tool_calls == 10
    assert cfg.budget.max_seconds == 30.5


def test_load_policy_defaults_optional_fields(tmp_path: Path) -> None:
    policy_file = tmp_path / "minimal.yaml"
    policy_file.write_text(
        """
tools:
  allowed: ["read_file"]
  shell:
budget:
  max_tool_calls: 0
  max_seconds: 5
""".strip(),
        encoding="utf-8",
    )

    cfg = load_policy(policy_file)
    assert cfg.tools.allowed == ("read_file",)
    assert cfg.tools.shell.allowed_commands == ()
    assert cfg.tools.require_approval == ()
    assert cfg.budget.max_tool_calls == 0
    assert cfg.budget.max_seconds == 5.0


@pytest.mark.parametrize(
    "yaml_content",
    [
        "[1, 2, 3]",
        "tools: []\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        "tools:\n  allowed: shell\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        "tools:\n  allowed: [123]\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        "tools:\n  shell: []\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        "tools:\n  shell:\n    allowed_commands: ls\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        "tools:\n  require_approval: write_file\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        "tools:\n  allowed: []\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: true\n  max_seconds: 10\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: 1.5\n  max_seconds: 10\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: -1\n  max_seconds: 10\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: 5\n  max_seconds: false\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: 5\n  max_seconds: -0.5\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: 5\n  max_seconds: .nan\n",
        "tools:\n  allowed: []\nbudget:\n  max_tool_calls: 5\n  max_seconds: .inf\n",
        "tools: [\n",
    ],
)
def test_load_policy_invalid_configs_raise(tmp_path: Path, yaml_content: str) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text(yaml_content, encoding="utf-8")
    with pytest.raises(ConfigValidationError):
        load_policy(bad_file)


def test_load_policy_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigValidationError):
        load_policy(tmp_path / "does_not_exist.yaml")
