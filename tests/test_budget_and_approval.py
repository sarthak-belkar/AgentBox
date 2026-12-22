"""Unit tests for BudgetTracker and StdinApprovalPrompter."""

import ast
import io
import os
from pathlib import Path
import threading
import time

import pytest

from agentbox.adapters.approval import ApprovalPrompter, StdinApprovalPrompter
from agentbox.core.budget import BudgetTracker
from agentbox.core.exceptions import BudgetTimeoutError, RunCancelledError
from agentbox.core.schemas import ApprovalOutcome, BudgetConfig, ToolCall

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeTTY(io.StringIO):
    def __init__(self, initial_value: str = "", *, is_tty: bool = True) -> None:
        super().__init__(initial_value)
        self._is_tty = is_tty

    def isatty(self) -> bool:
        return self._is_tty


def test_budget_within_limits() -> None:
    clock = _FakeClock(start=50.0)
    tracker = BudgetTracker(BudgetConfig(max_tool_calls=2, max_seconds=10.0), clock=clock)

    assert tracker.tool_calls == 0
    assert tracker.remaining_seconds() == 10.0

    clock.advance(2.5)
    tracker.check_time()
    tracker.check_and_consume()
    assert tracker.tool_calls == 1
    assert tracker.remaining_seconds() == 7.5

    clock.advance(2.5)
    tracker.check_and_consume()
    assert tracker.tool_calls == 2
    assert tracker.remaining_seconds() == 5.0


def test_budget_call_count_exhausted_does_not_increment() -> None:
    clock = _FakeClock()
    tracker = BudgetTracker(BudgetConfig(max_tool_calls=2, max_seconds=10.0), clock=clock)

    tracker.check_and_consume()
    tracker.check_and_consume()
    assert tracker.tool_calls == 2

    with pytest.raises(BudgetTimeoutError):
        tracker.check_and_consume()

    assert tracker.tool_calls == 2


def test_budget_zero_tool_calls_raises_immediately() -> None:
    clock = _FakeClock()
    tracker = BudgetTracker(BudgetConfig(max_tool_calls=0, max_seconds=10.0), clock=clock)

    with pytest.raises(BudgetTimeoutError):
        tracker.check_and_consume()

    assert tracker.tool_calls == 0


def test_budget_wall_clock_exhausted() -> None:
    clock = _FakeClock(start=10.0)
    tracker = BudgetTracker(BudgetConfig(max_tool_calls=5, max_seconds=3.0), clock=clock)

    clock.advance(3.0)
    assert tracker.remaining_seconds() == 0.0

    with pytest.raises(BudgetTimeoutError):
        tracker.check_time()

    with pytest.raises(BudgetTimeoutError):
        tracker.check_and_consume()

    assert tracker.tool_calls == 0

    clock.advance(1.5)
    assert tracker.remaining_seconds() == 0.0


def test_budget_default_monotonic_clock() -> None:
    tracker = BudgetTracker(BudgetConfig(max_tool_calls=1, max_seconds=5.0))
    assert 0.0 < tracker.remaining_seconds() <= 5.0
    tracker.check_and_consume()
    assert tracker.tool_calls == 1


def test_non_interactive_approval_explicit_and_non_tty() -> None:
    call = ToolCall(name="write_file", args={"path": "a.txt", "content": "hi"})
    cancel_event = threading.Event()

    # Explicit interactive=False overrides even a TTY stdin and never reads stdin.
    tty_stdin = _FakeTTY("y\n", is_tty=True)
    stdout = io.StringIO()
    prompter_explicit = StdinApprovalPrompter(
        interactive=False,
        stdin=tty_stdin,
        stdout=stdout,
    )
    assert prompter_explicit.is_interactive is False
    outcome = prompter_explicit.authorize(call, timeout_seconds=5.0, cancel_event=cancel_event)
    assert outcome == ApprovalOutcome(
        decision="needs_approval",
        reason="approval required in non-interactive run",
    )
    assert tty_stdin.tell() == 0
    assert stdout.getvalue() == ""

    # Auto-detection (interactive=None) on non-TTY stdin behaves as non-interactive.
    non_tty_stdin = io.StringIO("y\n")
    prompter_auto = StdinApprovalPrompter(
        interactive=None,
        stdin=non_tty_stdin,
        stdout=io.StringIO(),
    )
    assert prompter_auto.is_interactive is False
    outcome_auto = prompter_auto.authorize(call, timeout_seconds=5.0, cancel_event=cancel_event)
    assert outcome_auto == ApprovalOutcome(
        decision="needs_approval",
        reason="approval required in non-interactive run",
    )
    assert non_tty_stdin.tell() == 0


def test_interactive_tty_autodetection() -> None:
    call = ToolCall(name="shell", args={"command": "ls"})
    tty_stdin = _FakeTTY("y\n", is_tty=True)
    stdout = io.StringIO()
    prompter = StdinApprovalPrompter(interactive=None, stdin=tty_stdin, stdout=stdout)

    assert prompter.is_interactive is True
    outcome = prompter.authorize(call, timeout_seconds=5.0, cancel_event=threading.Event())
    assert outcome == ApprovalOutcome(decision="allowed", reason="approved by operator")
    assert "Approve tool shell" in stdout.getvalue()


@pytest.mark.parametrize(
    ("raw_input", "expected"),
    [
        ("y\n", ApprovalOutcome(decision="allowed", reason="approved by operator")),
        ("Y\n", ApprovalOutcome(decision="allowed", reason="approved by operator")),
        (" y \n", ApprovalOutcome(decision="allowed", reason="approved by operator")),
        ("n\n", ApprovalOutcome(decision="blocked", reason="denied by operator")),
        ("yes\n", ApprovalOutcome(decision="blocked", reason="denied by operator")),
        ("\n", ApprovalOutcome(decision="blocked", reason="denied by operator")),
        ("", ApprovalOutcome(decision="blocked", reason="denied by operator")),
    ],
)
def test_interactive_approve_and_deny(raw_input: str, expected: ApprovalOutcome) -> None:
    call = ToolCall(name="write_file", args={"path": "note.txt", "content": "ok"})
    prompter = StdinApprovalPrompter(
        interactive=True,
        stdin=io.StringIO(raw_input),
        stdout=io.StringIO(),
    )
    outcome = prompter.authorize(call, timeout_seconds=5.0, cancel_event=threading.Event())
    assert outcome == expected


def test_interactive_pipe_timeout_aborts() -> None:
    r_fd, w_fd = os.pipe()
    try:
        with os.fdopen(r_fd, "r", encoding="utf-8") as pipe_in:
            prompter = StdinApprovalPrompter(
                interactive=True,
                stdin=pipe_in,
                stdout=io.StringIO(),
            )
            start = time.monotonic()
            with pytest.raises(BudgetTimeoutError):
                prompter.authorize(
                    ToolCall(name="shell", args={"command": "ls"}),
                    timeout_seconds=0.1,
                    cancel_event=threading.Event(),
                )
            elapsed = time.monotonic() - start
            assert elapsed < 1.0
    finally:
        os.close(w_fd)


def test_interactive_pipe_cancel_aborts() -> None:
    r_fd, w_fd = os.pipe()
    cancel_event = threading.Event()
    timer = threading.Timer(0.05, cancel_event.set)
    try:
        timer.start()
        with os.fdopen(r_fd, "r", encoding="utf-8") as pipe_in:
            prompter = StdinApprovalPrompter(
                interactive=True,
                stdin=pipe_in,
                stdout=io.StringIO(),
            )
            start = time.monotonic()
            with pytest.raises(RunCancelledError):
                prompter.authorize(
                    ToolCall(name="shell", args={"command": "ls"}),
                    timeout_seconds=5.0,
                    cancel_event=cancel_event,
                )
            elapsed = time.monotonic() - start
            assert elapsed < 1.0
    finally:
        timer.cancel()
        os.close(w_fd)


def test_concurrent_prompts_serialized_with_lock() -> None:
    r_fd, w_fd = os.pipe()
    shared_lock = threading.Lock()
    events: list[str] = []
    events_lock = threading.Lock()
    first_prompt_written = threading.Event()
    both_started = threading.Barrier(2)

    class _TrackingStdout(io.StringIO):
        def __init__(self, label: str) -> None:
            super().__init__()
            self._label = label

        def write(self, s: str) -> int:
            with events_lock:
                events.append(f"write:{self._label}")
            if self._label == "t1":
                first_prompt_written.set()
            return super().write(s)

    results: dict[str, ApprovalOutcome] = {}
    errors: list[BaseException] = []

    try:
        with os.fdopen(r_fd, "r", encoding="utf-8") as pipe_in:

            def _worker(label: str, tool_name: str, wait_for_t1: bool) -> None:
                try:
                    prompter = StdinApprovalPrompter(
                        interactive=True,
                        stdin=pipe_in,
                        stdout=_TrackingStdout(label),
                        lock=shared_lock,
                    )
                    both_started.wait(timeout=2.0)
                    if wait_for_t1:
                        assert first_prompt_written.wait(timeout=2.0)
                    outcome = prompter.authorize(
                        ToolCall(name=tool_name, args={}),
                        timeout_seconds=2.0,
                        cancel_event=threading.Event(),
                    )
                    with events_lock:
                        events.append(f"done:{label}")
                    results[label] = outcome
                except BaseException as exc:  # pragma: no cover - surfaced below
                    errors.append(exc)

            t1 = threading.Thread(target=_worker, args=("t1", "read_file", False))
            t2 = threading.Thread(target=_worker, args=("t2", "write_file", True))
            t1.start()
            t2.start()

            assert first_prompt_written.wait(timeout=2.0)
            # Give t2 a moment to block on shared_lock before answering t1.
            time.sleep(0.05)
            os.write(w_fd, b"y\n")
            time.sleep(0.05)
            os.write(w_fd, b"n\n")

            t1.join(timeout=2.0)
            t2.join(timeout=2.0)
    finally:
        os.close(w_fd)

    assert not errors
    assert results["t1"] == ApprovalOutcome(decision="allowed", reason="approved by operator")
    assert results["t2"] == ApprovalOutcome(decision="blocked", reason="denied by operator")
    # t1 must complete before t2 writes its prompt.
    assert events == ["write:t1", "done:t1", "write:t2", "done:t2"]


def test_interactive_regular_file_and_devnull_fallback(tmp_path: Path) -> None:
    call = ToolCall(name="write_file", args={"path": "a.txt", "content": "hi"})
    prompt_file = tmp_path / "stdin.txt"
    prompt_file.write_text("y\n", encoding="utf-8")

    with prompt_file.open("r", encoding="utf-8") as file_in:
        prompter = StdinApprovalPrompter(
            interactive=True,
            stdin=file_in,
            stdout=io.StringIO(),
        )
        outcome = prompter.authorize(call, timeout_seconds=5.0, cancel_event=threading.Event())
        assert outcome == ApprovalOutcome(decision="allowed", reason="approved by operator")

    with open(os.devnull, "r", encoding="utf-8") as devnull_in:
        prompter = StdinApprovalPrompter(
            interactive=True,
            stdin=devnull_in,
            stdout=io.StringIO(),
        )
        outcome = prompter.authorize(call, timeout_seconds=5.0, cancel_event=threading.Event())
        assert outcome == ApprovalOutcome(decision="blocked", reason="denied by operator")


def test_approval_prompter_alias_and_hexagonal_boundaries() -> None:
    assert ApprovalPrompter is StdinApprovalPrompter

    forbidden_modules = {
        "agentbox.core.policy",
        "agentbox.core.budget",
        "agentbox.core.trace",
        "agentbox.core.runner",
        "agentbox.cli",
    }
    forbidden_names = {"PolicyEngine", "BudgetTracker", "TraceLogger", "AgentRunner"}

    for rel_path in ("src/agentbox/core/budget.py", "src/agentbox/adapters/approval.py"):
        tree = ast.parse((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden_modules
                    assert not alias.name.startswith("agentbox.adapters") or rel_path.startswith("src/agentbox/adapters")
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                if rel_path == "src/agentbox/adapters/approval.py":
                    assert node.module not in forbidden_modules
                assert not node.module.startswith("agentbox.adapters")
                for alias in node.names:
                    assert alias.name not in forbidden_names
