"""Interactive and non-interactive operator approval gate for AgentBox."""

from __future__ import annotations

import io
import os
import selectors
import sys
import threading
import time
from typing import TextIO

from agentbox.core.exceptions import BudgetTimeoutError, RunCancelledError
from agentbox.core.schemas import ApprovalOutcome, ToolCall

_POLL_INTERVAL_SECONDS = 0.05


class StdinApprovalPrompter:
    """ApprovalPrompter adapter using stdin/stdout with TTY detection and locking."""

    def __init__(
        self,
        interactive: bool | None = None,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
        lock: threading.Lock | None = None,
    ) -> None:
        self._stdin = stdin if stdin is not None else sys.stdin
        self._stdout = stdout if stdout is not None else sys.stdout
        self._lock = lock if lock is not None else threading.Lock()
        if interactive is None:
            isatty = getattr(self._stdin, "isatty", None)
            self._interactive = bool(isatty()) if callable(isatty) else False
        else:
            self._interactive = interactive

    @property
    def is_interactive(self) -> bool:
        """Whether this prompter prompts an operator on stdin."""
        return self._interactive

    def authorize(
        self,
        call: ToolCall,
        timeout_seconds: float,
        cancel_event: threading.Event,
    ) -> ApprovalOutcome:
        """Authorize a tool call interactively or return needs_approval if non-interactive."""
        if cancel_event.is_set():
            raise RunCancelledError("run cancelled before approval check")

        if not self._interactive:
            return ApprovalOutcome(
                decision="needs_approval",
                reason="approval required in non-interactive run",
            )

        deadline = time.monotonic() + timeout_seconds
        self._acquire_lock(deadline, cancel_event)
        try:
            if cancel_event.is_set():
                raise RunCancelledError("run cancelled during approval prompt")
            if deadline - time.monotonic() <= 0.0:
                raise BudgetTimeoutError("wall-clock budget exceeded during approval")

            args_preview = ", ".join(f"{k}={v!r}" for k, v in call.args.items())
            self._stdout.write(f"[agentbox] Approve tool {call.name}({args_preview})? [y/N]: ")
            self._stdout.flush()

            line = self._read_line(deadline, cancel_event)
        finally:
            self._lock.release()

        if line and line.strip().lower() == "y":
            return ApprovalOutcome(decision="allowed", reason="approved by operator")
        return ApprovalOutcome(decision="blocked", reason="denied by operator")

    def _acquire_lock(self, deadline: float, cancel_event: threading.Event) -> None:
        """Acquire the prompt lock without blocking past deadline or cancellation."""
        while True:
            if cancel_event.is_set():
                raise RunCancelledError("run cancelled while waiting for approval prompt")
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise BudgetTimeoutError("wall-clock budget exceeded waiting for approval")
            if self._lock.acquire(timeout=min(_POLL_INTERVAL_SECONDS, remaining)):
                return

    def _read_line(self, deadline: float, cancel_event: threading.Event) -> str:
        """Read a single line from stdin while honoring deadline and cancel_event."""
        fd = self._get_fileno()
        if fd is None:
            return self._stdin.readline()

        buf = bytearray()
        with selectors.DefaultSelector() as selector:
            try:
                selector.register(fd, selectors.EVENT_READ)
            except PermissionError:
                return self._stdin.readline()
            while True:
                if cancel_event.is_set():
                    raise RunCancelledError("run cancelled during approval prompt")
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise BudgetTimeoutError("wall-clock budget exceeded during approval")

                events = selector.select(timeout=min(_POLL_INTERVAL_SECONDS, remaining))
                if not events:
                    continue

                try:
                    chunk = os.read(fd, 1)
                except (InterruptedError, BlockingIOError):
                    continue

                if not chunk or chunk == b"\n":
                    break
                buf.extend(chunk)

        return bytes(buf).decode("utf-8", errors="replace")

    def _get_fileno(self) -> int | None:
        """Return an integer file descriptor for stdin, or None for in-memory streams."""
        fileno_fn = getattr(self._stdin, "fileno", None)
        if not callable(fileno_fn):
            return None
        try:
            fd = fileno_fn()
        except (OSError, ValueError, io.UnsupportedOperation):
            return None
        return fd if isinstance(fd, int) else None


ApprovalPrompter = StdinApprovalPrompter
