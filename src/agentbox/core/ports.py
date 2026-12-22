"""Hexagonal Protocol ports for AgentBox core."""

import threading
from pathlib import Path
from typing import Any, Protocol

from agentbox.core.schemas import ApprovalOutcome, ToolCall, TraceEvent, Turn


class Model(Protocol):
    """Port for producing the next agent turn given task and conversation history."""

    def next_turn(self, task: str, history: list[dict[str, Any]]) -> Turn | None:
        ...


class WorkspaceStore(Protocol):
    """Port for seeding, reading, and writing files inside an agent workspace."""

    def seed_files(self, files: dict[str, str]) -> None:
        ...

    def read_file(self, path: str) -> str:
        ...

    def write_file(self, path: str, content: str) -> str:
        ...

    def workspace_bytes(self) -> int:
        ...


class SandboxRuntime(Protocol):
    """Port for executing an allowed shell command inside an isolated sandbox."""

    def execute_shell(
        self,
        argv: list[str],
        workspace: Path,
        timeout_seconds: float,
        cancel_event: threading.Event,
        container_name: str,
    ) -> str:
        ...


class ApprovalPrompter(Protocol):
    """Port for requesting operator approval on gated tool calls."""

    def authorize(
        self,
        call: ToolCall,
        timeout_seconds: float,
        cancel_event: threading.Event,
    ) -> ApprovalOutcome:
        ...


class RunObserver(Protocol):
    """Optional observer for live run lifecycle and trace event streaming."""

    def on_run_start(
        self,
        run_id: str,
        task: str,
        max_tool_calls: int | None,
        max_seconds: float | None,
    ) -> None:
        ...

    def on_trace_event(self, run_id: str, event: TraceEvent) -> None:
        ...

    def on_run_end(self, run_id: str, status: str) -> None:
        ...
