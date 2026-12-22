"""Host-authoritative trace logger with monotonic 1-based steps and atomic flush."""

from collections.abc import Callable
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from agentbox.core.schemas import TraceEvent


def atomic_write_json(out_path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically to out_path via a same-directory temp file and os.replace."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".trace-", suffix=".tmp", dir=str(out_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
        os.replace(tmp_name, out_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_error_trace(out_path: Path) -> None:
    """Flush a minimal schema-valid error trace for early CLI failures."""
    atomic_write_json(out_path, {"status": "error", "steps": []})


class TraceLogger:
    """Records strictly ascending 1-based trace events and flushes trace.json."""

    def __init__(self, on_event: Callable[[TraceEvent], None] | None = None) -> None:
        self._events: list[TraceEvent] = []
        self._next_step: int = 1
        self._on_event = on_event

    @property
    def events(self) -> list[TraceEvent]:
        """Return recorded trace events."""
        return list(self._events)

    def _append(self, event_type: str, **payload: Any) -> int:
        step = self._next_step
        self._next_step += 1
        event = TraceEvent(step=step, type=event_type, payload=payload)
        self._events.append(event)
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:
                pass
        return step

    def record_llm(self, output: str) -> int:
        """Record an LLM text output event."""
        return self._append("llm", output=output)

    def record_tool_call(self, tool: str, args: dict[str, Any]) -> int:
        """Record a tool_call event."""
        return self._append("tool_call", tool=tool, args=args)

    def record_policy_decision(self, decision: str, reason: str) -> int:
        """Record a policy_decision event."""
        return self._append("policy_decision", decision=decision, reason=reason)

    def record_tool_result(self, result: str) -> int:
        """Record a tool_result event."""
        return self._append("tool_result", result=result)

    def flush(self, out_path: Path, status: str) -> None:
        """Atomically write the complete trace payload to out_path."""
        payload = {
            "status": status,
            "steps": [event.to_dict() for event in self._events],
        }
        atomic_write_json(out_path, payload)
