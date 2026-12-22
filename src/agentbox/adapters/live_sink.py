"""JSONL live-event sink implementing RunObserver for real-time dashboard tailing."""

import json
import threading
import time
from pathlib import Path
from typing import Any

from agentbox.core.schemas import TraceEvent


class LiveJsonlSink:
    """Appends structured run lifecycle and trace events as JSONL per run_id."""

    def __init__(self, live_dir: Path) -> None:
        self._live_dir = live_dir
        self._lock = threading.Lock()
        self._live_dir.mkdir(parents=True, exist_ok=True)

    @property
    def live_dir(self) -> Path:
        """Return directory where live JSONL files are written."""
        return self._live_dir

    def _append_record(self, run_id: str, record: dict[str, Any]) -> None:
        target = self._live_dir / f"{run_id}.jsonl"
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with self._lock:
            self._live_dir.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()

    def on_run_start(
        self,
        run_id: str,
        task: str,
        max_tool_calls: int | None,
        max_seconds: float | None,
    ) -> None:
        """Record the start of an agent run."""
        self._append_record(
            run_id,
            {
                "kind": "run_start",
                "ts": time.time(),
                "run_id": run_id,
                "task": task,
                "max_tool_calls": max_tool_calls,
                "max_seconds": max_seconds,
            },
        )

    def on_trace_event(self, run_id: str, event: TraceEvent) -> None:
        """Record a single TraceEvent as soon as it is logged."""
        self._append_record(
            run_id,
            {
                "kind": "trace_event",
                "ts": time.time(),
                "run_id": run_id,
                **event.to_dict(),
            },
        )

    def on_run_end(self, run_id: str, status: str) -> None:
        """Record the terminal status of an agent run."""
        self._append_record(
            run_id,
            {
                "kind": "run_end",
                "ts": time.time(),
                "run_id": run_id,
                "status": status,
            },
        )
