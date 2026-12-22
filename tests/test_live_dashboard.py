"""Unit and integration tests for Part C live observability dashboard."""

import json
import threading
import urllib.request
from pathlib import Path

from agentbox.adapters.dashboard import create_dashboard_server, iter_live_events
from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.adapters.live_sink import LiveJsonlSink
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import BudgetConfig, PolicyConfig, ToolsPolicyConfig, TraceEvent
from agentbox.core.trace import TraceLogger


class _NoOpSandbox:
    def execute_shell(self, argv, workspace, timeout_seconds, cancel_event, container_name) -> str:
        return "ok"


def test_trace_logger_on_event_streams_and_isolates_errors(tmp_path: Path) -> None:
    seen: list[TraceEvent] = []

    def flaky_callback(event: TraceEvent) -> None:
        seen.append(event)
        if event.step == 2:
            raise RuntimeError("observer failure must not crash trace")

    logger = TraceLogger(on_event=flaky_callback)
    logger.record_llm("thinking")
    logger.record_tool_call("read_file", {"path": "a.txt"})
    logger.record_policy_decision("allowed", "ok")

    assert len(seen) == 3
    assert [e.step for e in seen] == [1, 2, 3]
    out = tmp_path / "trace.json"
    logger.flush(out, "completed")
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["status"] == "completed"
    assert len(data["steps"]) == 3


def test_runner_with_live_jsonl_sink_emits_lifecycle_and_steps(tmp_path: Path) -> None:
    live_dir = tmp_path / "live"
    sink = LiveJsonlSink(live_dir)
    model = ScriptedModel(
        [
            {"tool_call": {"name": "write_file", "args": {"path": "hi.txt", "content": "hello"}}},
            {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
            {"text": "Done."},
        ]
    )
    policy = PolicyConfig(
        tools=ToolsPolicyConfig(allowed=("read_file", "write_file")),
        budget=BudgetConfig(max_tool_calls=5, max_seconds=10.0),
    )
    runner = AgentRunner(
        model=model,
        sandbox=_NoOpSandbox(),
        policy=policy,
        workspace_store_factory=HostWorkspaceStore,
        observer=sink,
    )
    out_path = tmp_path / "trace.json"
    status = runner.run(task="Write a greeting", out_path=out_path)
    assert status == "completed"

    jsonl_files = list(live_dir.glob("*.jsonl"))
    assert len(jsonl_files) == 1
    records = [json.loads(line) for line in jsonl_files[0].read_text(encoding="utf-8").splitlines()]
    assert records[0]["kind"] == "run_start"
    assert records[0]["task"] == "Write a greeting"
    assert records[-1]["kind"] == "run_end"
    assert records[-1]["status"] == "completed"

    trace_events = [r for r in records if r["kind"] == "trace_event"]
    assert any(r["type"] == "policy_decision" and r["decision"] == "blocked" for r in trace_events)


def test_iter_live_events_incremental_and_handles_partial_lines(tmp_path: Path) -> None:
    live_dir = tmp_path / "live"
    live_dir.mkdir()
    stream_file = live_dir / "abc.jsonl"
    stream_file.write_text('{"kind":"run_start","run_id":"abc"}\n{"kind":"trace_event"', encoding="utf-8")

    offsets: dict[Path, int] = {}
    first = iter_live_events(live_dir, offsets)
    assert len(first) == 1
    assert first[0]["kind"] == "run_start"

    # Complete the partial line
    with stream_file.open("a", encoding="utf-8") as handle:
        handle.write(',"step":1}\n')

    second = iter_live_events(live_dir, offsets)
    assert len(second) == 1
    assert second[0]["kind"] == "trace_event"
    assert second[0]["step"] == 1


def test_dashboard_http_serves_html_and_sse_events(tmp_path: Path) -> None:
    live_dir = tmp_path / "live"
    sink = LiveJsonlSink(live_dir)
    sink.on_run_start("r1", "Demo task", max_tool_calls=10, max_seconds=30.0)
    sink.on_run_end("r1", "completed")

    server = create_dashboard_server(live_dir=live_dir, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "AgentBox" in html
            assert "EventSource" in html

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/events", timeout=3) as resp:
            assert resp.status == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            lines = []
            for _ in range(4):
                line = resp.readline().decode("utf-8")
                if line.startswith("data: "):
                    lines.append(json.loads(line[len("data: "):]))
            assert len(lines) == 2
            assert lines[0]["kind"] == "run_start"
            assert lines[1]["kind"] == "run_end"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
