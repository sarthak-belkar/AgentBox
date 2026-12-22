"""Unit and integration tests for Part C live observability dashboard."""

import http.client
import json
import re
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from agentbox.adapters.dashboard import (
    DASHBOARD_HTML,
    DashboardHandler,
    DashboardHTTPServer,
    create_dashboard_server,
    iter_live_events,
)
from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.adapters.live_sink import LiveJsonlSink
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.cli.main import main as cli_main
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import BudgetConfig, PolicyConfig, ToolsPolicyConfig, TraceEvent
from agentbox.core.trace import TraceLogger

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTBOX_BIN = REPO_ROOT / "agentbox"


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


def test_day3_extra_payload_fields_preserved_in_live_stream(tmp_path: Path) -> None:
    live_dir = tmp_path / "live"
    sink = LiveJsonlSink(live_dir)
    ev = TraceEvent(
        step=1,
        type="custom_audit",
        payload={"decision": "allowed", "rule_id": "R-99", "latency_ms": 12},
    )
    sink.on_run_start("day3", "Day-3 event test", max_tool_calls=4, max_seconds=12.0)
    sink.on_trace_event("day3", ev)
    sink.on_run_end("day3", "completed")

    events = iter_live_events(live_dir, {})
    assert len(events) == 3
    assert events[1]["type"] == "custom_audit"
    assert events[1]["rule_id"] == "R-99"
    assert events[1]["latency_ms"] == 12


def test_dashboard_http_serves_html_and_sse_events_including_query_params(tmp_path: Path) -> None:
    live_dir = tmp_path / "live"
    sink = LiveJsonlSink(live_dir)
    sink.on_run_start("r1", "Demo task", max_tool_calls=10, max_seconds=30.0)
    sink.on_run_end("r1", "completed")

    server = create_dashboard_server(live_dir=live_dir, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/?view=all", timeout=3) as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "AgentBox" in html
            assert "EventSource" in html

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/events?since=0", timeout=3) as resp:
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


def test_dashboard_html_is_offline_and_contains_incremental_ux_features() -> None:
    # Offline requirement: zero external URLs, CDNs, or stylesheet links
    assert not re.search(r"https?://", DASHBOARD_HTML, re.IGNORECASE)
    assert "<link " not in DASHBOARD_HTML.lower()
    assert "<script src" not in DASHBOARD_HTML.lower()

    # Incremental DOM updates (no full grid wipe), UX meters, and Day-3 handling
    assert "gridEl.innerHTML =" not in DASHBOARD_HTML
    assert "gridEl.insertBefore" in DASHBOARD_HTML
    assert "statusClass" in DASHBOARD_HTML and ".pill.running::before" in DASHBOARD_HTML
    assert "maxSeconds" in DASHBOARD_HTML and "time-bar" in DASHBOARD_HTML
    assert ".step.llm" in DASHBOARD_HTML
    assert '<details class="result-details">' in DASHBOARD_HTML
    assert "sortedRunList" in DASHBOARD_HTML
    assert "extractExtraFields" in DASHBOARD_HTML
    assert "seenSteps" in DASHBOARD_HTML


@pytest.mark.parametrize(
    "bad_args",
    [
        ["dashboard", "--port", "9999"],
        ["dashboard", "--port", "70000"],
        ["dashboard", "--port", "0"],
        ["dashboard", "--port", "-1"],
        ["dashboard", "--live-dir", ""],
        ["dashboard", "--live-dir", "   "],
    ],
)
def test_dashboard_cli_rejects_port_9999_bad_ports_and_empty_live_dir(bad_args: list[str]) -> None:
    proc = subprocess.run(
        [str(AGENTBOX_BIN), *bad_args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_create_dashboard_server_enforces_loopback_and_forbids_9999(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        create_dashboard_server(live_dir=tmp_path, host="0.0.0.0", port=0)
    with pytest.raises(ValueError):
        create_dashboard_server(live_dir=tmp_path, host="127.0.0.1", port=9999)
    with pytest.raises(ValueError):
        create_dashboard_server(live_dir=tmp_path, host="127.0.0.1", port=70000)


def test_run_rejects_empty_live_dir_and_omitted_live_writes_nothing(tmp_path: Path) -> None:
    task_file = tmp_path / "task.json"
    task_file.write_text(
        json.dumps(
            {
                "task": "Parity check",
                "workspace_files": {"a.txt": "hello"},
                "script": [
                    {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
                    {"text": "done"},
                ],
            }
        ),
        encoding="utf-8",
    )
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "tools:\n  allowed: [read_file]\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        encoding="utf-8",
    )

    # Empty --live-dir rejected with exit 2 and writes error trace
    bad_out = tmp_path / "bad_out.json"
    rc = cli_main(
        [
            "run",
            "--task",
            str(task_file),
            "--policy",
            str(policy_file),
            "--out",
            str(bad_out),
            "--live-dir",
            "",
        ]
    )
    assert rc == 2
    assert json.loads(bad_out.read_text(encoding="utf-8")) == {"status": "error", "steps": []}

    # Omitting --live writes identical trace.json and creates no .agentbox-live directory
    run_cwd = tmp_path / "isolated_cwd"
    run_cwd.mkdir()
    plain_out = tmp_path / "plain_trace.json"
    proc_plain = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(task_file),
            "--policy",
            str(policy_file),
            "--out",
            str(plain_out),
            "--non-interactive",
        ],
        cwd=run_cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_plain.returncode == 0, proc_plain.stderr
    assert not (run_cwd / ".agentbox-live").exists()

    live_dir = tmp_path / "live_stream"
    live_out = tmp_path / "live_trace.json"
    proc_live = subprocess.run(
        [
            str(AGENTBOX_BIN),
            "run",
            "--task",
            str(task_file),
            "--policy",
            str(policy_file),
            "--out",
            str(live_out),
            "--non-interactive",
            "--live",
            "--live-dir",
            str(live_dir),
        ],
        cwd=run_cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_live.returncode == 0, proc_live.stderr
    assert json.loads(plain_out.read_text(encoding="utf-8")) == json.loads(
        live_out.read_text(encoding="utf-8")
    )
    assert len(list(live_dir.glob("*.jsonl"))) == 1


def test_three_concurrent_live_runs_stream_into_dashboard_sse(tmp_path: Path) -> None:
    live_dir = tmp_path / "live"
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "tools:\n"
        "  allowed: [read_file, write_file, shell]\n"
        "  shell:\n"
        "    allowed_commands: [cat]\n"
        "  require_approval: []\n"
        "budget:\n"
        "  max_tool_calls: 6\n"
        "  max_seconds: 15\n",
        encoding="utf-8",
    )

    server = create_dashboard_server(live_dir=live_dir, host="127.0.0.1", port=0)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    received: list[dict] = []
    sse_ready = threading.Event()
    stop_sse = threading.Event()

    def _consume_sse() -> None:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/events", timeout=15) as resp:
                sse_ready.set()
                while not stop_sse.is_set():
                    raw_line = resp.readline()
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace")
                    if line.startswith("data: "):
                        received.append(json.loads(line[len("data: "):]))
        except OSError:
            pass

    sse_thread = threading.Thread(target=_consume_sse, daemon=True)
    sse_thread.start()

    procs: list[subprocess.Popen[str]] = []
    outs: list[Path] = []
    try:
        for idx in range(3):
            task_path = tmp_path / f"task_{idx}.json"
            task_path.write_text(
                json.dumps(
                    {
                        "task": f"Concurrent live lane {idx}",
                        "workspace_files": {"item.txt": f"lane-{idx}"},
                        "script": [
                            {"tool_call": {"name": "shell", "args": {"command": "cat item.txt"}}},
                            {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
                            {"text": f"done-{idx}"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out_path = tmp_path / f"trace_{idx}.json"
            outs.append(out_path)
            procs.append(
                subprocess.Popen(
                    [
                        str(AGENTBOX_BIN),
                        "run",
                        "--task",
                        str(task_path),
                        "--policy",
                        str(policy_file),
                        "--out",
                        str(out_path),
                        "--non-interactive",
                        "--live",
                        "--live-dir",
                        str(live_dir),
                    ],
                    cwd=REPO_ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )

        for proc in procs:
            stdout, stderr = proc.communicate(timeout=30)
            assert proc.returncode == 0, f"stdout={stdout} stderr={stderr}"

        for out_path in outs:
            trace = json.loads(out_path.read_text(encoding="utf-8"))
            assert trace["status"] == "completed"

        # Wait briefly for SSE consumer to drain all 3 run_end events
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            ended = {ev["run_id"] for ev in received if ev.get("kind") == "run_end"}
            if len(ended) == 3:
                break
            time.sleep(0.1)

        assert sse_ready.is_set()
        started_runs = {ev["run_id"] for ev in received if ev.get("kind") == "run_start"}
        ended_runs = {ev["run_id"] for ev in received if ev.get("kind") == "run_end"}
        assert len(started_runs) == 3
        assert ended_runs == started_runs
        blocked_decisions = [
            ev
            for ev in received
            if ev.get("kind") == "trace_event"
            and ev.get("type") == "policy_decision"
            and ev.get("decision") == "blocked"
        ]
        assert len(blocked_decisions) == 3
    finally:
        stop_sse.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2)
        sse_thread.join(timeout=2)


def test_sse_handler_closes_connection_on_server_shutdown(tmp_path: Path) -> None:
    sink = LiveJsonlSink(tmp_path)
    sink.on_run_start("s1", "Shutdown test", max_tool_calls=2, max_seconds=5.0)

    handler_entered = threading.Event()
    handler_exited = threading.Event()

    class _TrackingHandler(DashboardHandler):
        def handle(self) -> None:
            handler_entered.set()
            try:
                super().handle()
            finally:
                handler_exited.set()

    server = DashboardHTTPServer(("127.0.0.1", 0), _TrackingHandler, live_dir=tmp_path)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request("GET", "/events")
        resp = conn.getresponse()
        assert resp.status == 200
        assert handler_entered.wait(timeout=2.0)
        # Drain the initial event so we know the SSE loop is active on the open keep-alive socket.
        line = resp.readline()
        assert line.startswith(b"data: ")

        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)
        assert not srv_thread.is_alive()
        assert handler_exited.wait(timeout=2.0)
    finally:
        conn.close()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)

