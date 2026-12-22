"""Read-only HTTP + SSE live observability dashboard for AgentBox runs."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AgentBox — Live Observability</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #131a26;
    --surface-2: #192233;
    --border: #243044;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --green: #22c55e;
    --green-bg: rgba(34, 197, 94, 0.14);
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.14);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.14);
    --blue: #3b82f6;
    --blue-bg: rgba(59, 130, 246, 0.14);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 20px;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--surface-2);
  }
  .pill.live { color: var(--green); border-color: rgba(34,197,94,0.4); background: var(--green-bg); }
  .pill.warn { color: var(--amber); border-color: rgba(245,158,11,0.4); background: var(--amber-bg); }
  .pill.err { color: var(--red); border-color: rgba(239,68,68,0.4); background: var(--red-bg); }
  .pill.info { color: var(--blue); border-color: rgba(59,130,246,0.4); background: var(--blue-bg); }
  .stats { display: flex; gap: 10px; align-items: center; font-size: 13px; color: var(--muted); }
  main { padding: 20px; }
  .empty {
    text-align: center;
    padding: 64px 20px;
    border: 1px dashed var(--border);
    border-radius: 12px;
    color: var(--muted);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
    gap: 16px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    max-height: 75vh;
  }
  .card-head {
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--surface-2);
  }
  .card-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .run-id { font-family: var(--mono); font-size: 12px; color: var(--muted); }
  .task-title { margin: 6px 0 8px; font-size: 14px; font-weight: 600; line-height: 1.35; }
  .meta { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .bar-wrap { height: 5px; background: var(--bg); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--blue); transition: width 0.2s ease; }
  .steps {
    padding: 12px 14px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .step {
    border-left: 3px solid var(--border);
    background: var(--bg);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 12.5px;
  }
  .step.allowed { border-left-color: var(--green); }
  .step.blocked { border-left-color: var(--red); }
  .step.needs_approval { border-left-color: var(--amber); }
  .step.tool_call { border-left-color: var(--blue); }
  .step-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; }
  .step-type { font-family: var(--mono); font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--muted); }
  .step-body { font-family: var(--mono); font-size: 12px; white-space: pre-wrap; word-break: break-word; color: var(--text); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>AgentBox</span>
    <span id="conn-pill" class="pill warn">CONNECTING</span>
  </div>
  <div class="stats">
    <span class="pill" id="stat-runs">0 runs</span>
    <span class="pill info" id="stat-active">0 running</span>
    <span class="pill err" id="stat-blocked">0 blocked</span>
  </div>
</header>
<main>
  <div id="empty" class="empty">
    Waiting for live runs... Start an agent with <code>./agentbox run --task ... --policy ... --out ... --live</code>
  </div>
  <div id="grid" class="grid"></div>
</main>
<script>
const runs = new Map();
const gridEl = document.getElementById("grid");
const emptyEl = document.getElementById("empty");
const connPill = document.getElementById("conn-pill");
const statRuns = document.getElementById("stat-runs");
const statActive = document.getElementById("stat-active");
const statBlocked = document.getElementById("stat-blocked");

function statusClass(status) {
  if (status === "running") return "info";
  if (status === "completed") return "live";
  if (status === "budget_exceeded" || status === "stopped") return "warn";
  return "err";
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function formatStep(ev) {
  let cls = ev.type || "";
  let badge = "";
  let body = "";
  if (ev.type === "llm") {
    body = ev.output || "";
  } else if (ev.type === "tool_call") {
    body = `${ev.tool}(${JSON.stringify(ev.args || {})})`;
  } else if (ev.type === "policy_decision") {
    cls = ev.decision || "policy_decision";
    const pcls = ev.decision === "allowed" ? "live" : (ev.decision === "blocked" ? "err" : "warn");
    badge = `<span class="pill ${pcls}">${escapeHtml(ev.decision || "")}</span>`;
    body = ev.reason || "";
  } else if (ev.type === "tool_result") {
    const raw = String(ev.result || "");
    body = raw.length > 400 ? raw.slice(0, 400) + "\\n... (truncated)" : raw;
  } else {
    const copy = Object.assign({}, ev);
    delete copy.kind; delete copy.ts; delete copy.run_id; delete copy.step; delete copy.type;
    body = JSON.stringify(copy);
  }
  return `<div class="step ${escapeHtml(cls)}">
    <div class="step-head">
      <span class="step-type">#${ev.step ?? "?"} ${escapeHtml(ev.type || "event")}</span>
      ${badge}
    </div>
    <div class="step-body">${escapeHtml(body)}</div>
  </div>`;
}

function render() {
  const list = Array.from(runs.values());
  emptyEl.style.display = list.length ? "none" : "block";
  let active = 0;
  let blocked = 0;
  for (const r of list) {
    if (r.status === "running") active++;
    blocked += r.blockedCount;
  }
  statRuns.textContent = `${list.length} run${list.length === 1 ? "" : "s"}`;
  statActive.textContent = `${active} running`;
  statBlocked.textContent = `${blocked} blocked`;

  gridEl.innerHTML = list.map(r => {
    const maxCalls = r.maxToolCalls || 0;
    const pct = maxCalls > 0 ? Math.min(100, Math.round((r.toolCalls / maxCalls) * 100)) : 0;
    const elapsed = r.endedAt
      ? (r.endedAt - r.startedAt).toFixed(1)
      : (Date.now() / 1000 - r.startedAt).toFixed(1);
    const budgetText = maxCalls > 0 ? `${r.toolCalls}/${maxCalls} tool calls` : `${r.toolCalls} tool calls`;
    return `<section class="card">
      <div class="card-head">
        <div class="card-top">
          <span class="run-id">run:${escapeHtml(r.runId)}</span>
          <span class="pill ${statusClass(r.status)}">${escapeHtml(r.status)}</span>
        </div>
        <div class="task-title">${escapeHtml(r.task || "(untitled task)")}</div>
        <div class="meta"><span>${budgetText}</span><span>${elapsed}s</span></div>
        <div class="bar-wrap"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>
      <div class="steps">${r.steps.map(formatStep).join("")}</div>
    </section>`;
  }).join("");
}

function ensureRun(runId, ts) {
  if (!runs.has(runId)) {
    runs.set(runId, {
      runId,
      task: "",
      status: "running",
      maxToolCalls: null,
      toolCalls: 0,
      blockedCount: 0,
      startedAt: ts || Date.now() / 1000,
      endedAt: null,
      steps: [],
    });
  }
  return runs.get(runId);
}

function handleEvent(ev) {
  const run = ensureRun(ev.run_id || "unknown", ev.ts);
  if (ev.kind === "run_start") {
    run.task = ev.task || run.task;
    run.maxToolCalls = ev.max_tool_calls ?? run.maxToolCalls;
    run.startedAt = ev.ts || run.startedAt;
    run.status = "running";
  } else if (ev.kind === "run_end") {
    run.status = ev.status || "completed";
    run.endedAt = ev.ts || Date.now() / 1000;
  } else if (ev.kind === "trace_event") {
    run.steps.push(ev);
    if (ev.type === "tool_call") run.toolCalls++;
    if (ev.type === "policy_decision" && ev.decision === "blocked") run.blockedCount++;
  }
  render();
}

const es = new EventSource("/events");
es.onopen = () => { connPill.className = "pill live"; connPill.textContent = "LIVE"; };
es.onerror = () => { connPill.className = "pill warn"; connPill.textContent = "RECONNECTING"; };
es.onmessage = (msg) => {
  try { handleEvent(JSON.parse(msg.data)); } catch (_) {}
};
setInterval(() => {
  for (const r of runs.values()) {
    if (r.status === "running") { render(); break; }
  }
}, 500);
</script>
</body>
</html>
"""


def iter_live_events(live_dir: Path, offsets: dict[Path, int]) -> list[dict[str, Any]]:
    """Read newly appended complete JSONL records from all files in live_dir."""
    if not live_dir.exists():
        return []

    records: list[dict[str, Any]] = []
    for path in sorted(live_dir.glob("*.jsonl")):
        offset = offsets.get(path, 0)
        try:
            with path.open("r", encoding="utf-8") as handle:
                handle.seek(offset)
                while True:
                    line = handle.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        # Partial line still being written; rewind and retry next poll.
                        handle.seek(offset)
                        break
                    offset = handle.tell()
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        parsed = json.loads(stripped)
                        if isinstance(parsed, dict):
                            records.append(parsed)
                    except json.JSONDecodeError:
                        continue
                offsets[path] = offset
        except OSError:
            continue
    return records


class DashboardHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying live_dir and a shutdown stop_event."""

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        live_dir: Path,
    ) -> None:
        self.live_dir = live_dir
        self.stop_event = threading.Event()
        super().__init__(server_address, handler_cls)

    def shutdown(self) -> None:
        self.stop_event.set()
        super().shutdown()


class DashboardHandler(BaseHTTPRequestHandler):
    """Serves the self-contained dashboard HTML and /events SSE stream."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress default stderr access logging."""
        return

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            body = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            server: DashboardHTTPServer = self.server  # type: ignore[assignment]
            offsets: dict[Path, int] = {}
            last_keepalive = time.monotonic()

            try:
                while not server.stop_event.is_set():
                    events = iter_live_events(server.live_dir, offsets)
                    if events:
                        payload = "".join(
                            f"data: {json.dumps(ev, separators=(',', ':'))}\n\n"
                            for ev in events
                        ).encode("utf-8")
                        self.wfile.write(payload)
                        self.wfile.flush()
                        last_keepalive = time.monotonic()
                    elif time.monotonic() - last_keepalive >= 5.0:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_keepalive = time.monotonic()
                    server.stop_event.wait(0.2)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


def create_dashboard_server(
    live_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> DashboardHTTPServer:
    """Create a configured DashboardHTTPServer bound to host:port."""
    live_dir.mkdir(parents=True, exist_ok=True)
    return DashboardHTTPServer((host, port), DashboardHandler, live_dir=live_dir)


def run_dashboard(
    live_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    """Start the dashboard server and block until interrupted."""
    server = create_dashboard_server(live_dir=live_dir, host=host, port=port)
    actual_port = server.server_address[1]
    print(f"AgentBox live dashboard running at http://{host}:{actual_port}/ (watching {live_dir})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop_event.set()
        server.server_close()
