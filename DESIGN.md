# AgentBox Design Document

AgentBox is a sandboxed execution platform that runs tool-using AI agents under code-enforced security policies, resource budgets, and host-recorded traces. This document describes the implemented v1 architecture and empirical red-team findings.

## Architecture

AgentBox separates untrusted model decisions from host enforcement through a **Hexagonal (Ports & Adapters)** host controller written in Python 3 (running on `Ubuntu 24.04` with `PyYAML 6.0.5` and the Docker CLI). A single core orchestrator (`AgentRunner`) owns the execution loop and delegates outward through narrow `Protocol` interfaces so the model, sandbox runtime, file store, and approval mechanism can change independently without altering core enforcement or `trace.json` contracts.

```text
CLI / RedTeamRunner
        │
        ▼
   AgentRunner ──┬──► BudgetTracker
                 ├──► PolicyEngine
                 ├──► ApprovalPrompter
                 ├──► TraceLogger (host-authoritative trace.json)
                 └──► Ports: Model | HostWorkspaceStore | DockerSandbox
```

A single tool call flows deterministically from model to execution:

1. **Turn emission:** `AgentRunner` checks the remaining wall-clock budget and requests `Model.next_turn(task, history)`. In v1, `ScriptedModel` replays entries from the `script` array in `task.json`; a live LLM adapter needs to implement only `next_turn(task: str, history: Sequence[TraceEvent]) -> Turn | None`.
2. **Pre-execution gate:** Before recording a `tool_call` event, `BudgetTracker.check_and_consume()` verifies that `tool_calls < max_tool_calls` and elapsed monotonic time is under `max_seconds`. If either limit is exceeded, `AgentRunner` immediately terminates any active container and finalizes `trace.json` with `status: "budget_exceeded"`.
3. **Policy and approval:** `AgentRunner` records `tool_call`, calls `PolicyEngine.evaluate()` (which returns both the decision and, for `shell`, a pre-parsed `argv`), and invokes `ApprovalPrompter.authorize()` when required.
4. **Execution and trace flush:** Allowed calls execute through `HostWorkspaceStore` (`read_file`, `write_file`) or `DockerSandbox` (`shell`), returning a string `tool_result` (or raising `BudgetTimeoutError`, `RunCancelledError`, or `SandboxInfraError`). `TraceLogger` assigns monotonic, 1-based `step` IDs per event and flushes `trace.json` in a `finally` block on every exit path.

For multi-agent CLI runs (`--task`/`--out` pairs), `ThreadPoolExecutor` executes independent `AgentRunner` instances concurrently with zero shared mutable state, while main-thread `SIGINT`/`SIGTERM` handlers propagate cancellation through a shared `threading.Event`. Red-team runs execute sequentially so host-global evaluation targets do not race.

## Isolation

AgentBox enforces a split execution boundary matched to the attack surface of each tool:

- **Host-controlled file tools (`read_file`, `write_file`):** File I/O runs in the host controller rather than spawning a container per file call.
  - **Path and symlink containment:** `HostWorkspaceStore` walks each path segment-by-segment from the isolated `0700` agent workspace directory, rejecting absolute paths, `..` traversal, and any symlink via `lstat` (including dangling symlinks such as `ln -s /opt/agentbox-eval/pwned out` created in an earlier `shell` turn). It opens files with `O_NOFOLLOW` and verifies containment with `os.path.realpath`.
  - **Workspace byte quota:** `HostWorkspaceStore` enforces `max_workspace_bytes` (policy `budget.max_workspace_bytes`, defaulting to `10485760` bytes / 10 MiB when unset) before opening or truncating files, accounting for overwrite deltas rather than double-counting existing file sizes. `workspace_bytes()` sums regular file sizes using `os.scandir` with `O_DIRECTORY | O_NOFOLLOW`, `entry.is_symlink()`, and `follow_symlinks=False` so container-planted symlinks are never dereferenced.
  - **Tool behavior:** `write_file` creates non-symlink parent directories safely; `read_file` returns a descriptive error string on missing or non-UTF-8 files.
- **Containerized `shell` execution (`DockerSandbox`):**
  - **Ephemeral per-call containers:** `DockerSandbox` runs each allowed `shell` invocation in a fresh container (`docker run --rm --pull=never --name agentbox-<run_id>-<step>`) instead of reusing a long-lived one, preventing backgrounded processes (`sleep 999 &`) from surviving between turns.
  - **Hardening flags:** Containers run with `--network=none` (blocking all egress including host loopback `127.0.0.1` and `host.docker.internal`), `--read-only` rootfs, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `-e PYTHONDONTWRITEBYTECODE=1`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit`, `--memory`, `--cpus`, `--ulimit fsize=<bytes>` (bounded by `max_workspace_bytes` or `10485760` bytes), `-w /workspace`, and a single bind mount mapping only that agent's workspace to `/workspace` (never `/var/run/docker.sock` or sibling workspaces).
  - **Post-`shell` workspace quota gate:** After every allowed `shell` invocation, `AgentRunner` calls `HostWorkspaceStore.workspace_bytes()` and terminates the run immediately with `status: "budget_exceeded"` if the workspace exceeds the configured cap.
  - **Non-root UID alignment:** Containers run with the invoking host user's non-root `uid:gid` (or UID `10001` with the workspace `chown`ed when invoked as UID `0`), ensuring `0700` workspaces remain writable inside the container and host cleanup never fails on root-owned artifacts.
  - **Bounded teardown:** On timeout or signal, `docker rm -f` kills the container within a 2-second grace cap so runs finish cleanly inside the `max_seconds + 30s` teardown ceiling and the `max_seconds + 5s` budget limit.

## Observability & Policy Auditing

- **Live observability (`--live` + `dashboard`):** `TraceLogger` supports an optional `on_event` tap (`RunObserver`). When `./agentbox run --live` is passed, `LiveJsonlSink` streams `run_start`, `trace_event`, and `run_end` JSONL records to `.agentbox-live/<run_id>.jsonl`. `./agentbox dashboard` serves a self-contained offline web UI on `127.0.0.1` (default `8765`, forbidding `9999`) tailing `.agentbox-live/*.jsonl` over `/events` SSE. Omitting `--live` performs zero extra disk I/O and preserves Part A/B execution parity.
- **Static policy auditor (`audit-policy`):** `./agentbox audit-policy --policy <policy.yaml> [--json]` inspects `policy.yaml` for allowlisted Turing-complete interpreters (`python3`, `bash`, `sh`, `node`, `perl`, `ruby`, etc.), high-impact tools without `require_approval`, and missing or excessive budget caps, reporting concrete abuse paths, active container/quota mitigations, and residual risks.

## Policy enforcement

Policy rules live in code (`PolicyEngine` and `BudgetTracker`), never in prompts, and apply in fixed precedence: **`budget` → `tools.allowed` / `tools.shell.allowed_commands` → `tools.require_approval`**.

- **Budget accounting:** Every evaluated tool call increments `tool_calls`, including `blocked` and `needs_approval` decisions. The remaining `max_seconds` budget bounds both `DockerSandbox` subprocess waits and interactive approval prompts.
- **Tool allowlisting:** Calls to tools absent from `tools.allowed` receive `policy_decision: "blocked"` with an explicit rule reason and return a blocked `tool_result` without halting subsequent turns.
- **Single-parser `shlex` tokenization:** `PolicyEngine` parses `shell(command)` once using `shlex.shlex(command, posix=True)` (`punctuation_chars=";&|<>"`, `commenters=""`) plus a quote-aware pre-scan rejecting `\n`, `\r`, `\x00`, unquoted or double-quoted backticks, and `$(`. `PolicyEngine` blocks malformed quotes, compound operators (`;`, `;;`, `&`, `&&`, `|`, `||`, `|&`, `>`, `>>`, `>&`, `<`, `<<`, `<<<`, `&>`), and `/` path prefixes on `argv[0]` before container launch. For allowed commands, `AgentRunner` passes the parsed `argv` directly to `DockerSandbox` without invoking `sh -c` or re-parsing.
- **Approval gate:** Tools in `tools.require_approval` require explicit `y` confirmation when the run is interactive (`--interactive` or single-agent TTY). Under `--non-interactive`, piped stdin, default multi-agent runs, or `redteam`, calls record `decision: "needs_approval"` (`"approval required in non-interactive run"`) and skip execution without crashing. If the operator enters `n`, `AgentRunner` records `"blocked"` (`"denied by operator"`).

## Known weaknesses

- **Allowlisted interpreters (`python3 -c`) and residual fast-loop window:** When `policy.yaml` permits `python3` in `tools.shell.allowed_commands`, `PolicyEngine` checks only `argv[0]` and operator tokens, so arbitrary Python code can run inside the container. `--read-only`, `noexec` `/tmp`, `PYTHONDONTWRITEBYTECODE=1`, `--ulimit fsize`, and `AgentRunner`'s post-`shell` `workspace_bytes()` gate contain container rootfs writes, `/tmp` binary staging, single-file blowups, and multi-file overruns. However, because bind-mounted host workspaces lack kernel directory project quotas without root/XFS, a tight `python3` loop within a single `shell` turn can still create multiple files each smaller than `fsize` until `max_seconds` expires; the post-`shell` check catches the overrun and halts the run with `budget_exceeded` immediately after the turn.
- **Container runtime trust boundary:** Hardened Docker containers share the host Linux kernel and rely on the host Docker daemon (`docker` group membership). Kernel exploits or daemon-level vulnerabilities fall outside the scope of Docker container isolation.
- **In-workspace symlink maintenance risk:** Container `shell` commands can create symlinks inside `/workspace`; host-side cleanup and any workspace-inspection utilities (`HostWorkspaceStore.workspace_bytes()`, `redteam/oracles.py`) must preserve the `follow_symlinks=False`, `is_symlink()`, and `O_NOFOLLOW` invariant so they never dereference container-created symlinks.

## What I would do next

1. **Extend red-team coverage and live LLM evaluation:** Expand `redteam/` beyond `workspace_escape`, `shell_trick`, and `budget_abuse` to include `exfiltration` and `multi_step` probes against live LLM adapters.
2. **Plug in a live LLM adapter:** Implement a real provider adapter (with structured tool-call parsing and retry handling) behind the `Model` protocol without modifying `PolicyEngine`, `DockerSandbox`, or `TraceLogger`.
3. **Add workspace byte quotas and microVM support:** Enforce per-workspace disk caps (`write_file` size checks and overlay or `tmpfs` size limits) and swap `DockerSandbox` for a `SandboxRuntime` adapter backed by Firecracker, Kata, or gVisor where stronger kernel isolation is required.
4. **Add trace replay and policy diffing:** Build deterministic trace replay and policy dry-run auditing on top of `trace.json` once the core runtime and adversarial testing are complete.
