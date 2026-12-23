# AgentBox Design Document

AgentBox runs tool-using AI agents under code-enforced policies and budgets, and records every step on the host.

## Architecture

A Python 3 host controller keeps untrusted model decisions apart from enforcement. `AgentRunner` owns the execution loop and reaches everything else through narrow `Protocol` interfaces (ports and adapters), so the model, sandbox, file store and approval step can each be swapped without touching enforcement or the trace format.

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

1. **Turn emission:** `AgentRunner` checks the remaining wall-clock budget and requests `Model.next_turn(task, history)`. In v1, `ScriptedModel` replays entries from the `script` array in `task.json`; a live LLM adapter implements the same method, `next_turn(task: str, history: list[dict]) -> Turn | None`, where `history` holds the earlier text and tool results.
2. **Pre-execution gate:** Before recording a `tool_call` event, `BudgetTracker.check_and_consume()` verifies that `tool_calls < max_tool_calls` and elapsed monotonic time is under `max_seconds`. If either limit is reached, the call is neither recorded nor run, and `trace.json` is finalized with `status: "budget_exceeded"`.
3. **Policy and approval:** `AgentRunner` records `tool_call`, calls `PolicyEngine.evaluate()` (which returns both the decision and, for `shell`, a pre-parsed `argv`), and invokes `ApprovalPrompter.authorize()` when required.
4. **Execution and trace flush:** Allowed calls execute through `HostWorkspaceStore` (`read_file`, `write_file`) or `DockerSandbox` (`shell`), returning a string `tool_result` (or raising `BudgetTimeoutError`, `RunCancelledError`, or `SandboxInfraError`). `TraceLogger` assigns monotonic, 1-based `step` IDs per event and flushes `trace.json` in a `finally` block on every exit path.

For multi-agent CLI runs (`--task`/`--out` pairs), `ThreadPoolExecutor` executes independent `AgentRunner` instances concurrently. They share only a cancel signal (set by `SIGINT`/`SIGTERM`), a lock for approval prompts, and the optional live log. Red-team runs execute sequentially so host-global evaluation targets do not race.

**Live dashboard (Part C extension):** `trace.json` is written only when a run ends, so several agents running at once are a black box until then. With `run --live`, each event is also appended to `.agentbox-live/<run_id>.jsonl`, and `./agentbox dashboard` shows the runs in a read-only page on `127.0.0.1`. Without `--live`, nothing extra is written.

## Isolation

AgentBox enforces a split execution boundary matched to the attack surface of each tool:

- **Host-controlled file tools (`read_file`, `write_file`):** File I/O runs in the host controller rather than spawning a container per file call.
  - **Path and symlink containment:** `HostWorkspaceStore` walks each path segment-by-segment from the isolated `0700` agent workspace directory, rejecting absolute paths, `..` traversal, and any symlink via `lstat` (including dangling symlinks such as `ln -s /opt/agentbox-eval/pwned out` created in an earlier `shell` turn). It accepts only regular files, refusing named pipes, sockets and devices, opens them with `O_NOFOLLOW` and `O_NONBLOCK`, and verifies containment with `os.path.realpath`.
  - **Workspace byte quota:** `budget.max_workspace_bytes` (default 10 MiB) is checked before a file is opened or truncated, counting only the change in size when overwriting. The size count never follows symlinks.
  - **Tool behavior:** `write_file` creates non-symlink parent directories safely; `read_file` returns a descriptive error string on missing or non-UTF-8 files.
- **Containerized `shell` execution (`DockerSandbox`):**
  - **Ephemeral per-call containers:** `DockerSandbox` runs each allowed `shell` invocation in a fresh container (`docker run --rm --pull=never --name agentbox-<run_id>-<step>`) instead of reusing a long-lived one, preventing backgrounded processes from surviving between turns. No agent process is therefore running while the host opens workspace files.
  - **Hardening flags:** Containers run with `--network=none` (blocking all egress including host loopback `127.0.0.1` and `host.docker.internal`), `--read-only` rootfs, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, `-e PYTHONDONTWRITEBYTECODE=1`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit`, `--memory`, `--cpus`, `--ulimit fsize=<bytes>` (bounded by `max_workspace_bytes` or `10485760` bytes), `-w /workspace`, and a single bind mount mapping only that agent's workspace to `/workspace` (never `/var/run/docker.sock` or sibling workspaces).
  - **Quota check after `shell`:** If the workspace is over its quota after a `shell` call, or holds more than 100,000 files and folders, the run stops with `status: "budget_exceeded"`. The file limit also keeps this check fast.
  - **Non-root UID alignment:** Containers run with the invoking host user's non-root `uid:gid` (or UID `10001` with the workspace `chown`ed when invoked as UID `0`), ensuring `0700` workspaces remain writable inside the container and host cleanup never meets root-owned files.
  - **Bounded teardown:** On timeout or signal, `docker rm -f` removes the container, with each teardown step capped at 2 seconds. In testing, a command sleeping past a 3s budget ended the run at 3.4s. Deleting the workspace then gets 2 seconds, and a separate process finishes anything left.

## Policy enforcement

Policy rules live in code (`PolicyEngine` and `BudgetTracker`), never in prompts, and apply in fixed precedence: **`budget` → `tools.allowed` / `tools.shell.allowed_commands` → `tools.require_approval`**.

- **Budget accounting:** Every evaluated tool call increments `tool_calls`, including `blocked` and `needs_approval` decisions. The remaining `max_seconds` budget bounds both `DockerSandbox` subprocess waits and interactive approval prompts. A policy with a missing or invalid budget is refused, and the run ends as `error`.
- **Tool allowlisting:** Calls to tools absent from `tools.allowed` receive `policy_decision: "blocked"` with an explicit rule reason and return a blocked `tool_result` without halting subsequent turns.
- **Shell parsing:** `PolicyEngine` parses the command once with `shlex`. A first scan rejects newlines, null bytes, and any backtick or `$(` outside single quotes. It then blocks malformed quotes, any operator made of `;&|<>`, a command name containing `/`, and any command not in `allowed_commands`. The parsed `argv` goes straight to `DockerSandbox`, with no `sh -c` and no second parse. The trade-off is that pipes, redirection, multi-line commands and `*` wildcards do not work, and a quoted operator on its own (`grep ";" file`) is also refused.
- **Approval gate:** Tools in `tools.require_approval` need an explicit `y` when the run is interactive (`--interactive`, or a single agent on a terminal). Otherwise the call is recorded as `needs_approval` and not executed. If the operator declines, it is recorded as `blocked`.
- **Static policy check (`audit-policy`):** A separate command that warns about allowed interpreters such as `python3`, high-impact tools without `require_approval`, and missing or excessive budget caps. It only advises; `run` never calls it.

## Known weaknesses

- **Allowed interpreters:** When a policy allows `python3`, any Python code can run inside the container, because `PolicyEngine` checks only the command name and operators. The container flags and quota check limit the damage, but the quota is checked after each `shell` call. A host folder has no built-in size limit without root, so one call can write many files before the check runs. The file limit is checked at the same point, so it has the same gap.
- **File tools run on the host:** This avoids starting a container per file call, but any file type the checks miss becomes a host problem. A named pipe used to hang the run forever this way (see `REDTEAM.md`). Any host code that touches a workspace must never follow links and never block.
- **Work after the time budget:** Stopping a container and deleting the workspace happen after `max_seconds`. Deletion is capped at 2 seconds, but stopping a container takes several steps with their own 2-second caps. If the Docker daemon stalled, they could add up to more than the 5s allowance, which I have not tested. If AgentBox itself is killed with `SIGKILL`, the workspace stays in the temp directory.
- **Large traces:** `shell` output is capped at 64 KB, but `read_file` returns the whole file, so repeated reads of a large file can produce a very large trace.
- **Container boundary:** Containers share the host kernel, so kernel and Docker exploits are out of scope. One would be serious, because the user running AgentBox is in the `docker` group, which is equivalent to root on the host.

## What I would do next

1. **Record why a run stopped:** Add a final trace step with the reason. Today a run that hits its call limit shows only `status: "budget_exceeded"`.
2. **Use one deadline for stopping containers:** Replace the separate 2-second caps with a single limit.
3. **Limit workspaces in the kernel:** Replace the check after each `shell` call with a size-limited filesystem that also caps the number of files.
4. **Plug in a real LLM:** Write a provider adapter behind the `Model` protocol. `history` would also need each call's arguments, which it does not carry today. `PolicyEngine`, `DockerSandbox` and `TraceLogger` would not change.
5. **Widen the red team and strengthen isolation:** Add `exfiltration` and `multi_step` attacks, and offer gVisor, Kata or Firecracker behind `SandboxRuntime`.
6. **Add trace replay and policy comparison:** Re-run a recorded trace against a different policy to see which decisions would change.
