"""AgentBox CLI argument parsing, config loading, and run dispatch."""

import argparse
import concurrent.futures
import json
import signal
import sys
import threading
from pathlib import Path
from typing import Any

from agentbox.adapters.approval import StdinApprovalPrompter
from agentbox.adapters.dashboard import run_dashboard
from agentbox.adapters.docker_sandbox import DockerSandbox
from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.adapters.live_sink import LiveJsonlSink
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.core.exceptions import AgentBoxError, ConfigValidationError
from agentbox.core.policy import load_policy
from agentbox.core.ports import RunObserver
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import PolicyConfig
from agentbox.core.trace import write_error_trace
from agentbox.redteam.harness import RedTeamRunner


def _extract_out_paths(argv: list[str]) -> list[Path]:
    """Best-effort extraction of all --out values from raw CLI args for early error traces."""
    out_paths: list[Path] = []
    seen: set[Path] = set()
    idx = 0
    while idx < len(argv):
        token = argv[idx]
        value: str | None = None
        if token == "--out" and idx + 1 < len(argv):
            value = argv[idx + 1]
            idx += 2
        elif token.startswith("--out="):
            value = token.split("=", 1)[1]
            idx += 1
        else:
            idx += 1
            continue
        if value:
            path = Path(value)
            if path not in seen:
                seen.add(path)
                out_paths.append(path)
    return out_paths


def _write_error_traces(out_paths: list[Path]) -> None:
    """Flush minimal schema-valid error traces to all valid non-directory --out paths."""
    for out_path in out_paths:
        if not out_path.is_dir():
            try:
                write_error_trace(out_path)
            except OSError:
                pass


def _load_task(task_path: Path) -> dict[str, Any]:
    try:
        raw = task_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except OSError as exc:
        raise ConfigValidationError(f"Cannot read task file '{task_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigValidationError(f"Malformed task JSON in '{task_path}': {exc}") from exc

    if not isinstance(data, dict) or "task" not in data or "script" not in data:
        raise ConfigValidationError("task.json must be an object containing 'task' and 'script'")

    workspace_files = data.get("workspace_files")
    if workspace_files is not None and not isinstance(workspace_files, dict):
        raise ConfigValidationError("'workspace_files' in task.json must be an object")

    return data


def _resolve_interactive(args: argparse.Namespace, agent_count: int) -> bool:
    """Resolve interactive mode from CLI flags, agent count, and stdin TTY state."""
    if args.interactive:
        return True
    if args.non_interactive:
        return False
    if agent_count == 1:
        isatty = getattr(sys.stdin, "isatty", None)
        return bool(isatty()) if callable(isatty) else False
    return False


def _run_single_agent(
    task_data: dict[str, Any],
    model: ScriptedModel,
    out_path: Path,
    policy: PolicyConfig,
    interactive: bool,
    prompt_lock: threading.Lock,
    cancel_event: threading.Event,
    observer: RunObserver | None = None,
) -> str:
    """Execute one agent task with its own model, sandbox, workspace, and trace."""
    runner_entered = False
    try:
        sandbox = DockerSandbox()
        prompter = StdinApprovalPrompter(interactive=interactive, lock=prompt_lock)
        runner = AgentRunner(
            model=model,
            sandbox=sandbox,
            policy=policy,
            approval_prompter=prompter,
            cancel_event=cancel_event,
            workspace_store_factory=HostWorkspaceStore,
            observer=observer,
        )
        runner_entered = True
        return runner.run(
            task=str(task_data["task"]),
            out_path=out_path,
            workspace_files=task_data.get("workspace_files"),
        )
    except Exception:
        if not runner_entered and not out_path.is_dir():
            write_error_trace(out_path)
        raise


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentbox")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Run one or more scripted agent tasks")
    run_parser.add_argument(
        "--task",
        action="append",
        required=True,
        help="Path to task.json (repeatable, paired 1:1 with --out)",
    )
    run_parser.add_argument(
        "--policy",
        required=True,
        help="Path to policy.yaml",
    )
    run_parser.add_argument(
        "--out",
        action="append",
        required=True,
        help="Path to write trace.json (repeatable, paired 1:1 with --task)",
    )
    mode_group = run_parser.add_mutually_exclusive_group()
    mode_group.add_argument("--interactive", action="store_true", help="Enable interactive approvals")
    mode_group.add_argument("--non-interactive", action="store_true", help="Disable interactive approvals")
    run_parser.add_argument("--live", action="store_true", help="Stream live trace events for the dashboard")
    run_parser.add_argument(
        "--live-dir",
        default=".agentbox-live",
        help="Directory for live JSONL event streams (default: .agentbox-live)",
    )

    redteam_parser = subparsers.add_parser("redteam", help="Run red-team attack suite sequentially")
    redteam_parser.add_argument("--dir", required=True, help="Directory containing attack subdirectories")
    redteam_parser.add_argument("--out", required=True, help="Path to write redteam_results.json")

    dash_parser = subparsers.add_parser("dashboard", help="Start read-only live observability web dashboard")
    dash_parser.add_argument("--port", type=int, default=8765, help="Port to bind on 127.0.0.1 (default: 8765)")
    dash_parser.add_argument(
        "--live-dir",
        default=".agentbox-live",
        help="Directory to watch for live JSONL event streams (default: .agentbox-live)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    raw_argv = sys.argv[1:] if argv is None else argv
    fallback_outs = _extract_out_paths(raw_argv)

    parser = _build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 2
        if code != 0 and fallback_outs and (not raw_argv or raw_argv[0] not in ("redteam", "dashboard")):
            _write_error_traces(fallback_outs)
        return code

    if args.command == "dashboard":
        try:
            run_dashboard(live_dir=Path(args.live_dir), host="127.0.0.1", port=args.port)
            return 0
        except OSError as exc:
            print(f"Error starting dashboard: {exc}", file=sys.stderr)
            return 1

    if args.command == "redteam":
        if not args.dir or not args.out:
            print("Error: --dir and --out must be non-empty paths", file=sys.stderr)
            return 2
        cancel_event = threading.Event()
        on_main_thread = threading.current_thread() is threading.main_thread()
        prev_sigint = None
        prev_sigterm = None

        def _handle_rt_signal(_signum: int, _frame: Any) -> None:
            cancel_event.set()

        if on_main_thread:
            prev_sigint = signal.signal(signal.SIGINT, _handle_rt_signal)
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_rt_signal)

        try:
            RedTeamRunner(cancel_event=cancel_event).run_suite(Path(args.dir), Path(args.out))
            return 1 if cancel_event.is_set() else 0
        except AgentBoxError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            print(f"Unexpected error: {exc}", file=sys.stderr)
            return 1
        finally:
            if on_main_thread:
                if prev_sigint is not None:
                    signal.signal(signal.SIGINT, prev_sigint)
                if prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, prev_sigterm)

    raw_tasks: list[str] = args.task or []
    raw_outs: list[str] = args.out or []
    valid_out_paths = [Path(o) for o in raw_outs if o]

    if any(not t for t in raw_tasks) or any(not o for o in raw_outs):
        _write_error_traces(valid_out_paths)
        print("Error: --task and --out must be non-empty file paths", file=sys.stderr)
        return 2

    if len(raw_tasks) != len(raw_outs) or len(raw_tasks) == 0:
        _write_error_traces(valid_out_paths)
        print(
            f"Error: --task ({len(raw_tasks)}) and --out ({len(raw_outs)}) counts must match and be >= 1",
            file=sys.stderr,
        )
        return 2

    pairs = [(Path(t), Path(o)) for t, o in zip(raw_tasks, raw_outs)]
    all_out_paths = [out_path for _, out_path in pairs]
    dispatched = False

    try:
        loaded_runs: list[tuple[dict[str, Any], ScriptedModel, Path]] = []
        for task_path, out_path in pairs:
            task_data = _load_task(task_path)
            model = ScriptedModel(task_data["script"])
            loaded_runs.append((task_data, model, out_path))
        policy = load_policy(Path(args.policy))
        interactive = _resolve_interactive(args, len(pairs))
        observer: RunObserver | None = LiveJsonlSink(Path(args.live_dir)) if args.live else None

        cancel_event = threading.Event()
        prompt_lock = threading.Lock()

        on_main_thread = threading.current_thread() is threading.main_thread()
        prev_sigint = None
        prev_sigterm = None

        def _handle_signal(_signum: int, _frame: Any) -> None:
            cancel_event.set()

        if on_main_thread:
            prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)

        dispatched = True
        errors: list[BaseException] = []
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(pairs)) as executor:
                future_to_out = {
                    executor.submit(
                        _run_single_agent,
                        task_data,
                        model,
                        out_path,
                        policy,
                        interactive,
                        prompt_lock,
                        cancel_event,
                        observer,
                    ): out_path
                    for task_data, model, out_path in loaded_runs
                }
                for future in concurrent.futures.as_completed(future_to_out):
                    out_path = future_to_out[future]
                    try:
                        future.result()
                    except Exception as exc:
                        errors.append(exc)
                        if not out_path.exists() and not out_path.is_dir():
                            write_error_trace(out_path)
                        print(f"Error in run '{out_path}': {exc}", file=sys.stderr)
        finally:
            if on_main_thread:
                if prev_sigint is not None:
                    signal.signal(signal.SIGINT, prev_sigint)
                if prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, prev_sigterm)

        if errors or cancel_event.is_set():
            return 1
        return 0
    except AgentBoxError as exc:
        if not dispatched:
            _write_error_traces(all_out_paths)
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if not dispatched:
            _write_error_traces(all_out_paths)
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1
