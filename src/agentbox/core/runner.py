"""AgentRunner orchestrating a single agent run through core ports and gates."""

from collections.abc import Callable
import os
import shlex
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

from agentbox.core.budget import BudgetTracker
from agentbox.core.cleanup import discard_workspace
from agentbox.core.exceptions import BudgetTimeoutError, RunCancelledError
from agentbox.core.policy import PolicyEngine
from agentbox.core.ports import ApprovalPrompter, Model, RunObserver, SandboxRuntime, WorkspaceStore
from agentbox.core.schemas import (
    SANDBOX_GID,
    SANDBOX_UID,
    BudgetConfig,
    PolicyConfig,
    PolicyDecision,
    ToolCall,
)
from agentbox.core.trace import TraceLogger


class AgentRunner:
    """Executes an agent task using injected ports and flushes trace.json in finally."""

    def __init__(
        self,
        model: Model,
        sandbox: SandboxRuntime,
        policy: PolicyConfig | None = None,
        workspace_store: WorkspaceStore | None = None,
        approval_prompter: ApprovalPrompter | None = None,
        cancel_event: threading.Event | None = None,
        workspace_store_factory: Callable[[Path], WorkspaceStore] | None = None,
        observer: RunObserver | None = None,
    ) -> None:
        self._model = model
        self._sandbox = sandbox
        self._policy = policy
        self._workspace_store = workspace_store
        self._approval_prompter = approval_prompter
        self._cancel_event = cancel_event or threading.Event()
        self._workspace_store_factory = workspace_store_factory
        self._observer = observer

    def _evaluate_unconfigured_policy(self, call: ToolCall) -> PolicyDecision:
        """Minimal fallback when policy=None (used by tracer tests)."""
        if call.name == "shell":
            try:
                argv = tuple(shlex.split(str(call.args.get("command", ""))))
            except ValueError as exc:
                return PolicyDecision(decision="blocked", reason=f"invalid shell syntax: {exc}")
            return PolicyDecision(decision="allowed", reason="no policy configured", argv=argv)
        return PolicyDecision(decision="allowed", reason="no policy configured")

    def _seed_workspace_fallback(
        self,
        workspace_path: Path,
        workspace_files: dict[str, str],
        chown_10001: bool = False,
    ) -> None:
        """Fallback workspace seeding when no WorkspaceStore is configured."""
        ws_resolved = workspace_path.resolve()
        for rel_path, content in workspace_files.items():
            target = (workspace_path / rel_path).resolve()
            if ws_resolved not in target.parents:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            if chown_10001:
                current = target
                while current != ws_resolved:
                    os.chown(current, SANDBOX_UID, SANDBOX_GID)
                    current = current.parent

    def _resolve_workspace_store(self, ws_path: Path) -> WorkspaceStore | None:
        if self._workspace_store is not None:
            store: WorkspaceStore = self._workspace_store
        elif self._workspace_store_factory is not None:
            store = self._workspace_store_factory(ws_path)
        else:
            return None

        if (
            self._policy is not None
            and self._policy.budget.max_workspace_bytes is not None
            and hasattr(store, "max_workspace_bytes")
        ):
            setattr(store, "max_workspace_bytes", self._policy.budget.max_workspace_bytes)
        return store

    def _execute_tool(
        self,
        call: ToolCall,
        decision: PolicyDecision,
        ws_path: Path,
        ws_store: WorkspaceStore | None,
        run_id: str,
        step_num: int,
        budget: BudgetTracker,
    ) -> str:
        """Execute an approved tool call via the appropriate port."""
        if call.name == "shell":
            argv = list(decision.argv or ())
            container_name = f"agentbox-{run_id}-{step_num}"
            return self._sandbox.execute_shell(
                argv=argv,
                workspace=ws_path,
                timeout_seconds=budget.remaining_seconds(),
                cancel_event=self._cancel_event,
                container_name=container_name,
            )
        if call.name == "read_file":
            if ws_store is None:
                return "Error: no WorkspaceStore configured"
            return ws_store.read_file(str(call.args.get("path", "")))
        if call.name == "write_file":
            if ws_store is None:
                return "Error: no WorkspaceStore configured"
            return ws_store.write_file(
                str(call.args.get("path", "")),
                str(call.args.get("content", "")),
            )
        return f"Error: unsupported tool '{call.name}'"

    def _prepare_workspace(
        self,
        workspace_files: dict[str, str] | None,
        workspace_dir: Path | None,
    ) -> tuple[Path, WorkspaceStore | None, bool]:
        """Create or bind workspace directory and seed initial files."""
        owns_workspace = workspace_dir is None
        chown_10001 = owns_workspace and os.getuid() == 0
        if workspace_dir is None:
            ws_path = Path(tempfile.mkdtemp(prefix="agentbox-ws-"))
            os.chmod(ws_path, 0o700)
            if chown_10001:
                os.chown(ws_path, SANDBOX_UID, SANDBOX_GID)
        else:
            ws_path = workspace_dir

        try:
            ws_store = self._resolve_workspace_store(ws_path)
            if workspace_files:
                if ws_store is not None:
                    ws_store.seed_files(workspace_files)
                else:
                    self._seed_workspace_fallback(
                        ws_path, workspace_files, chown_10001=chown_10001
                    )
        except Exception:
            # run() has not been given ws_path yet, so it cannot clean up after a bad seed file.
            if owns_workspace:
                discard_workspace(ws_path)
            raise
        return ws_path, ws_store, owns_workspace

    def _authorize_call(
        self,
        call: ToolCall,
        policy_engine: PolicyEngine | None,
        budget: BudgetTracker,
    ) -> PolicyDecision:
        """Evaluate policy allowlist and interactive/non-interactive approval gate."""
        decision = (
            policy_engine.evaluate(call)
            if policy_engine is not None
            else self._evaluate_unconfigured_policy(call)
        )
        if (
            decision.decision == "allowed"
            and self._policy is not None
            and call.name in self._policy.tools.require_approval
        ):
            if self._approval_prompter is not None:
                outcome = self._approval_prompter.authorize(
                    call,
                    budget.remaining_seconds(),
                    self._cancel_event,
                )
                return PolicyDecision(
                    decision=outcome.decision,
                    reason=outcome.reason,
                    argv=decision.argv,
                )
            return PolicyDecision(
                decision="needs_approval",
                reason="approval required in non-interactive run",
                argv=decision.argv,
            )
        return decision

    def run(
        self,
        task: str,
        out_path: Path,
        workspace_files: dict[str, str] | None = None,
        workspace_dir: Path | None = None,
    ) -> str:
        """Run the agent task, flushing trace.json on every exit path."""
        run_id = uuid.uuid4().hex[:8]
        observer = self._observer
        trace = TraceLogger(
            on_event=(lambda ev: observer.on_trace_event(run_id, ev)) if observer is not None else None
        )
        history: list[dict[str, Any]] = []
        status = "error"
        ws_path: Path | None = None
        owns_workspace = workspace_dir is None
        in_tool_call = False

        if observer is not None:
            try:
                observer.on_run_start(
                    run_id=run_id,
                    task=task,
                    max_tool_calls=self._policy.budget.max_tool_calls if self._policy is not None else None,
                    max_seconds=self._policy.budget.max_seconds if self._policy is not None else None,
                )
            except Exception:
                pass

        try:
            ws_path, ws_store, owns_workspace = self._prepare_workspace(
                workspace_files, workspace_dir
            )
            policy_engine = PolicyEngine(self._policy) if self._policy is not None else None
            budget = BudgetTracker(
                self._policy.budget
                if self._policy is not None
                else BudgetConfig(max_tool_calls=1000, max_seconds=30.0)
            )

            while True:
                if self._cancel_event.is_set():
                    raise RunCancelledError("run cancelled")
                budget.check_time()

                turn = self._model.next_turn(task, history)
                if turn is None:
                    status = "completed"
                    break

                if turn.text is not None:
                    trace.record_llm(turn.text)
                    history.append({"type": "llm", "output": turn.text})

                if turn.tool_call is not None:
                    call = turn.tool_call
                    if self._cancel_event.is_set():
                        raise RunCancelledError("run cancelled")
                    budget.check_and_consume()

                    step_num = trace.record_tool_call(call.name, call.args)
                    in_tool_call = True

                    decision = self._authorize_call(call, policy_engine, budget)
                    trace.record_policy_decision(decision.decision, decision.reason)

                    if decision.decision != "allowed":
                        result = f"Tool call blocked: {decision.reason}"
                    else:
                        result = self._execute_tool(
                            call=call,
                            decision=decision,
                            ws_path=ws_path,
                            ws_store=ws_store,
                            run_id=run_id,
                            step_num=step_num,
                            budget=budget,
                        )
                        max_ws_bytes = (
                            self._policy.budget.max_workspace_bytes
                            if self._policy is not None
                            and self._policy.budget.max_workspace_bytes is not None
                            else getattr(ws_store, "max_workspace_bytes", None)
                        )
                        if (
                            call.name == "shell"
                            and ws_store is not None
                            and max_ws_bytes is not None
                        ):
                            try:
                                used_bytes = ws_store.workspace_bytes()
                            except OSError as exc:
                                quota_err = f"Error: cannot verify workspace byte quota: {exc}"
                                result = f"{result}\n{quota_err}" if result else quota_err
                                trace.record_tool_result(result)
                                in_tool_call = False
                                status = "budget_exceeded"
                                break
                            if used_bytes > max_ws_bytes:
                                quota_msg = (
                                    f"Error: workspace byte quota exceeded "
                                    f"({used_bytes} > {max_ws_bytes} bytes)"
                                )
                                result = f"{result}\n{quota_msg}" if result else quota_msg
                                trace.record_tool_result(result)
                                in_tool_call = False
                                status = "budget_exceeded"
                                break
                    trace.record_tool_result(result)
                    in_tool_call = False
                    history.append({"type": "tool_result", "tool": call.name, "result": result})
        except BudgetTimeoutError as exc:
            if in_tool_call:
                trace.record_tool_result(f"Tool call timed out: {exc}")
            status = "budget_exceeded"
        except RunCancelledError as exc:
            if in_tool_call:
                trace.record_tool_result(f"Tool call cancelled: {exc}")
            status = "stopped"
        except Exception:
            status = "error"
            raise
        finally:
            trace.flush(out_path, status)
            if observer is not None:
                try:
                    observer.on_run_end(run_id, status)
                except Exception:
                    pass
            if owns_workspace and ws_path is not None:
                discard_workspace(ws_path)

        return status
