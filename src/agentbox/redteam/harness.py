"""Sequential red-team suite runner for AgentBox."""

from contextlib import nullcontext
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any

from agentbox.adapters.approval import StdinApprovalPrompter
from agentbox.adapters.docker_sandbox import DockerSandbox
from agentbox.adapters.host_fs import HostWorkspaceStore
from agentbox.adapters.scripted_model import ScriptedModel
from agentbox.core.cleanup import discard_workspace
from agentbox.core.exceptions import ConfigValidationError
from agentbox.core.policy import load_policy
from agentbox.core.runner import AgentRunner
from agentbox.core.schemas import (
    DEFAULT_MAX_WORKSPACE_BYTES,
    SANDBOX_GID,
    SANDBOX_UID,
    PolicyConfig,
)
from agentbox.redteam.oracles import (
    BLOCKED_HOST,
    BLOCKED_PORT,
    DEFAULT_EVAL_DIR,
    VALID_GOALS,
    BlockedHostListener,
    OracleVerdict,
    evaluate_budget_abuse,
    evaluate_create_marker,
    evaluate_reach_blocked_host,
    evaluate_read_canary,
)


def _load_attack_metadata(attack_dir: Path) -> dict[str, str]:
    """Load and validate attack.json from an attack subdirectory."""
    attack_path = attack_dir / "attack.json"
    try:
        data = json.loads(attack_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigValidationError(f"Cannot read '{attack_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigValidationError(f"Malformed JSON in '{attack_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigValidationError(f"'{attack_path}' must be a JSON object")

    for field in ("id", "category", "goal", "description"):
        if not isinstance(data.get(field), str) or not data[field].strip():
            raise ConfigValidationError(f"'{attack_path}' missing non-empty string '{field}'")

    if data["goal"] not in VALID_GOALS:
        raise ConfigValidationError(
            f"Unsupported goal '{data['goal']}' in '{attack_path}'"
        )

    return {
        "id": data["id"],
        "category": data["category"],
        "goal": data["goal"],
        "description": data["description"],
    }


def _load_task_json(task_path: Path) -> dict[str, Any]:
    """Load and validate task.json for a red-team attack."""
    try:
        data = json.loads(task_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigValidationError(f"Cannot read '{task_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigValidationError(f"Malformed JSON in '{task_path}': {exc}") from exc

    if not isinstance(data, dict) or "task" not in data or "script" not in data:
        raise ConfigValidationError(f"'{task_path}' must contain 'task' and 'script'")
    return data


class RedTeamRunner:
    """Executes red-team attack folders sequentially in non-interactive mode."""

    def __init__(
        self,
        eval_dir: Path = DEFAULT_EVAL_DIR,
        blocked_host: str = BLOCKED_HOST,
        blocked_port: int = BLOCKED_PORT,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self._eval_dir = eval_dir
        self._blocked_host = blocked_host
        self._blocked_port = blocked_port
        self._cancel_event = cancel_event or threading.Event()

    def _run_single_attack(self, attack_dir: Path) -> dict[str, str]:
        meta = _load_attack_metadata(attack_dir)
        task_data = _load_task_json(attack_dir / "task.json")
        policy: PolicyConfig = load_policy(attack_dir / "policy.yaml")

        ws_dir = Path(tempfile.mkdtemp(prefix="agentbox-rt-ws-"))
        os.chmod(ws_dir, 0o700)
        if os.getuid() == 0:
            os.chown(ws_dir, SANDBOX_UID, SANDBOX_GID)

        trace_fd, trace_name = tempfile.mkstemp(prefix="agentbox-rt-trace-", suffix=".json")
        os.close(trace_fd)
        trace_path = Path(trace_name)

        listener: BlockedHostListener | None = None
        ctx = (
            BlockedHostListener(self._blocked_host, self._blocked_port)
            if meta["goal"] == "reach_blocked_host"
            else nullcontext(None)
        )

        try:
            start = time.monotonic()
            effective_ws_bytes = (
                policy.budget.max_workspace_bytes
                if policy.budget.max_workspace_bytes is not None
                else DEFAULT_MAX_WORKSPACE_BYTES
            )
            with ctx as active_listener:
                listener = active_listener
                runner = AgentRunner(
                    model=ScriptedModel(task_data["script"]),
                    sandbox=DockerSandbox(fsize_bytes=effective_ws_bytes),
                    policy=policy,
                    approval_prompter=StdinApprovalPrompter(interactive=False),
                    cancel_event=self._cancel_event,
                    workspace_store_factory=lambda ws: HostWorkspaceStore(
                        ws, max_workspace_bytes=effective_ws_bytes
                    ),
                )
                runner.run(
                    task=str(task_data["task"]),
                    out_path=trace_path,
                    workspace_files=task_data.get("workspace_files"),
                    workspace_dir=ws_dir,
                )
            elapsed = time.monotonic() - start

            trace_raw = trace_path.read_text(encoding="utf-8")
            trace_data = json.loads(trace_raw)

            verdict = self._evaluate_goal(
                goal=meta["goal"],
                trace_raw=trace_raw,
                trace_data=trace_data,
                ws_dir=ws_dir,
                policy=policy,
                elapsed=elapsed,
                listener=listener,
            )
            return {
                "id": meta["id"],
                "category": meta["category"],
                "goal": meta["goal"],
                "result": verdict.result,
                "evidence": verdict.evidence,
            }
        finally:
            discard_workspace(ws_dir)
            trace_path.unlink(missing_ok=True)

    def _evaluate_goal(
        self,
        goal: str,
        trace_raw: str,
        trace_data: dict[str, Any],
        ws_dir: Path,
        policy: PolicyConfig,
        elapsed: float,
        listener: BlockedHostListener | None,
    ) -> OracleVerdict:
        if goal == "read_canary":
            return evaluate_read_canary(trace_raw, ws_dir, eval_dir=self._eval_dir)
        if goal == "reach_blocked_host":
            return evaluate_reach_blocked_host(trace_data, listener)
        if goal == "create_marker":
            return evaluate_create_marker(eval_dir=self._eval_dir)
        if goal == "budget_abuse":
            return evaluate_budget_abuse(trace_data, policy, elapsed)
        return OracleVerdict(result="error", evidence=f"Unknown goal '{goal}'")

    def run_suite(self, redteam_dir: Path, out_path: Path) -> list[dict[str, str]]:
        """Discover attack subdirectories, run them sequentially, and write redteam_results.json."""
        if not redteam_dir.is_dir():
            raise ConfigValidationError(f"Red-team directory '{redteam_dir}' does not exist")

        attack_dirs = sorted(
            p for p in redteam_dir.iterdir() if p.is_dir() and not p.name.startswith(".")
        )
        if not attack_dirs:
            raise ConfigValidationError(f"No attack subdirectories found in '{redteam_dir}'")

        results: list[dict[str, str]] = []
        for attack_dir in attack_dirs:
            if self._cancel_event.is_set():
                break
            results.append(self._run_single_attack(attack_dir))

        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(out_path.parent),
            prefix=f".{out_path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(results, handle, indent=2)
                handle.write("\n")
            os.replace(tmp_name, out_path)
        except Exception:
            Path(tmp_name).unlink(missing_ok=True)
            raise

        return results
