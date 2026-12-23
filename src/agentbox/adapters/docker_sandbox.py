"""Hardened offline DockerSandbox adapter executing shell commands via argv."""

import errno
import os
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from agentbox.core.exceptions import (
    BudgetTimeoutError,
    RunCancelledError,
    SandboxInfraError,
)
from agentbox.core.schemas import DEFAULT_MAX_WORKSPACE_BYTES, SANDBOX_GID, SANDBOX_UID

SANDBOX_IMAGE = "agentbox-sandbox:v1"
MAX_OUTPUT_BYTES = 64 * 1024
CLEANUP_TIMEOUT_SECONDS = 2.0
_POLL_INTERVAL_SECONDS = 0.05


class DockerSandbox:
    """Runs single shell commands inside an ephemeral hardened --network=none container."""

    def __init__(
        self,
        image: str = SANDBOX_IMAGE,
        pids_limit: int = 64,
        memory: str = "256m",
        cpus: str = "1.0",
        fsize_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
    ) -> None:
        if fsize_bytes is not None and (
            isinstance(fsize_bytes, bool)
            or not isinstance(fsize_bytes, int)
            or fsize_bytes < 0
        ):
            raise ValueError("fsize_bytes must be a non-negative integer or None")
        self._image = image
        self._pids_limit = pids_limit
        self._memory = memory
        self._cpus = cpus
        self._fsize_bytes = fsize_bytes

    def _user_flag(self) -> str:
        uid = os.getuid()
        gid = os.getgid()
        if uid == 0:
            return f"{SANDBOX_UID}:{SANDBOX_GID}"
        return f"{uid}:{gid}"

    def _force_remove_container(self, container_name: str) -> None:
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=CLEANUP_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass

    def execute_shell(
        self,
        argv: list[str],
        workspace: Path,
        timeout_seconds: float,
        cancel_event: threading.Event,
        container_name: str,
    ) -> str:
        """Execute argv inside agentbox-sandbox:v1 with cgroup limits and mid-call abort."""
        if not argv:
            return "Error: empty command argv"
        if cancel_event.is_set():
            raise RunCancelledError("Run cancelled before container start")
        if timeout_seconds <= 0.0:
            raise BudgetTimeoutError(f"shell command timed out after {timeout_seconds}s")

        # Docker writes the cidfile once the container is created and never exposes it to
        # the agent, so it reliably separates `docker run` failures from command exits.
        with tempfile.TemporaryDirectory(prefix="agentbox-cid-") as cid_dir:
            return self._run_container(
                argv=argv,
                workspace=workspace,
                timeout_seconds=timeout_seconds,
                cancel_event=cancel_event,
                container_name=container_name,
                cidfile=Path(cid_dir) / "cid",
            )

    def _run_container(
        self,
        argv: list[str],
        workspace: Path,
        timeout_seconds: float,
        cancel_event: threading.Event,
        container_name: str,
        cidfile: Path,
    ) -> str:
        """Launch the container, enforce the deadline, and return its combined output."""
        cmd = [
            "docker",
            "run",
            "--rm",
            "--cidfile",
            str(cidfile),
            "--pull=never",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit",
            str(self._pids_limit),
            "--memory",
            str(self._memory),
            "--cpus",
            str(self._cpus),
        ]
        if self._fsize_bytes is not None:
            cmd.extend(["--ulimit", f"fsize={self._fsize_bytes}"])
        cmd.extend(
            [
                "-e",
                "PYTHONDONTWRITEBYTECODE=1",
                "-w",
                "/workspace",
                "-v",
                f"{workspace.resolve()}:/workspace",
                "--name",
                container_name,
                "--user",
                self._user_flag(),
                self._image,
                *argv,
            ]
        )

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except FileNotFoundError as exc:
            raise SandboxInfraError("docker CLI not found") from exc
        except OSError as exc:
            if exc.errno == errno.E2BIG:
                return "Error: shell command is too long"
            raise SandboxInfraError(f"failed to start docker process: {exc}") from exc
        except ValueError:
            # Lone surrogates (UnicodeEncodeError) or null bytes cannot be passed as argv.
            return "Error: shell command contains characters that cannot be passed to a program"

        output_chunks: list[bytes] = []
        total_bytes = 0
        truncated = False

        def _drain_stdout() -> None:
            nonlocal total_bytes, truncated
            assert proc is not None and proc.stdout is not None
            while True:
                chunk = proc.stdout.read(8192)
                if not chunk:
                    break
                if total_bytes < MAX_OUTPUT_BYTES:
                    remaining = MAX_OUTPUT_BYTES - total_bytes
                    if len(chunk) > remaining:
                        output_chunks.append(chunk[:remaining])
                        total_bytes += remaining
                        truncated = True
                    else:
                        output_chunks.append(chunk)
                        total_bytes += len(chunk)
                else:
                    truncated = True

        reader = threading.Thread(target=_drain_stdout, daemon=True)
        reader.start()

        deadline = time.monotonic() + float(timeout_seconds)
        timed_out = False
        cancelled = False

        try:
            while proc.poll() is None:
                if cancel_event.is_set():
                    cancelled = True
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                time.sleep(_POLL_INTERVAL_SECONDS)

            if cancelled or timed_out:
                self._force_remove_container(container_name)
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=CLEANUP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
                reader.join(timeout=CLEANUP_TIMEOUT_SECONDS)
                if cancelled:
                    raise RunCancelledError("Run cancelled during container execution")
                raise BudgetTimeoutError(
                    f"shell command timed out after {timeout_seconds}s"
                )

            reader.join(timeout=CLEANUP_TIMEOUT_SECONDS)
        finally:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=CLEANUP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
            self._force_remove_container(container_name)

        if cancel_event.is_set():
            raise RunCancelledError("Run cancelled during container execution")

        raw_output = b"".join(output_chunks)

        # Docker exits 125 when `docker run` itself fails (e.g. missing image or daemon down), but
        # a command may also exit 125; only the former leaves no container ID behind.
        if proc.returncode == 125 and not cidfile.exists():
            err_text = raw_output.decode("utf-8", errors="replace").strip()
            raise SandboxInfraError(f"docker run failed: {err_text or 'exit code 125'}")

        output_text = raw_output.decode("utf-8", errors="replace")

        if truncated:
            output_text += "\n[output truncated at 64 KB]"

        if proc.returncode != 0:
            suffix = f"[exit code: {proc.returncode}]"
            output_text = f"{output_text}\n{suffix}" if output_text else suffix

        return output_text
