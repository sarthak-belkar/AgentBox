"""Host workspace file store with symlink, traversal, and ownership containment."""

import os
import stat
from pathlib import Path

from agentbox.core.exceptions import ConfigValidationError
from agentbox.core.schemas import (
    DEFAULT_MAX_WORKSPACE_BYTES,
    MAX_WORKSPACE_ENTRIES,
    SANDBOX_GID,
    SANDBOX_UID,
)


class HostWorkspaceStore:
    """Host-side WorkspaceStore enforcing AD-3 path, symlink, quota, and UID-0 containment."""

    def __init__(
        self,
        workspace_root: Path | str,
        max_workspace_bytes: int | None = DEFAULT_MAX_WORKSPACE_BYTES,
    ) -> None:
        self.workspace_root = Path(workspace_root)
        if max_workspace_bytes is not None and (
            isinstance(max_workspace_bytes, bool)
            or not isinstance(max_workspace_bytes, int)
            or max_workspace_bytes < 0
        ):
            raise ConfigValidationError(
                "max_workspace_bytes must be a non-negative integer or None"
            )
        self.max_workspace_bytes = max_workspace_bytes

    def workspace_bytes(self) -> int:
        """Sum regular file sizes in workspace_root without following symlinks.

        Raises OSError past MAX_WORKSPACE_ENTRIES: counting runs on the host after a shell call,
        so an agent must not be able to stretch it beyond the time budget.
        """
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            root_st = os.lstat(self.workspace_root)
        except FileNotFoundError:
            return 0
        if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
            return 0

        total = 0
        entry_count = 0
        stack: list[str] = [str(self.workspace_root)]
        while stack:
            current = stack.pop()
            try:
                fd = os.open(current, dir_flags)
            except FileNotFoundError:
                continue
            try:
                with os.scandir(fd) as it:
                    for entry in it:
                        entry_count += 1
                        if entry_count > MAX_WORKSPACE_ENTRIES:
                            raise OSError(
                                f"workspace has more than {MAX_WORKSPACE_ENTRIES} files and folders"
                            )
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(os.path.join(current, entry.name))
                            elif entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                        except FileNotFoundError:
                            continue
            finally:
                os.close(fd)
        return total

    def _validate_and_walk(self, path: str, *, for_write: bool) -> tuple[bool, list[str] | str]:
        """Validate relative path syntax, walk segments with lstat, and verify realpath containment."""
        if not isinstance(path, str) or not path:
            return False, "Error: path must be a non-empty string"
        if "\x00" in path:
            return False, "Error: path contains null byte"
        try:
            path.encode("utf-8")
        except UnicodeEncodeError:
            return False, "Error: path is not valid Unicode text"
        if path.startswith("/") or path.startswith("\\") or os.path.isabs(path):
            return False, f"Error: absolute path is not allowed: {path}"

        parts = path.split("/")
        if any(part in ("", ".", "..") for part in parts):
            if ".." in parts:
                return False, f"Error: path traversal ('..') is not allowed: {path}"
            return False, f"Error: invalid path segment in '{path}'"

        current = str(self.workspace_root)
        for idx, segment in enumerate(parts):
            is_last = idx == len(parts) - 1
            current = os.path.join(current, segment)
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                if for_write:
                    break
                return False, f"Error: file not found: {path}"
            except NotADirectoryError:
                return False, f"Error: parent path is not a directory: {path}"
            except OSError as exc:
                return False, f"Error: cannot access path '{path}': {exc}"

            if stat.S_ISLNK(st.st_mode):
                return False, f"Error: symlink traversal is not allowed: {path}"
            if not is_last and not stat.S_ISDIR(st.st_mode):
                return False, f"Error: parent path is not a directory: {path}"
            if is_last and stat.S_ISDIR(st.st_mode):
                return False, f"Error: path is a directory: {path}"
            # FIFOs, sockets and devices planted by shell calls could block the host forever.
            if is_last and not stat.S_ISREG(st.st_mode):
                return False, f"Error: not a regular file: {path}"

        target_path = os.path.join(str(self.workspace_root), *parts)
        if not self._is_strictly_inside_root(target_path):
            return False, f"Error: path escapes workspace root: {path}"

        return True, parts

    def _is_strictly_inside_root(self, target_path: str) -> bool:
        resolved_root = os.path.realpath(self.workspace_root)
        resolved_target = os.path.realpath(target_path)
        try:
            common = os.path.commonpath([resolved_root, resolved_target])
        except ValueError:
            return False
        return common == resolved_root and resolved_target != resolved_root

    def _ensure_parent_dirs(self, parts: list[str], full_path_label: str) -> str | None:
        """Create missing parent directories component-by-component without following symlinks."""
        current = str(self.workspace_root)
        uid_is_root = os.getuid() == 0

        for segment in parts[:-1]:
            current = os.path.join(current, segment)
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                try:
                    os.mkdir(current, 0o755)
                except FileExistsError:
                    st = os.lstat(current)
                    if stat.S_ISLNK(st.st_mode):
                        return f"Error: symlink traversal is not allowed: {full_path_label}"
                    if not stat.S_ISDIR(st.st_mode):
                        return f"Error: parent path is not a directory: {full_path_label}"
                except OSError as exc:
                    return f"Error: failed to create directory '{current}': {exc}"
                else:
                    if uid_is_root:
                        try:
                            os.chown(current, SANDBOX_UID, SANDBOX_GID, follow_symlinks=False)
                        except OSError as exc:
                            return f"Error: failed setting ownership on directory '{current}': {exc}"
            except OSError as exc:
                return f"Error: cannot access directory '{current}': {exc}"
            else:
                if stat.S_ISLNK(st.st_mode):
                    return f"Error: symlink traversal is not allowed: {full_path_label}"
                if not stat.S_ISDIR(st.st_mode):
                    return f"Error: parent path is not a directory: {full_path_label}"

        return None

    def _write_file_impl(self, path: str, content: str) -> tuple[bool, str]:
        ok, result = self._validate_and_walk(path, for_write=True)
        if not ok:
            return False, str(result)

        parts = result
        assert isinstance(parts, list)

        target_path = os.path.join(str(self.workspace_root), *parts)
        if not self._is_strictly_inside_root(target_path):
            return False, f"Error: path escapes workspace root: {path}"

        try:
            new_size = len(content.encode("utf-8"))
        except UnicodeEncodeError:
            return False, f"Error: content for '{path}' is not valid Unicode text"
        if self.max_workspace_bytes is not None:
            existing_size = 0
            try:
                st = os.lstat(target_path)
            except FileNotFoundError:
                existing_size = 0
            except OSError as exc:
                return False, f"Error: cannot stat file '{path}': {exc}"
            else:
                if stat.S_ISLNK(st.st_mode):
                    return False, f"Error: symlink traversal is not allowed: {path}"
                if stat.S_ISDIR(st.st_mode):
                    return False, f"Error: path is a directory: {path}"
                if stat.S_ISREG(st.st_mode):
                    existing_size = st.st_size

            try:
                current_total = self.workspace_bytes()
            except OSError as exc:
                return False, f"Error: cannot inspect workspace bytes: {exc}"
            projected_total = current_total - existing_size + new_size
            if projected_total > self.max_workspace_bytes:
                return (
                    False,
                    f"Error: workspace byte quota exceeded ({projected_total} > {self.max_workspace_bytes} bytes)",
                )

        dir_err = self._ensure_parent_dirs(parts, path)
        if dir_err is not None:
            return False, dir_err

        if not self._is_strictly_inside_root(target_path):
            return False, f"Error: path escapes workspace root: {path}"

        # O_NONBLOCK: never wait on a FIFO, even if one appears after the lstat checks.
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            fd = os.open(target_path, flags, 0o644)
        except OSError as exc:
            return False, f"Error: cannot open file for writing '{path}': {exc}"

        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                return False, f"Error: not a regular file: {path}"
            f = os.fdopen(fd, "w", encoding="utf-8")
        except OSError as exc:
            os.close(fd)
            return False, f"Error: cannot open file stream for '{path}': {exc}"

        try:
            with f:
                f.write(content)
        except OSError as exc:
            return False, f"Error: failed writing file '{path}': {exc}"

        if os.getuid() == 0:
            try:
                os.chown(target_path, SANDBOX_UID, SANDBOX_GID, follow_symlinks=False)
            except OSError as exc:
                return False, f"Error: failed setting ownership on '{path}': {exc}"

        return True, f"Wrote {len(content.encode('utf-8'))} bytes to {path}"

    def seed_files(self, files: dict[str, str]) -> None:
        """Seed initial workspace files, raising ConfigValidationError on invalid paths."""
        for rel_path, content in files.items():
            ok, msg = self._write_file_impl(rel_path, content)
            if not ok:
                raise ConfigValidationError(msg)

    def read_file(self, path: str) -> str:
        """Read a UTF-8 file inside the workspace, returning descriptive errors on failure."""
        ok, result = self._validate_and_walk(path, for_write=False)
        if not ok:
            return str(result)

        parts = result
        assert isinstance(parts, list)
        target_path = os.path.join(str(self.workspace_root), *parts)

        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target_path, flags)
        except OSError as exc:
            return f"Error: cannot open file '{path}': {exc}"

        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                os.close(fd)
                return f"Error: path is a directory: {path}"
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                return f"Error: not a regular file: {path}"
            f = os.fdopen(fd, "rb")
        except OSError as exc:
            os.close(fd)
            return f"Error: cannot read file '{path}': {exc}"

        try:
            with f:
                raw = f.read()
        except OSError as exc:
            return f"Error: cannot read file '{path}': {exc}"

        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            return f"Error: file '{path}' is not valid UTF-8: {exc}"

    def write_file(self, path: str, content: str) -> str:
        """Write a UTF-8 file inside the workspace, returning descriptive errors on failure."""
        _, msg = self._write_file_impl(path, content)
        return msg
