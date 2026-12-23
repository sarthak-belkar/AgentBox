"""Time-limited deletion of agent workspaces, whatever an agent left inside them.

shutil.rmtree is not enough here: it has no deadline, recurses once per folder level, and
gives up on folders whose permissions were removed.
"""

import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

CLEANUP_SECONDS = 2.0
_BACKGROUND_SECONDS = 600.0
_ENTRIES_PER_CLOCK_CHECK = 128
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class _OutOfTime(Exception):
    """Raised inside remove_tree when its deadline passes."""


def _open_dir(name: str | Path, dir_fd: int | None = None) -> int:
    """Open a real folder (never a symlink) and make sure its owner can empty it."""
    try:
        fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    except PermissionError:
        # Unlock it through a handle: chmod by name would follow a symlink swapped in meanwhile.
        handle = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
        try:
            os.chmod(f"/proc/self/fd/{handle}", 0o700)
        finally:
            os.close(handle)
        fd = os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o700)
    except OSError:
        os.close(fd)
        raise
    return fd


def remove_tree(root: Path, timeout_seconds: float) -> bool:
    """Delete root and its contents. Return False if anything is left when time runs out.

    Nested folders are moved to the top level before they are emptied, so depth needs neither
    recursion nor long paths. Symlinks are deleted, never followed.
    """
    deadline = time.monotonic() + timeout_seconds
    move_prefix = secrets.token_hex(8)  # Unguessable, so an agent cannot pre-create the name.
    entries_seen = 0

    def sweep(fd: int) -> int:
        """Delete the files in fd and deal with its folders; return how many entries changed."""
        nonlocal entries_seen
        changed = 0
        with os.scandir(fd) as entries:
            for entry in entries:
                entries_seen += 1
                if (
                    entries_seen % _ENTRIES_PER_CLOCK_CHECK == 0
                    and time.monotonic() >= deadline
                ):
                    raise _OutOfTime
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        os.unlink(entry.name, dir_fd=fd)
                    elif fd == top:
                        child = _open_dir(entry.name, top)
                        try:
                            changed += sweep(child)
                        finally:
                            os.close(child)
                        os.rmdir(entry.name, dir_fd=top)
                    else:
                        os.close(_open_dir(entry.name, fd))  # Moving a folder needs write access.
                        os.rename(
                            entry.name, f"{move_prefix}-{entries_seen}", src_dir_fd=fd, dst_dir_fd=top
                        )
                except OSError:
                    continue
                changed += 1
        return changed

    try:
        top = _open_dir(root)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        while sweep(top):
            pass
    except (_OutOfTime, OSError):
        return False
    finally:
        os.close(top)
    try:
        os.rmdir(root)
    except OSError:
        return False
    return True


def discard_workspace(root: Path, timeout_seconds: float = CLEANUP_SECONDS) -> None:
    """Delete a workspace without holding up the end of a run.

    Anything left at the deadline is deleted by a separate process, which keeps none of this
    process's output streams open, so a caller waiting on them is not delayed either.
    """
    if remove_tree(root, timeout_seconds):
        return
    try:
        subprocess.Popen(
            [sys.executable, "-I", __file__, str(root)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


if __name__ == "__main__":
    remove_tree(Path(sys.argv[1]), _BACKGROUND_SECONDS)
