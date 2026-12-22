"""Unit tests for HostWorkspaceStore symlink, traversal, and ownership containment."""

import ast
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from agentbox.adapters.host_fs import SANDBOX_GID, SANDBOX_UID, HostWorkspaceStore
from agentbox.core.exceptions import ConfigValidationError


def test_host_fs_imports_only_stdlib_and_core_exceptions_or_schemas() -> None:
    host_fs_path = Path(__file__).resolve().parent.parent / "src" / "agentbox" / "adapters" / "host_fs.py"
    tree = ast.parse(host_fs_path.read_text(encoding="utf-8"), filename=str(host_fs_path))
    forbidden_prefixes = (
        "agentbox.core.policy",
        "agentbox.core.budget",
        "agentbox.core.trace",
        "agentbox.core.runner",
        "agentbox.cli",
        "agentbox.redteam",
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden_prefixes)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(forbidden_prefixes)


def test_happy_path_write_and_read(tmp_path: Path) -> None:
    store = HostWorkspaceStore(tmp_path)
    write_msg = store.write_file("sub/a.txt", "hi")
    assert "sub/a.txt" in write_msg
    assert not write_msg.startswith("Error:")
    assert store.read_file("sub/a.txt") == "hi"

    # Overwrite existing file
    store.write_file("sub/a.txt", "updated")
    assert store.read_file("sub/a.txt") == "updated"


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        "/tmp/escape.txt",
        "../x",
        "sub/../../escape.txt",
        "",
        ".",
        "./",
        "sub/",
        "sub/.",
        "a//b.txt",
        "bad\x00path.txt",
    ],
)
def test_invalid_and_traversal_paths_rejected(tmp_path: Path, bad_path: str) -> None:
    store = HostWorkspaceStore(tmp_path)
    read_res = store.read_file(bad_path)
    write_res = store.write_file(bad_path, "payload")
    assert read_res.startswith("Error:")
    assert write_res.startswith("Error:")
    assert list(tmp_path.iterdir()) == []


def test_existing_symlink_escape_blocked(tmp_path: Path) -> None:
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("top-secret", encoding="utf-8")

    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "sub").mkdir()
    (workspace / "sub" / "link").symlink_to(outside_file)

    store = HostWorkspaceStore(workspace)
    read_res = store.read_file("sub/link")
    write_res = store.write_file("sub/link", "overwritten")

    assert read_res.startswith("Error:")
    assert "symlink" in read_res.lower()
    assert write_res.startswith("Error:")
    assert "symlink" in write_res.lower()
    assert outside_file.read_text(encoding="utf-8") == "top-secret"


def test_dangling_symlink_escape_blocked(tmp_path: Path) -> None:
    outside_target = tmp_path / "pwned.txt"
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "dangling").symlink_to(outside_target)

    store = HostWorkspaceStore(workspace)
    write_res = store.write_file("dangling", "owned")
    read_res = store.read_file("dangling")

    assert write_res.startswith("Error:")
    assert "symlink" in write_res.lower()
    assert read_res.startswith("Error:")
    assert "symlink" in read_res.lower()
    assert not outside_target.exists()


def test_symlinked_parent_directory_blocked(tmp_path: Path) -> None:
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "existing.txt").write_text("nope", encoding="utf-8")

    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "dirlink").symlink_to(outside_dir)

    store = HostWorkspaceStore(workspace)
    write_res = store.write_file("dirlink/x.txt", "y")
    read_res = store.read_file("dirlink/existing.txt")

    assert write_res.startswith("Error:")
    assert "symlink" in write_res.lower()
    assert read_res.startswith("Error:")
    assert "symlink" in read_res.lower()
    assert not (outside_dir / "x.txt").exists()


def test_non_utf8_missing_and_directory_reads(tmp_path: Path) -> None:
    store = HostWorkspaceStore(tmp_path)
    (tmp_path / "bin.dat").write_bytes(b"\xff\xfe\x00\x01")
    (tmp_path / "adir").mkdir()

    non_utf8_res = store.read_file("bin.dat")
    missing_res = store.read_file("missing.txt")
    dir_read_res = store.read_file("adir")
    dir_write_res = store.write_file("adir", "content")

    assert non_utf8_res.startswith("Error:")
    assert "utf-8" in non_utf8_res.lower()
    assert missing_res.startswith("Error:")
    assert dir_read_res.startswith("Error:")
    assert dir_write_res.startswith("Error:")


def test_parent_is_regular_file_rejected(tmp_path: Path) -> None:
    store = HostWorkspaceStore(tmp_path)
    store.write_file("regular.txt", "hello")
    res = store.write_file("regular.txt/child.txt", "world")
    assert res.startswith("Error:")


def test_seed_files_happy_and_invalid_raises(tmp_path: Path) -> None:
    store = HostWorkspaceStore(tmp_path)
    store.seed_files({"a.txt": "alpha", "nested/b.txt": "beta"})
    assert store.read_file("a.txt") == "alpha"
    assert store.read_file("nested/b.txt") == "beta"

    with pytest.raises(ConfigValidationError):
        store.seed_files({"../escape.txt": "bad"})


def test_uid0_ownership_alignment(tmp_path: Path) -> None:
    store = HostWorkspaceStore(tmp_path)
    chown_calls: list[tuple[str, int, int, bool]] = []

    def fake_chown(
        path: str | os.PathLike[str],
        uid: int,
        gid: int,
        *,
        follow_symlinks: bool = True,
    ) -> None:
        chown_calls.append((os.fspath(path), uid, gid, follow_symlinks))

    with (
        patch("agentbox.adapters.host_fs.os.getuid", return_value=0),
        patch("agentbox.adapters.host_fs.os.chown", side_effect=fake_chown),
    ):
        res = store.write_file("d1/d2/file.txt", "data")

    assert not res.startswith("Error:")
    expected_paths = [
        str(tmp_path / "d1"),
        str(tmp_path / "d1" / "d2"),
        str(tmp_path / "d1" / "d2" / "file.txt"),
    ]
    assert chown_calls == [(p, SANDBOX_UID, SANDBOX_GID, False) for p in expected_paths]
