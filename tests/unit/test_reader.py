import os
from pathlib import Path

import pytest

from ownertrace.core.model import Skipped
from ownertrace.io import reader
from ownertrace.io.reader import Limits, SourceTree, UnsafePath

posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX file types")


@pytest.fixture(params=["beneath", "checked"])
def tree(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Run each test through both open strategies where the platform has both."""
    if request.param == "beneath" and not reader._SAFE_OPEN:
        pytest.skip("platform has no dir_fd support")
    monkeypatch.setattr(reader, "_SAFE_OPEN", request.param == "beneath")
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "src" / "A.java").write_bytes(b"class A {}")
    (tmp_path / "Secret.java").write_bytes(b"class Secret {}")
    return SourceTree(root, Limits(max_file_bytes=100))


def refused(tree: SourceTree, path: str) -> str:
    with pytest.raises(UnsafePath) as caught:
        tree.read(path)
    return str(caught.value)


def test_lists_and_reads_files(tree: SourceTree) -> None:
    assert list(tree.files(".java")) == ["src/A.java"]
    assert tree.read("src/A.java") == b"class A {}"
    assert tree.skipped == []


@pytest.mark.parametrize("path", ["../Secret.java", "src/../../Secret.java", "/etc/passwd"])
def test_refuses_paths_that_leave_the_root(tree: SourceTree, path: str) -> None:
    assert refused(tree, path) == "outside_root"


@pytest.mark.parametrize("path", ["", ".", "src/A.java\0.txt"])
def test_refuses_malformed_paths(tree: SourceTree, path: str) -> None:
    assert refused(tree, path) == "invalid_path"


def test_refuses_absolute_path_inside_the_root(tree: SourceTree) -> None:
    assert refused(tree, (tree.root / "src/A.java").as_posix()) == "outside_root"


def test_missing_file_is_unreadable(tree: SourceTree) -> None:
    assert refused(tree, "src/Missing.java") == "unreadable"


@posix_only
@pytest.mark.parametrize("target", ["../../Secret.java", "A.java"])
def test_file_symlink_is_skipped_and_refused(tree: SourceTree, target: str) -> None:
    (tree.root / "src/Link.java").symlink_to(target)
    assert list(tree.files(".java")) == ["src/A.java"]
    assert tree.skipped == [Skipped("src/Link.java", "symlink")]
    assert refused(tree, "src/Link.java") == "symlink"


@posix_only
def test_directory_symlink_is_skipped_and_refused(tree: SourceTree) -> None:
    (tree.root / "out").symlink_to(tree.root.parent, target_is_directory=True)
    assert list(tree.files(".java")) == ["src/A.java"]
    assert tree.skipped == [Skipped("out", "symlink")]
    assert refused(tree, "out/Secret.java") == "symlink"


@posix_only
def test_directory_swapped_for_symlink_after_listing(tree: SourceTree) -> None:
    listed = list(tree.files(".java"))
    outside = tree.root.parent / "outside"
    outside.mkdir()
    (outside / "A.java").write_bytes(b"class Stolen {}")
    (tree.root / "src").rename(tree.root / "old")
    (tree.root / "src").symlink_to(outside, target_is_directory=True)
    assert refused(tree, listed[0]) == "symlink"


@posix_only
def test_fifo_does_not_hang(tree: SourceTree) -> None:
    os.mkfifo(tree.root / "Pipe.java")
    assert refused(tree, "Pipe.java") == "not_a_regular_file"


def test_size_limit_is_inclusive(tree: SourceTree) -> None:
    (tree.root / "Max.java").write_bytes(b" " * 100)
    (tree.root / "Big.java").write_bytes(b" " * 101)
    assert len(tree.read("Max.java")) == 100
    assert refused(tree, "Big.java") == "file_too_large"


def test_ignored_directory_is_reported(tree: SourceTree) -> None:
    (tree.root / "target").mkdir()
    (tree.root / "target/Gen.java").write_bytes(b"class Gen {}")
    assert list(tree.files(".java")) == ["src/A.java"]
    assert tree.skipped == [Skipped("target", "ignored_directory")]


def test_package_named_like_build_output_is_read(tree: SourceTree) -> None:
    (tree.root / "src/build").mkdir()
    (tree.root / "src/build/SecurityConfig.java").write_bytes(b"class SecurityConfig {}")
    assert list(tree.files(".java")) == ["src/A.java", "src/build/SecurityConfig.java"]


def test_file_limit_is_reported(tree: SourceTree) -> None:
    (tree.root / "src/B.java").write_bytes(b"class B {}")
    tree.limits = Limits(max_files=1)
    assert list(tree.files(".java")) == ["src/A.java"]
    assert tree.skipped == [Skipped("src/B.java", "file_limit_reached")]


def test_entry_and_depth_limits_are_reported(tree: SourceTree) -> None:
    tree.limits = Limits(max_depth=0)
    assert list(tree.files(".java")) == []
    assert tree.skipped == [Skipped("src", "depth_limit_reached")]
    tree.skipped.clear()
    tree.limits = Limits(max_entries=1)
    assert list(tree.files(".java")) == []
    assert tree.skipped == [Skipped("src", "entry_limit_reached")]


def test_order_is_stable(tree: SourceTree) -> None:
    for name in ("z", "b"):
        (tree.root / name).mkdir()
        (tree.root / name / "X.java").write_bytes(b"")
    assert list(tree.files(".java")) == ["b/X.java", "src/A.java", "z/X.java"]


def test_root_must_be_a_directory(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        SourceTree(tmp_path / "missing")
    (tmp_path / "file").write_text("x")
    with pytest.raises(NotADirectoryError):
        SourceTree(tmp_path / "file")
