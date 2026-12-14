import dataclasses
import os

import pytest

from reporisk.config import Config
from reporisk.walker import Skipped, SourceFile, walk


def write(root, rel_path, content="x\n"):
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    return path


def scan(root, **settings):
    return list(walk(root, Config(**settings)))


def files(results):
    return [r.rel_path for r in results if isinstance(r, SourceFile)]


def skipped(results):
    return [(r.rel_path, r.reason) for r in results if isinstance(r, Skipped)]


def symlink(link, target):
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")


def test_yields_text_files_with_path_rel_path_and_text(tmp_path):
    write(tmp_path, "a.txt", "alpha\n")
    write(tmp_path, "sub/deeper/b.tf", "beta\n")
    write(tmp_path, ".env", "gamma\n")
    assert scan(tmp_path) == [
        SourceFile(tmp_path / ".env", ".env", "gamma\n"),
        SourceFile(tmp_path / "a.txt", "a.txt", "alpha\n"),
        SourceFile(tmp_path / "sub/deeper/b.tf", "sub/deeper/b.tf", "beta\n"),
    ]


def test_relative_root_gives_absolute_paths(tmp_path, monkeypatch):
    write(tmp_path, "a.txt")
    monkeypatch.chdir(tmp_path)
    [result] = walk(tmp_path.relative_to(tmp_path), Config())
    assert result.path.is_absolute()
    assert result.rel_path == "a.txt"


def test_results_are_immutable(tmp_path):
    write(tmp_path, "a.txt")
    write(tmp_path, "b.bin", b"\0")
    source, skip = scan(tmp_path)
    with pytest.raises(dataclasses.FrozenInstanceError):
        source.text = ""
    with pytest.raises(dataclasses.FrozenInstanceError):
        skip.reason = ""


def test_output_is_sorted_by_rel_path(tmp_path):
    # "a-b" < "a.txt" < "a/z" < "a0": a directory sorts as if its name ended in "/".
    for name in ["b", "a0", "a/z", "a/b", "a.txt", "a-b", "C"]:
        write(tmp_path, name)
    assert files(scan(tmp_path)) == ["C", "a-b", "a.txt", "a/b", "a/z", "a0", "b"]


def test_skipped_and_scanned_files_share_one_order(tmp_path):
    write(tmp_path, "a.txt")
    write(tmp_path, "b.bin", b"\0")
    write(tmp_path, "c.txt")
    assert [r.rel_path for r in scan(tmp_path)] == ["a.txt", "b.bin", "c.txt"]


def test_empty_directory_yields_nothing(tmp_path):
    (tmp_path / "empty").mkdir()
    assert scan(tmp_path) == []


def test_git_entries_are_never_yielded(tmp_path):
    write(tmp_path, ".git/config")
    write(tmp_path, "sub/.git/HEAD")
    write(tmp_path, "submodule/.git", "gitdir: ../.git/modules/x\n")
    write(tmp_path, ".gitignore")
    write(tmp_path, ".github/workflows/ci.yml")
    results = scan(tmp_path)
    assert files(results) == [".github/workflows/ci.yml", ".gitignore"]
    assert skipped(results) == []


DEFAULT_DIRS = [".venv", "venv", "node_modules", "__pycache__"]


@pytest.mark.parametrize("name", DEFAULT_DIRS)
def test_default_directory_is_pruned_at_any_depth(tmp_path, name):
    write(tmp_path, f"{name}/a.txt")
    write(tmp_path, f"sub/deeper/{name}/nested/b.txt")
    write(tmp_path, "sub/c.txt")
    results = scan(tmp_path)
    assert files(results) == ["sub/c.txt"]
    assert skipped(results) == []


def test_default_directories_are_never_listed(tmp_path, monkeypatch):
    for name in DEFAULT_DIRS:
        write(tmp_path, f"{name}/a.txt")
    listed = []
    real_scandir = os.scandir

    def recording_scandir(path):
        listed.append(os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", recording_scandir)
    assert scan(tmp_path) == []
    assert listed == [str(tmp_path)]


def test_user_exclude_adds_to_the_default_directories(tmp_path):
    write(tmp_path, "node_modules/a.txt")
    write(tmp_path, "b.log")
    write(tmp_path, "c.txt")
    assert files(scan(tmp_path, exclude=("*.log",))) == ["c.txt"]


def test_names_like_the_default_directories_are_scanned(tmp_path):
    names = [".venv-backup/a", "VENV/a", "my_venv/a", "node_modules_old/a", "venv2/a"]
    for name in names:
        write(tmp_path, name)
    assert files(scan(tmp_path)) == names


@pytest.mark.parametrize("name", DEFAULT_DIRS)
def test_file_with_a_default_directory_name_is_scanned(tmp_path, name):
    write(tmp_path, name)
    write(tmp_path, f"sub/{name}")
    assert files(scan(tmp_path)) == sorted([name, f"sub/{name}"])


def test_root_with_a_default_directory_name_is_scanned(tmp_path):
    write(tmp_path, "venv/a.txt")
    assert files(scan(tmp_path / "venv")) == ["a.txt"]


def test_exclude_glob_skips_matching_files_at_any_depth(tmp_path):
    write(tmp_path, "a.log")
    write(tmp_path, "sub/b.log")
    write(tmp_path, "sub/c.txt")
    results = scan(tmp_path, exclude=("*.log",))
    assert files(results) == ["sub/c.txt"]
    assert skipped(results) == []


def test_any_of_several_globs_excludes(tmp_path):
    for name in ["a.log", "b.tmp", "c.txt"]:
        write(tmp_path, name)
    assert files(scan(tmp_path, exclude=("*.log", "*.tmp"))) == ["c.txt"]


def test_exclude_glob_is_case_sensitive(tmp_path):
    write(tmp_path, "A.LOG")
    assert files(scan(tmp_path, exclude=("*.log",))) == ["A.LOG"]


@pytest.mark.parametrize("glob", ["vendor", "vendor/*", "vendor/"])
def test_directory_glob_prunes_the_whole_directory(tmp_path, monkeypatch, glob):
    write(tmp_path, "vendor/a.txt")
    write(tmp_path, "vendor/deep/b.txt")
    write(tmp_path, "vendored.txt")
    listed = []
    real_scandir = os.scandir

    def recording_scandir(path):
        listed.append(os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", recording_scandir)
    assert files(scan(tmp_path, exclude=(glob,))) == ["vendored.txt"]
    assert listed == [str(tmp_path)]


def test_nul_byte_marks_a_file_as_binary(tmp_path):
    write(tmp_path, "image", b"abc\0def")
    write(tmp_path, "edge", b"a" * 8191 + b"\0")
    assert skipped(scan(tmp_path)) == [("edge", "binary"), ("image", "binary")]


def test_nul_byte_after_8_kib_is_not_binary(tmp_path):
    write(tmp_path, "late", b"a" * 8192 + b"\0")
    assert files(scan(tmp_path)) == ["late"]


def test_file_over_the_size_limit_is_skipped(tmp_path):
    write(tmp_path, "exact", b"a" * 10)
    write(tmp_path, "over", b"a" * 11)
    results = scan(tmp_path, max_file_size=10)
    assert files(results) == ["exact"]
    assert skipped(results) == [("over", "too large")]


@pytest.mark.parametrize("limit", [10**18, 10**30])
def test_huge_size_limit_does_not_crash(tmp_path, limit):
    write(tmp_path, "a.txt")
    assert files(scan(tmp_path, max_file_size=limit)) == ["a.txt"]


def test_invalid_utf8_is_decoded_with_replacement(tmp_path):
    write(tmp_path, "latin1.txt", b"caf\xe9\n")
    [result] = scan(tmp_path)
    assert result.text == "caf�\n"


def test_symlinks_are_not_followed_or_yielded(tmp_path):
    root = tmp_path / "repo"
    write(root, "real.txt")
    outside = write(tmp_path, "outside/secret.txt")
    symlink(root / "file_link", outside)
    symlink(root / "dir_link", outside.parent)
    symlink(root / "loop", root)
    symlink(root / "broken", tmp_path / "missing")
    results = scan(root)
    assert files(results) == ["real.txt"]
    assert skipped(results) == []


def test_symlinked_root_is_scanned(tmp_path):
    write(tmp_path, "repo/a.txt")
    symlink(tmp_path / "link", tmp_path / "repo")
    assert files(scan(tmp_path / "link")) == ["a.txt"]


@pytest.mark.parametrize("rel_path", ["locked.txt", "locked"])
def test_unreadable_entry_is_skipped(tmp_path, make_unreadable, rel_path):
    write(tmp_path, "locked.txt")
    write(tmp_path, "locked/inside.txt")
    write(tmp_path, "open.txt")
    make_unreadable(tmp_path / rel_path)
    results = scan(tmp_path)
    assert skipped(results) == [(rel_path, "unreadable")]
    assert "open.txt" in files(results)


def test_unreadable_root_raises(tmp_path, make_unreadable):
    root = tmp_path / "repo"
    root.mkdir()
    make_unreadable(root)
    with pytest.raises(OSError):
        scan(root)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this OS")
def test_non_regular_file_is_skipped_without_being_opened(tmp_path):
    os.mkfifo(tmp_path / "pipe")  # opening this for reading would block forever
    assert skipped(scan(tmp_path)) == [("pipe", "not a regular file")]
