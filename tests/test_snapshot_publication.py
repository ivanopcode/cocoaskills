from __future__ import annotations

import errno
import json
import os
import stat
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import make_config, make_project, make_skill_repo, write_skillfile

from csk import gc, installer, snapshot


def test_concurrent_publication_uses_private_complete_trees(tmp_path, monkeypatch):
    # Both archives are in flight before either can publish; the winner is complete.
    reached = threading.Barrier(3, timeout=10)
    release = threading.Event()
    stages = []
    commit = "1" * 40
    target = snapshot.snapshot_dir(tmp_path, "source", commit)

    def archive(repo, revision, directory):
        stages.append(directory)
        (directory / "first").write_text("one")
        reached.wait()
        assert release.wait(10)
        (directory / "second").write_text("two")

    monkeypatch.setattr(snapshot.git_ops, "archive", archive)
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(snapshot.get_snapshot, tmp_path, "source", tmp_path, commit)
                for _ in range(2)]
        try:
            reached.wait()
            assert not target.exists()
            assert len(set(stages)) == 2
            assert snapshot.iter_snapshot_entries(tmp_path)[0] == []
        finally:
            release.set()
        assert [job.result() for job in jobs] == [target, target]
    assert list(target.parent.iterdir()) == [target]
    assert {p.name: p.read_text() for p in target.iterdir()} == {"first": "one", "second": "two"}


@pytest.mark.parametrize("collision", [errno.EEXIST, errno.ENOTEMPTY])
def test_snapshot_publication_accepts_only_a_published_winner(tmp_path, monkeypatch, collision):
    # Atomic publication may lose to another directory, never to an unrelated file.
    target = snapshot.snapshot_dir(tmp_path, "source", "1" * 40)
    monkeypatch.setattr(snapshot.git_ops, "archive", lambda *args: None)
    def lose_race(staging, destination):
        if winner_is_directory:
            destination.mkdir()
            (destination / "winner").write_bytes(b"complete")
        else:
            destination.write_bytes(b"retain me")
        raise OSError(collision, "destination exists")

    monkeypatch.setattr(Path, "rename", lose_race)
    winner_is_directory = False
    with pytest.raises(NotADirectoryError, match="Snapshot is not a real directory"):
        snapshot.get_snapshot(tmp_path, "source", tmp_path, "1" * 40)
    assert target.read_bytes() == b"retain me"
    assert list(target.parent.iterdir()) == [target]
    target.unlink()
    winner_is_directory = True
    assert snapshot.get_snapshot(tmp_path, "source", tmp_path, "1" * 40) == target
    assert (target / "winner").read_bytes() == b"complete"
    assert list(target.parent.iterdir()) == [target]


def test_archive_failure_preserves_other_staging_and_cleans_own(tmp_path, monkeypatch):
    # Failed extraction may discard only the failing installation's staging tree.
    target = snapshot.snapshot_dir(tmp_path, "source", "1" * 40)
    other = target.parent / ".snapshot-other.tmp"
    other.mkdir(parents=True)
    (other / "sentinel").write_bytes(b"safe")
    def failed_archive(repo, revision, directory):
        (directory / "partial").touch()
        raise OSError("archive interrupted")

    monkeypatch.setattr(snapshot.git_ops, "archive", failed_archive)
    with pytest.raises(OSError, match="archive interrupted"):
        snapshot.get_snapshot(tmp_path, "source", tmp_path, "1" * 40)
    assert list(target.parent.iterdir()) == [other]
    assert (other / "sentinel").read_bytes() == b"safe"


def test_linked_cache_runtime_lookup_and_gc_boundaries(tmp_path, csk_home, skills_root):
    # An operator can reinstall through a linked cache root. GC and child links stay opaque.
    external = tmp_path / "snapshot store"
    external.mkdir()
    cache = csk_home / "cache"
    cache.symlink_to(external, target_is_directory=True)
    project = make_project(tmp_path)
    manifest = {"schema_version": 1, "commands": {"tool": {
        "type": "script", "unix_path": "scripts/tool", "win_path": "scripts/tool.cmd",
    }}}
    _, commit = make_skill_repo(skills_root, "skill-tool", {
        "csk-skill.json": json.dumps(manifest), "scripts/tool": "#!/bin/sh\n",
        "scripts/tool.cmd": "@echo off\r\n",
    }, tag="v1")
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "skill-tool", "tag": "v1"}]})
    config = make_config(csk_home, skills_root, project)
    assert not installer.install(config)[0].errors
    assert not installer.install(config)[0].errors
    assert snapshot.find_snapshot_for_commit(csk_home, commit) == cache / "skill-tool" / commit / "snapshot"

    # A source named 'snapshot' exercises the separate fallback walker.
    fallback = cache / "snapshot" / "source" / "fallback-ref" / "snapshot"
    fallback.mkdir(parents=True)
    assert snapshot.find_snapshot_for_commit(csk_home, "fallback-ref") == fallback
    decoy = tmp_path / "outside" / "wrong" / "snapshot"
    decoy.mkdir(parents=True)
    (cache / "shortcut").symlink_to(decoy.parent.parent, target_is_directory=True)
    assert snapshot.find_snapshot_for_commit(csk_home, "wrong") is None
    warnings = []
    assert gc._collect_snapshots(csk_home, set(), warnings=warnings) == 0
    assert any("not a real directory" in warning for warning in warnings)
    assert cache.is_symlink() and fallback.is_dir() and decoy.is_dir()


# A junction presents as a directory. Every child walker and acquisition must still refuse it.
@pytest.mark.parametrize("source", ["org/skill", "org/snapshot/skill"])
@pytest.mark.parametrize("boundary", ["root", "source", "commit", "leaf"])
def test_snapshot_reparse_boundaries(tmp_path, monkeypatch, source, boundary):
    commit = "1" * 40
    cache = tmp_path / "cache"
    target = snapshot.snapshot_dir(tmp_path, source, commit)
    target.mkdir(parents=True)
    sentinel = target / "file"
    sentinel.write_bytes(b"complete")
    assert snapshot.find_snapshot_for_commit(tmp_path, commit) == target
    marked = {"root": cache, "source": cache / source, "commit": target.parent, "leaf": target}[boundary]
    native_lstat = Path.lstat
    def junction_lstat(path):
        info = native_lstat(path)
        if path == marked:
            return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return info

    monkeypatch.setattr(Path, "lstat", junction_lstat)
    entries, warnings = snapshot.iter_snapshot_entries(tmp_path)
    assert not entries
    if source == "org/skill" or boundary == "root":
        assert warnings
    if boundary == "root":
        # Read-only root lookup follows to its real directory; the default sweep refused above.
        assert snapshot.find_snapshot_for_commit(tmp_path, commit) == target
    else:
        assert snapshot.find_snapshot_for_commit(tmp_path, commit) is None
        with pytest.raises(NotADirectoryError, match="not a real directory"):
            snapshot.get_snapshot(tmp_path, source, tmp_path, commit)
    assert sentinel.read_bytes() == b"complete"


@pytest.mark.skipif(os.name != "nt", reason="native Windows directory junction")
def test_native_junction_at_snapshot_leaf_is_never_adopted(tmp_path):
    # Exercise the native lstat representation without any network or administrator operation.
    target = snapshot.snapshot_dir(tmp_path, "source", "1" * 40)
    target.parent.mkdir(parents=True)
    external = tmp_path / "external"
    external.mkdir()
    sentinel = external / "sentinel"
    sentinel.write_bytes(b"preserved")
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(target), str(external)],
                   cwd=tmp_path, check=True, capture_output=True, timeout=10)
    try:
        assert snapshot.find_snapshot_for_commit(tmp_path, "1" * 40) is None
        with pytest.raises(NotADirectoryError, match="not a real directory"):
            snapshot.get_snapshot(tmp_path, "source", tmp_path, "1" * 40)
        assert not snapshot.iter_snapshot_entries(tmp_path)[0]
        assert sentinel.read_bytes() == b"preserved"
    finally:
        target.rmdir()
