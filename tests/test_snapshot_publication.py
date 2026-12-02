from __future__ import annotations

import errno
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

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
