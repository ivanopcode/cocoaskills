from __future__ import annotations

import hashlib
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from threading import Event

import pytest

from conftest import make_config
from csk import cli, consumers, gc, install_marker, locking, snapshot, snapshot_retention as retention, transactions
from csk.sources import lock as source_lock
from csk import config as csk_config

VECTORS = Path(__file__).parent / "fixtures" / "snapshot-retention.json"
CASES = json.loads(VECTORS.read_bytes())["cases"]
SHA = "a" * 40
OTHER = "b" * 40


def _ns(value):
    return int(datetime.fromisoformat(value).timestamp()) * retention.SECOND


# Every published vector fixes the complete ordered set of actions and reasons.
def test_fixture_digest():
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == (
        "fe1d87a73b0facef497863503bc9fd9b28e0182925debad26f10a6516fe0f83b"
    )


# Proves: .gitattributes keeps the digest-pinned vectors LF in every checkout, so the
# digest above measures committed bytes on Windows too (a CRLF checkout hashes to
# faaaae66..., which hosted Windows runners reported), and this tree carries no CR.
def test_fixture_bytes_survive_checkout_on_every_platform():
    attributes = Path(__file__).parents[1] / ".gitattributes"
    rules = [line.split("#", 1)[0].strip()
             for line in attributes.read_text(encoding="utf-8").splitlines()]
    assert "tests/fixtures/snapshot-retention.json text eol=lf" in rules
    assert b"\r" not in VECTORS.read_bytes()


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_retention_vector(case):
    window = case["policy"]["older_than_seconds"]
    policy = retention.Policy(case["policy"]["keep_last"],
                              None if window is None else window * retention.SECOND,
                              case["grace_seconds"])
    entries = [retention.Entry(row["source"], row["commit"], _ns(row["last_used_at"]),
                               row["reachable"]) for row in case["entries"]]
    plan = retention.decisions(entries, case["reference_set_certain"], _ns(case["now"]), policy)
    assert [{"source": e.source, "commit": e.commit, "reason": reason,
             "action": "remove" if reason == "unreachable" else "retain"}
            for e, reason in plan] == case["expected"]


def _snap(home, commit=SHA, *, source="tools", old=True):
    tree = snapshot.snapshot_dir(home, source, commit)
    tree.mkdir(parents=True)
    (tree / "payload").write_bytes(b"abc")
    if old:
        os.utime(tree, (1, 1))
    return tree


@pytest.fixture
def cfg(tmp_path, csk_home, skills_root):
    project = tmp_path / "checkout"
    project.mkdir()
    return make_config(csk_home, skills_root, project)


def _run(cfg, dry_run=False):
    return gc.prune_snapshots(cfg, retention.Policy(), dry_run=dry_run)


# Integrity of every ancestor and reference source governs the entire deletion plan.
@pytest.mark.parametrize("fault", ["bad-lock", "linked-lock", "linked-skills-parent", "bad-registry"])
def test_uncertain_sources_protect_entries_and_tombs(cfg, tmp_path, fault):
    home, scope = cfg.path.parent, cfg.projects["app"].path
    tree = _snap(home)
    tomb = home / "cache" / (".snapshot-removed-v1-" + "1" * 32 + ".tmp")
    tomb.mkdir()
    if fault == "bad-lock":
        path = scope / "Skillfile.lock.json"
        path.write_bytes(b"[]")
    elif fault == "bad-registry":
        path = home / "consumers.json"
        path.write_bytes(b"{")
    elif fault == "linked-lock":
        path = scope / "Skillfile.lock.json"
        path.symlink_to(tmp_path / "absent")
    else:
        path = scope / ".agents"
        path.symlink_to(tmp_path / "absent", target_is_directory=True)
    report, ok = _run(cfg)
    assert not ok and report.warnings
    assert [(r["reason"], r["removed"]) for r in report.entries] == [("reference_uncertain", False)]
    assert tree.is_dir() and tomb.is_dir()
    path.unlink()
    dry, ok = _run(cfg, True)
    assert ok and tree.is_dir() and tomb.is_dir()
    real, ok = _run(cfg)
    assert ok and not tree.exists() and not tomb.exists()
    assert dry.warnings == real.warnings
    assert dry.entries[0] | {"removed": True} == real.entries[0]


def _lock_bytes():
    package = source_lock.ConfiguredGit("tools", source_lock.LockedCommit("sha1", SHA))
    member = source_lock.LockMember("skill", 0, ".", package, "sha256:" + "2" * 64)
    lock = source_lock.SkillfileLock("sha256:" + "3" * 64, (member,))
    return source_lock.serialize_lock(replace(lock, lock_sha256=source_lock.compute_lock_sha256(lock)))


# GC must keep lock-only registrations, so later prunes still find their commits.
@pytest.mark.parametrize("scope_name", ["global", "hybrid", "configured", "consumer"])
def test_lock_without_marker_protects_commit_across_gc(cfg, tmp_path, scope_name):
    home = cfg.path.parent
    if scope_name == "configured":
        scope = cfg.projects["app"].path
    elif scope_name == "consumer":
        scope = tmp_path / "unlisted"
        scope.mkdir()
        consumers.record_consumer(home, scope)
    else:
        scope = home / scope_name
        scope.mkdir()
    lock = scope / "Skillfile.lock.json"
    lock.write_bytes(_lock_bytes())
    kept, stale = _snap(home), _snap(home, OTHER)
    stats = gc.collect_runtime(cfg, home)
    assert stats.snapshots_removed == 1 and not stale.exists()
    report, ok = _run(cfg)
    assert ok and report.entries[0]["reason"] == "reachable" and kept.is_dir()
    lock.unlink()
    assert _run(cfg)[1] and not kept.exists()


# All normal modes parse real Git package identities; local packages contribute no Git commits.
@pytest.mark.parametrize("kind,reason", [("local", "unreachable"), ("network", "reachable"),
                                          ("configured", "reachable")])
def test_marker_v5_git_refs(cfg, kind, reason):
    import test_install_marker_v5 as markers

    home = cfg.path.parent
    package = {"local": markers._local(), "network": markers._network(hex_value=SHA),
               "configured": markers._configured(hex_value=SHA)}[kind]
    marker = install_marker.InstallMarkerV5(
        **markers._base_marker(package=package, attestation=None, builds={}, build_source=None)
    )
    directory = home / "global" / "skills" / marker.name
    directory.mkdir(parents=True)
    markers._write_marker(directory, marker.to_json())
    tree = _snap(home)
    report, ok = _run(cfg)
    assert ok and report.entries[0]["reason"] == reason
    assert tree.exists() == (reason == "reachable")


# Dry-run cannot invoke recovery, even for journals pending final cleanup or of unknown status.
@pytest.mark.parametrize("suffix", [".json", ".json.delete"])
def test_pending_dry_run_is_read_only(cfg, suffix, monkeypatch):
    from csk.config import save_config

    save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    tree = _snap(cfg.path.parent)
    engine = transactions.TransactionEngine(cfg.path.parent)
    engine.journal_root.mkdir(parents=True)
    pending = engine.journal_root / ("pending" + suffix)
    pending.write_bytes(b"pending record")
    def forbidden(*args):
        pytest.fail("dry run invoked deleting recovery")
    monkeypatch.setattr(transactions.TransactionEngine, "recover", forbidden)
    error = r"without --dry-run to complete recovery first"
    with pytest.raises(transactions.TransactionError, match=error):
        _run(cfg, True)
    assert cli.main(["cache", "prune", "--dry-run", "--json"]) == cli.EXIT_DRIFT
    assert pending.read_bytes() == b"pending record" and tree.is_dir()
    pending.unlink()
    report, ok = _run(cfg, True)
    assert ok and report.entries[0]["action"] == "remove" and tree.is_dir()


# Public real runs recover before marking, allowing a recovered lock to protect its snapshot.
def test_real_recovery_precedes_mark(cfg, tmp_path):
    home = cfg.path.parent
    tree = _snap(home)
    scope = cfg.projects["app"].path
    desired = tmp_path / "desired-lock"
    desired.write_bytes(_lock_bytes())
    plan = transactions.TransactionPlan("prune-recovery", str(scope), targets=(
        transactions.MutableTarget("10-context", "file-lock", scope / "Skillfile.lock.json",
                                   desired, kind="entry",
                                   expected_preimage_digest=transactions.ABSENT_DIGEST),
    ))
    with locking.ManagerHomeLock(home) as guard:
        transactions.TransactionEngine(home).prepare(guard, plan)
    report, ok = _run(cfg)
    assert ok and tree.is_dir() and report.entries[0]["reason"] == "reachable"


# The canonical path disappears atomically; a subsequent certain run cleans a detached tomb.
def test_interrupted_removal(cfg, monkeypatch):
    home = cfg.path.parent
    tree = _snap(home)
    cleanup = retention._cleanup_tomb
    def interrupted(root, tomb):
        assert not tree.exists()
        assert (tomb / "payload").read_bytes() == b"abc"
        raise OSError("forced cleanup interruption")
    monkeypatch.setattr(retention, "_cleanup_tomb", interrupted)
    failed, ok = _run(cfg)
    assert not ok and any("forced cleanup interruption" in w for w in failed.warnings)
    tomb, = list((home / "cache").glob(".snapshot-removed-*.tmp"))
    monkeypatch.setattr(retention, "_cleanup_tomb", cleanup)
    dry, ok = _run(cfg, True)
    assert ok and tomb.is_dir() and not dry.entries
    real, ok = _run(cfg)
    assert ok and not tomb.exists() and dry.warnings == real.warnings


# The prune lock and publication grace preserve a snapshot added during an inventory.
def test_concurrent_publication(cfg, monkeypatch):
    home = cfg.path.parent
    stale = _snap(home)
    scanning, published = Event(), Event()
    inventory = snapshot.iter_snapshot_entries
    def synchronized(*args, **kwargs):
        scanning.set()
        assert published.wait(10)
        return inventory(*args, **kwargs)
    def archive(repo, commit, tmp):
        (tmp / "payload").write_text("new", encoding="utf-8")
        os.utime(tmp, (1, 1))
    monkeypatch.setattr(snapshot.git_ops, "archive", archive)
    monkeypatch.setattr(snapshot, "iter_snapshot_entries", synchronized)
    with ThreadPoolExecutor(max_workers=1) as worker:
        future = worker.submit(_run, cfg)
        assert scanning.wait(10)
        try:
            fresh = snapshot.get_snapshot(home, "tools", home, OTHER)
        finally:
            published.set()
        report, ok = future.result()
    assert ok and not stale.exists() and fresh.is_dir()
    assert [(r["commit"], r["reason"]) for r in report.entries] == [(SHA, "unreachable"), (OTHER, "grace")]


# Read-only lookup compatibility does not extend destructive authority to a linked cache root.
def test_linked_root_retained(cfg, tmp_path):
    home = cfg.path.parent
    outside = tmp_path / "elsewhere"
    kept = _snap(outside)
    (home / "cache").symlink_to(outside / "cache", target_is_directory=True)
    for dry in (True, False):
        report, ok = _run(cfg, dry)
        assert not ok and "not a real directory" in report.warnings[0] and kept.is_dir()


# Sizes, timestamp, window reporting and totals agree across real/dry and hard links.
def test_json_report_and_sizes(cfg, monkeypatch, capsys):
    from csk.config import save_config

    home = cfg.path.parent
    save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    tree = _snap(home)
    os.link(tree / "payload", tree / "alias")
    os.utime(tree, (1, 1))
    info = (tree / "payload").stat()
    allocated = getattr(info, "st_blocks", None)
    expected = 3 if allocated is None else allocated * 512
    def run(*flags):
        assert cli.main(["cache", "prune", "--json", "--older-than", "1.9s", *flags]) == 0
        return json.loads(capsys.readouterr().out)
    dry = run("--dry-run")
    assert dry["policy"] == {"keep_last": None, "older_than_seconds": 1, "grace_seconds": 86400}
    assert dry["size_measure"] == "allocated" and dry["warnings"] == []
    row = dry["entries"][0]
    assert row == {"source": "tools", "commit": SHA, "last_used_at": "1970-01-01T00:00:01Z",
                   "allocated_bytes": expected, "logical_bytes": 3, "reachable": False,
                   "action": "remove", "reason": "unreachable", "removed": False}
    assert dry["totals"] == {"entries": 1, "allocated_bytes": expected, "logical_bytes": 3,
                             "remove_entries": 1, "remove_allocated_bytes": expected,
                             "remove_logical_bytes": 3}
    dry["dry_run"] = False
    row["removed"] = True
    assert tree.is_dir() and run() == dry and not tree.exists()


# Inputs admit exact duration/day forms and reject negative, ambiguous and overflowing windows.
@pytest.mark.parametrize("value,ns", [("14", 14*86400*10**9), ("2d", 2*86400*10**9),
                                       ("1h30m.5s", 5_400_500_000_000), ("1µs", 1000),
                                       ("3.000000001s", 3000000001), ("0", 0)])
def test_duration(value, ns):
    assert retention.duration_ns(value) == ns
    policy = retention.Policy(older_than_ns=ns, grace_seconds=0)
    entry = retention.Entry("s", SHA, 0, False)
    assert retention.decisions([entry], True, ns, policy)[0][1] == "newer_than"
    assert retention.decisions([entry], True, ns + 1, policy)[0][1] == "unreachable"


@pytest.mark.parametrize("option,value", [("--keep-last","-1"),("--keep-last","1.0"),
                                          ("--older-than","1.2d"),("--older-than","-1h"),
                                          ("--older-than","10000000000h")])
def test_invalid_policy_refuses_before_config(option, value):
    assert cli.main(["cache", "prune", option, value]) == 2


# An unreadable journal directory refuses dry-run before inventory or any cleanup.
def test_uninspectable_recovery_preserves_state(cfg, monkeypatch):
    home = cfg.path.parent
    tree = _snap(home)
    journal = transactions.TransactionEngine(home).journal_root
    journal.mkdir(parents=True)
    original = Path.iterdir
    def denied(path):
        if journal == path:
            raise PermissionError("forced unreadable journal directory")
        return original(path)
    monkeypatch.setattr(Path, "iterdir", denied)
    with pytest.raises(transactions.TransactionError, match="complete recovery first"):
        _run(cfg, True)
    assert tree.is_dir()
    monkeypatch.setattr(Path, "iterdir", original)
    assert _run(cfg)[1] and not tree.exists()


# A newly replaced directory or source link invalidates the inventory before removal.
def test_changed_boundary_refuses_removal(cfg, tmp_path, monkeypatch):
    home = cfg.path.parent
    tree = _snap(home)
    old_parent = tree.parent.with_name("held")
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "snapshot"
    sentinel.mkdir()
    (sentinel / "data").write_bytes(b"outside")
    detach = retention._detach
    def change(root, item, expected):
        item.commit_dir.rename(old_parent)
        item.commit_dir.symlink_to(outside, target_is_directory=True)
        return detach(root, item, expected)
    monkeypatch.setattr(retention, "_detach", change)
    report, ok = _run(cfg)
    assert not ok and not report.entries[0]["removed"] and report.warnings
    assert (sentinel / "data").read_bytes() == b"outside"
    assert (old_parent / "snapshot" / "payload").read_bytes() == b"abc"
    tree.parent.unlink()
    old_parent.rename(tree.parent)
    monkeypatch.setattr(retention, "_detach", detach)
    assert _run(cfg)[1] and not tree.exists()


# When allocation information is unavailable, count the logical length once per file identity.
def test_allocation_fallback(cfg, monkeypatch):
    from types import SimpleNamespace

    path = _snap(cfg.path.parent)
    os.link(path / "payload", path / "alias")
    lstat = Path.lstat
    def without_blocks(p):
        info = lstat(p)
        return SimpleNamespace(st_mode=info.st_mode, st_size=info.st_size, st_ino=info.st_ino,
                               st_dev=info.st_dev, st_file_attributes=getattr(info, "st_file_attributes", 0))
    monkeypatch.setattr(Path, "lstat", without_blocks)
    assert retention._sizes(path) == (3, 3)


# One invalid source cannot mask a separate valid marker in the same scope.
def test_valid_marker_precedes_uncertain_lock(cfg):
    import test_install_marker_v5 as markers

    home = cfg.path.parent
    good, unknown = _snap(home), _snap(home, OTHER)
    scope = home / "global"
    marker = install_marker.InstallMarkerV5(**markers._base_marker(package=markers._network(hex_value=SHA)))
    directory = scope / "skills" / marker.name
    directory.mkdir(parents=True)
    markers._write_marker(directory, marker.to_json())
    (scope / "Skillfile.lock.json").write_bytes(b"{}")
    report, ok = _run(cfg)
    assert not ok and good.is_dir() and unknown.is_dir()
    assert [row["reason"] for row in report.entries] == ["reachable", "reference_uncertain"]

# Store admission requires a complete lowercase Git object key. Other namespace content survives.
@pytest.mark.parametrize("commit", ["config", "123abc", "F"*40, "0"*41])
def test_non_commit_preserved_with_stale_entry_control(cfg, commit):
    foreign = _snap(cfg.path.parent, commit)
    stale = _snap(cfg.path.parent, OTHER)
    report, ok = _run(cfg)
    assert ok and [row["commit"] for row in report.entries] == [OTHER]
    assert foreign.is_dir() and not stale.exists()
    assert any("not a full Git commit" in warning for warning in report.warnings)


# An overlapping private stage leaves the published canonical entry visible and independently removable.
def test_publisher_stage_does_not_hide_canonical_entry(cfg):
    tree = _snap(cfg.path.parent)
    stage = tree.parent / ".snapshot-abcd1234.tmp"
    stage.mkdir()
    (stage / "in-progress").write_bytes(b"producer")
    plan, ok = _run(cfg, True)
    assert ok and [(r["commit"], r["action"]) for r in plan.entries] == [(SHA, "remove")]
    complete, ok = _run(cfg)
    assert ok and complete.entries[0]["removed"] and not tree.exists()
    assert (stage / "in-progress").read_bytes() == b"producer"


# U2-p8: real and dry prune preserve a paused writer's private file or directory, even with an old mtime.
@pytest.mark.parametrize("writer", ["snapshot", "config"])
@pytest.mark.parametrize("dry", [True, False], ids=["dry", "execute"])
def test_prune_preserves_live_private_staging(cfg, monkeypatch, writer, dry):
    from csk import config as config_module

    home = cfg.path.parent
    stale = _snap(home)
    reached, release = Event(), Event()
    stages = []

    def pause(stage):
        stages.append(stage)
        # The stage is csk's own real file or directory; Windows rejects follow_symlinks here.
        os.utime(stage, (1, 1))
        reached.set()
        assert release.wait(30)

    if writer == "snapshot":
        def archive(repo, commit, stage):
            (stage / "first").write_bytes(b"partial")
            pause(stage)
            (stage / "last").write_bytes(b"complete")

        monkeypatch.setattr(snapshot.git_ops, "archive", archive)
        publish = lambda: snapshot.get_snapshot(home, "tools", home, OTHER)
    else:
        config_module.save_config(cfg)
        replace_file = os.replace

        def publish_file(source, destination, *args, **kwargs):
            if destination == cfg.path:
                pause(Path(source))
            return replace_file(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, "replace", publish_file)
        publish = lambda: config_module.save_config(replace(cfg, preferred_locale="en"))

    with ThreadPoolExecutor(max_workers=2) as workers:
        job = workers.submit(publish)
        try:
            assert reached.wait(30)
            stage, = stages
            if writer == "config":
                # The publisher owns the home lock until config replacement finishes.
                contended = Event()
                try_lock = locking._try_file_lock

                def observe_wait(fd):
                    acquired = try_lock(fd)
                    if not acquired:
                        contended.set()
                    return acquired

                monkeypatch.setattr(locking, "_try_file_lock", observe_wait)
                collector = workers.submit(_run, cfg, dry)
                assert contended.wait(30) and not collector.done()
                assert stale.exists()
                assert json.loads(stage.read_bytes())["preferred_locale"] == "en"
                assert config_module.load_config(cfg.path, quiet=True).preferred_locale == "ru"
                release.set()
                report, ok = collector.result(timeout=30)
            else:
                report, ok = _run(cfg, dry)
                assert (stage / "first").read_bytes() == b"partial"
                assert not snapshot.snapshot_dir(home, "tools", OTHER).exists()
            assert ok and stale.exists() == dry
            assert any(row["commit"] == SHA and row["removed"] == (not dry) for row in report.entries)
        finally:
            release.set()
        job.result()
    assert not stage.exists()
    if writer == "snapshot":
        assert (snapshot.snapshot_dir(home, "tools", OTHER) / "last").read_bytes() == b"complete"
    else:
        assert config_module.load_config(cfg.path, quiet=True).preferred_locale == "en"


# Missing descriptor authority refuses before the first destructive action on entries and leftovers.
def test_no_descriptor_mutation_preserves_store(cfg, monkeypatch):
    home = cfg.path.parent
    tree = _snap(home)
    tomb = tree.parents[2] / (".snapshot-removed-v1-" + "3" * 32 + ".tmp")
    tomb.mkdir()
    monkeypatch.setattr(retention, "_descriptor_mutations_available", lambda: False)
    monkeypatch.setattr(retention, "_windows_mutations_available", lambda: False)
    dry, ok = _run(cfg, True)
    assert ok and dry.entries[0]["action"] == "remove"
    real, ok = _run(cfg)
    assert not ok and not real.entries[0]["removed"]
    assert any("descriptor-relative" in w for w in real.warnings)
    assert tree.is_dir() and tomb.is_dir()


# Windows traversal never descends into a reparse point; each deletion uses a selected handle.
def test_windows_tomb_traversal_keeps_link_target(monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    import stat
    from csk import snapshot_retention_windows as windows

    children = {1: {"dir": 2, "link": 3}, 2: {"file": 4}}
    modes = {1: stat.S_IFDIR, 2: stat.S_IFDIR, 3: stat.S_IFLNK, 4: stat.S_IFREG}
    live = {1}
    removed = []
    @contextmanager
    def open_child(parent, name, *, deleting):
        assert deleting and parent in live
        child = children[parent][name]
        live.add(child)
        try:
            yield child
        finally:
            live.remove(child)
    def remove(child):
        assert child in live
        removed.append(child)
    monkeypatch.setattr(windows, "_child", open_child)
    monkeypatch.setattr(windows.fs, "_directory_names", lambda handle: list(children[handle]))
    monkeypatch.setattr(windows.fs, "stat_handle", lambda handle: SimpleNamespace(st_mode=modes[handle]))
    monkeypatch.setattr(windows, "_remove_handle", remove)
    windows._remove_children(1)
    assert removed == [4, 2, 3] and live == {1}


# Malformed option values identify the option without echoing argv, inspecting configuration or mutating the cache.
@pytest.mark.parametrize(("option", "message", "valid"), [
    ("--keep-last", "requires a non-negative whole number", "1"),
    ("--older-than", "requires a non-negative duration or whole days within range", "1s"),
])
def test_prune_argument_redaction_and_positive_dry_run(cfg, monkeypatch, capsys, option, message, valid):
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    path = _snap(cfg.path.parent)
    incoming = "private-value\nforged-diagnostic"
    with monkeypatch.context() as patch:
        patch.setattr(cli.config, "load_config", lambda: pytest.fail("invalid options reached config"))
        assert cli.main(["cache", "prune", f"{option}={incoming}", "--dry-run"]) == 2
    captured = capsys.readouterr()
    assert captured.err == f"invalid_argument: cache prune: {option} {message}\n" and not captured.out
    assert path.is_dir() and (path / "payload").read_bytes() == b"abc"
    assert cli.main(["cache", "prune", option, valid, "--dry-run", "--json"]) == 0
    row, = json.loads(capsys.readouterr().out)["entries"]
    assert row["commit"] == SHA and row["removed"] is False and path.is_dir()
    assert not cfg.path.exists()


# Bare days and keep-last both affect the public plan; a real run removes only the eligible entry.
def test_cli_retention_windows(cfg, monkeypatch, capsys):
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    home = cfg.path.parent
    day = 86400
    now = 20 * day
    monkeypatch.setattr(gc.time, "time_ns", lambda: now * retention.SECOND)
    first = _snap(home, SHA)
    second = _snap(home, OTHER)
    third = _snap(home, "c" * 40, source="other")
    os.utime(first, (now - 4 * day, now - 4 * day))
    os.utime(second, (now - 5 * day, now - 5 * day))
    os.utime(third, (now - 2 * day, now - 2 * day))

    def run(keep, *extra):
        assert cli.main(["cache", "prune", "--json", "--keep-last", keep,
                         "--older-than", "2", *extra]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["policy"]["older_than_seconds"] == 2 * day
        assert report["policy"]["keep_last"] == int(keep)
        return {row["commit"]: (row["reason"], row["removed"]) for row in report["entries"]}

    assert run("0", "--dry-run") == {
        SHA: ("unreachable", False), OTHER: ("unreachable", False), "c" * 40: ("newer_than", False),
    }
    assert all(t.is_dir() for t in (first, second, third))
    assert run("1") == {SHA: ("keep_last", False), OTHER: ("unreachable", True),
                        "c" * 40: ("keep_last", False)}
    assert first.is_dir() and not second.exists() and third.is_dir()


# A proven unmarked directory survives both sweeps; a corrupt marker or uncertain absence prevents both.
@pytest.mark.parametrize("fault", ["corrupt", "unreadable", "parent-replaced", "parent-mutated"])
def test_cli_snapshot_reference_status(cfg, monkeypatch, capsys, fault):
    home = cfg.path.parent
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    directory = home / "global" / "skills" / "manual"
    directory.mkdir(parents=True)
    payload = directory / "instructions.txt"
    payload.write_bytes(b"operator")
    marker = directory / ".csk-install.json"
    tree = _snap(home)
    if fault == "corrupt":
        marker.write_bytes(b"{")
    lstat = Path.lstat
    def observe(path):
        if path == marker and fault == "unreadable":
            raise PermissionError("unreadable marker in test")
        if path == marker and fault == "parent-mutated":
            (directory / "concurrent-edit").write_bytes(b"independent")
            os.utime(directory, (1, 1))
            raise FileNotFoundError("marker absent during concurrent edit")
        if path == marker and fault == "parent-replaced":
            directory.rename(directory.with_name("detached"))
            directory.mkdir()
            raise FileNotFoundError("marker absent in replacement")
        return lstat(path)

    for command in (["cache", "prune", "--json", "--dry-run"], ["cache", "prune", "--json"], ["gc"]):
        with monkeypatch.context() as patch:
            patch.setattr(Path, "lstat", observe)
            # Y2: cache prune exits 1 for an uncertain reference set; gc retains by policy and exits 0.
            assert cli.main(command) == (0 if command == ["gc"] else 1)
        output = capsys.readouterr()
        if command[0] == "cache":
            report = json.loads(output.out)
            row, = report["entries"]
            assert (row["action"], row["reason"], row["removed"]) == ("retain", "reference_uncertain", False)
            assert report["warnings"]
        else:
            assert "mark phase was incomplete" in output.err
        if fault == "parent-mutated":
            (directory / "concurrent-edit").unlink()
        if fault == "parent-replaced":
            directory.rmdir()
            directory.with_name("detached").rename(directory)
        assert tree.is_dir() and payload.read_bytes() == b"operator"

    if fault == "corrupt":
        marker.unlink()
    assert cli.main(["cache", "prune", "--json", "--dry-run"]) == 0
    row, = json.loads(capsys.readouterr().out)["entries"]
    assert (row["reason"], row["removed"]) == ("unreachable", False) and tree.is_dir()
    assert cli.main(["gc"]) == 0 and not tree.exists()
    assert payload.read_bytes() == b"operator" and not marker.exists()


# An admitted snapshot counts towards keep-last even when an adjacent foreign file bars its removal.
def test_refused_snapshot_still_ranks_and_reports(cfg, monkeypatch, capsys):
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    latest = _snap(cfg.path.parent)
    earlier = _snap(cfg.path.parent, OTHER)
    os.utime(latest, (2, 2))
    sibling = latest.parent / "operator.txt"
    sibling.write_bytes(b"keep")

    assert cli.main(["cache", "prune", "--json", "--keep-last", "1"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert [(r["reason"], r["removed"]) for r in report["entries"]] == [("keep_last", False), ("unreachable", True)]
    assert report["totals"]["entries"] == 2 and report["totals"]["logical_bytes"] == 6
    assert not earlier.exists() and latest.is_dir()

    for cmd in (["cache", "prune", "--json"], ["gc"]):
        # Y2: gc reports a protected entry as a warning and exits 0; cache prune keeps exit 1.
        assert cli.main(cmd) == (0 if cmd == ["gc"] else 1)
        output = capsys.readouterr()
        if cmd[0] == "cache":
            result = json.loads(output.out)
            row, = result["entries"]
            assert (row["action"], row["reason"], row["removed"]) == ("remove", "unreachable", False)
            assert "unexpected entries" in result["warnings"][0]
        else:
            assert "unexpected entries" in output.err
        assert latest.is_dir() and sibling.read_bytes() == b"keep"
    sibling.unlink()
    assert cli.main(["gc"]) == 0 and not latest.exists()


# A reference nested inside an inventoried tree bars its deletion without hiding the outer entry.
def test_report_outer_snapshot_containing_reference(cfg):
    home = cfg.path.parent
    latest = _snap(home)
    earlier = _snap(home, "c" * 40)
    nested_source = f"tools/{SHA}/snapshot/vendor"
    nested = _snap(home, OTHER, source=nested_source)
    os.utime(latest, (2, 2))
    with locking.ManagerHomeLock(home) as guard:
        def plan(refs, policy):
            return retention.collect(home, refs, {commit for _, commit in refs}, [], guard=guard,
                                     policy=policy, now_ns=10**18, dry_run=False)

        kept, ok = plan({(nested_source, OTHER)}, retention.Policy(keep_last=1))
        assert ok and [r["reason"] for r in kept.entries] == ["keep_last", "unreachable"]
        assert not earlier.exists() and nested.is_dir()
        refused, ok = plan({(nested_source, OTHER)}, retention.Policy())
        row, = refused.entries
        assert not ok and (row["reason"], row["removed"]) == ("unreachable", False)
        assert any("referenced snapshot lies under" in w for w in refused.warnings)
        assert nested.is_dir() and latest.is_dir()
        clean, ok = plan(set(), retention.Policy())
        assert ok and clean.entries[0]["removed"] and not latest.exists()


# Y2: csk gc exits 1 only when cleanup actually failed: an error while reading the snapshot store
# inventory or while removing an entry. The warning names the cause and the entry stays. Control:
# the same unreachable snapshot without the fault is removed with exit 0.
@pytest.mark.parametrize("fault", ["remove", "inventory", None])
def test_gc_exits_one_only_when_cleanup_fails(cfg, monkeypatch, capsys, fault):
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    tree = _snap(cfg.path.parent)

    def broken(*args, **kwargs):
        raise OSError(f"injected {fault} failure")

    if fault == "remove":
        monkeypatch.setattr(retention, "_detach", broken)
    elif fault == "inventory":
        monkeypatch.setattr(retention, "_sizes", broken)
    code = cli.main(["gc"])
    err = capsys.readouterr().err
    if fault is None:
        assert code == 0 and not tree.exists()
        return
    assert code == 1
    assert f"gc: warning: injected {fault} failure" in err
    assert tree.is_dir() and (tree / "payload").read_bytes() == b"abc"


# Y2: retention by documented policy is not a failure. With a manager home writable by its group,
# gc keeps the build cache with a warning and exits 0, as 0.24.1 did; nothing is removed from it.
def test_gc_policy_retention_of_group_writable_home_exits_zero(cfg, monkeypatch, capsys):
    if os.name != "posix":
        pytest.skip("POSIX permission bits")
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    home = cfg.path.parent
    mode = stat.S_IMODE(home.stat().st_mode)
    home.chmod(mode | stat.S_IWGRP)
    try:
        code = cli.main(["gc"])
    finally:
        home.chmod(mode)
    err = capsys.readouterr().err
    assert "gc: warning:" in err and "retained" in err
    assert code == 0, err


# Y2 runtime: an unreferenced runtime generation whose inventory cannot be read is a cleanup failure
# (exit 1); a generation retained because its tree was modified is retention by policy (exit 0).
# Both keep the generation in place. Limit: the classification is injected at the validator.
@pytest.mark.parametrize(("fault", "expected"), [("unavailable", 1), ("modified", 0)])
def test_gc_runtime_failure_versus_policy_retention(cfg, monkeypatch, capsys, fault, expected):
    from csk import published_trees

    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    generation = cfg.path.parent / "runtime" / "tool" / SHA
    generation.mkdir(parents=True)
    (generation / "bin").write_bytes(b"#!/bin/sh\n")
    error = (published_trees.RuntimeInventoryUnavailable if fault == "unavailable"
             else published_trees.RuntimeTreeModified)

    def refuse(*args, **kwargs):
        raise error(f"injected runtime {fault}")

    monkeypatch.setattr(published_trees, "validate_legacy_runtime", refuse)
    code = cli.main(["gc"])
    err = capsys.readouterr().err
    assert code == expected, err
    assert f"gc: warning: injected runtime {fault}" in err
    assert (generation / "bin").read_bytes() == b"#!/bin/sh\n"


def _alias_spelling(tmp_path, kind):
    """A spelling of tmp_path through a link above it: our own, or a system one such as /tmp or /var."""
    if kind == "user-alias":
        real = tmp_path / "real"
        real.mkdir()
        (tmp_path / "alias").symlink_to(real, target_is_directory=True)
        return real, tmp_path / "alias"
    for system in (Path("/tmp"), Path("/var")):
        if system.is_symlink():
            target = Path(os.path.realpath(system))
            if tmp_path.is_relative_to(target):
                return tmp_path, system / tmp_path.relative_to(target)
    pytest.skip("no system link above the test directory on this host")


# R2: a manager home and a registered project reached through a link above them (a user alias,
# or a system link such as macOS /tmp and /var or Fedora Atomic /home) are collected normally:
# no reference uncertainty, the unreachable snapshot is removed, the referenced one stays, exit 0.
# Links inside the home or a project stay refused (next test). Limit: the system case runs only on
# hosts where the test directory lies below such a link.
@pytest.mark.parametrize("kind", ["user-alias", "system-alias"])
def test_gc_through_alias_above_home_and_project(tmp_path, skills_root, monkeypatch, capsys, kind):
    real, alias = _alias_spelling(tmp_path, kind)
    locking.provision_new_manager_home(real / "manager")
    project = real / "checkout"
    (project / ".agents" / "skills").mkdir(parents=True)
    config = make_config(alias / "manager", skills_root, alias / "checkout")
    csk_config.save_config(config)
    monkeypatch.setenv("CSK_CONFIG", str(config.path))
    kept = _snap(real / "manager")
    dropped = _snap(real / "manager", OTHER)
    (project / "Skillfile.lock.json").write_bytes(_lock_bytes())
    code = cli.main(["gc"])
    err = capsys.readouterr().err
    assert "uncertain" not in err and "not a real directory" not in err, err
    assert code == 0, err
    assert kept.is_dir() and not dropped.exists()


# R2 negatives: the alias above is accepted, but a link inside the home or inside a project is
# not. A linked .agents in a registered project leaves the reference set uncertain, so nothing is
# removed; the warning names the link.
def test_links_below_trusted_roots_stay_refused(tmp_path, skills_root, monkeypatch, capsys):
    real, alias = _alias_spelling(tmp_path, "user-alias")
    locking.provision_new_manager_home(real / "manager")
    project = real / "checkout"
    project.mkdir()
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "skills").mkdir(parents=True)
    (project / ".agents").symlink_to(elsewhere, target_is_directory=True)
    config = make_config(alias / "manager", skills_root, alias / "checkout")
    csk_config.save_config(config)
    monkeypatch.setenv("CSK_CONFIG", str(config.path))
    dropped = _snap(real / "manager", OTHER)
    code = cli.main(["gc"])
    err = capsys.readouterr().err
    assert "uncertain" in err and "not a real directory" in err, err
    assert code == 0 and dropped.is_dir()


class _CtimeSkew:
    """A stat result whose st_ctime_ns differs, as a Windows path stat may from a handle stat."""

    def __init__(self, info):
        self._info = info

    def __getattr__(self, name):
        value = getattr(self._info, name)
        return value + 1_000 if name == "st_ctime_ns" else value


# R4: under the Windows rule (path stat versus handle stat, CPython 3.12+) an unchanged file whose
# two stats disagree only on st_ctime_ns is still the same reference and the same revision; a
# rewrite with the same size and a new mtime is still refused. POSIX keeps comparing st_ctime_ns.
# Limit: the skew is simulated; native Windows runs exercise the real stats in CI.
@pytest.mark.parametrize("windows_rule", [True, False])
def test_path_and_handle_stats_compare_like_with_like(tmp_path, monkeypatch, windows_rule):
    path = tmp_path / "consumers.json"
    path.write_bytes(b'{"schema_version":1,"consumers":[]}\n')
    monkeypatch.setattr(retention, "_HANDLE_CTIME_UNRELIABLE", windows_rule)
    monkeypatch.setattr(transactions, "_HANDLE_CTIME_UNRELIABLE", windows_rule)
    expected = path.lstat()
    real_fstat, real_lstat = os.fstat, Path.lstat
    monkeypatch.setattr(os, "fstat", lambda fd: _CtimeSkew(real_fstat(fd)))
    if windows_rule:
        assert retention.read_reference(path, expected) == path.read_bytes()
    else:
        with pytest.raises(ValueError, match="changed while opening"):
            retention.read_reference(path, expected)
    monkeypatch.setattr(os, "fstat", real_fstat)
    handle = os.open(path, os.O_RDONLY)
    try:
        revision = transactions.FileRevision.from_stat(real_fstat(handle))
    finally:
        os.close(handle)
    monkeypatch.setattr(Path, "lstat", lambda self, *a, **k: _CtimeSkew(real_lstat(self, *a, **k)))
    assert revision.still_at(path) is windows_rule
    monkeypatch.setattr(Path, "lstat", real_lstat)
    os.utime(path, ns=(expected.st_atime_ns, expected.st_mtime_ns + 2_000_000_000))
    with pytest.raises(ValueError, match="changed while opening"):
        retention.read_reference(path, expected)
    assert not revision.still_at(path)


# M5: harmless foreign entries do not stop collection. Finder metadata in the runtime store or a
# project store, and a plain file such as a README in the global store, add no reference: gc removes
# the unreachable snapshot and exits 0 without "skipped" or "incomplete" warnings. A symlinked dev
# skill stays an uncertain reference (links are never followed), a plain file in runtime/ stays a
# retained runtime entry, and a linked cache root stays preserved; all three keep the snapshot,
# warn, and exit 0 because retention by policy is not a cleanup failure.
@pytest.mark.parametrize(("layout", "collected", "warning"), [
    ("clean", True, None),
    ("runtime-ds-store", True, None),
    ("project-ds-store", True, None),
    ("global-readme", True, None),
    ("symlinked-dev-skill", False, "mark phase was incomplete"),
    ("runtime-plain-file", False, "snapshot sweep skipped"),
    ("linked-cache-root", False, "not a real directory"),
])
def test_gc_tolerates_harmless_foreign_entries(cfg, tmp_path, monkeypatch, capsys, layout, collected, warning):
    from csk.config import save_config

    home = cfg.path.parent
    save_config(cfg)
    monkeypatch.setenv("CSK_CONFIG", str(cfg.path))
    project = next(iter(cfg.projects.values())).path
    tree = _snap(tmp_path / "elsewhere" if layout == "linked-cache-root" else home)
    if layout == "runtime-ds-store":
        (home / "runtime").mkdir()
        (home / "runtime" / ".DS_Store").write_bytes(b"\0\0\0\1Bud1")
    elif layout == "project-ds-store":
        (project / ".agents" / "skills").mkdir(parents=True)
        (project / ".agents" / "skills" / ".DS_Store").write_bytes(b"\0\0\0\1Bud1")
    elif layout == "global-readme":
        (home / "global" / "skills").mkdir(parents=True)
        (home / "global" / "skills" / "README.md").write_text("notes\n")
    elif layout == "symlinked-dev-skill":
        dev = tmp_path / "dev" / "my-local-skill"
        dev.mkdir(parents=True)
        (project / ".agents" / "skills").mkdir(parents=True)
        (project / ".agents" / "skills" / "my-local-skill").symlink_to(dev, target_is_directory=True)
    elif layout == "runtime-plain-file":
        (home / "runtime").mkdir()
        (home / "runtime" / "notes.txt").write_text("mine\n")
    elif layout == "linked-cache-root":
        (home / "cache").symlink_to(tmp_path / "elsewhere" / "cache", target_is_directory=True)
    code = cli.main(["gc"])
    err = capsys.readouterr().err
    assert code == 0, err
    assert tree.exists() is not collected, err
    if warning is None:
        assert "gc: warning:" not in err, err
    else:
        assert warning in err, err
