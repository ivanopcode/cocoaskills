from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from conftest import make_project
from csk import cli, gitignore_gate, locking, transactions
from csk.sources import publish
from csk.sources.publish import _identity_pairs_to_json


def _remove_tree(path):
    """Delete a test repository. R6: Windows marks Git objects read-only, so clear and retry."""
    def retry(function, target, _error):
        os.chmod(target, stat.S_IWRITE)
        function(target)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


class Interrupted(BaseException):
    pass


def _prepare(home, project, desired, stop, *, name="transaction", outside=None, shared=False,
             worktree_file=False, outside_class="external", stop_class="mcp-gitignore",
             project_identity=None, payload_update=None):
    live = gitignore_gate.ignore_path(project, "exclude")
    live.parent.mkdir(exist_ok=True)
    live.write_bytes(b"before")
    common, parent = live.parent.parent, live.parent
    targets = [
        transactions.MutableTarget(
            "mcp-gitignore", "exclude", live, desired, transactions.digest_path(live),
            publication_recheck={
                "kind": "git-common-exclude", "project": str(project), "root": str(common),
                # R7: wide Windows volume serials are encoded as the product does.
                "root_identity": _identity_pairs_to_json([(common.stat().st_dev, common.stat().st_ino)]),
                "ancestors": _identity_pairs_to_json([(parent.stat().st_dev, parent.stat().st_ino)]),
                "expected_live": transactions.digest_path(live),
                **(payload_update or {}),
            },
        ),
    ]
    if shared:
        key = gitignore_gate.project_key(project)
        block = desired.with_name("desired-block")
        block.write_bytes(f"# CocoaSkill project {key}\n/generated\n# End CocoaSkill project {key}\n".encode())
        payload = dict(targets[0].publication_recheck)
        payload.update(kind="git-common-exclude-block", block_key=key, old_block=None,
                       expected_live=transactions.ABSENT_DIGEST, file_existed=True,
                       original_sha256=hashlib.sha256(b"before").hexdigest())
        targets[0] = transactions.MutableTarget("mcp-gitignore", "block", live, block,
                                                transactions.ABSENT_DIGEST, publication_recheck=payload)
    if worktree_file:
        user = project / "user-config.json"
        user.write_bytes(b"user content")
        targets.append(transactions.MutableTarget(
            "project-file", "user", user, desired, transactions.digest_path(user),
        ))
    if outside is not None:
        outside.write_bytes(b"external preimage")
        targets.append(transactions.MutableTarget(
            outside_class, "other", outside, desired, transactions.digest_path(outside),
        ))

    def interrupt(point, target):
        if point == stop and (point not in {"target_committed", "after_backup", "staging_entry_created"}
                              or target.target_class == stop_class):
            raise Interrupted

    engine = transactions.TransactionEngine(
        home, fault_hook=interrupt, pre_write_hook=publish.make_publication_hook(),
    )
    # The identity the product records (installer, source publication): canonical_project_identity.
    # Windows upper-cases it, so str(project) would never match the missing-project check there.
    identity = locking.canonical_project_identity(project) if project_identity is None else project_identity
    with locking.ManagerHomeLock(home) as guard, pytest.raises(Interrupted):
        engine.prepare(guard, transactions.TransactionPlan(name, identity, tuple(targets)))
        engine.commit(guard, name)
    return transactions.TransactionEngine(home, pre_write_hook=publish.make_publication_hook())


def _tree(root):
    """Every entry below root with its bytes, so any write or removal is visible.

    Keys use "/" on every platform. Lock files are coordination records, not recovery output, and
    the manager-home lock is held while the tree is read; Windows refuses any other read of a
    locked byte range (PermissionError), so only their presence is compared.
    """
    entries = {}
    for directory, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                entries[relative] = ("link", os.readlink(path))
            elif path.is_dir():
                entries[relative] = ("dir",)
            elif name.endswith(".lock"):
                entries[relative] = ("lock",)
            else:
                entries[relative] = ("file", path.read_bytes())
    return entries


def _sidecars(root):
    return sorted(str(path.relative_to(root)) for path in root.rglob(".csk-txn-*"))


# U7-p16 / A1: a deleted project and a moved one look the same, so automatic recovery keeps the
# journal and changes nothing; only the operator's csk recover --rollback relinquishes the deleted
# project's part. It restores outside preimages before commit and finishes cleanup after commit.
# A removal tomb is already decided and completes automatically. Limit: engine level, deletion by rmtree.
@pytest.mark.parametrize(("point", "phase"), [
    ("staging_entry_created", "preparing"),
    ("prepared", "prepared"), ("target_committed", "committing"), ("before_cleanup", "cleanup"),
    ("cleanup_journaled", "cleanup"), ("sidecar_tombed", "cleanup"), ("journal_tombed", "cleanup"),
])
@pytest.mark.parametrize("shared", [False, True])
def test_removed_repository_recovery(tmp_path, point, phase, shared):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, point, outside=outside, shared=shared)
    journal, = engine.journal_root.iterdir()
    assert json.loads(journal.read_bytes())["phase"] == phase
    _remove_tree(project)
    with locking.ManagerHomeLock(home) as guard:
        if point == "journal_tombed":
            engine.recover(guard)
        else:
            before = _tree(tmp_path)
            with pytest.raises(transactions.TransactionIncompleteError) as kept:
                engine.recover(guard)
            assert kept.value.code == "transaction_project_missing" and kept.value.phase == phase
            assert _tree(tmp_path) == before
            outcome = engine.rollback(guard, "transaction")
            assert outcome == transactions.RollbackOutcome(
                committed=phase == "cleanup", missing_projects=((str(project), str(project / ".git")),),
            )
        engine.recover(guard)
    assert not project.exists() and not list(engine.journal_root.iterdir())
    assert outside.read_bytes() == (b"new" if phase == "cleanup" else b"external preimage")
    assert not list(tmp_path.glob(".csk-txn-*"))


# A1: a project that is moved, renamed or on an unmounted volume (macOS removes the mount point,
# Linux leaves an empty one) is indistinguishable from a deleted one. Automatic recovery keeps the
# journal, every backup and every byte, and names the journal, the project and both remedies.
# Once the project is back at its recorded path, recovery finishes consistently: every target holds
# the desired bytes and no sidecar remains. Covers interruptions before, during and after the swap,
# including a worktree file whose original exists only in its backup.
@pytest.mark.parametrize(("point", "stop_class", "phase"), [
    ("prepared", None, "prepared"),
    ("after_backup", "project-file", "committing"),
    ("target_committed", "mcp-gitignore", "committing"),
    ("before_cleanup", None, "cleanup"),
    ("sidecar_tombed", None, "cleanup"),
])
@pytest.mark.parametrize("relocation", ["moved", "renamed", "unmounted", "empty-mountpoint"])
def test_relocated_project_keeps_journal_until_restored(tmp_path, relocation, point, stop_class, phase):
    volume = tmp_path / "volume"
    project = make_project(volume)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, point, outside=outside, worktree_file=True,
                      stop_class=stop_class or "mcp-gitignore")
    journal, = engine.journal_root.iterdir()
    assert json.loads(journal.read_bytes())["phase"] == phase
    if phase == "committing":
        assert _sidecars(project), "the interrupted swap left backups inside the project"
    offline = tmp_path / "offline"
    if relocation == "moved":
        offline.mkdir()
        project.rename(offline / "project")
    elif relocation == "renamed":
        project.rename(volume / "project-renamed")
    else:
        volume.rename(offline)
        if relocation == "empty-mountpoint":
            volume.mkdir()
    with locking.ManagerHomeLock(home) as guard:
        before = _tree(tmp_path)
        for _attempt in range(2):
            with pytest.raises(transactions.TransactionIncompleteError) as kept:
                engine.recover(guard)
            assert _tree(tmp_path) == before
        message = str(kept.value)
        assert kept.value.code == "transaction_project_missing" and kept.value.phase == phase
        assert "Recovery kept journal transaction because its recorded project is missing." in message
        assert f"Recorded project: {project}; Git common directory: {project / '.git'}" in message
        assert "may have been moved or renamed, or its volume may be unmounted" in message
        assert "restore or remount it at the recorded path, then rerun csk install" in message
        assert "Only after confirming that the project was deleted, run csk recover --rollback transaction" in message
        if relocation == "moved":
            (offline / "project").rename(project)
        elif relocation == "renamed":
            (volume / "project-renamed").rename(project)
        else:
            if relocation == "empty-mountpoint":
                volume.rmdir()
            offline.rename(volume)
        engine.recover(guard)
    assert not list(engine.journal_root.iterdir())
    assert (project / ".git/info/exclude").read_bytes() == b"new"
    assert (project / "user-config.json").read_bytes() == b"new"
    assert outside.read_bytes() == b"new"
    assert _sidecars(tmp_path) == []


# A1 substitution: a different repository at the recorded path is not the recorded project. Its Git
# common directory fails the identity the journal pinned, so neither automatic recovery nor the
# operator rollback writes into it or relinquishes the journal. The restored original then recovers
# consistently. Limit: the substitute has byte-identical rules, so only identity tells them apart.
@pytest.mark.parametrize("point", ["prepared", "target_committed"])
def test_substituted_project_is_not_the_recorded_one(tmp_path, point):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, point, outside=outside)
    journal, = engine.journal_root.iterdir()
    original = tmp_path / "original"
    project.rename(original)
    substitute = make_project(tmp_path)
    (substitute / ".git/info").mkdir(exist_ok=True)
    (substitute / ".git/info/exclude").write_bytes(b"before")
    substituted = _tree(substitute)

    def unchanged():
        # Only the shared exclude lock file may appear; csk never unlinks that lock.
        return {key: value for key, value in _tree(substitute).items() if key != ".git/csk-exclude.lock"}

    with locking.ManagerHomeLock(home) as guard:
        with pytest.raises(transactions.TransactionError) as refused:
            engine.recover(guard)
        assert "transaction_project_missing" not in str(refused.value)
        assert "identity changed" in str(refused.value)
        assert unchanged() == substituted and journal.is_file()
        with pytest.raises(transactions.TransactionError, match="identity changed"):
            engine.rollback(guard, "transaction")
        assert unchanged() == substituted and journal.is_file()
        _remove_tree(substitute)
        original.rename(project)
        engine.recover(guard)
    assert not list(engine.journal_root.iterdir()) and _sidecars(tmp_path) == []
    # Consistent means all targets forward or all restored, never a mix.
    final = ((project / ".git/info/exclude").read_bytes(), outside.read_bytes())
    assert final in {(b"new", b"new"), (b"before", b"external preimage")}, final


# U7-p17: an existing shared common directory or a link above a missing path cannot authorize relinquishment;
# a moved repository is kept until it returns, then recovers forward.
@pytest.mark.parametrize("obstruction", ["surviving-common", "link", "denied"])
def test_unprovable_boundaries_retain_journal(tmp_path, monkeypatch, obstruction):
    directory = tmp_path / "repositories"
    directory.mkdir()
    repository = make_project(directory)
    project = repository / "consumer"
    project.mkdir()
    home, desired = tmp_path / "home", tmp_path / "source"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "prepared")
    record, = engine.journal_root.iterdir()
    original = record.read_bytes()
    if obstruction == "surviving-common":
        project.rmdir()
    else:
        repository.rename(tmp_path / "preserved")
    if obstruction == "link":
        directory.rmdir()
        try:
            directory.symlink_to(tmp_path / "unoccupied", target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"symlink unavailable: {exc}")
    with locking.ManagerHomeLock(home) as guard:
        with monkeypatch.context() as injected:
            if obstruction == "denied":
                lstat = Path.lstat

                def denied(self, *args, **kwargs):
                    if self == directory:
                        raise PermissionError("cannot inspect ancestor")
                    return lstat(self, *args, **kwargs)

                injected.setattr(Path, "lstat", denied)
            with pytest.raises(transactions.TransactionError, match="original worktree"):
                engine.recover(guard)
        assert record.read_bytes() == original
        if obstruction == "surviving-common":
            assert (repository / ".git/info/exclude").read_bytes() == b"before"
            project.mkdir()
            engine.rollback(guard, "transaction")
        else:
            if obstruction == "link":
                # Even the operator command cannot relinquish through a link.
                assert directory.is_symlink()
                with pytest.raises(transactions.TransactionError, match="original worktree"):
                    engine.rollback(guard, "transaction")
                assert record.read_bytes() == original
                directory.unlink()
                directory.mkdir()
            # A1: the repository was only moved. Its missing path keeps the journal untouched.
            with pytest.raises(transactions.TransactionIncompleteError, match="transaction_project_missing"):
                engine.recover(guard)
            assert record.read_bytes() == original
            assert (tmp_path / "preserved/.git/info/exclude").read_bytes() == b"before"
            (tmp_path / "preserved").rename(repository)
            engine.recover(guard)
            assert (repository / ".git/info/exclude").read_bytes() == b"new"
    assert not record.exists()


# U7-p18: each failed journal is reported and independent healthy work completes under the home lock.
def test_independent_journals_recover_after_multiple_failures(tmp_path):
    home, desired = tmp_path / "manager", tmp_path / "desired"
    desired.write_bytes(b"new")
    broken = []
    for name in ("aaa", "bbb"):
        repo = make_project(tmp_path, name)
        project = repo / "consumer"
        project.mkdir()
        engine = _prepare(home, project, desired, "prepared", name=name)
        project.rmdir()
        broken.append((engine.journal_root / f"{name}.json", repo / ".git/info/exclude"))
    live = tmp_path / "independent"
    engine = transactions.TransactionEngine(home, pre_write_hook=publish.make_publication_hook())
    plan = transactions.TransactionPlan("zzz", "independent", (transactions.MutableTarget(
        "bytes", "independent", live, desired, transactions.ABSENT_DIGEST,
    ),))
    with locking.ManagerHomeLock(home) as guard:
        engine.prepare(guard, plan)
        with pytest.raises(transactions.TransactionError) as exc:
            engine.recover(guard)
    assert "aaa.json" in str(exc.value) and "bbb.json" in str(exc.value)
    assert all(path.is_file() and target.read_bytes() == b"before" for path, target in broken)
    assert live.read_bytes() == b"new" and not (engine.journal_root / "zzz.json").exists()


# U7-p19 / M3: once the operator rollback has given the project up, a path that reappears before
# the final unlink is neither inspected nor touched: the rollback completes and the unrelated file
# stays. Reappearance before anything is given up still stops the rollback
# (test_reappearing_project_stops_operator_rollback_between_targets).
def test_reappearing_path_after_give_up_is_left_alone(tmp_path):
    project = make_project(tmp_path)
    home, desired = tmp_path / "manager", tmp_path / "desired"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "prepared")
    _remove_tree(project)

    def reappear(point, target):
        if point == "before_journal_unlink":
            project.mkdir()
            (project / "unrelated").write_bytes(b"keep")

    engine._fault_hook = reappear
    with locking.ManagerHomeLock(home) as guard:
        engine.rollback(guard, "transaction")
    assert [p.name for p in project.iterdir()] == ["unrelated"]
    assert (project / "unrelated").read_bytes() == b"keep"
    assert not list(engine.journal_root.iterdir())


# M3: an operator rollback of a missing project stops (power loss) after it gave the project up,
# then the original checkout returns. Automatic recovery finishes an already decided removal tomb;
# otherwise it reports transaction_rollback_deferred and changes nothing, and the operator command
# completes. Afterwards no journal blocks installs, the outside target is consistent, and the
# returned checkout is byte-identical to its state on return: given-up files are neither deleted
# nor adopted. Limit: the checkout returns by rename, so it is the original directory.
@pytest.mark.parametrize("crash", ["cleanup_journaled", "journal_tombed", "before_journal_unlink"])
@pytest.mark.parametrize(("point", "phase"), [
    ("prepared", "prepared"), ("target_committed", "committing"), ("before_cleanup", "cleanup"),
])
def test_checkout_returning_after_interrupted_operator_rollback(tmp_path, crash, point, phase):
    volume = tmp_path / "volume"
    project = make_project(volume)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, point, outside=outside, worktree_file=True)
    journal, = engine.journal_root.iterdir()
    assert json.loads(journal.read_bytes())["phase"] == phase
    away = tmp_path / "away"
    volume.rename(away)

    def stop(where, target):
        if where == crash:
            raise Interrupted

    engine._fault_hook = stop
    with locking.ManagerHomeLock(home) as guard, pytest.raises(Interrupted):
        engine.rollback(guard, "transaction")
    engine._fault_hook = None
    away.rename(volume)
    returned = _tree(project)
    with locking.ManagerHomeLock(home) as guard:
        if crash == "cleanup_journaled":
            with pytest.raises(transactions.TransactionIncompleteError) as deferred:
                engine.recover(guard)
            assert deferred.value.code == "transaction_rollback_deferred"
            assert f"Given up: {project}" in str(deferred.value)
            assert "rerun csk recover --rollback transaction" in str(deferred.value)
            assert _tree(project) == returned
            with pytest.raises(transactions.TransactionError, match="recovery_required"):
                engine.require_recovered(guard)
            outcome = engine.rollback(guard, "transaction")
            assert outcome.missing_projects == ((str(project), str(project / ".git")),)
        else:
            engine.recover(guard)
        engine.require_recovered(guard)
        engine.recover(guard)
    assert not list(engine.journal_root.iterdir())
    assert _tree(project) == returned
    assert outside.read_bytes() == (b"new" if phase == "cleanup" else b"external preimage")
    assert not list(tmp_path.glob(".csk-txn-*"))


# A retained transaction still owns its preimages. A later overlapping plan waits for repair.
@pytest.mark.parametrize("record", ["valid", "corrupt"])
def test_blocked_journal_preserves_overlapping_publication(tmp_path, record):
    home, desired = tmp_path / "manager", tmp_path / "desired"
    desired.write_bytes(b"new")
    repo = make_project(tmp_path)
    project = repo / "consumer"
    project.mkdir()
    outside = tmp_path / "shared"
    engine = _prepare(home, project, desired, "prepared", name="aaa", outside=outside)
    project.rmdir()
    if record == "corrupt":
        (engine.journal_root / "aaa.json").write_bytes(b"{")
    plan = transactions.TransactionPlan("bbb", "another-project", (transactions.MutableTarget(
        "shared", "external", outside, desired, transactions.digest_path(outside),
    ),))
    with locking.ManagerHomeLock(home) as guard:
        engine.prepare(guard, plan)
        with pytest.raises(transactions.TransactionError, match="overlapping target|unknown targets"):
            engine.recover(guard)
    assert outside.read_bytes() == b"external preimage"
    assert {path.name for path in engine.journal_root.iterdir()} == {"aaa.json", "bbb.json"}

# U7-p20: an opaque journal prevents every other publication, regardless of name ordering or target overlap.
@pytest.mark.parametrize(("broken_id", "healthy_id"), [("aaa", "zzz"), ("zzz", "aaa")])
def test_foreign_opaque_journal_precedes_all_replay(tmp_path, broken_id, healthy_id):
    home, desired, live = tmp_path / "manager", tmp_path / "desired", tmp_path / "live"
    desired.write_bytes(b"new")
    live.write_bytes(b"old")
    engine = transactions.TransactionEngine(home)
    journal = engine.journal_root / f"{healthy_id}.json"
    corrupt = engine.journal_root / f"{broken_id}.json"
    target = transactions.MutableTarget("file", "live", live, desired, transactions.digest_path(live))
    with locking.ManagerHomeLock(home) as guard:
        plan = engine.prepare(guard, transactions.TransactionPlan(healthy_id, "other-project", (target,)))
        stage = Path(plan.targets[0].staged_path)
        original = journal.read_bytes()
        corrupt.write_bytes(b"{")
        with pytest.raises(transactions.TransactionError, match="unknown targets"):
            engine.recover(guard)
        assert journal.read_bytes() == original and live.read_bytes() == b"old"
        assert corrupt.read_bytes() == b"{" and stage.read_bytes() == b"new"
        corrupt.unlink()
        engine.recover(guard)
        assert live.read_bytes() == b"new" and not list(engine.journal_root.iterdir())


# A later record changed during replay is retained, including its staged bytes.
def test_changed_inventory_record_is_not_replayed(tmp_path):
    home, desired = tmp_path / "manager", tmp_path / "desired"
    desired.write_bytes(b"new")
    engine = transactions.TransactionEngine(home)
    first, later = tmp_path / "first", tmp_path / "later"
    with locking.ManagerHomeLock(home) as guard:
        for name, live in (("aaa", first), ("zzz", later)):
            plan = engine.prepare(guard, transactions.TransactionPlan(name, name, (
                transactions.MutableTarget("file", name, live, desired, transactions.ABSENT_DIGEST),
            )))
        later_journal = engine.journal_root / "zzz.json"
        later_bytes = later_journal.read_bytes()
        stage = Path(plan.targets[0].staged_path)

        def changed(point, target):
            if point == "before_journal_unlink":
                later_journal.write_bytes(b"{")

        engine._fault_hook = changed
        with pytest.raises(transactions.TransactionError, match="invalid journal zzz"):
            engine.recover(guard)
        assert first.read_bytes() == b"new" and not later.exists()
        assert stage.read_bytes() == b"new" and later_journal.read_bytes() == b"{"
        later_journal.write_bytes(later_bytes)
        engine._fault_hook = None
        engine.recover(guard)
        assert later.read_bytes() == b"new" and not list(engine.journal_root.iterdir())


# F4/M11: a later record replaced during replay by a valid but different record is retained, not
# replayed from the stale inventory copy. The loader accepts the new bytes, so only the equality
# check between inventory and current record can catch it.
def test_changed_valid_record_is_not_replayed(tmp_path):
    home, desired = tmp_path / "manager", tmp_path / "desired"
    desired.write_bytes(b"new")
    engine = transactions.TransactionEngine(home)
    first, later = tmp_path / "first", tmp_path / "later"
    with locking.ManagerHomeLock(home) as guard:
        for name, live in (("aaa", first), ("zzz", later)):
            plan = engine.prepare(guard, transactions.TransactionPlan(name, name, (
                transactions.MutableTarget("file", name, live, desired, transactions.ABSENT_DIGEST),
            )))
        later_journal = engine.journal_root / "zzz.json"
        record = transactions._journal_from_dict(json.loads(later_journal.read_bytes()))
        record.phase = "committing"
        changed = transactions._journal_bytes(record)
        assert changed != later_journal.read_bytes()
        stage = Path(plan.targets[0].staged_path)
        fired = []

        def change(point, target):
            if point == "before_journal_unlink" and not fired:
                fired.append(point)
                later_journal.write_bytes(changed)

        engine._fault_hook = change
        with pytest.raises(transactions.TransactionError, match="Journal changed during recovery: zzz"):
            engine.recover(guard)
        assert first.read_bytes() == b"new" and not later.exists()
        assert stage.read_bytes() == b"new" and later_journal.read_bytes() == changed
        engine._fault_hook = None
        engine.recover(guard)
        assert later.read_bytes() == b"new" and not list(engine.journal_root.iterdir())


# F4/M10: a missing project whose journal carries a malformed identity array is never relinquished,
# not even by the operator rollback; the journal and the outside preimage stay. The valid-array
# control is test_removed_repository_recovery, where the same rollback relinquishes.
@pytest.mark.parametrize(("field", "value"), [
    ("root_identity", []), ("ancestors", [[1, 2], [3, 4]]), ("root_identity", [None]),
])
def test_malformed_identity_arrays_retain_journal(tmp_path, field, value):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "prepared", outside=outside, payload_update={field: value})
    record, = engine.journal_root.iterdir()
    original = record.read_bytes()
    _remove_tree(project)
    with locking.ManagerHomeLock(home) as guard:
        with pytest.raises(transactions.TransactionError, match=f"Invalid Git exclude journal {field}"):
            engine.rollback(guard, "transaction")
    assert record.read_bytes() == original and outside.read_bytes() == b"external preimage"


# F4/M2: a missing worktree authorizes nothing unless it is the journal's own project identity.
# With a mismatch both automatic recovery and the operator rollback keep the journal unchanged.
def test_project_identity_mismatch_retains_journal(tmp_path):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "prepared", outside=outside,
                      project_identity=str(tmp_path / "another-project"))
    record, = engine.journal_root.iterdir()
    original = record.read_bytes()
    _remove_tree(project)
    with locking.ManagerHomeLock(home) as guard:
        for attempt in (engine.recover, lambda guard: engine.rollback(guard, "transaction")):
            with pytest.raises(transactions.TransactionError) as refused:
                attempt(guard)
            assert "transaction_project_missing" not in str(refused.value)
            assert "original worktree" in str(refused.value)
            assert record.read_bytes() == original and outside.read_bytes() == b"external preimage"


# F4/M7: a project that reappears between two targets of an operator rollback stops it before the
# next target is relinquished, so no removal tomb is written and the journal still records that
# target as committed. Limit: the reappearance is injected after the outside target's restore.
def test_reappearing_project_stops_operator_rollback_between_targets(tmp_path):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "outside"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "after_backup", outside=outside,
                      outside_class="outside", stop_class="outside")
    record, = engine.journal_root.iterdir()
    # The outside original sits in its backup; the journal saves "backed_up" only after the emit.
    assert [t["state"] for t in json.loads(record.read_bytes())["targets"]] == ["committed", "pending"]
    assert not outside.exists()
    _remove_tree(project)

    def reappear(point, target):
        if point == "after_restore" and target.target_class == "outside":
            project.mkdir()

    engine._fault_hook = reappear
    with locking.ManagerHomeLock(home) as guard:
        with pytest.raises(transactions.TransactionError, match="reappeared"):
            engine.rollback(guard, "transaction")
    assert [path.name for path in engine.journal_root.iterdir()] == ["transaction.json"]
    states = {t["target_class"]: t["state"] for t in json.loads(record.read_bytes())["targets"]}
    assert states == {"mcp-gitignore": "committed", "outside": "rolled_back"}
    assert outside.read_bytes() == b"external preimage" and list(project.iterdir()) == []


# A1 CLI: after the operator confirms the deletion, csk recover --rollback warns on stderr with the
# transaction ID, the missing project, its Git common directory and the sidecar pattern that may
# remain if the project still exists elsewhere. A committed journal reports finished cleanup, not a
# rollback. Control: with the project present, a committed journal still refuses with exit 1.
@pytest.mark.parametrize(("point", "removed"), [
    ("target_committed", True), ("before_cleanup", True), ("before_cleanup", False),
])
def test_operator_rollback_reports_missing_project(tmp_path, monkeypatch, capsys, point, removed):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, point, outside=outside)
    if removed:
        _remove_tree(project)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    code = cli.main(["recover", "--rollback", "transaction"])
    out, err = capsys.readouterr()
    if not removed:
        assert code == 5 and "already committed; rerun csk install to finish cleanup" in err
        assert "warning:" not in err and len(list(engine.journal_root.iterdir())) == 1
        return
    assert code == 0, err
    assert (f"warning: transaction transaction: discarded the journal part for missing project {project} "
            f"(Git common directory {project / '.git'}) without inspecting or changing it.") in err
    assert f"{transactions.sidecar_pattern('transaction')} sidecars with its original bytes may remain" in err
    if point == "before_cleanup":
        assert out == "Installation was already committed; cleanup finished.\n"
        assert outside.read_bytes() == b"new"
    else:
        assert out.startswith("Unfinished installation rolled back;")
        assert outside.read_bytes() == b"external preimage"
    assert not list(engine.journal_root.iterdir())


# R7: a 64-bit volume serial above the signed range (seen on a Windows runner) is a valid identity
# when encoded as the product encodes it, and such a journal still relinquishes through the
# operator rollback. Control: the raw integer is refused at prepare as out of range.
@pytest.mark.parametrize("encoding", ["product", "raw"])
def test_wide_volume_serial_in_recorded_identity(tmp_path, encoding):
    project = make_project(tmp_path)
    home, desired = tmp_path / "manager", tmp_path / "source"
    desired.write_bytes(b"new")
    wide = (2**64 - 5, 7)
    value = _identity_pairs_to_json([wide]) if encoding == "product" else [list(wide)]
    if encoding == "raw":
        with pytest.raises(transactions.TransactionError, match="out-of-range integer"):
            _prepare(home, project, desired, "prepared", payload_update={"root_identity": value})
        assert not list((home / "state/transactions/v1").glob("*.json"))
        return
    engine = _prepare(home, project, desired, "prepared", payload_update={"root_identity": value})
    _remove_tree(project)
    with locking.ManagerHomeLock(home) as guard:
        outcome = engine.rollback(guard, "transaction")
    assert outcome.missing_projects == ((str(project), str(project / ".git")),)
    assert not list(engine.journal_root.iterdir())


# M3: a journal may only give up the worktree or Git common directory it recorded. A record naming
# any other path is refused as corrupt by every reader and left unchanged, so it can never stop
# csk from inspecting an unrelated directory. Control: the recorded paths are accepted in
# test_checkout_returning_after_interrupted_operator_rollback.
@pytest.mark.parametrize("given_up", ["unrecorded", "relative"])
def test_detached_roots_must_name_recorded_paths(tmp_path, given_up):
    project = make_project(tmp_path)
    home, desired = tmp_path / "manager", tmp_path / "source"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "prepared")
    record, = engine.journal_root.iterdir()
    journal = transactions._journal_from_dict(json.loads(record.read_bytes()))
    journal.detached_roots = [str(tmp_path / "elsewhere") if given_up == "unrecorded" else "project"]
    forged = transactions._journal_bytes(journal)
    record.write_bytes(forged)
    with locking.ManagerHomeLock(home) as guard:
        for attempt in (engine.recover, lambda guard: engine.rollback(guard, "transaction")):
            with pytest.raises(transactions.TransactionError, match="detached roots are invalid"):
                attempt(guard)
    assert record.read_bytes() == forged
    assert (project / ".git/info/exclude").read_bytes() == b"before"
