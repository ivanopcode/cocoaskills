from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from conftest import make_project
from csk import gitignore_gate, locking, transactions
from csk.sources import publish


class Interrupted(BaseException):
    pass


def _prepare(home, project, desired, stop, *, name="transaction", outside=None, shared=False):
    live = gitignore_gate.ignore_path(project, "exclude")
    live.parent.mkdir(exist_ok=True)
    live.write_bytes(b"before")
    common, parent = live.parent.parent, live.parent
    targets = [
        transactions.MutableTarget(
            "mcp-gitignore", "exclude", live, desired, transactions.digest_path(live),
            publication_recheck={
                "kind": "git-common-exclude", "project": str(project), "root": str(common),
                "root_identity": [[common.stat().st_dev, common.stat().st_ino]],
                "ancestors": [[parent.stat().st_dev, parent.stat().st_ino]],
                "expected_live": transactions.digest_path(live),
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
    if outside is not None:
        outside.write_bytes(b"external preimage")
        targets.append(transactions.MutableTarget(
            "external", "other", outside, desired, transactions.digest_path(outside),
        ))

    def interrupt(point, target):
        if point == stop and (point != "target_committed" or target.target_class == "mcp-gitignore"):
            raise Interrupted

    engine = transactions.TransactionEngine(
        home, fault_hook=interrupt, pre_write_hook=publish.make_publication_hook(),
    )
    with locking.ManagerHomeLock(home) as guard, pytest.raises(Interrupted):
        engine.prepare(guard, transactions.TransactionPlan(name, str(project), tuple(targets)))
        engine.commit(guard, name)
    return transactions.TransactionEngine(home, pre_write_hook=publish.make_publication_hook())


# U7-p16: only proven absence of both roots relinquishes deleted targets; surviving targets retain transaction semantics.
@pytest.mark.parametrize(("point", "phase"), [
    ("prepared", "prepared"), ("target_committed", "committing"), ("before_cleanup", "cleanup"),
    ("cleanup_journaled", "cleanup"), ("sidecar_tombed", "cleanup"), ("journal_tombed", "cleanup"),
])
@pytest.mark.parametrize("explicit", [False, True])
@pytest.mark.parametrize("shared", [False, True])
def test_removed_repository_recovery(tmp_path, point, phase, explicit, shared):
    project = make_project(tmp_path)
    home, desired, outside = tmp_path / "manager", tmp_path / "source", tmp_path / "external"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, point, outside=outside, shared=shared)
    journal, = engine.journal_root.iterdir()
    assert json.loads(journal.read_bytes())["phase"] == phase
    shutil.rmtree(project)
    with locking.ManagerHomeLock(home) as guard:
        if explicit and phase == "cleanup" and point != "journal_tombed":
            with pytest.raises(transactions.TransactionError, match="already committed"):
                engine.rollback(guard, "transaction")
            assert journal.is_file() and outside.read_bytes() == b"new"
            engine.recover(guard)
        elif explicit:
            engine.rollback(guard, "transaction")
        else:
            engine.recover(guard)
        engine.recover(guard)
    assert not project.exists() and not list(engine.journal_root.iterdir())
    assert outside.read_bytes() == (b"new" if phase == "cleanup" else b"external preimage")
    assert not list(tmp_path.glob(".csk-txn-*"))


# U7-p17: an existing shared common directory or a link above a missing path cannot authorize relinquishment.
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
                assert directory.is_symlink()
                directory.unlink()
                directory.mkdir()
            engine.recover(guard)
            assert (tmp_path / "preserved/.git/info/exclude").read_bytes() == b"before"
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


# U7-p19: a path restored after the final boundary check keeps the journal tomb for a later verified retry.
def test_reappearing_repository_preserves_removal_tomb(tmp_path):
    project = make_project(tmp_path)
    home, desired = tmp_path / "manager", tmp_path / "desired"
    desired.write_bytes(b"new")
    engine = _prepare(home, project, desired, "prepared")
    shutil.rmtree(project)

    def reappear(point, target):
        if point == "before_journal_unlink":
            project.mkdir()
            (project / "unrelated").write_bytes(b"keep")

    engine._fault_hook = reappear
    with locking.ManagerHomeLock(home) as guard:
        with pytest.raises(transactions.TransactionError, match="reappeared"):
            engine.recover(guard)
        assert (project / "unrelated").read_bytes() == b"keep"
        assert [p.name for p in engine.journal_root.iterdir()] == ["transaction.json.delete"]
        project.rename(tmp_path / "restored-unrelated")
        engine._fault_hook = None
        engine.recover(guard)
    assert not list(engine.journal_root.iterdir())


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
