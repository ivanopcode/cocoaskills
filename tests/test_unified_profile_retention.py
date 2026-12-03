from __future__ import annotations

import os

import pytest

from conftest import make_config
from csk import agent_profiles, gc, protocol_json, snapshot, snapshot_retention

pytestmark = pytest.mark.skipif(os.name != "posix", reason="profile stores require POSIX")


def _generation(env, commit, version=2):
    member = {"kind": "context", "name": "sample", "source": "example.invalid/team/sample",
              "commit": commit, "version": "1.0.0", "required_by": [], "overlay": False, "weight": 0}
    lock = {"schema_version": version, "root": "sample", "members": [member]}
    if version != 1:
        lock["hash_version"] = 2
    if version == 4:
        lock.update(precedence={"winner": "higher-weight", "placement": "winner-last"},
                    codex_settings={}, codex_settings_contributions=[])
    pin = agent_profiles._pin(lock)
    (env / "locks" / pin).write_bytes(protocol_json.canonical_bytes(lock))
    source = {"git": "https://example.invalid/team/sample", "revision": commit}
    entry = {"kind": "context", "name": "sample", "digest": "1" * 64, "source": source}
    row = {"name": "sample", "lock": pin, "source": source,
           "overlays": [], "entries": [entry], "imported": False}
    (env / "history/sample" / pin).write_bytes(protocol_json.canonical_bytes(row))
    return row


@pytest.fixture
def state(csk_home, skills_root, tmp_path):
    env = csk_home / "environments"
    for name in ("locks", "profiles", "history/sample", "store", "acquired"):
        (env / name).mkdir(parents=True)
    snapshots = []
    for key in "abcd":
        tree = snapshot.snapshot_dir(csk_home, "example", key * 40)
        tree.mkdir(parents=True)
        (tree / "payload").write_bytes(key.encode())
        os.utime(tree, (1, 1))
        snapshots.append(tree)
    old = _generation(env, "a" * 40, 1)
    _generation(env, "b" * 40)
    current = _generation(env, "c" * 40, 4)
    current["previous"] = old["lock"]
    reg = env / "profiles/sample.json"
    reg.write_bytes(protocol_json.canonical_bytes(current))
    for folder in ("store", "acquired"):
        (env / folder / "foreign").write_bytes(b"preserve")
    return make_config(csk_home, skills_root, tmp_path / "project"), snapshots, reg, current


# Both sweep entry points retain Git commits from every selectable generation.
@pytest.mark.parametrize("command", ["prune", "gc"])
def test_current_and_retained_profile_locks(state, command):
    cfg, trees, reg, _ = state
    if command == "gc":
        result = gc.collect_runtime(cfg, cfg.path.parent)
        assert result.snapshot_sweep_complete and result.snapshots_removed == 1, result.warnings
    else:
        plan, ok = gc.prune_snapshots(cfg, snapshot_retention.Policy(), dry_run=True)
        assert ok, plan.warnings
        assert [row["reason"] for row in plan.entries] == ["reachable"] * 3 + ["unreachable"]
        assert all(tree.is_dir() for tree in trees)
        _, ok = gc.prune_snapshots(cfg, snapshot_retention.Policy(), dry_run=False)
        assert ok
    assert [tree.exists() for tree in trees] == [True, True, True, False]
    for folder in ("store", "acquired"):
        assert (reg.parent.parent / folder / "foreign").read_bytes() == b"preserve"


# A single bad reference stops the whole sweep, including removal-tomb cleanup.
@pytest.mark.parametrize("fault", ["corrupt-registration", "corrupt-lock", "digest-mismatch",
                                   "linked-history", "linked-lock", "missing-generation",
                                   "changed-inventory", "removed-registration"])
def test_uncertain_profile_retains_all_state(state, fault, tmp_path, monkeypatch):
    cfg, trees, reg, current = state
    env = reg.parent.parent
    lock = env / "locks" / current["lock"]
    if fault == "corrupt-registration":
        reg.write_bytes(b"{}")
    elif fault == "corrupt-lock":
        lock.write_bytes(b"{")
    elif fault == "digest-mismatch":
        lock.write_bytes((env / "locks" / current["previous"]).read_bytes())
    elif fault == "linked-history":
        original = env / "history"
        other = tmp_path / "history"
        original.rename(other)
        original.symlink_to(other, target_is_directory=True)
    elif fault == "linked-lock":
        other = tmp_path / "lock"
        lock.rename(other)
        lock.symlink_to(other)
    elif fault == "missing-generation":
        (env / "history/sample" / current["previous"]).unlink()
    else:
        verify = agent_profiles.validated_installed_lock

        def change_registration(value, pin):
            if fault == "changed-inventory":
                (reg.parent / "new.json").write_bytes(b"{")
            else:
                reg.unlink(missing_ok=True)
            return verify(value, pin)

        monkeypatch.setattr(agent_profiles, "validated_installed_lock", change_registration)
    tomb = cfg.path.parent / "cache" / (".snapshot-removed-v1-" + "1" * 32 + ".tmp")
    tomb.mkdir()
    report, ok = gc.prune_snapshots(cfg, snapshot_retention.Policy(), dry_run=False)
    assert not ok and any("profile locks are uncertain" in warning for warning in report.warnings)
    assert all(row["reason"] == "reference_uncertain" and not row["removed"] for row in report.entries)
    assert all(tree.is_dir() for tree in trees) and tomb.is_dir()
