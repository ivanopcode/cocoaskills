import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from conftest import make_project
from csk import cli, config, hook_trust, locking, status
from csk.locking import LockError


def machine(tmp_path, monkeypatch, user=None, system=None):
    home = tmp_path / "home"
    # Provision the home the way csk provisions its own. A plain mkdir is
    # private on POSIX, but on Windows it inherits the containing DACL (a CI
    # runner's temp grants other principals write access), which makes the
    # approval store untrusted before any test reaches its subject.
    locking.provision_new_manager_home(home)
    user_path = home / "config.json"
    system_path = tmp_path / "organization.json"
    project = make_project(tmp_path, "demo")
    (project / "Skillfile.json").write_text('{"schema_version":1,"skills":[]}')
    monkeypatch.setenv("CSK_CONFIG", str(user_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(system_path))
    if user is not None:
        user_path.write_text(json.dumps({"schema_version": 1, "projects": {"demo": {"path": str(project)}},
                                         "skills_root": str(home / "skills"), **user}))
    if system is not None:
        system_path.write_text(json.dumps({"schema_version": 1, **system}))
    return home, project


# U11-p1 and manager profile section 10 provenance: `explicit` only for knobs the
# machine file sets; an unlocked system default fills an absent knob and is
# `profile` (case 3, with and without a machine file); a locked audit object
# pins every member, including one the system file omits (case 4). A machine
# value beats an unlocked system default and stays `explicit` (case 5).
@pytest.mark.parametrize(("user", "system", "audit", "registry", "allowlist"), [
    (None, None, ("advisory", "profile"), ("advisory", "profile"), (0, "profile")),
    ({"audit": {"mode": "advisory"}, "allowed_sources": []}, None,
     ("advisory", "explicit"), ("advisory", "profile"), (0, "explicit")),
    ({}, {"audit": {"registry_policy": "strict"}, "allowed_sources": ["example/repo"]},
     ("advisory", "profile"), ("strict", "profile"), (1, "profile")),
    ({"audit": {"mode": "advisory"}}, {"locked": ["audit", "allowed_sources"],
     "audit": {"mode": "strict"}, "allowed_sources": []},
     ("strict", "lock"), ("advisory", "lock"), (0, "lock")),
    ({"audit": {"registry_policy": "advisory"}, "allowed_sources": ["mine/repo"]},
     {"audit": {"registry_policy": "strict"}, "allowed_sources": ["example/repo"]},
     ("advisory", "profile"), ("advisory", "explicit"), (1, "explicit")),
    (None, {"audit": {"registry_policy": "strict"}, "allowed_sources": ["example/repo"]},
     ("advisory", "profile"), ("strict", "profile"), (1, "profile")),
])
def test_posture_sources(tmp_path, monkeypatch, user, system, audit, registry, allowlist):
    home, _ = machine(tmp_path, monkeypatch, user, system)
    before = list(home.iterdir())
    rows = status.security_posture_rows(config.load_config())
    assert [(r["gate"],r["value"],r["source"]) for r in rows] == [
        ("security_posture","permissive","profile"), ("hook-trust","A-warning","shipped"),
        ("registry-policy", *registry), ("audit-mode", *audit), ("source-allowlist", *allowlist),
    ]
    assert list(home.iterdir()) == before


# U11-p2: diagnostics warn exactly once; other commands and help stay quiet.
@pytest.mark.parametrize("args", [
    ["status", "demo"], ["status", "--all", "--json"], ["status", "demo", "--check"],
    ["config", "show"], ["audit", "demo", "--json"], ["list"], ["status", "--help"],
    ["audit", "--help"], ["hook", "approvals"],
])
def test_posture_warning_scope(tmp_path, monkeypatch, capsys, args):
    home, _ = machine(tmp_path, monkeypatch, {})
    before = (home / "config.json").read_bytes()
    assert cli.main(args) == 0
    out, err = capsys.readouterr()
    warns = args[0] in ("status", "config", "audit") and "--help" not in args
    assert err.count("security_posture_permissive") == int(warns)
    if warns:
        assert "set security_posture: hardened in the machine configuration to adopt the hardened defaults" in err
    if args[0] == "status" and warns:
        if "--json" in args:
            payload = json.loads(out)
            assert [row["gate"] for row in payload[0]["security_posture_rows"]] == [
                "security_posture", "hook-trust", "registry-policy", "audit-mode", "source-allowlist"]
        else:
            assert out.count("security_posture: permissive (profile)") == 1
    assert (home / "config.json").read_bytes() == before


# Status in a fresh project reads the implicit machine posture without materializing its config.
def test_fresh_status(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch)
    monkeypatch.chdir(project)
    assert cli.main(["status", "--json"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)[0]["security_posture_rows"][0]["value"] == "permissive"
    assert err.count("security_posture_permissive") == 1
    assert not list(home.iterdir())


def fragments(project):
    agents = project / ".agents"
    agents.mkdir()
    script = agents / "env.sh"
    script.write_bytes(b"original")
    return script


# U11-p3: approvals bind exact bytes, path, issuer and timestamp. Stale approvals affect --check.
def test_approval_lifecycle_and_status(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approvals"]) == 0
    assert not (home / hook_trust.STATE_FILE).exists()
    assert cli.main(["status", "demo", "--check"]) == 0
    assert "shell_hook_env_unapproved" in capsys.readouterr().out
    assert cli.main(["hook", "approve", str(path)]) == 0
    approved = hook_trust.inspect_file(home, path)
    assert approved.data == b"original" and approved.diagnostic is None
    assert approved.record.approved_by == "operator"
    assert cli.main(["hook", "approvals"]) == 0
    assert approved.record.sha256 in capsys.readouterr().out
    assert cli.main(["status", "demo", "--check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["shell_hook_files"] == [
        {"path": str(hook_trust.canonical_file(path)), "approved_by": "operator", "state": "approved"}]
    path.write_bytes(b"changed")
    assert cli.main(["status", "demo", "--check", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["shell_hook_files"][0]["state"] == "shell_hook_env_changed"
    path.unlink()
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_IO
    assert hook_trust.records(home)[str(hook_trust.canonical_file(path))] == approved.record
    assert cli.main(["status", "demo", "--check"]) == 1
    assert cli.main(["hook", "revoke", str(path)]) == 0
    assert cli.main(["hook", "revoke", str(path)]) == 0
    assert "No approval to revoke" in capsys.readouterr().out
    assert hook_trust.records(home) == {}


# A stable multi-chunk hook is approved for its exact bytes. A racing edit cannot create a grant.
@pytest.mark.skipif(os.name == "nt", reason="POSIX descriptor reader")
@pytest.mark.parametrize("change", ["stable", "grow", "truncate", "replace"])
def test_hook_approve_bounded_read(tmp_path, monkeypatch, capsys, change):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    content = b"# fixture\n" * 8000
    path.write_bytes(content)
    opened = path.stat()
    original_fdopen = os.fdopen
    requests = []

    def observed_fdopen(fd, mode="r", *args, **kwargs):
        stream = original_fdopen(fd, mode, *args, **kwargs)
        if mode == "rb" and os.path.samestat(os.fstat(fd), opened):
            read = stream.read

            def read_chunk(size):
                requests.append(size)
                chunk = read(min(size, 8192))
                if len(requests) == 1:
                    if change == "grow":
                        with path.open("ab") as output:
                            output.write(b"X")
                    elif change == "truncate":
                        path.write_bytes(b"")
                    elif change == "replace":
                        other = tmp_path / "replacement"
                        other.write_bytes(content)
                        other.replace(path)
                return chunk

            stream.read = read_chunk
        return stream

    with monkeypatch.context() as patch:
        patch.setattr(os, "fdopen", observed_fdopen)
        code = cli.main(["hook", "approve", str(path)])
    assert requests and all(0 < size <= 64 * 1024 for size in requests)
    if change == "stable":
        assert code == 0, capsys.readouterr()
        observed = hook_trust.inspect_file(home, path)
        assert observed.data == content and observed.diagnostic is None
        assert observed.record.sha256 == hashlib.sha256(content).hexdigest()
    else:
        assert code == 2
        assert "shell-hook input changed during read" in capsys.readouterr().err
        assert not (home / hook_trust.STATE_FILE).exists()


# A project-local registry cannot authorize anything; a linked registry is refused without mutation.
def test_forged_approval_and_link(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == 0
    state = home / hook_trust.STATE_FILE
    forged = project / hook_trust.STATE_FILE
    state.rename(forged)
    assert hook_trust.inspect_file(home, path).diagnostic == "shell_hook_env_unapproved"
    try:
        state.symlink_to(forged)
    except OSError:
        pytest.skip("symlinks unavailable")
    before = forged.read_bytes()
    assert cli.main(["hook", "revoke", str(path)]) == cli.EXIT_POLICY
    assert "unsafe shell-hook approval file" in capsys.readouterr().err
    assert state.is_symlink() and forged.read_bytes() == before


# Manager approval records and published fragments participate in the same transaction.
def test_manager_approves_published_bytes(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch, {})
    assert cli.main(["install", "demo"]) == 0, capsys.readouterr()
    for name in hook_trust.FILES:
        seen = hook_trust.inspect_file(home, project / ".agents" / name)
        assert seen.record and seen.record.approved_by == "manager"
        assert seen.diagnostic is None
    original = (home / hook_trust.STATE_FILE).read_bytes()
    assert cli.main(["install", "demo"]) == 0
    assert (home / hook_trust.STATE_FILE).read_bytes() == original



# Missing input and revoking an unknown path leave first-use machine storage unchanged.
def test_failed_approval_and_missing_revoke_leave_home_absent(tmp_path, monkeypatch, capsys):
    home = tmp_path / "absent"
    path = tmp_path / "project/.agents/env.ps1"
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_IO
    assert "io_error:" in capsys.readouterr().err
    assert cli.main(["hook", "revoke", str(path)]) == 0
    assert "No approval to revoke" in capsys.readouterr().out
    assert not home.exists()


# Other filesystem objects cannot inherit a valid approval or damage the referring project.
@pytest.mark.parametrize("kind", ["directory", "symlink", "hardlinked-registry", "corrupt-registry"])
def test_unsafe_fragments_or_approval_state(tmp_path, monkeypatch, capsys, kind):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == 0
    state = home / hook_trust.STATE_FILE
    previous = state.read_bytes()
    if kind == "directory":
        path.unlink()
        path.mkdir()
    elif kind == "symlink":
        path.unlink()
        other = tmp_path / "other"
        other.write_bytes(b"original")
        try:
            path.symlink_to(other)
        except OSError:
            pytest.skip("symlinks unavailable")
    elif kind == "hardlinked-registry":
        (tmp_path / "other-state").hardlink_to(state)
    else:
        state.write_text('{"approvals":[{}]}')
        previous = state.read_bytes()
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_POLICY
    err_out = capsys.readouterr().err
    expected_code = "hook_registry_invalid:" if kind == "corrupt-registry" else "hook_approval_unsafe:"
    assert expected_code in err_out
    assert state.read_bytes() == previous


# Failed staging cannot grant authority to unpublished project bytes or materialize an approval file.
def test_failed_install_keeps_staged_approvals_private(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch, {})
    original = hook_trust.stage_manager_records

    def fail_after_staging(home, project, staged, destination):
        original(home, project, staged, destination)
        assert destination.is_file()
        raise OSError("approval staging interrupted")

    monkeypatch.setattr(hook_trust, "stage_manager_records", fail_after_staging)
    assert cli.main(["install", "demo"]) != 0
    assert "approval staging interrupted" in capsys.readouterr().err
    assert not (home / hook_trust.STATE_FILE).exists()
    assert all(not (project / ".agents" / name).exists() for name in hook_trust.FILES)


# Windows approval reads may admit ordinary read grants, but never another principal's write rights.
@pytest.mark.parametrize("other_access", ["read", "write"])
def test_windows_approval_dacl(monkeypatch, other_access):
    from csk.builds import cache_windows as native

    manager = "S-1-5-21-100"
    mask = native._GENERIC_READ if other_access == "read" else native._GENERIC_WRITE
    snapshot = native._SecuritySnapshot(manager, True, False, (
        native._Ace(native._ACCESS_ALLOWED_ACE_TYPE, 0, native._GENERIC_ALL, manager),
        native._Ace(native._ACCESS_ALLOWED_ACE_TYPE, 0, mask, "S-1-5-21-200"),
    ))
    monkeypatch.setattr(native, "_current_user_sid", lambda: manager)
    monkeypatch.setattr(native, "_security_snapshot", lambda handle: snapshot)
    if other_access == "write":
        with pytest.raises(native._UntrustedState, match="hook-approvals.json grants mutation"):
            native._validate_manager_home_security(None, required_access=native._READ_CONTROL, label=hook_trust.STATE_FILE)
    else:
        native._validate_manager_home_security(None, required_access=native._READ_CONTROL, label=hook_trust.STATE_FILE)


# R3: on Windows the manager home and approval ledger may be owned by the user,
# SYSTEM, BUILTIN\\Administrators (the principals the DACL check already lets
# mutate them) or the token's default owner. The owner depends on the creating
# token, so a ledger an elevated csk wrote (owner Administrators) must still be
# accepted by a normal token or a Git Bash session, whose default owner is the
# user ("elevated-ledger-normal-token"); a token whose default owner is another
# group keeps that group ("token-owner-group"). Any other owner, a well-known
# group included, is refused, and the DACL checks still apply to an accepted
# owner. Limit: stubbed security snapshots, not a real Windows token.
@pytest.mark.parametrize(("owner", "default_owner", "other_write", "accepted"), [
    ("user", "administrators", False, True),
    ("administrators", "administrators", False, True),
    ("administrators", "user", False, True),
    ("system", "user", False, True),
    ("group-owner", "group-owner", False, True),
    ("other", "user", False, False),
    ("other", "administrators", False, False),
    ("users", "user", False, False),
    ("administrators", "administrators", True, False),
    ("administrators", "user", True, False),
], ids=["user", "elevated-token", "elevated-ledger-normal-token", "system", "token-owner-group", "other-user",
        "other-elevated", "users-group", "elevated-foreign-write", "normal-token-foreign-write"])
def test_windows_approval_owner(monkeypatch, owner, default_owner, other_write, accepted):
    from csk.builds import cache_windows as native

    user = "S-1-5-21-100"
    sids = {"user": user, "administrators": "S-1-5-32-544", "system": "S-1-5-18",
            "other": "S-1-5-21-300", "users": "S-1-5-32-545", "group-owner": "S-1-5-21-400"}
    aces = [native._Ace(native._ACCESS_ALLOWED_ACE_TYPE, 0, native._GENERIC_ALL, user)]
    if other_write:
        aces.append(native._Ace(native._ACCESS_ALLOWED_ACE_TYPE, 0, native._GENERIC_WRITE, "S-1-5-21-200"))
    snapshot = native._SecuritySnapshot(sids[owner], True, False, tuple(aces))
    monkeypatch.setattr(native, "_current_user_sid", lambda: user)
    monkeypatch.setattr(native, "_token_default_owner_sid", lambda: sids[default_owner])
    monkeypatch.setattr(native, "_security_snapshot", lambda handle: snapshot)
    if accepted:
        native._validate_manager_home_security(None, required_access=native._READ_CONTROL, label=hook_trust.STATE_FILE)
    else:
        expected = "grants mutation" if other_write else "owner does not match"
        with pytest.raises(native._UntrustedState, match=expected):
            native._validate_manager_home_security(None, required_access=native._READ_CONTROL, label=hook_trust.STATE_FILE)


# The file system decides whether two project spellings name one grant or two distinct grants.
@pytest.mark.parametrize("historical", [False, True])
def test_physical_project_spelling(tmp_path, historical):
    home = tmp_path / "home"
    project = tmp_path / "Project"
    project.mkdir()
    script = fragments(project)
    alias = tmp_path / "project" / ".agents" / "env.sh"
    original = hook_trust.mutate(home, script, revoke=False)
    if alias.exists() and alias.samefile(script):
        if historical:
            state = home / hook_trust.STATE_FILE
            raw = json.loads(state.read_bytes())
            raw["approvals"][0]["path"] = str(alias)
            state.write_text(json.dumps(raw))
        assert hook_trust.inspect_file(home, alias).record == original
        assert hook_trust.mutate(home, alias, revoke=False) == original
        assert len(hook_trust.records(home)) == 1
        assert hook_trust.mutate(home, alias, revoke=True) == original
        assert hook_trust.inspect_file(home, script).diagnostic == "shell_hook_env_unapproved"
    else:
        alias.parent.mkdir(parents=True)
        alias.write_bytes(script.read_bytes())
        assert hook_trust.inspect_file(home, alias).diagnostic == "shell_hook_env_unapproved"
        assert hook_trust.mutate(home, alias, revoke=False) != original
        assert len(hook_trust.records(home)) == 2
        assert hook_trust.mutate(home, alias, revoke=True)
        assert hook_trust.inspect_file(home, script).record == original


# Contradictory historical grants must fail without silently choosing or rewriting either grant.
def test_duplicate_physical_grants_refused(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "Project"
    project.mkdir()
    path = fragments(project)
    alias = tmp_path / "project" / ".agents" / path.name
    hook_trust.mutate(home, path, revoke=False)
    state = home / hook_trust.STATE_FILE
    raw = json.loads(state.read_bytes())
    alternative = str(alias) if alias.exists() and alias.samefile(path) else str(hook_trust.canonical_file(path))
    raw["approvals"].append(dict(raw["approvals"][0], path=alternative, sha256="a"*64))
    state.write_text(json.dumps(raw))
    before = state.read_bytes()
    with pytest.raises(ValueError, match="ambiguous shell-hook approvals"):
        hook_trust.mutate(home, path, revoke=True)
    assert state.read_bytes() == before


# Replacing an originally real project root with a symlink cannot transfer its old approval.
def test_old_project_symlink_never_retargets_grant(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "original"
    project.mkdir()
    original = fragments(project)
    other = tmp_path / "other"
    other.mkdir()
    target = fragments(other)
    hook_trust.mutate(home, original, revoke=False)
    project.rename(tmp_path / "retired")
    try:
        project.symlink_to(other, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    assert hook_trust.inspect_file(home, target).diagnostic == "shell_hook_env_unapproved"
    assert hook_trust.inspect_file(home, original).diagnostic == "shell_hook_env_unapproved"


# Different casing on a fragment is admissible only for the same file on the actual volume.
def test_fragment_spelling_obeys_native_file_identity(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "project"
    project.mkdir()
    canonical = fragments(project)
    alias = project / ".AGENTS" / "ENV.SH"
    original = hook_trust.mutate(home, canonical, revoke=False)
    if alias.exists() and alias.samefile(canonical):
        assert hook_trust.inspect_file(home, alias).record == original
        assert hook_trust.mutate(home, alias, revoke=True) == original
    else:
        alias.parent.mkdir(exist_ok=True)
        alias.write_bytes(canonical.read_bytes())
        with pytest.raises(ValueError, match="expected a project"):
            hook_trust.mutate(home, alias, revoke=True)
        assert hook_trust.inspect_file(home, canonical).record == original



# A project-controlled approvals file cannot mask the established checkout-boundary refusal.
def test_install_refuses_checkout_before_reading_project_approvals(tmp_path, monkeypatch, capsys):
    from csk import dispatch
    if not dispatch.publish_supported():
        pytest.skip("requires the native dispatch publisher")
    _, project = machine(tmp_path, monkeypatch, {})
    home = project / "manager"
    home.mkdir(mode=0o700)
    config_path = home / "config.json"
    config_path.write_text(json.dumps({"schema_version": 1, "skills_root": str(tmp_path / "skills"),
                                      "projects": {"demo": {"path": str(project)}}}))
    state = home / hook_trust.STATE_FILE
    state.write_bytes(b"invalid project-controlled approval bytes")
    monkeypatch.setenv("CSK_CONFIG", str(config_path))
    assert cli.main(["install", "demo"]) == 1
    err = capsys.readouterr().err
    assert "inside the registered checkout" in err
    assert "outside every checkout" in err
    assert state.read_bytes() == b"invalid project-controlled approval bytes"
    assert not (project / ".agents" / "env.sh").exists()
    assert not (dispatch.dispatch_dir(home) / "current").exists()

# U11-p8: a stable alias can prove an empty ledger without reading grants through the link.
def test_status_via_home_alias(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch, {})
    alias = tmp_path / "machine-alias"
    try:
        alias.symlink_to(home, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    monkeypatch.setenv("CSK_CONFIG", str(alias / "config.json"))
    before = {p.name for p in home.iterdir()}
    assert cli.main(["status", "demo", "--check", "--json"]) == 0
    assert "shell_hook_files" not in json.loads(capsys.readouterr().out)[0]
    assert {p.name for p in home.iterdir()} == before
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_POLICY
    assert "verified physical manager home" in capsys.readouterr().err
    assert not (home / hook_trust.STATE_FILE).exists()

    # The verified physical spelling admits the actual grant. Its alias cannot transfer it.
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    assert cli.main(["hook", "approve", str(path)]) == 0
    capsys.readouterr()
    assert cli.main(["status", "demo", "--check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["shell_hook_files"][0]["state"] == "approved"
    state = home / hook_trust.STATE_FILE
    saved = state.read_bytes()
    path.unlink()
    assert cli.main(["status", "demo", "--check", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["shell_hook_files"][0]["state"] == "shell_hook_env_changed"
    # Through the alias the ledger supplies no grant: status reports the present
    # fragment as unapproved with the reason instead of aborting (8.5, 8.6).
    monkeypatch.setenv("CSK_CONFIG", str(alias / "config.json"))
    path.write_bytes(b"original")
    assert cli.main(["status", "demo", "--check", "--json"]) == 0
    out, err = capsys.readouterr()
    row = json.loads(out)[0]["shell_hook_files"][0]
    assert row["state"] == "shell_hook_env_unapproved" and "approved_by" not in row
    assert "unsafe shell-hook approval directory" in row["reason"] and "error:" not in err
    assert state.read_bytes() == saved


# U11-p9: retargeting the alias during absence inspection must never manufacture an empty ledger.
def test_status_home_alias_must_stay_bound(tmp_path, monkeypatch):
    home, _ = machine(tmp_path, monkeypatch, {})
    other = tmp_path / "another-home"
    other.mkdir(mode=0o700)
    (other / hook_trust.STATE_FILE).write_bytes(b"do not read")
    alias = tmp_path / "machine-alias"
    try:
        alias.symlink_to(home, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable")
    state = home / hook_trust.STATE_FILE
    original = hook_trust._ledger_present_in_alias_target

    def retarget_after_lookup(home, physical, target):
        present = original(home, physical, target)
        alias.unlink()
        alias.symlink_to(other, target_is_directory=True)
        return present

    monkeypatch.setattr(hook_trust, "_ledger_present_in_alias_target", retarget_after_lookup)
    with pytest.raises(ValueError, match="directory changed during status"):
        hook_trust.status_records(alias)
    assert not state.exists() and (other / hook_trust.STATE_FILE).read_bytes() == b"do not read"

# U11-p10: a Windows absence observation belongs to the configured alias's pinned native object.
@pytest.mark.parametrize(("protected_id", "final_id", "has_ledger"), [
    (1, 1, False), (1, 1, True), (2, 1, False), (1, 2, False),
])
def test_windows_status_alias_binds_native_handles(tmp_path, monkeypatch, protected_id, final_id, has_ledger):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from csk.builds import cache_windows as native
    from csk.sources import _selection_fs_windows as fs

    alias, physical = tmp_path / "alias", tmp_path / "physical"
    opened = []
    live = set()
    probes = []

    def open_alias(path, *, directory, nofollow):
        assert path == str(alias) and directory and not nofollow
        handle = ("alias", len(opened))
        opened.append(handle)
        live.add(handle)
        return handle

    @contextmanager
    def open_protected(path):
        assert path == physical and opened[0] in live
        handle = ("protected", 0)
        live.add(handle)
        try:
            yield SimpleNamespace(value=handle)
        finally:
            live.remove(handle)

    def identity(handle):
        assert handle in live
        if handle[0] == "protected":
            return (7, protected_id)
        return (7, 1 if handle[1] == 0 else final_id)

    def open_child(parent, name, **kwargs):
        assert parent == ("protected", 0) and parent in live and opened[0] in live
        assert name == hook_trust.STATE_FILE and kwargs["nofollow"]
        probes.append(name)
        if not has_ledger:
            raise FileNotFoundError(name)
        live.add(("child", 0))
        return ("child", 0)

    monkeypatch.setattr(fs, "open_path", open_alias)
    monkeypatch.setattr(fs, "close_handle", live.remove)
    monkeypatch.setattr(fs, "identity_from_handle", identity)
    monkeypatch.setattr(fs, "directory_case_sensitive", lambda handle: False)
    monkeypatch.setattr(fs, "open_relative", open_child)
    monkeypatch.setattr(native, "_open_manager_home", open_protected)
    if protected_id != 1 or final_id != 1:
        with pytest.raises(ValueError, match="directory changed during status"):
            hook_trust._windows_alias_has_ledger(alias, physical)
    else:
        assert hook_trust._windows_alias_has_ledger(alias, physical) is has_ledger
    assert probes == ([] if protected_id != 1 else [hook_trust.STATE_FILE])
    assert len(opened) == (1 if protected_id != 1 else 2)
    assert not live


# Manager profile 8.5 (revision A) never blocks on approval state: a group-writable
# manager home grants nothing and is not written, but install and status keep
# working and name the remedy; approve refuses with the same remedy. After the
# remedy, install records manager approvals again (positive control).
@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_group_writable_home_warns_without_failing(tmp_path, monkeypatch, capsys):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == 0
    state = home / hook_trust.STATE_FILE
    saved = state.read_bytes()
    capsys.readouterr()
    home.chmod(0o775)
    assert cli.main(["install", "demo"]) == 0
    out, err = capsys.readouterr()
    assert "shell_hook_env_unapproved: approvals for .agents/env.sh and .agents/env.ps1 were not recorded" in out + err
    assert f"chmod go-w {home}" in out + err
    assert state.read_bytes() == saved
    assert cli.main(["status", "demo", "--check", "--json"]) == 0
    out, err = capsys.readouterr()
    rows = json.loads(out)[0]["shell_hook_files"]
    assert {row["state"] for row in rows} == {"shell_hook_env_unapproved"} and len(rows) == 2
    assert all("permits untrusted mutation" in row["reason"] and "approved_by" not in row for row in rows)
    assert cli.main(["status", "demo"]) == 0
    assert f"chmod go-w {home}" in capsys.readouterr().out
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_POLICY
    assert f"chmod go-w {home}" in capsys.readouterr().err
    assert state.read_bytes() == saved

    home.chmod(0o700)
    assert cli.main(["install", "demo"]) == 0
    assert "were not recorded" not in "".join(capsys.readouterr())
    assert cli.main(["status", "demo", "--check", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)[0]["shell_hook_files"]
    assert [(row["state"], row.get("approved_by")) for row in rows] == [("approved", "manager")] * 2


# Manager profile 8.6: status reports each known fragment and continues. A
# linked, special or unreadable fragment in one project (a hostile upstream can
# commit a symlink) gives that project a row with a reason and never aborts
# status --all/--check for the others; the healthy project stays approved. A
# fragment the hook would not select (FIFO, directory, .agents file) has no row.
# An unlistable project root is uninspectable only on macOS (see L1 below).
@pytest.mark.skipif(os.name == "nt", reason="POSIX links, FIFOs and modes")
@pytest.mark.parametrize(("kind", "state", "code"), [
    ("linked-fragment", "shell_hook_env_unapproved", 0),
    ("linked-agents", "shell_hook_env_unapproved", 0),
    ("unreadable", "shell_hook_env_unapproved", 0),
    ("unreadable-root", "shell_hook_env_unapproved", 0),
    ("approved-then-linked", "shell_hook_env_changed", 1),
    ("fifo", None, 0),
    ("directory", None, 0),
    ("agents-file", None, 0),
])
def test_status_reports_each_uninspectable_fragment(tmp_path, monkeypatch, capsys, kind, state, code):
    home, project = machine(tmp_path, monkeypatch, {})
    other = make_project(tmp_path, "other")
    (other / "Skillfile.json").write_text('{"schema_version":1,"skills":[]}')
    raw = json.loads((home / "config.json").read_text())
    raw["projects"]["other"] = {"path": str(other)}
    (home / "config.json").write_text(json.dumps(raw))
    healthy = fragments(other)
    assert cli.main(["hook", "approve", str(healthy)]) == 0
    agents = project / ".agents"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "env.sh").write_bytes(b"original")
    if kind == "linked-fragment":
        agents.mkdir()
        (agents / "env.sh").symlink_to(outside / "env.sh")
    elif kind == "linked-agents":
        agents.symlink_to(outside, target_is_directory=True)
    elif kind == "unreadable":
        fragments(project).chmod(0)
    elif kind == "unreadable-root":
        fragments(project)
        project.chmod(0o311)
    elif kind == "approved-then-linked":
        path = fragments(project)
        assert cli.main(["hook", "approve", str(path)]) == 0
        path.unlink()
        path.symlink_to(outside / "env.sh")
    elif kind == "fifo":
        agents.mkdir()
        os.mkfifo(agents / "env.sh")
    elif kind == "directory":
        (agents / "env.sh").mkdir(parents=True)
    else:
        agents.write_text("not a directory")
    capsys.readouterr()
    try:
        assert cli.main(["status", "--all", "--check", "--json"]) == code
        out, err = capsys.readouterr()
        assert cli.main(["status", "--all"]) == 0
        text, text_err = capsys.readouterr()
    finally:
        project.chmod(0o755)
    assert "Traceback" not in err + text_err and "error:" not in err + text_err
    payload = {entry["alias"]: entry for entry in json.loads(out)}
    assert payload["other"]["shell_hook_files"] == [
        {"path": str(hook_trust.canonical_file(healthy)), "state": "approved", "approved_by": "operator"}]
    rows = payload["demo"].get("shell_hook_files", [])
    if kind == "unreadable-root" and sys.platform != "darwin":
        # Only macOS opens the root to resolve the project identity. Elsewhere search permission is
        # enough, so the fragment is inspected and reported as plainly unapproved, without a reason.
        assert [(row["state"], "reason" in row) for row in rows] == [(state, False)]
        return
    if state is None:
        assert rows == []
    else:
        assert [row["state"] for row in rows] == [state]
        assert rows[0]["reason"].startswith("cannot inspect: ")
        assert rows[0]["path"].endswith("/.agents/env.sh")
        assert ("approved_by" in rows[0]) is (state == "shell_hook_env_changed")
        assert f"{state}" in text and "cannot inspect: " in text


def _reader_packet(monkeypatch, path, config_path):
    from csk import shell_hook_reader
    monkeypatch.setenv("CSK_CONFIG", str(config_path))
    key, action, notice, _ = shell_hook_reader.decide("posix", "A-warning", str(path)).split(b"\n", 3)
    return action.decode(), notice.decode()


# L1: a project identity failure (LockError) is an unapproved decision, not a traceback. The real
# trigger, an unlistable project root that [ -f ] still passes, raises LockError only on macOS, where
# recovering the root's stored spelling opens the directory; Linux resolves the identity with search
# permission alone and decides the file normally. The identity seam raises the same LockError on every
# POSIX host. Control: the same file is decided normally once the identity resolves again.
@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
@pytest.mark.parametrize("trigger", [
    pytest.param("unlistable-root", marks=pytest.mark.skipif(
        sys.platform != "darwin", reason="only macOS needs a listable root to resolve the project identity")),
    "identity-seam",
])
def test_reader_treats_lock_error_as_unapproved(tmp_path, monkeypatch, capsys, trigger):
    import subprocess
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == 0
    if trigger == "identity-seam":
        def unresolvable(root):
            raise LockError(f"cannot resolve physical project path: {root}")

        with monkeypatch.context() as patch:
            patch.setattr(hook_trust, "canonical_project_identity", unresolvable)
            action, notice = _reader_packet(patch, path, home / "config.json")
        assert action == "legacy" and notice.startswith("csk: shell_hook_env_unapproved: ")
    else:
        project.chmod(0o311)
        try:
            result = subprocess.run(
                [sys.executable, "-I", str(Path(hook_trust.__file__).with_name("shell_hook_reader.py")),
                 "posix", "A-warning", str(path)],
                capture_output=True, env=dict(os.environ, CSK_CONFIG=str(home / "config.json")))
        finally:
            project.chmod(0o755)
        assert result.returncode == 0 and result.stderr == b"", result.stderr
        _, action, notice, _ = result.stdout.split(b"\n", 3)
        assert action == b"legacy" and notice.startswith(b"csk: shell_hook_env_unapproved: ")
    assert _reader_packet(monkeypatch, path, home / "config.json") == ("legacy", "")


# T1: a manager home inside the project is project data. Its ledger, even one
# that names the file with the right digest, never authorizes it: the reader and
# status report it unapproved and hook approve refuses. Control: the same
# ledger bytes in a home outside the project approve the file.
@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_manager_home_inside_project_never_authorizes(tmp_path, monkeypatch, capsys):
    import shutil
    outside_home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == 0
    inside = project / "manager"
    inside.mkdir(mode=0o700)
    shutil.copy2(outside_home / "config.json", inside / "config.json")
    shutil.copy2(outside_home / hook_trust.STATE_FILE, inside / hook_trust.STATE_FILE)
    (inside / hook_trust.STATE_FILE).chmod(0o600)
    assert _reader_packet(monkeypatch, path, outside_home / "config.json") == ("legacy", "")
    action, notice = _reader_packet(monkeypatch, path, inside / "config.json")
    assert action == "legacy" and notice.startswith("csk: shell_hook_env_unapproved: ")
    capsys.readouterr()
    assert cli.main(["status", "demo", "--json"]) == 0
    row = json.loads(capsys.readouterr().out)[0]["shell_hook_files"][0]
    assert row["state"] == "shell_hook_env_unapproved" and "outside the project" in row["reason"]
    before = (inside / hook_trust.STATE_FILE).read_bytes()
    path.write_bytes(b"changed")
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_POLICY
    assert "outside the project" in capsys.readouterr().err
    assert (inside / hook_trust.STATE_FILE).read_bytes() == before


# T2: on POSIX a group-writable ledger file or approval directory grants
# nothing; the reader decides unapproved and approve refuses without writing.
# The protected descriptor reader rejects both on its own. Control: the private
# ledger in a private home approves and reads.
@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
@pytest.mark.parametrize("weak", ["ledger-file", "approval-directory"])
def test_posix_ledger_mode_is_checked(tmp_path, monkeypatch, capsys, weak):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    assert cli.main(["hook", "approve", str(path)]) == 0
    state = home / hook_trust.STATE_FILE
    assert hook_trust._read_posix(state, protected=True) == state.read_bytes()
    assert _reader_packet(monkeypatch, path, home / "config.json") == ("legacy", "")
    (state if weak == "ledger-file" else home).chmod(0o620 if weak == "ledger-file" else 0o770)
    with pytest.raises(ValueError, match="unsafe shell-hook approval"):
        hook_trust._read_posix(state, protected=True)
    if weak == "ledger-file":
        # The lstat check in records() refuses the file even before the
        # descriptor reader runs.
        with monkeypatch.context() as patch:
            patch.setattr(hook_trust, "_read_posix", lambda path, protected: path.read_bytes())
            with pytest.raises(ValueError, match="permits untrusted mutation"):
                hook_trust.records(home)
    action, notice = _reader_packet(monkeypatch, path, home / "config.json")
    assert action == "legacy" and notice.startswith("csk: shell_hook_env_unapproved: ")
    before = state.read_bytes()
    capsys.readouterr()
    assert cli.main(["hook", "approve", str(path)]) == cli.EXIT_POLICY
    assert "permits untrusted mutation" in capsys.readouterr().err
    assert state.read_bytes() == before


# T4: approve re-reads the fragment under the manager-home lock; bytes that
# change between the first read and the locked read are refused and nothing is
# recorded. Control: unchanged bytes are approved through the same lock.
@pytest.mark.parametrize("change", [False, True])
def test_hook_approve_rereads_under_lock(tmp_path, monkeypatch, capsys, change):
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)
    original_lock = hook_trust.ManagerHomeLock

    class EditingLock(original_lock):
        def __enter__(self):
            held = super().__enter__()
            if change:
                path.write_bytes(b"edited while waiting for the lock")
            return held

    monkeypatch.setattr(hook_trust, "ManagerHomeLock", EditingLock)
    if change:
        with pytest.raises(ValueError, match="changed during approval"):
            hook_trust.mutate(home, path, revoke=False)
        assert not (home / hook_trust.STATE_FILE).exists()
    else:
        record = hook_trust.mutate(home, path, revoke=False)
        assert record.sha256 == hashlib.sha256(b"original").hexdigest()


# Manager profile section 1: schema 1 has no security_posture knob. Following
# the permissive warning must not leave an opaque config failure: the field in
# the machine or system file is refused with an error naming the field, the
# file and the schema requirement. Control: the same files without the field load.
@pytest.mark.parametrize("where", ["machine", "system"])
def test_security_posture_field_in_schema1_is_explained(tmp_path, monkeypatch, capsys, where):
    home, _ = machine(tmp_path, monkeypatch, {}, {} if where == "system" else None)
    assert cli.main(["list"]) == 0
    capsys.readouterr()
    target = home / "config.json" if where == "machine" else tmp_path / "organization.json"
    raw = json.loads(target.read_text())
    target.write_text(json.dumps({**raw, "security_posture": "hardened"}))
    assert cli.main(["list"]) == cli.EXIT_POLICY
    err = capsys.readouterr().err
    assert f"{target} field 'security_posture' requires configuration schema 2" in err
    assert "unsupported field" not in err and "Schema 1 always uses the permissive posture" in err


# The permissive warning keeps the spec's knob and migration hint but states
# that the machine file must be upgraded before it accepts the knob and names schema-1 settings.
def test_permissive_warning_does_not_advise_a_breaking_edit(tmp_path, monkeypatch, capsys):
    machine(tmp_path, monkeypatch, {})
    assert cli.main(["status", "demo"]) == 0
    err = capsys.readouterr().err
    assert "set security_posture: hardened in the machine configuration to adopt the hardened defaults" in err
    assert "after upgrading to configuration schema 2 or newer. Schema 1 rejects that field" in err
    assert "audit.mode and audit.registry_policy" in err and "allowed_sources" in err


# An approvals write whose directory sync fails names the approvals, not the
# machine configuration. Control: a config write keeps its own wording.
def test_approval_write_failure_names_approvals(tmp_path, monkeypatch):
    from csk import transactions
    home, project = machine(tmp_path, monkeypatch, {})
    path = fragments(project)

    def failing_sync(directory):
        raise OSError("sync refused")

    monkeypatch.setattr(transactions, "_sync_directory", failing_sync)
    with pytest.raises(config.ConfigError, match="^Shell-hook approvals published at .*directory sync failed"):
        hook_trust.mutate(home, path, revoke=False)
    with pytest.raises(config.ConfigError, match="^Config published at "):
        config._write_json_atomic(home / "other.json", {})
