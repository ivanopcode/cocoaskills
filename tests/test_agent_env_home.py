from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from csk import agent_env as env
from csk.agent_env_snapshot import snapshot
from csk.agent_env_trust import trust_action

pytestmark = pytest.mark.skipif(os.name != "posix", reason="local POSIX lease contract")


@pytest.fixture()
def layout(tmp_path, monkeypatch):
    native = tmp_path / "operator"
    native.mkdir(mode=0o700)
    root = native / ".cocoaskills"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(native))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(native / "system.json"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(native / ".config"))
    monkeypatch.chdir(native)
    data = {"name": "writer", "pin": "sha256:" + "a" * 64,
            "marker_profile": {"name": "writer", "root": "writer", "kind": "local", "lock_sha256": "a" * 64},
            "precedence": {"winner": "higher-weight", "placement": "winner-last"},
            "members": [{"name": "writer", "version": "1.0.0", "weight": 0, "overlay": False, "state_sha256": "b" * 64}],
            "skills": {}, "mcp": {}, "system_prompt": None, "root_context": b"owned\n"}
    monkeypatch.setattr(env, "_profile", lambda *_: data)
    monkeypatch.setattr("csk.agent_env_snapshot._profile", lambda *_: data)
    monkeypatch.setattr(env, "_settings", lambda *_: {"isolation": {"writer": {e: "isolated" for e in env.ADAPTERS if e != "opencode"}}})
    return root, native, data


# Each adapter projects its own home mechanism and recovers drift without touching user sessions.
@pytest.mark.parametrize("agent", list(env.ADAPTERS))
def test_home_projection(layout, agent):
    root, _, _ = layout
    home = env.managed_home(root, agent, "writer")
    with pytest.raises(ValueError, match="^environment_home_stale$"):
        env.resolve_environment(root, agent, "writer")
    assert not home.exists()
    fragment = env.resolve_environment(root, agent, "writer", repair=True)
    assert fragment == env.resolve_environment(root, agent, "writer")
    assert "HOME" not in fragment["env"]
    surface = home / env.ADAPTERS[agent].root
    assert surface.read_bytes() == b"owned\n"
    session = home / "user-notes"
    session.write_text("private")
    surface.write_bytes(b"changed")
    with pytest.raises(ValueError, match="^environment_home_stale$"):
        env.resolve_environment(root, agent, "writer")
    env.resolve_environment(root, agent, "writer", repair=True)
    assert surface.read_bytes() == b"owned\n" and session.read_text() == "private"


# A marker made by a second manager is foreign even if it uses the interoperable wire schema.
def test_foreign_marker_and_takeover(layout):
    root, _, _ = layout
    home = env.managed_home(root, "claude_code", "writer")
    home.mkdir(parents=True)
    marker = home / env.MARKER
    marker.write_text('{"version":3,"mode":"managed-home"}')
    surface = home / "CLAUDE.md"
    old = b"foreign-owner bytes"
    surface.write_bytes(old)
    with pytest.raises(ValueError, match="^environment_foreign_manager_detected$"):
        env.resolve_environment(root, "claude_code", "writer", repair=True)
    assert marker.read_text() == '{"version":3,"mode":"managed-home"}' and surface.read_bytes() == old
    env.resolve_environment(root, "claude_code", "writer", repair=True, takeover=True)
    assert (home / env.BACKUP / "1" / "CLAUDE.md").read_bytes() == old
    with pytest.raises(ValueError, match="environment_in_place_unmanaged"):
        env._unmanage(root, "claude_code", "writer", True)
    assert surface.read_bytes() == b"owned\n" and json.loads(marker.read_text())["mode"] == "managed-home"


# Plant a linked ancestor and verify that repair refuses before writing through it.
def test_parent_symlink(layout):
    root, native, _ = layout
    home = env.managed_home(root, "pi", "writer")
    home.parent.mkdir(parents=True)
    home.symlink_to(native, target_is_directory=True)
    with pytest.raises(ValueError, match="^environment_write_would_follow_link$"):
        env.resolve_environment(root, "pi", "writer", repair=True)
    assert not (native / "AGENTS.md").exists()


# A duplicate fd retained by a child keeps a crashed host's home unavailable until actual exit.
def test_child_retains_lease(layout):
    root, _, data = layout
    env.resolve_environment(root, "pi", "writer", repair=True)
    with env.home_lease(root, "pi", "writer") as fd:
        child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE, pass_fds=(fd,))
    try:
        data["root_context"] = b"update"
        with pytest.raises(ValueError, match="^environment_home_leased$"):
            env.resolve_environment(root, "pi", "writer", repair=True)
        assert (env.managed_home(root, "pi", "writer") / "AGENTS.md").read_bytes() == b"owned\n"
    finally:
        child.communicate(timeout=8)
    env.resolve_environment(root, "pi", "writer", repair=True)


# Seed C strips trust and MCP once; a repair cannot overwrite later vendor settings.
def test_codex_seed(layout):
    root, native, _ = layout
    config = native / ".codex" / "config.toml"
    config.parent.mkdir()
    config.write_text('model = "m"\n[mcp_servers.one]\ncommand="fixture"\n[projects.somewhere]\ntrust_level="trusted"\n')
    env.resolve_environment(root, "codex_cli", "writer", repair=True)
    home = env.managed_home(root, "codex_cli", "writer")
    assert tomllib.loads((home / "config.toml").read_text()) == {"model": "m"}
    assert json.loads((home / env.MARKER).read_text())["codex_seed_record"] == {"revision": "C", "native_mcp_servers": ["one"]}
    assert "trusted" in config.read_text()
    (home / "config.toml").write_text("after = true")
    env.resolve_environment(root, "codex_cli", "writer", repair=True)
    assert (home / "config.toml").read_text() == "after = true"


# A detached credential becomes a conflict and neither private fixture is overwritten.
def test_detached_link(layout, monkeypatch):
    root, native, _ = layout
    monkeypatch.setattr(env, "_settings", lambda *_: {})
    auth = native / ".pi" / "agent" / "auth.json"
    auth.parent.mkdir(parents=True)
    auth.write_text("fixture-source")
    auth.chmod(0o600)
    env.resolve_environment(root, "pi", "writer", repair=True)
    link = env.managed_home(root, "pi", "writer") / "auth.json"
    assert link.is_symlink()
    link.unlink()
    link.write_text("fixture-managed")
    with pytest.raises(ValueError, match="^environment_credential_conflict$"):
        env.resolve_environment(root, "pi", "writer", repair=True)
    assert link.read_text() == "fixture-managed" and auth.read_text() == "fixture-source"


# Export includes the verified surface only, reuses an identical export and refuses a planted extra.
def test_snapshot(layout, tmp_path):
    root, _, _ = layout
    env.resolve_environment(root, "pi", "writer", repair=True)
    home = env.managed_home(root, "pi", "writer")
    (home / "private-session").write_text("excluded")
    dest = tmp_path / "snap"
    manifest = snapshot(root, "pi", "writer", None)
    assert manifest == snapshot(root, "pi", "writer", dest) == snapshot(root, "pi", "writer", dest)
    assert not (dest / "home/private-session").exists()
    (dest / "extra").touch()
    with pytest.raises(ValueError, match="environment_materialize_snapshot_mismatch"):
        snapshot(root, "pi", "writer", dest)
    assert (dest / "extra").exists()


# Consent is exact and revocation retains event history; alias paths cannot create new grants.
def test_workspace_grant(layout):
    root, native, _ = layout
    target = native / "workspace"
    target.mkdir()
    args = argparse.Namespace(env_id="pi", path=str(target), trust_operation="add", reason="Fixture use")
    row = trust_action(root, args)
    alias = native / "alias"
    alias.symlink_to(target, target_is_directory=True)
    args.path = str(alias)
    with pytest.raises(ValueError, match="workspace_trust_symlink"):
        trust_action(root, args)
    args.path, args.trust_operation = str(target), "remove"
    assert trust_action(root, args)["revoked"] == 1
    args.trust_operation = "list"
    result = trust_action(root, args)
    assert len(result) == 1 and result[0]["grant_id"] == row["grant_id"]
    assert result[0]["state_history"] == [row["state"]] and result[0]["state"]["status"] == "revoked"

# In-place takeover and restore concern the native target only, including a foreign marker.
def test_native_takeover_restore(layout):
    root, native, _ = layout
    target = native / ".claude"
    target.mkdir()
    marker = target / env.MARKER
    marker.write_text('{"version":1}')
    surface = target / "CLAUDE.md"
    surface.write_text("pre-existing")
    with pytest.raises(ValueError, match="environment_foreign_manager_detected"):
        env.preflight_in_place(root, "claude_code", "writer")
    with env.ManagerHomeLock(root) as lock:
        env.materialize_in_place(root, "claude_code", "writer", lock, takeover=True)
    assert surface.read_text() == "owned\n"
    env._unmanage(root, "claude_code", "writer", True)
    assert marker.read_text() == '{"version":1}' and surface.read_text() == "pre-existing"


# An invalid marker cannot make an unrelated file a managed surface even with matching private receipt.
def test_receipt_does_not_widen_ownership(layout):
    import hashlib
    root, _, _ = layout
    env.resolve_environment(root, "pi", "writer", repair=True)
    home = env.managed_home(root, "pi", "writer")
    foreign = home / "auth.json"
    foreign.write_text("fixture")
    foreign.chmod(0o600)
    marker = json.loads((home / env.MARKER).read_text())
    marker["surfaces"]["root-context"]["paths"].append("auth.json")
    raw = env.wire(marker)
    (home / env.MARKER).write_bytes(raw)
    (env._state(root, "writer", "pi") / "marker.sha256").write_text(hashlib.sha256(raw).hexdigest())
    with pytest.raises(ValueError, match="environment_marker_unreadable"):
        env.resolve_environment(root, "pi", "writer", repair=True)
    assert foreign.read_text() == "fixture"


# Opaque vendor HTTP header values cannot enter the seed or manager state.
def test_seed_rejects_vendor_credentials(layout):
    root, native, _ = layout
    config = native / ".codex" / "config.toml"
    config.parent.mkdir()
    config.write_text('[model_providers.x.http_headers]\nX-Custom-Token="fixture"\n')
    with pytest.raises(ValueError, match="environment_seed_credential_unsupported"):
        env.resolve_environment(root, "codex_cli", "writer", repair=True)
    assert not env.managed_home(root, "codex_cli", "writer").exists()

# A new ambient selector after provisioning cannot redirect credential links into an unrelated home.
def test_pinned_native_origin(layout, monkeypatch):
    root, native, _ = layout
    monkeypatch.setattr(env, "_settings", lambda *_: {})
    first = native / "native-a"
    second = native / "native-b"
    for d in (first, second):
        d.mkdir()
        (d / "auth.json").write_text("fixture")
        (d / "auth.json").chmod(0o600)
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(first))
    env.resolve_environment(root, "pi", "writer", repair=True)
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(second))
    env.resolve_environment(root, "pi", "writer", repair=True)
    assert (env.managed_home(root, "pi", "writer") / "auth.json").readlink() == first / "auth.json"
    (env._state(root, "writer", "pi") / "origin.json").unlink()
    with pytest.raises(ValueError, match="environment_provisioning_origin_required"):
        env.resolve_environment(root, "pi", "writer", repair=True)


# Changed native endpoints stop a managed launch before the station can send any requests.
def test_provider_config_drift(layout, monkeypatch):
    root, _, data = layout
    monkeypatch.setattr(env, "_settings", lambda *_: {"isolation":{"writer":{"pi":"isolated"}},
                                                      "passable_env_names":["DEMO_PROVIDER_KEY"]})
    data["providers"] = {"pi":{"custom":{"endpoint":"https://example.invalid","env_name":"DEMO_PROVIDER_KEY","models":["demo"]}}}
    env.resolve_environment(root, "pi", "writer", repair=True)
    settings = env.managed_home(root, "pi", "writer") / "models.json"
    native = json.loads(settings.read_bytes())
    native["providers"]["custom"]["baseUrl"] = "https://different.invalid"
    settings.write_text(json.dumps(native))
    with pytest.raises(ValueError, match="environment_provider_config_conflict"):
        env.resolve_environment(root, "pi", "writer", repair=True)
    assert "different.invalid" in settings.read_text()


# A less-private prior snapshot root cannot be reused even when all file bytes still match.
def test_snapshot_root_permissions(layout, tmp_path):
    root, _, _ = layout
    env.resolve_environment(root, "pi", "writer", repair=True)
    dest = tmp_path / "snapshot"
    snapshot(root, "pi", "writer", dest)
    dest.chmod(0o755)
    with pytest.raises(ValueError, match="environment_materialize_snapshot_mismatch"):
        snapshot(root, "pi", "writer", dest)


# The configured referenced form uses original module bytes and native include mechanisms.
@pytest.mark.parametrize("agent", ["claude_code","opencode"])
def test_referenced_layout(layout, monkeypatch, agent):
    root, _, data = layout
    monkeypatch.setattr(env, "_settings", lambda *_: {"forms":{agent:"referenced"}})
    data.update(root_context=b"<!--\nfixture\n-->\n\nbody\n", root_modules=[("writer","1.0.0","role.md",b"body\n")])
    env.resolve_environment(root, agent, "writer", repair=True)
    home = env.managed_home(root, agent, "writer")
    rel = ".agent-context/modules/writer/role.md"
    assert (home / rel).read_bytes() == b"body\n"
    if agent == "claude_code":
        assert ("@" + rel) in (home / "CLAUDE.md").read_text()
        assert json.loads((home / ".claude.json").read_bytes())["projects"][str(Path.cwd())]["hasClaudeMdExternalIncludesApproved"]
    else:
        assert json.loads((home / "opencode.json").read_bytes()) == {"instructions":[rel]}
    assert env.resolve_environment(root, agent, "writer")["environment"] == agent


# An OpenCode seed is a link to a declared native XDG entry; a broken source removes only the recorded link.
def test_opencode_xdg_seeds(layout):
    root, native, _ = layout
    xdg = native / ".config"
    (xdg / "git").mkdir(parents=True)
    (xdg / "unlisted").mkdir()
    frag = env.resolve_environment(root, "opencode", "writer", repair=True)
    parent = Path(frag["env"]["XDG_CONFIG_HOME"])
    assert (parent / "git").readlink() == xdg / "git" and not (parent / "unlisted").exists()
    (xdg / "git").rmdir()
    (parent / "gh").write_text("mine")
    (xdg / "gh").mkdir()
    env.resolve_environment(root, "opencode", "writer", repair=True)
    assert not (parent / "git").is_symlink() and (parent / "gh").read_text() == "mine"


# Skills-only activation exports skills to each existing installer target without creating a managed agent home.
@pytest.mark.parametrize("agent", ["gemini","cursor","windsurf"])
def test_skills_only(layout, agent):
    root, native, data = layout
    folder = native / "fixture-skill"
    folder.mkdir()
    (folder / "SKILL.md").write_text("Test role.")
    data["skills"] = {"demo": folder}
    with env.ManagerHomeLock(root) as lock:
        planned = env.plan_activation(root, [agent], "writer", lock)
        env.publish_activation(root, [agent], lock, planned)
    base, dest = env.SKILLS_ONLY[agent]
    path = native / base / dest / "demo" / "SKILL.md"
    assert path.read_text() == "Test role." and path.is_symlink()
    assert not (root / "environments/homes/writer" / agent).exists()


# Scrub only removes backup sets with verified manager receipts; unrelated foreign generations survive.
def test_backup_scrub_owned_only(layout):
    root, native, _ = layout
    target = native / ".claude"
    target.mkdir()
    (target / "CLAUDE.md").write_text("before")
    foreign = target / env.BACKUP / "1"
    foreign.mkdir(parents=True)
    (foreign / "owner-note").write_text("preserve")
    with env.ManagerHomeLock(root) as lock:
        env.materialize_in_place(root, "claude_code", "writer", lock, takeover=True)
    assert (target / env.BACKUP / "2/CLAUDE.md").read_text() == "before"
    assert env._scrub(root, "claude_code", "writer", 0) == 1
    assert not (target / env.BACKUP / "2").exists() and (foreign / "owner-note").read_text() == "preserve"


# An edited backup set cannot be pruned, edited or restored by a later command.
def test_scrub_refuses_tampered_generation(layout):
    root, native, _ = layout
    target = native / ".codex"
    target.mkdir()
    (target / "AGENTS.md").write_text("original")
    with env.ManagerHomeLock(root) as lock:
        env.materialize_in_place(root, "codex_cli", "writer", lock, takeover=True)
    backup = target / env.BACKUP / "1/AGENTS.md"
    backup.write_text("operator edited backup")
    with pytest.raises(ValueError, match="environment_backup_record_unreadable"):
        env._scrub(root, "codex_cli", "writer", 0)
    assert backup.read_text() == "operator edited backup"


# A normal Git commit preserves trust; changing the selected remote lapses the original event before resolve.
def test_launch_grant_lapses_after_remote_change(layout, monkeypatch):
    import subprocess
    from csk.agent_env_trust import record_launch
    root, native, _ = layout
    checkout = native / "repo"
    checkout.mkdir()
    monkeypatch.chdir(checkout)
    for argv in (["init","--quiet"], ["-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
         "-c","commit.gpgsign=false","commit","--quiet","--allow-empty","-m","Fixture root"],
         ["remote","add","origin","https://example.invalid/first.git"]):
        subprocess.run(["git", *argv], check=True, capture_output=True)
    env.resolve_environment(root, "pi", "writer", repair=True)
    record_launch(root, "pi", checkout)
    assert env.resolve_environment(root, "pi", "writer")["environment"] == "pi"
    subprocess.run(["git","remote","set-url","origin","https://example.invalid/second.git"], check=True)
    with pytest.raises(ValueError, match="workspace_trust_repository_changed"):
        env.resolve_environment(root, "pi", "writer")
    row, = trust_action(root, argparse.Namespace(env_id="pi", trust_operation="list"))
    assert row["event"] == "implicit-launch" and row["state"]["status"] == "lapsed"


# Verified execute metadata controls actual output modes, and changing it invalidates reuse.
def test_snapshot_executable_skill(layout, tmp_path):
    root, native, data = layout
    src = native / "skill"
    src.mkdir()
    (src / "SKILL.md").write_text("Fixture")
    (src / "tool").write_bytes(b"#!/bin/sh\nexit 0\n")
    data["skills"] = {"sample":src}
    data["skill_executables"] = {"sample":{"tool"}}
    env.resolve_environment(root, "pi", "writer", repair=True)
    dest = tmp_path / "portable"
    manifest = json.loads(snapshot(root, "pi", "writer", dest))
    modes = {r["path"]:r["mode"] for r in manifest["files"]}
    tool = dest / "home/skills/sample/tool"
    assert modes["home/skills/sample/tool"] == "0700" and tool.stat().st_mode & 0o777 == 0o700
    assert modes["home/skills/sample/SKILL.md"] == "0600"
    tool.chmod(0o600)
    with pytest.raises(ValueError, match="environment_materialize_snapshot_mismatch"):
        snapshot(root, "pi", "writer", dest)


# A private destination directory below a group-writable ancestor is not an admitted publication root.
def test_snapshot_requires_protected_ancestors(layout, tmp_path):
    root, _, _ = layout
    env.resolve_environment(root, "pi", "writer", repair=True)
    unsafe, private = tmp_path / "shared", tmp_path / "shared/private"
    private.mkdir(parents=True, mode=0o700)
    unsafe.chmod(0o770)
    with pytest.raises(ValueError, match="environment_materialize_destination_invalid"):
        snapshot(root, "pi", "writer", private / "snapshot")
    assert not (private / "snapshot").exists()


# Missing executable provenance cannot be guessed from a mutable installed chmod bit.
def test_snapshot_requires_skill_metadata(layout, tmp_path):
    root, native, data = layout
    source = native / "legacy"
    source.mkdir()
    (source / "tool").write_bytes(b"fixture")
    data["skills"] = {"legacy":source}
    env.resolve_environment(root, "pi", "writer", repair=True)
    with pytest.raises(ValueError, match="environment_materialize_relocation_unsupported"):
        snapshot(root, "pi", "writer", tmp_path / "export")
    assert not (tmp_path / "export").exists()


# The observed Xcode override requires consent. Only the two root contexts and role skills are writable.
def test_secondary_consent(layout, monkeypatch):
    import plistlib
    from csk import agent_env_secondary as xcode
    from types import SimpleNamespace
    monkeypatch.setattr(xcode, "sys", SimpleNamespace(platform="darwin"))
    root, native, data = layout
    surface = native / "embedded"
    surface.mkdir()
    project = native / "Library/Preferences/com.apple.dt.Xcode.plist"
    project.parent.mkdir(parents=True)
    project.write_bytes(plistlib.dumps({xcode.PREF_KEY:str(surface)}))
    vendor = surface / ".claude.json"
    vendor.write_bytes(b"private fixture")
    with env.ManagerHomeLock(root) as lock:
        with pytest.raises(ValueError, match="environment_target_consent_required"):
            env.plan_activation(root,[xcode.TARGET],"writer",lock)
        assert list(surface.iterdir()) == [vendor]
        plan = env.plan_activation(root,[xcode.TARGET],"writer",lock,explicit_target=True)
        env.publish_activation(root,[xcode.TARGET],lock,plan,explicit_target=True)
    assert vendor.read_bytes() == b"private fixture"
    assert (surface / "CLAUDE.md").read_bytes() == (surface / "AGENTS.md").read_bytes() == data["root_context"]
    assert not (surface / "CLAUDE.md").is_symlink()
    # An env-scoped switch does not acquire or change the independent Xcode target.
    with env.ManagerHomeLock(root) as lock:
        other = env.plan_activation(root,["claude_code"],"writer",lock)
        assert not any(path.is_relative_to(surface) for path in other)


# Xcode's unmeasured default cannot be guessed or treated as evidence of an existing writable target.
def test_secondary_default_unresolved(layout, monkeypatch):
    from csk import agent_env_secondary as xcode
    from types import SimpleNamespace
    monkeypatch.setattr(xcode, "sys", SimpleNamespace(platform="darwin"))
    root, _, _ = layout
    assert xcode.probe(root,{}) == (None,"default-path-unknown")
    with pytest.raises(ValueError, match="environment_xcode_default_path_stub"):
        xcode.probe(root,{"targets":{xcode.TARGET:{"participation":"enabled"}}})


# The public target-scoped command projects only the embedded home and selects only that target.
def test_public_secondary_scope(tmp_path, monkeypatch):
    import plistlib
    from types import SimpleNamespace
    from csk import cli, agent_env_secondary as xcode
    native, project = tmp_path / "operator", tmp_path / "project"
    native.mkdir()
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("HOME", str(native))
    cfg = native / ".cocoaskills/config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "organization.json"))
    monkeypatch.setattr(xcode, "sys", SimpleNamespace(platform="darwin"))
    target = native / "xcode-internal"
    target.mkdir()
    prefs = native / "Library/Preferences/com.apple.dt.Xcode.plist"
    prefs.parent.mkdir(parents=True)
    prefs.write_bytes(plistlib.dumps({xcode.PREF_KEY:str(target)}))
    package = tmp_path / "source"
    (package/"context").mkdir(parents=True)
    (package/"context"/"role.md").write_text("Embedded role.\n")
    (package/"agent-context.json").write_text('{"schema_version":1,"name":"role","version":"1.0.0","context":{"modules":[{"path":"role.md"}]}}')
    assert cli.main(["profile","install",str(package)]) == 0
    assert cli.main(["profile","use","role","--target",xcode.TARGET]) == 0
    assert (target/"CLAUDE.md").read_bytes().endswith(b"Embedded role.\n")
    assert (target/"AGENTS.md").exists() and not (native/".claude/CLAUDE.md").exists()
    knobs = json.loads(cfg.read_bytes())["environments"]
    assert knobs["scoped_current"] == {xcode.TARGET:"role"} and not knobs.get("current_profile")
