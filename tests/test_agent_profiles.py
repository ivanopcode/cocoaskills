from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

import pytest

from csk import agent_profiles as profiles

pytestmark = pytest.mark.skipif(os.name != "posix", reason="profile store requires POSIX permission evidence")


@pytest.fixture
def manager(tmp_path, monkeypatch):
    # Every read, including machine policy and native agent inventory, stays in the fixture.
    root = tmp_path / "manager"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    return root


def package(folder: Path, name: str = "sample", content: bytes = b"Root.\n") -> Path:
    folder.mkdir(mode=0o700)
    ctx = folder / "context"
    ctx.mkdir()
    (ctx / "root.md").write_bytes(content)
    (ctx / "system.md").write_bytes(b"System.\n")
    (folder / "agent-context.json").write_text(json.dumps({
        "schema_version": 2, "name": name, "version": "1.2.3", "context": {
            "modules": [{"path": "root.md"}, {"path": "system.md", "class": "system", "environments": ["claude_code"]}],
        },
    }))
    return folder


def run(*argv):
    parser = argparse.ArgumentParser()
    profiles.register_profile(parser.add_subparsers())
    args = parser.parse_args(["profile", *map(str, argv)])
    return args.agent_handler(args)


def test_install_snapshot_and_update(manager, tmp_path):
    # Changing source bytes is inert until update; both old and new locks remain addressable.
    src = package(tmp_path / "source")
    run("install", src)
    p = profiles.load_profile(manager, "sample")
    assert p["root_context"].endswith(b"---\n\n## Context: sample 1.2.3\n\nRoot.\n")
    assert p["system_prompt"] == b"System.\n"
    assert profiles.load_profile(manager, "sample", "codex_cli")["system_prompt"] is None
    with pytest.raises(profiles.ProfileError, match="profile_unknown"):
        profiles.load_profile(manager)
    (src / "context/root.md").write_text("Revised.\n")
    assert profiles.load_profile(manager, "sample")["pin"] == p["pin"]
    run("update", "sample")
    q = profiles.load_profile(manager, "sample")
    assert q["pin"] != p["pin"] and q["root_context"].endswith(b"Revised.\n")
    assert (manager / "environments/locks" / p["pin"][7:]).is_file()


@pytest.mark.parametrize("plant,code", [
    ("links", "profile_source_invalid"), ("hardlinks", "profile_source_invalid"),
    ("nonportable", "profile_source_invalid"), ("header", "context_manifest_invalid"),
    ("crlf", "profile_module_bytes_invalid"), ("world", "environment_store_untrusted"),
    ("secret", "profile_audit_blocked"), ("missing", "profile_module_missing"),
])
def test_invalid_source_never_published(manager, tmp_path, plant, code):
    # Each mutation rejects the intended input before acquiring an active registration.
    src = package(tmp_path / "source")
    p = src / "context/root.md"
    if plant == "links":
        (src / "link").symlink_to(p)
    elif plant == "hardlinks":
        os.link(p, src / "alias")
    elif plant == "nonportable":
        (src / "bad:name").touch()
    elif plant == "header":
        m = src / "agent-context.json"
        m.write_text(m.read_text().replace('"name":', '"name":"other","name":'))
    elif plant == "crlf":
        p.write_bytes(b"Root\r\n")
    elif plant == "world":
        src.chmod(0o777)
    elif plant == "secret":
        p.write_bytes(b"Deploy: AKIAJ7Q3ZX9PLM2RT5WQ\n")
    else:
        p.unlink()
    with pytest.raises(profiles.ProfileError, match=code):
        run("install", src)
    assert not (manager / "environments/profiles/sample.json").exists()


@pytest.mark.parametrize("plant", ["tamper", "hardlink", "symlink", "writable", "lock", "source"])
def test_store_trust(manager, tmp_path, plant):
    # Fresh projected bytes succeed; every planted trust failure refuses before resolve.
    src = package(tmp_path / "src")
    run("install", src)
    data = profiles.load_profile(manager, "sample")
    entry = manager / "environments/store" / data["lock"]["members"][0]["state_sha256"]
    path = entry / "context/root.md"
    if plant == "tamper":
        path.write_bytes(b"Changed.\n")
    elif plant == "symlink":
        path.unlink()
        path.symlink_to(src / "context/root.md")
    elif plant == "hardlink":
        os.link(path, tmp_path / "link")
    elif plant == "writable":
        entry.chmod(0o777)
    elif plant == "source":
        (src / "context/x").symlink_to(path)
    else:
        (manager / "environments/locks" / data["pin"][7:]).write_bytes(b"{}")
    with pytest.raises(profiles.ProfileError, match="environment_store_untrusted"):
        profiles.load_profile(manager, "sample")


def test_overlay_publish_and_duplicate_name(manager, tmp_path):
    # Package names must remain unique; rejected edits leave both declaration and lock intact.
    src = package(tmp_path / "src")
    overlay = package(tmp_path / "overlay", "team", b"Policy.\n")
    run("install", src)
    base = profiles.load_profile(manager, "sample")
    run("compose", "add", "sample", overlay, "--weight", 10)
    composed = profiles.load_profile(manager, "sample")
    assert [m["name"] for m in composed["members"]] == ["sample", "team"]
    assert composed["root_context"].endswith(b"Policy.\n")
    duplicate = package(tmp_path / "dup", "team")
    with pytest.raises(profiles.ProfileError, match="environment_composition_invalid"):
        run("compose", "add", "sample", duplicate)
    assert profiles.load_profile(manager, "sample")["pin"] == composed["pin"]
    run("compose", "remove", "sample", overlay)
    assert profiles.load_profile(manager, "sample")["pin"] == base["pin"]


def test_preflight_without_runtime(manager, tmp_path, monkeypatch):
    # A missing runtime rejects activation and leaves no profile record or home.
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    with pytest.raises(profiles.ProfileError, match="adapter_runtime_missing"):
        run("install", package(tmp_path / "src"), "--use")
    assert not (manager / "environments").exists()


def test_inputs_remain_separate(manager, tmp_path):
    # A path and a ref cannot become one source declaration. Names stay inside the registry.
    src = package(tmp_path / "src")
    for options, code in [(["--as", "../escape"], "profile_name_invalid"), (["--revision", "0"*40], "profile_install_ref_conflict")]:
        with pytest.raises(profiles.ProfileError, match=code):
            run("install", src, *options)
    assert not (manager / "escape.json").exists()


@pytest.mark.parametrize("available", [True, False], ids=["present", "missing"])
def test_profile_install_system_commands(manager, tmp_path, monkeypatch, capsys, available):
    from csk import cli, git_admission
    from csk.sources import modes

    src = package(tmp_path / "source")
    manifest = src / "agent-context.json"
    role = json.loads(manifest.read_bytes())
    role["requires"] = {"skills": {
        name: {"git": f"https://example.test/{name}", "revision": "a" * 40}
        for name in ("client", "remote")
    }}
    manifest.write_text(json.dumps(role))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    monkeypatch.setenv("PATH", str(bindir))
    for name in ("curl", "ssh", "ssh-keygen") if available else ("curl",):
        executable = bindir / name
        executable.write_text("#!/bin/sh\nexit 1\n")
        executable.chmod(0o700)

    def fetch(*_, identity, commit, **kwargs):
        commands = ("curl", "ssh") if identity.endswith("/client") else ("ssh-keygen",)
        skill = {
            "schema_version": 10,
            "capabilities": {"exec": "none", "network": "none"},
            "dependencies": {"commands": {
                cmd: {"type": "system", "command": cmd, "hint": f"Install {cmd}."}
                for cmd in commands
            }},
        }
        files = (git_admission.SnapshotFile("SKILL.md", b"# Fixture\n"),
                 git_admission.SnapshotFile("agent-skill.json", json.dumps(skill).encode()))
        return git_admission.Snapshot("sha1", commit, files, b"", "")

    monkeypatch.setattr(modes, "acquire_git_commit", fetch)
    result = cli.main(["profile", "install", str(src)])
    err = capsys.readouterr().err
    registration = manager / "environments/profiles/sample.json"
    if available:
        assert result == 0, err
        assert registration.is_file()
        assert set(profiles.load_profile(manager, "sample")["skills"]) == {"client", "remote"}
    else:
        assert result != 0
        assert "Missing system command 'ssh' for client. Hint: Install ssh." in err
        assert "Missing system command 'ssh-keygen' for remote. Hint: Install ssh-keygen." in err
        assert "'curl'" not in err
        assert not registration.exists()


@pytest.fixture
def compiled_profile_source(tmp_path, monkeypatch):
    from csk import git_admission
    from csk.sources import modes

    src = package(tmp_path / "go-root")
    selector = {"git": "https://example.test/skill", "revision": "a"*40, "mode": "runtime", "commands": ["sample-tool"]}
    manifest = json.loads((src / "agent-context.json").read_bytes())
    manifest["requires"] = {"skills": {"my-skill": selector}}
    (src / "agent-context.json").write_text(json.dumps(manifest))
    snapshot = {
        "SKILL.md": b"# Fixture\n",
        "agent-skill.json": json.dumps({"schema_version": 6, "capabilities": {"exec":"none","network":"none"}, "build_roots": ["build"],
            "commands": {"sample-tool": {"type": "build", "driver": "go-v1", "source_dir": "build/cmd/sample-tool"}}}).encode(),
        "build/go.mod": b"module sample.test/tool\n\ngo 1.22\n",
        "build/cmd/sample-tool/main.go": b'package main\nimport ("fmt";"os")\nfunc main(){fmt.Println(os.Args[1]); os.Exit(17)}\n',
    }
    def fetch(*_, **kwargs):
        assert kwargs["identity"] == "example.test/skill" and kwargs["commit"] == "a"*40
        return git_admission.Snapshot("sha1", "a"*40,
            tuple(git_admission.SnapshotFile(path, raw) for path, raw in snapshot.items()), b"", "", False)
    monkeypatch.setattr(modes, "acquire_git_commit", fetch)
    return src


def test_compiled_profile_exec(manager, compiled_profile_source, monkeypatch, capfd, required_go_e2e_host):
    # A real admitted compiler builds a profile command; replacement bytes refuse before dispatch.
    from csk import cli

    monkeypatch.setenv("CSK_GO", str(required_go_e2e_host[1]))
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    src = compiled_profile_source
    assert cli.main(["profile", "install", str(src)]) == 0
    assert cli.main(["profile", "exec", "sample", "--", "sample-tool", "two words"]) == 17
    assert "two words" in capfd.readouterr().out
    data = profiles.load_profile(manager, "sample")
    command = Path(data["command_fragment"]["path_prepend"]) / "sample-tool"
    command.chmod(0o700)
    command.write_bytes(b"replaced")
    command.chmod(0o500)
    assert cli.main(["profile", "exec", "sample", "--", "sample-tool", "unsafe"]) == cli.EXIT_POLICY
    assert "profile_command_root_invalid" in capfd.readouterr().err


def test_compiled_profile_rejects_source_as_toolchain(manager, compiled_profile_source, monkeypatch, capsys):
    # Even an explicit override cannot run a compiler supplied by a local profile source.
    from csk import cli

    launcher = compiled_profile_source / "go"
    launcher.write_text("#!/bin/sh\nexit 99\n")
    launcher.chmod(0o700)
    monkeypatch.delenv("GOROOT", raising=False)
    monkeypatch.setenv("CSK_GO", str(launcher))
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    assert cli.main(["profile", "install", str(compiled_profile_source)]) == cli.EXIT_POLICY
    assert "untrusted_go_executable selected Go executable is under a repository or project-managed root" in capsys.readouterr().err
    assert not (manager / "environments/profiles/sample.json").exists()


def test_profile_go_uses_manager_selection(manager, compiled_profile_source, tmp_path, monkeypatch, capsys):
    # PATH cannot choose a profile compiler. Enabling provisioning uses the shared sealed store under the held lock.
    from csk import cli, locking
    from csk.builds import go_provision
    from test_go_provision import archive

    monkeypatch.chdir(tmp_path)  # An operator can run from the directory containing the manager home.
    for key in ("CSK_GO", "GOROOT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(go_provision, "HOST_ROOTS", ())
    caller_bin = tmp_path / "caller-bin"
    caller_bin.mkdir()
    witness = caller_bin / "used"
    (caller_bin / "go").write_text('#!/bin/sh\ntouch "$(dirname "$0")/used"\nexit 97\n')
    (caller_bin / "go").chmod(0o700)
    monkeypatch.setenv("PATH", str(caller_bin) + os.pathsep + os.environ["PATH"])
    payload = archive()
    pin = go_provision.Pin("linux-amd64", hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(go_provision, "_native_pin", lambda: pin)
    downloads = []

    def download(selected, output):
        assert locking.held_manager_home_lock(manager) is not None
        downloads.append(selected)
        output.write(payload)

    monkeypatch.setattr(go_provision, "_download", download)
    args = ["profile", "install", str(compiled_profile_source)]
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    assert cli.main(args) == cli.EXIT_IO
    assert "go_toolchain_missing" in capsys.readouterr().err
    assert not (manager / "tools").exists()
    assert not downloads and not witness.exists()

    # A verified archive with a non-Go fixture launcher is published once but cannot register a command.
    monkeypatch.delenv("CSK_NO_AUTO_TOOLCHAIN")
    assert cli.main(args) == cli.EXIT_POLICY
    assert "untrusted_go_executable selected Go launcher is a wrapper" in capsys.readouterr().err
    sealed, managed = go_provision.select(manager, allow_download=False)
    assert managed and sealed.read_bytes() == b"offline launcher\n"
    assert downloads == [pin] and not witness.exists()
    assert not (manager / "environments/profiles/sample.json").exists()
    assert not list((manager / "environments/sample/commands").iterdir())


def test_generation_rollback_and_integrity(manager, tmp_path):
    # A retained generation replays its captured bytes even after local edits. Tampering blocks replay.
    from csk import cli
    src = package(tmp_path / "gen")
    run("install", src)
    old = profiles.load_profile(manager, "sample")["pin"]
    (src / "context/root.md").write_bytes(b"Second.\n")
    run("update", "sample")
    new = profiles.load_profile(manager, "sample")["pin"]
    assert cli.main(["profile", "generations", "rollback", "sample"]) == 0
    assert profiles.load_profile(manager, "sample")["pin"] == old
    assert cli.main(["profile", "generations", "activate", "sample", new]) == 0
    retained = manager / "environments/history/sample" / old[7:]
    retained.write_text('{"name":"sample"}')
    assert cli.main(["profile", "generations", "activate", "sample", old]) != 0
    assert profiles.load_profile(manager, "sample")["pin"] == new


def test_headless_prepare_never_registers_or_repairs(manager, tmp_path, capsys):
    # Reporting an absent source or stale managed home never invokes acquisition, repair or login.
    from csk import cli
    src = package(tmp_path / "role")
    assert cli.main(["profile", "prepare", str(src), "--non-interactive"]) == 1
    assert json.loads(capsys.readouterr().out)["next_action"] == "install"
    assert not (manager / "environments").exists()
    run("install", src)
    capsys.readouterr()
    assert cli.main(["profile", "prepare", "sample", "--non-interactive"]) == 1
    row = json.loads(capsys.readouterr().out)["rows"][0]
    assert row["environment"] == "codex_cli" and row["login"] == "unknown"
    assert not (manager / "environments/homes").exists()


def test_composition_and_system_delta(manager, tmp_path, capsys, monkeypatch):
    # A failed machine configuration preflight leaves the old pointer; revision-A warnings name system changes.
    from csk import agent_config, cli
    src = package(tmp_path / "base")
    run("install", src)
    old = profiles.load_profile(manager, "sample")
    over = package(tmp_path / "new", "overlay")
    with monkeypatch.context() as scoped:
        def refuse(*args, **kwargs):
            raise profiles.ProfileError("config_backup_conflict")
        scoped.setattr(agent_config, "plan_knob", refuse)
        assert cli.main(["profile", "compose", "add", "sample", str(over)]) == cli.EXIT_POLICY
    assert profiles.load_profile(manager, "sample")["pin"] == old["pin"]
    capsys.readouterr()
    (src / "context/system.md").write_text("Changed system module.\n")
    run("update", "sample")
    assert "profile_update_system_delta sample" in capsys.readouterr().err
    (src / "context/system.md").write_text("Approved module.\n")
    run("update", "sample", "--confirm-system-delta")
    assert "profile_update_system_delta" not in capsys.readouterr().err


def test_package_transport_defaults(manager, tmp_path):
    # Local MCP declarations may not enter the graph without source identity.
    src = package(tmp_path / "mcp")
    (src / "agent-mcp.json").write_text("{}")
    with pytest.raises(profiles.ProfileError, match="mcp_declaration_path_source_refused"):
        run("install", src)
    assert not (manager / "environments/profiles/sample.json").exists()


def test_purge_preserves_foreign_data_and_waits_for_exec(manager, tmp_path):
    # Purge rejects active command users and foreign home markers before unlinking any user data.
    from csk import agent_env, cli
    from csk.agent_profiles_purge import command_lease
    run("install", package(tmp_path/"role"))
    agent_env.resolve_environment(manager,"claude_code","sample",repair=True)
    home = agent_env.managed_home(manager,"claude_code","sample")
    marker = home/agent_env.MARKER
    original = marker.read_bytes()
    foreign = tmp_path/"foreign"
    foreign.write_text("keep")
    (home/"runtime-link").symlink_to(foreign)
    with command_lease(manager,"sample"):
        with pytest.raises(profiles.ProfileError,match="profile_in_use"):
            run("remove","sample","--purge")
    marker.write_bytes(b'{"version":98}')
    assert cli.main(["profile","remove","sample","--purge"]) != 0
    assert marker.read_bytes()==b'{"version":98}' and foreign.read_text()=="keep"
    marker.write_bytes(original)
    run("remove","sample")
    assert home.is_dir()
    run("remove","sample","--purge")
    assert not home.exists() and not (manager/"environments/history/sample").exists()
    assert foreign.read_text()=="keep"


def test_purge_resumes_after_interruption(manager,tmp_path,monkeypatch):
    # The durable intent fences a reinstall and resumes without needing the already retired registration.
    from csk import agent_profiles_purge
    src=package(tmp_path/"src")
    run("install",src)
    with monkeypatch.context() as scoped:
        def interrupted(*args):
            raise OSError("fixture interruption")
        scoped.setattr(agent_profiles_purge,"finish",interrupted)
        with pytest.raises(OSError,match="fixture interruption"):
            run("remove","sample","--purge")
    assert (manager/"environments/purges/sample.json").is_file()
    with pytest.raises(profiles.ProfileError,match="profile_purge_in_progress"):
        run("install",src)
    run("remove","sample","--purge")
    assert not (manager/"environments/purges/sample.json").exists()
    run("install",src)


def test_purge_rechecks_marker_before_detach(manager,tmp_path,monkeypatch):
    # A different manager may claim the same directory after a crash. It keeps its marker and files.
    from csk import agent_env, agent_profiles_purge, cli
    run("install",package(tmp_path/"src"))
    agent_env.resolve_environment(manager,"claude_code","sample",repair=True)
    target = agent_env.managed_home(manager,"claude_code","sample")
    original_inode = target.stat().st_ino
    with monkeypatch.context() as scoped:
        def interrupted(*args):
            raise OSError("fixture interruption")
        scoped.setattr(agent_profiles_purge,"finish",interrupted)
        with pytest.raises(OSError,match="fixture interruption"):
            run("remove","sample","--purge")
    (target/agent_env.MARKER).write_bytes(b'{"foreign":true}')
    (target/"foreign-data").write_text("preserve")
    assert cli.main(["profile","remove","sample","--purge"]) != 0
    assert target.stat().st_ino == original_inode and (target/"foreign-data").read_text()=="preserve"
    assert (target/agent_env.MARKER).read_bytes()==b'{"foreign":true}'
