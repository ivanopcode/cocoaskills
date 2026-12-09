import hashlib
import json
import os

import pytest

from conftest import make_project
from csk import cli, protocol_json


def machine(tmp_path, monkeypatch, **overrides):
    home = tmp_path / "manager"
    home.mkdir(mode=0o700)
    project = make_project(tmp_path, "demo")
    (project / "Skillfile.json").write_text('{"schema_version":1,"skills":[]}')
    path = home / "config.json"
    document = {"schema_version": 3, "skills_root": str(home / "skills"),
                "projects": {"demo": {"path": str(project)}}, **overrides}
    path.write_text(json.dumps(document))
    monkeypatch.setenv("CSK_CONFIG", str(path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    return path


@pytest.mark.skipif(os.name != "posix", reason="managed environments require POSIX")
@pytest.mark.parametrize("mode,locked", [("permissive", False), ("hardened", False), ("hardened", True)])
def test_diagnostics_agree_on_effective_posture(tmp_path, monkeypatch, capsys, mode, locked):
    # The same effective policy governs both status commands and every diagnostic warning.
    path = machine(tmp_path, monkeypatch, security_posture="permissive" if locked else mode,
                   audit={"mode": "advisory"}, environments={"require_source_signers": False})
    if locked:
        (tmp_path / "system.json").write_text(json.dumps({
            "schema_version": 2, "locked": ["security_posture", "environments.require_source_signers"],
            "security_posture": "hardened", "environments": {"require_source_signers": True}}))
    before = path.read_bytes()
    for argv in (["status", "demo", "--json"], ["env", "status", "pi", "--json"],
                 ["config", "show"], ["audit", "demo", "--json"], ["list"], ["profile", "--help"]):
        assert cli.main(argv) == 0, argv
        output = capsys.readouterr()
        expected_warning = mode == "permissive" and argv[0] not in ("list", "profile")
        assert output.err.count("security_posture_permissive") == int(expected_warning), argv
        assert "requires a newer configuration schema" not in output.err
        if argv[0] not in ("status", "env"):
            continue
        rows = json.loads(output.out)[0]["security_posture_rows"]
        if argv[0] == "status":
            project_rows = rows
        else:
            assert rows == project_rows
        assert [tuple(r[k] for k in ("gate", "value", "source")) for r in rows] == [
            ("security_posture", mode, "lock" if locked else "explicit"),
            ("hook-trust", "A-warning", "shipped"),
            ("registry-policy", "strict" if mode == "hardened" else "advisory", "profile"),
            ("audit-mode", "advisory", "explicit"), ("source-allowlist", 0, "profile"),
            ("env-passthrough", "s4-enforce", "shipped"),
            ("transitive-system-modules", "error" if mode == "hardened" else "drop", "profile"),
            ("provider-trust-roots", "revision-B", "shipped"),
            ("source-signers", "true" if locked else "false", "lock" if locked else "explicit"),
            ("update-confirmation", "A-warning", "shipped"), ("codex-seed", "C", "shipped"),
            ("store-boundary", "enforced", "shipped"), ("write-discipline", "enforced", "shipped"),
            ("mcp-package-allowlist", 0, "profile")]
    assert path.read_bytes() == before


@pytest.mark.parametrize(("sources", "passable", "expected"), [
    ([], [], ["source_allowlist_empty"]), (["example.org/team"], None, ["passable_env_names_unbounded_refused"]),
    (["example.org/team"], [], []),
])
def test_hardened_status_check(tmp_path, monkeypatch, capsys, sources, passable, expected):
    # Opting out of strict audit alone is allowed. Each prohibited setting makes the operation non-current.
    path = machine(tmp_path, monkeypatch, security_posture="hardened", allowed_sources=sources,
                   audit={"mode": "advisory"}, environments={"passable_env_names": passable})
    before = path.read_bytes()
    assert cli.main(["status", "demo", "--json", "--check"]) == int(bool(expected))
    out = capsys.readouterr()
    assert out.err.splitlines() == expected
    assert json.loads(out.out)[0]["security_posture_rows"][0]["value"] == "hardened"
    assert path.read_bytes() == before


@pytest.mark.skipif(os.name != "posix", reason="managed profile locks require POSIX")
def test_posture_check_binds_installed_profile_lock(tmp_path, monkeypatch, capsys):
    # Only installed closures with an MCP member need its allowlist. A changed lock cannot clear this refusal.
    from test_agent_profiles import package

    path = machine(tmp_path, monkeypatch, security_posture="hardened", allowed_sources=["example.org/team"])
    assert cli.main(["profile", "install", str(package(tmp_path / "source"))]) == 0
    capsys.readouterr()
    assert cli.main(["status", "demo", "--check"]) == 0
    capsys.readouterr()
    env = path.parent / "environments"
    reg = env / "profiles/sample.json"
    installed = json.loads(reg.read_bytes())
    lock = json.loads((env / "locks" / installed["lock"]).read_bytes())
    lock["members"].append({"name": "server", "kind": "mcp", "version": "1.0.0", "source": "example.org/team/mcp",
                            "commit": "a" * 40, "weight": 1, "required_by": ["sample"], "overlay": False})
    content = protocol_json.canonical_bytes(lock)
    installed["lock"] = hashlib.sha256(content).hexdigest()
    active_lock = env / "locks" / installed["lock"]
    active_lock.write_bytes(content)
    reg.write_bytes(protocol_json.canonical_bytes(installed))
    assert cli.main(["status", "demo", "--check"]) == 1
    assert "mcp_package_allowlist_empty" in capsys.readouterr().err
    assert active_lock.read_bytes() == content

    lock["members"].pop()
    changed = protocol_json.canonical_bytes(lock)
    active_lock.write_bytes(changed)
    assert cli.main(["status", "demo", "--check"]) != 0
    assert "environment_store_untrusted" in capsys.readouterr().err
    assert active_lock.read_bytes() == changed


@pytest.mark.skipif(os.name != "posix", reason="managed homes require POSIX")
def test_env_status_preserves_stale_grant(tmp_path, monkeypatch, capsys):
    # Inspecting a changed repository reports its grant as stale without publishing a ledger transition.
    from csk import agent_env_trust
    from test_agent_profiles import package

    path = machine(tmp_path, monkeypatch)
    monkeypatch.chdir(path.parent.parent / "demo")
    source = package(tmp_path / "source")
    assert cli.main(["profile", "install", str(source)]) == 0
    assert cli.main(["env", "resolve", "pi", "--profile", "sample", "--repair"]) == 0
    assert cli.main(["env", "trust", "add", "pi", str(path.parent.parent / "demo"), "--reason", "test"]) == 0
    ledger = path.parent / "environments/trust/grants.json"
    before = ledger.read_bytes()
    capsys.readouterr()

    assert cli.main(["env", "status", "pi", "--profile", "sample", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["current"]
    monkeypatch.setattr(agent_env_trust, "_repository", lambda *args: {"fixture": "changed"})
    assert cli.main(["env", "status", "pi", "--profile", "sample", "--json", "--check"]) == 1
    row, = json.loads(capsys.readouterr().out)
    assert not row["current"] and row["diagnostic"] == "workspace_trust_repository_changed"
    assert ledger.read_bytes() == before


@pytest.mark.parametrize("prefix", [[], ["global"]])
@pytest.mark.parametrize("verb", ["install", "update", "upgrade"])
def test_empty_source_allowlist_precedes_mutation(tmp_path, monkeypatch, capsys, prefix, verb):
    # A hardened install/update must fail before validation creates the skills root or a mutation lock.
    path = machine(tmp_path, monkeypatch, security_posture="hardened")
    before = path.read_bytes()
    assert cli.main([*prefix, verb]) == cli.EXIT_POLICY
    assert "source_allowlist_empty" in capsys.readouterr().err
    assert list(path.parent.iterdir()) == [path] and path.read_bytes() == before


@pytest.mark.parametrize("action", ["fetch", "refused", "skipped"])
def test_fetch_only_update_checks_registry_before_network(tmp_path, monkeypatch, capsys, action):
    # An unaccepted registry preflight prevents Git fetch. Skipped and refused clones never query a registry.
    from csk import config, git_ops, installer, source_update

    path = machine(tmp_path, monkeypatch, security_posture="hardened", allowed_sources=["example.org/team"])
    cfg = config.load_config()
    repo = tmp_path / "checkout"
    monkeypatch.setattr(source_update, "plan_update", lambda cfg: [source_update.UpdateItem("demo", action, repo)])
    calls = []
    def refuse_registry(config, names):
        calls.append(names)
        raise installer.InstallError("registry_unreachable_during_install")
    monkeypatch.setattr(installer, "update_registry_posture", refuse_registry)
    monkeypatch.setattr(git_ops, "fetch_repo", lambda *args: pytest.fail("unexpected fetch"))
    if action == "fetch":
        with pytest.raises(installer.InstallError, match="registry_unreachable_during_install"):
            cli._cmd_update(cfg)
    else:
        assert cli._cmd_update(cfg) == int(action == "refused")
    assert calls == ([["demo"]] if action == "fetch" else [])
    assert list(path.parent.iterdir()) == [path]


def test_config_show_warns_for_the_displayed_bytes(tmp_path, monkeypatch, capsys):
    # An atomic replacement after the read must not switch the displayed posture or its migration hint.
    path = machine(tmp_path, monkeypatch, security_posture="hardened")
    read_bytes = protocol_json.read_bytes
    replacement = json.loads(path.read_bytes())
    replacement["security_posture"] = "permissive"

    def replace_after_read(target, **options):
        result = read_bytes(target, **options)
        if target == path:
            sibling = path.with_name("replacement.json")
            sibling.write_text(json.dumps(replacement))
            sibling.replace(path)
        return result

    with monkeypatch.context() as changed:
        changed.setattr(protocol_json, "read_bytes", replace_after_read)
        assert cli.main(["config", "show"]) == 0
    output = capsys.readouterr()
    assert json.loads(output.out.split("\n", 1)[1])["security_posture"] == "hardened"
    assert "security_posture_permissive" not in output.err
    assert cli.main(["config", "show"]) == 0
    assert capsys.readouterr().err.count("security_posture_permissive") == 1


def test_config_show_reports_invalid_system_policy(tmp_path, monkeypatch, capsys):
    # A valid user file cannot hide corrupt machine policy. Raw damaged user text stays inspectable.
    path = machine(tmp_path, monkeypatch, security_posture="hardened")
    system = tmp_path / "system.json"
    system.write_text("broken system policy")
    before = path.read_bytes()
    assert cli.main(["config", "show"]) == cli.EXIT_POLICY
    output = capsys.readouterr()
    assert "Malformed JSON in system config" in output.err and "security_posture_permissive" not in output.err
    assert path.read_bytes() == before
    system.unlink()
    path.write_text("broken user file")
    assert cli.main(["config", "show"]) == 0
    assert "broken user file" in capsys.readouterr().out
