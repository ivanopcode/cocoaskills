import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

from csk import cli, config

FIXTURES = Path(__file__).parent / "fixtures/agent_vectors"
with zipfile.ZipFile(FIXTURES / "corpus.zip") as archive:
    rows = json.loads(archive.read("machine-claude-env-v1/cases.json"))


# The original input bytes, including duplicate names and escaped spellings, must produce the exact diagnostic.
@pytest.mark.parametrize("row", rows, ids=lambda r:r["id"])
def test_machine_input(tmp_path, capsys, row):
    inp = tmp_path / "input"
    inp.write_bytes(row["input_json"].encode())
    args = ["env","claude-env","inspect",str(inp)]
    if row["entry"] == "projection":
        args += ["--projection"]
    rc = cli.main(args)
    output = capsys.readouterr()
    if row["want"] == "accept":
        assert rc == 0
    else:
        assert rc == cli.EXIT_POLICY and output.err.strip() == row["want"] + ": extensions.claude_env"
        assert not output.out


# Two real CLI exec paths, with fake vendors, show per-launch re-read and no cross-target injection.
def test_machine_child_projection(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("Entry-point test executes synthetic POSIX binaries")
    package, home, project = [tmp_path / part for part in ("role","operator","project")]
    for path in (package, home, project):
        path.mkdir(mode=0o700)
    csk_config = home / ".cocoaskills/config.json"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(csk_config))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    monkeypatch.setenv("BASH_MAX_OUTPUT_LENGTH","ambient")
    monkeypatch.chdir(project)
    bins = tmp_path / "bin"
    bins.mkdir()
    for name in ("claude","codex"):
        exe = bins / name
        exe.write_text("#!" + sys.executable + "\nimport os\nprint(os.environ.get('BASH_MAX_OUTPUT_LENGTH','absent'))\n")
        exe.chmod(0o700)
    monkeypatch.setenv("PATH", str(bins) + os.pathsep + os.environ["PATH"])
    (package / "agent-context.json").write_text('{"name":"role","schema_version":1,"version":"1.0.0"}')
    assert cli.main(["profile","install",str(package)]) == 0
    assert cli.main(["env","config","set","current_profile",'"role"']) == 0
    probe = tmp_path / "selection"
    def vendor(env):
        result = subprocess.run([sys.executable,"-m","csk","run",env],capture_output=True,check=False,timeout=120)
        assert result.returncode == 0, result.stderr
        return result.stdout.decode().strip()
    for number in ("8000","65536"):
        probe.write_text(json.dumps({"BASH_MAX_OUTPUT_LENGTH":number}))
        assert cli.main(["env","claude-env","set",str(probe)]) == 0
        assert vendor("claude_code") == number and vendor("codex_cli") == "ambient"
        assert os.environ["BASH_MAX_OUTPUT_LENGTH"] == "ambient"
    assert csk_config.with_name("config.json.schema-2.bak").exists()
    original = json.loads(csk_config.read_bytes())["extensions"]
    config.save_config(config.load_config(csk_config))
    assert json.loads(csk_config.read_bytes())["extensions"] == original


# Invalid machine bytes fail before projecting a value and never leak the injected key in diagnostics.
def test_malformed_machine(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    path.write_text('{"schema_version":9,"extensions":{"claude_env":{"secret-fixture":"x","secret-fixture":"y"}}}')
    monkeypatch.setenv("CSK_CONFIG", str(path))
    assert cli.main(["env","claude-env","status"]) != 0
    err = capsys.readouterr().err
    assert "malformed JSON in config" in err and "secret-fixture" not in err

with zipfile.ZipFile(FIXTURES / "corpus.zip") as archive:
    codex = json.loads(archive.read("profile-codex-settings-v1/vectors.json"))["cases"]


# Machine-owned store policy must agree with native authority for shared homes;
# disagreements refuse before creating a home or reading/changing synthetic credential bytes.
@pytest.mark.parametrize("row",[r for r in codex if r["name"].startswith("storage-")],ids=lambda r:r["name"])
def test_codex_machine_policy(tmp_path, monkeypatch, capsys, row):
    if os.name != "posix":
        pytest.skip("Managed homes currently require POSIX")
    role, home = tmp_path / "source", tmp_path / "operator"
    role.mkdir()
    native = home / ".codex"
    native.mkdir(parents=True, mode=0o700)
    cfg = home / ".cocoaskills/config.json"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CSK_CONFIG", str(cfg))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.chdir(tmp_path)
    (role / "agent-context.json").write_text('{"name":"role","schema_version":2,"version":"1.0.0","codex_settings":{}}')
    assert cli.main(["profile","install",str(role)]) == 0
    inputs = row["input"]
    if inputs["native"] == "read-failure":
        (native / "config.toml").mkdir()
    elif inputs["native"] == "parse-failure":
        (native / "config.toml").write_bytes(b"not [valid TOML")
    elif inputs["native"] != "absent":
        (native / "config.toml").write_text("cli_auth_credentials_store = " + json.dumps(inputs["native"]))
    auth = native / "auth.json"
    auth.write_text("fixture")
    auth.chmod(0o600)
    for key, val in (("credential_store",inputs["credential_store"]),("isolation",inputs["mode"])):
        assert cli.main(["env","config","set",key,json.dumps({"role":{"codex_cli":val}})]) == 0
    capsys.readouterr()
    rc = cli.main(["env","resolve","codex_cli","--profile","role","--repair"])
    out = capsys.readouterr()
    expected = row["expected"]["outcome"]
    if sys.platform == "linux" and inputs["credential_store"] == "keychain":
        # This unqualified backend is refused before examining the native
        # selector. These Linux observations are platform refusals, not
        # successful execution of the corpus's Keychain routing cases.
        expected = "environment_credential_store_unsupported"
    managed = cfg.parent / "environments/homes/role/codex_cli"
    if expected.startswith("admit-"):
        assert rc == 0, out.err
        frag = json.loads(out.out)
        assert frag["fragment"] == "launch-env-fragment-v5"
        assert frag["codex_settings"] == {"cli_auth_credentials_store":"keyring" if inputs["credential_store"]=="keychain" else "file"}
        if expected == "admit-native-file":
            assert (managed / "auth.json").readlink() == auth
        else:
            assert not (managed / "auth.json").exists()
    else:
        if expected == "refuse-before-link-or-invocation":
            expected = "environment_credential_unsupported" if inputs["native"] == "unrecognized" else "environment_seed_unreadable"
        assert rc != 0 and expected in out.err and out.out == ""
        assert not managed.exists()
    assert auth.read_text() == "fixture"


@pytest.mark.skipif(sys.platform != "linux", reason="Checks the actual Linux admission boundary")
def test_linux_never_admits_unqualified_keychain(tmp_path, monkeypatch, capsys):
    project = tmp_path / "project"
    project.mkdir()
    home = tmp_path / "operator"
    home.mkdir()
    cfg = home / ".cocoaskills/config.json"
    monkeypatch.setenv("HOME",str(home))
    monkeypatch.setenv("CSK_CONFIG",str(cfg))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    monkeypatch.chdir(project)
    (project/"agent-context.json").write_text('{"name":"role","schema_version":1,"version":"1.0.0"}')
    assert cli.main(["profile","install",str(project)]) == 0
    assert cli.main(["env","config","set","credential_store",'{"role":{"codex_cli":"keychain"}}']) == 0
    capsys.readouterr()
    assert cli.main(["env","resolve","codex_cli","--profile","role","--repair"]) != 0
    result = capsys.readouterr()
    assert not result.out and "environment_credential_store_unsupported" in result.err
    assert not (cfg.parent/"environments/homes/role/codex_cli").exists()
    assert cli.main(["env","config","set","credential_store",'{"role":{"codex_cli":"file"}}']) == 0
    assert cli.main(["env","resolve","codex_cli","--profile","role","--repair"]) == 0


# A machine-only edit atomically upgrades its document and preserves the exact previous bytes.
def test_machine_upgrade_preserves_backup(tmp_path, monkeypatch, capsys):
    from csk.locking import provision_new_manager_home

    root = tmp_path / "machine"
    provision_new_manager_home(root)
    cfg = root / "config.json"
    monkeypatch.setenv("CSK_CONFIG", str(cfg))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    old = json.dumps({"schema_version": 1, "skills_root": str(root / "skills"), "projects": {}}, indent=2).encode()
    cfg.write_bytes(old)
    budget = tmp_path / "budget.json"
    budget.write_bytes(b'{"BASH_MAX_OUTPUT_LENGTH":"256"}')
    backup = cfg.with_name("config.json.schema-1.bak")
    backup.write_bytes(b"other-backup")
    argv = ["env", "claude-env", "set", str(budget)]
    assert cli.main(argv) == cli.EXIT_POLICY
    assert capsys.readouterr().err.strip() == "config_backup_conflict"
    assert cfg.read_bytes() == old and backup.read_bytes() == b"other-backup"

    backup.unlink()
    assert cli.main(argv) == 0
    assert backup.read_bytes() == old
    actual = json.loads(cfg.read_bytes())
    assert actual["schema_version"] == 9
    assert actual["extensions"]["claude_env"] == {"BASH_MAX_OUTPUT_LENGTH": "256"}
    assert not (root / "environments").exists()


# Qualify the configured manager home before creating a lock or accepting an idempotent value.
@pytest.mark.parametrize("already_set", [False, True], ids=["first-write", "unchanged"])
@pytest.mark.parametrize("unsafe", ["linked", "permissions"])
def test_machine_set_refuses_unsafe_home_before_lock(tmp_path, monkeypatch, capsys, already_set, unsafe):
    from csk import protocol_json
    from csk.locking import provision_new_manager_home

    root = tmp_path / "machine"
    real = tmp_path / "target" if unsafe == "linked" else root
    provision_new_manager_home(real)
    budget = {"BASH_MAX_OUTPUT_LENGTH": "256"}
    source = tmp_path / "budget"
    source.write_bytes(protocol_json.canonical_bytes(budget))
    original = {}
    if already_set:
        doc = {"schema_version": 9, "skills_root": str(real / "skills"), "projects": {}, "extensions": {"claude_env": budget}}
        original["config.json"] = protocol_json.canonical_bytes(doc) + b"\n"
        (real / "config.json").write_bytes(original["config.json"])
    if unsafe == "linked":
        if os.name == "nt":
            from test_build_cache_windows import _create_junction
            _create_junction(root, real)
        else:
            root.symlink_to(real, target_is_directory=True)
    elif os.name == "nt":
        subprocess.run(["icacls", str(real), "/grant", "*S-1-1-0:M"], check=True, capture_output=True)
    else:
        real.chmod(0o777)
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    assert cli.main(["env", "claude-env", "set", str(source)]) == cli.EXIT_POLICY
    err = capsys.readouterr().err.strip()
    if os.name == "nt":
        assert err == "config_path_unsafe"
    elif unsafe == "linked":
        assert err == "environment_write_would_follow_link"
    else:
        assert err == f"environment_store_untrusted: permissions: {root}"
    assert {p.name: p.read_bytes() for p in real.iterdir()} == original


# First use through a relative config path provisions a private home and replays the exact document.
def test_machine_set_provisions_relative_home(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CSK_CONFIG", str(Path("relative") / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    source = tmp_path / "budget"
    source.write_bytes(b'{"BASH_MAX_OUTPUT_LENGTH":"256"}')
    path = tmp_path / "relative" / "config.json"
    argv = ["env", "claude-env", "set", str(source)]
    assert cli.main(argv) == 0
    original = path.read_bytes()
    assert json.loads(original)["extensions"]["claude_env"] == {"BASH_MAX_OUTPUT_LENGTH": "256"}
    assert cli.main(argv) == 0 and path.read_bytes() == original
