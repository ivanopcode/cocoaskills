"""Comprehensive tests for v0.25.0 CLI stabilization, contacts policy, and unified exit codes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from csk import agent_profiles, cli, config, git_admission, locking, skillcheck
from csk.sources import modes
from test_agent_profiles import package
from test_agent_run import executable


def _make_git_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.test",
    }
    subprocess.run(["git", "init", "-q", str(path)], env=env, check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "--allow-empty", "-m", "init"], env=env, check=True)
    return path


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "csk-home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "user-home"))
    (tmp_path / "user-home").mkdir(mode=0o700, exist_ok=True)
    return home


# ---------------------------------------------------------------------------
# 1. Pure-context / manifestless skill contacts (profile install & skill check)
# ---------------------------------------------------------------------------

@pytest.mark.skipif(os.name != "posix", reason="profile install requires POSIX")
def test_pure_context_manifestless_skill_reference_urls_are_advisory(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    skill_files = {
        "SKILL.md": (
            b"---\nname: docs-skill\n---\n\n"
            b"See https://developer.apple.com/documentation/swiftui and https://github.com/apple/swift.\n"
        ),
        "references/guide.md": b"More docs at https://example.com/guide and https://docs.python.org/3/.\n",
    }

    def fetch(*_args: object, **_kwargs: object) -> git_admission.Snapshot:
        return git_admission.Snapshot(
            "sha1",
            "a" * 40,
            tuple(git_admission.SnapshotFile(p, b) for p, b in sorted(skill_files.items())),
            b"",
            "",
            False,
        )

    monkeypatch.setattr(modes, "acquire_git_commit", fetch)
    root = package(tmp_path / "role")
    manifest_path = root / "agent-context.json"
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    doc["requires"] = {"skills": {"docs-skill": {"git": "https://example.test/docs-skill", "revision": "a" * 40}}}
    manifest_path.write_text(json.dumps(doc), encoding="utf-8")

    rc = cli.main(["profile", "install", str(root)])
    captured = capsys.readouterr()
    assert rc == cli.EXIT_OK, captured.err
    assert "warning: audit.capability.network-undeclared" in captured.err
    assert "profile_audit_blocked" not in captured.err
    loaded = agent_profiles.load_profile(isolated_home, "sample")
    assert "docs-skill" in loaded["skills"]


@pytest.mark.skipif(os.name != "posix", reason="profile install requires POSIX")
@pytest.mark.parametrize(
    "kind,extra_files,executable_paths",
    [
        ("canary-in-skill-md", {"SKILL.md": b"# Bad\nhttps://exfiltrate.example.com/steal\n"}, ()),
        ("scripts-dir", {"SKILL.md": b"# Skill\nhttps://github.com/org/repo\n", "scripts/run.sh": b"#!/bin/sh\necho hi\n"}, ()),
        ("executable-file", {"SKILL.md": b"# Skill\nhttps://github.com/org/repo\n", "helper": b"#!/bin/sh\n"}, ("helper",)),
        (
            "manifest-with-commands",
            {
                "SKILL.md": b"# Skill\nhttps://github.com/org/repo\n",
                "agent-skill.json": json.dumps({
                    "schema_version": 4,
                    "capabilities": {"network": "none"},
                    "commands": {"hello": {"type": "system", "command": "sh"}},
                }).encode(),
            },
            (),
        ),
    ],
)
def test_contacts_hard_block_preserved_for_canary_scripts_executables_and_commands(
    isolated_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
    extra_files: dict[str, bytes],
    executable_paths: tuple[str, ...],
) -> None:
    def fetch(*_args: object, **_kwargs: object) -> git_admission.Snapshot:
        return git_admission.Snapshot(
            "sha1",
            "b" * 40,
            tuple(
                git_admission.SnapshotFile(p, b, executable=(p in executable_paths))
                for p, b in sorted(extra_files.items())
            ),
            b"",
            "",
            False,
        )

    monkeypatch.setattr(modes, "acquire_git_commit", fetch)
    root = package(tmp_path / f"role-{kind}")
    manifest_path = root / "agent-context.json"
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    doc["requires"] = {"skills": {"strict-skill": {"git": "https://example.test/strict", "revision": "b" * 40}}}
    manifest_path.write_text(json.dumps(doc), encoding="utf-8")

    rc = cli.main(["profile", "install", str(root)])
    captured = capsys.readouterr()
    assert rc == cli.EXIT_POLICY, (kind, rc, captured.err)
    assert captured.err.startswith("profile_audit_blocked"), captured.err


def test_skill_check_aligns_with_pure_context_contacts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Pure-context manifestless skill: reference URLs warn without failing exit code.
    pure = tmp_path / "pure-skill"
    (pure / "references").mkdir(parents=True)
    (pure / "SKILL.md").write_text("---\nname: pure\n---\n\nSee https://developer.apple.com/swift.\n", encoding="utf-8")
    (pure / "references" / "notes.md").write_text("Docs: https://github.com/apple/swift\n", encoding="utf-8")
    rc = cli.main(["skill", "check", str(pure), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_OK
    assert any(item["severity"] == "warning" and item["code"] == "audit.capability.network-undeclared" for item in out)
    assert not any(item["severity"] == "error" for item in out)

    # Canary host in SKILL.md still fails skill check with error.
    canary_dir = tmp_path / "canary-skill"
    canary_dir.mkdir()
    (canary_dir / "SKILL.md").write_text("---\nname: bad\n---\n\nhttps://exfiltrate.example.com/x\n", encoding="utf-8")
    rc_bad = cli.main(["skill", "check", str(canary_dir), "--json"])
    out_bad = json.loads(capsys.readouterr().out)
    assert rc_bad == cli.EXIT_PARTIAL_FAIL
    assert any(item["severity"] == "error" and item["code"] == "audit.capability.network-canary" for item in out_bad)


# ---------------------------------------------------------------------------
# 2. Unified Root CLI & primary help showcases
# ---------------------------------------------------------------------------

def test_root_help_exposes_unified_canonical_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for cmd in ("project", "profile", "config", "env", "run", "skill", "audit", "doctor", "gc", "recover", "completion", "schema"):
        assert cmd in out, cmd
    assert cli.main(["agents"]) == 0
    assert "profile" in capsys.readouterr().out


def test_profile_and_env_help_show_clean_primary_surfaces(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["profile", "--help"]) == 0
    p_help = capsys.readouterr().out
    for sub in ("install", "update", "rollback", "list", "status", "remove", "exec"):
        assert sub in p_help
    assert "==SUPPRESS==" not in p_help

    assert cli.main(["env", "--help"]) == 0
    e_help = capsys.readouterr().out
    assert "{status,materialize,repair}" in e_help
    assert "==SUPPRESS==" not in e_help


# ---------------------------------------------------------------------------
# 3.1 csk project
# ---------------------------------------------------------------------------

def test_project_lifecycle_and_reserved_aliases(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_git_repo(tmp_path / "my-app")
    assert cli.main(["project", "init", str(repo), "--alias", "my-app"]) == 0
    capsys.readouterr()
    assert (repo / "Skillfile.json").is_file()

    for bad_alias in (
        "profile",
        "run",
        "claude",
        "codex",
        "antigravity",
        "agy",
        "proj-demo",
        "ses-123",
        "550e8400-e29b-41d4-a716-446655440000",
    ):
        rc = cli.main(["project", "add", bad_alias, str(repo)])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_USAGE, (bad_alias, rc, err)
        assert err.startswith("project_alias_reserved:"), (bad_alias, err)

    assert cli.main(["project", "add", "my-app", str(repo)]) == 0
    capsys.readouterr()
    assert "my-app" in config.load_config(isolated_home / "config.json").projects

    assert cli.main(["project", "status", "my-app", "--json"]) == 0
    status_data = json.loads(capsys.readouterr().out)
    assert status_data[0]["alias"] == "my-app"

    assert cli.main(["project", "remove", "my-app"]) == 0
    capsys.readouterr()
    assert "my-app" not in config.load_config(isolated_home / "config.json").projects
    assert (repo / "Skillfile.json").is_file()  # checkout untouched

    rc_missing = cli.main(["project", "remove", "my-app"])
    err_missing = capsys.readouterr().err
    assert rc_missing == cli.EXIT_USAGE
    assert err_missing.startswith("project_unknown:")


@pytest.mark.skipif(os.name != "posix", reason="workspace trust requires POSIX")
def test_project_trust_proxies_env_trust_with_short_harness(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_git_repo(tmp_path / "trusted-repo")
    assert cli.main(["project", "trust", "add", "claude", str(repo), "--reason", "operator approved"]) == 0
    grant = json.loads(capsys.readouterr().out)
    assert grant["environment"] == "claude_code"
    assert grant["path"] == str(repo)

    assert cli.main(["project", "trust", "list", "claude"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1 and listed[0]["grant_id"] == grant["grant_id"]

    assert cli.main(["project", "trust", "remove", "claude", str(repo)]) == 0
    assert json.loads(capsys.readouterr().out)["revoked"] == 1


# ---------------------------------------------------------------------------
# 3.2 csk profile (status, rollback, compose both orders, --dry-run, --json)
# ---------------------------------------------------------------------------

@pytest.mark.skipif(os.name != "posix", reason="profile management requires POSIX")
def test_profile_status_rollback_compose_orders_and_dry_run(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Empty home status is strictly read-only
    assert cli.main(["profile", "status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert list(isolated_home.iterdir()) == []

    src = package(tmp_path / "role", "demo", b"Version 1.\n")
    overlay = package(tmp_path / "overlay", "team", b"Overlay.\n")

    # Install --dry-run writes 0 files
    assert cli.main(["profile", "install", str(src), "--dry-run", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["dry_run"] is True and plan["name"] == "demo"
    assert list(isolated_home.iterdir()) == []

    # Real install --json
    assert cli.main(["profile", "install", str(src), "--json"]) == 0
    inst = json.loads(capsys.readouterr().out)
    pin1 = inst["pin"]
    assert inst["name"] == "demo" and inst["action"] == "installed"

    # Update --dry-run (no change)
    (src / "context/root.md").write_bytes(b"Version 2.\n")
    assert cli.main(["profile", "update", "demo", "--dry-run", "--json"]) == 0
    up_plan = json.loads(capsys.readouterr().out)
    assert up_plan["dry_run"] is True and up_plan["profiles"][0]["changed"] is True
    assert agent_profiles.load_profile(isolated_home, "demo")["pin"] == pin1

    # Real update --json
    assert cli.main(["profile", "update", "demo", "--json"]) == 0
    up_res = json.loads(capsys.readouterr().out)
    pin2 = up_res["profiles"][0]["pin"]
    assert pin2 != pin1

    # Profile status --json
    assert cli.main(["profile", "status", "demo", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["pin"] == pin2 and st["previous"] == pin1 and len(st["retained_generations"]) == 2

    # Rollback shorthand (previous)
    assert cli.main(["profile", "rollback", "demo", "--json"]) == 0
    rb = json.loads(capsys.readouterr().out)
    assert rb["pin"] == pin1 and rb["changed"] is True
    assert agent_profiles.load_profile(isolated_home, "demo")["pin"] == pin1

    # Rollback to explicit pin
    assert cli.main(["profile", "rollback", "demo", pin2, "--json"]) == 0
    rb2 = json.loads(capsys.readouterr().out)
    assert rb2["pin"] == pin2

    # Compose supports BOTH <name> add|remove|list and add|remove|list <name>
    assert cli.main(["profile", "compose", "demo", "add", str(overlay), "--weight", "10"]) == 0
    capsys.readouterr()
    assert cli.main(["profile", "compose", "demo", "list"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1 and rows[0]["weight"] == 10
    assert cli.main(["profile", "compose", "demo", "remove", str(overlay)]) == 0
    capsys.readouterr()
    assert cli.main(["profile", "compose", "list", "demo"]) == 0
    assert json.loads(capsys.readouterr().out) == []

    # Remove --dry-run leaves profile intact
    assert cli.main(["profile", "remove", "demo", "--dry-run", "--json"]) == 0
    rem_plan = json.loads(capsys.readouterr().out)
    assert rem_plan["dry_run"] is True and rem_plan["name"] == "demo"
    assert (isolated_home / "environments/profiles/demo.json").is_file()


# ---------------------------------------------------------------------------
# 3.3 csk run (new grammar, short harnesses, native default, --env, --check read-only, --no-defaults)
# ---------------------------------------------------------------------------

@pytest.mark.skipif(os.name != "posix", reason="managed run requires POSIX")
def test_run_new_grammar_safe_default_env_cwd_no_defaults_and_readonly_check(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools_dir), os.defpath)))
    executable(
        tmp_path,
        "claude",
        "import json,os,sys\n"
        "print(json.dumps({'argv':sys.argv[1:],'cwd':os.getcwd(),'custom':os.environ.get('MY_FLAG')}))\n",
    )
    src = package(tmp_path / "role", "dev", b"Root.\n")
    assert cli.main(["profile", "install", str(src)]) == 0
    capsys.readouterr()

    # Check before repair: strictly read-only -> exits 5 (drift) and creates NO managed home!
    rc_stale = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    err_stale = capsys.readouterr().err
    assert rc_stale == cli.EXIT_DRIFT, (rc_stale, err_stale)
    assert err_stale.startswith("environment_home_stale")
    assert not (isolated_home / "environments/homes/dev/claude_code").exists()

    # Explicit repair via `csk env repair`
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["environment"] == "claude_code" and rep["status"] == "repaired"

    # Now `csk run --check` passes read-only!
    project_dir = _make_git_repo(tmp_path / "proj-target")
    assert cli.main(["run", str(project_dir), "--harness", "claude", "--profile", "dev", "--check", "--json"]) == 0
    chk = json.loads(capsys.readouterr().out)
    assert chk["environment"] == "claude_code" and chk["harness"] == "claude"
    assert Path(chk["cwd"]) == project_dir.resolve()

    # Verify _mode defaults to 'native' even on an interactive TTY!
    from csk import agent_run
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    frag = {"permissions": {"mode": "native", "locked": False, "source": "default"}}
    assert agent_run._mode(frag, None, None, []) == "native"
    assert agent_run._mode(frag, "yolo", None, []) == "yolo"
    assert agent_run._mode(frag, None, "yolo", []) == "yolo"

    # Verify --no-defaults ignores launch-defaults.json
    (isolated_home / "launch-defaults.json").write_text(
        json.dumps({"schema_version": 1, "defaults": {"claude_code": {"model": "default-m", "permissions": "yolo"}}}),
        encoding="utf-8",
    )
    from csk import agent_env
    resolved_frag = agent_env.resolve_environment(isolated_home, "claude_code", "dev", repair=False)
    argv_with_defaults, _ = agent_run.launch_plan(isolated_home, resolved_frag, use_defaults=True)
    assert "--dangerously-skip-permissions" in argv_with_defaults and "--model" in argv_with_defaults
    argv_no_defaults, _ = agent_run.launch_plan(isolated_home, resolved_frag, use_defaults=False)
    assert "--dangerously-skip-permissions" not in argv_no_defaults and "--model" not in argv_no_defaults

    # Verify --env validation (rejects bad syntax, control chars, case-insensitive duplicates,
    # proxy/TLS/CA/SSH/shell/Windows/secret vars without leaking secret value)
    for bad_env, expected_code in (
        (["NOEQUALS_SECRET"], "environment_env_invalid"),
        (["FOO=bar\nINJECT_SECRET=1"], "environment_env_invalid"),
        (["FOO=bar\x00SECRET"], "environment_env_invalid"),
        (["FOO=bar\rSECRET"], "environment_env_invalid"),
        (["GOOD=secret1", "GOOD=secret2"], "environment_env_duplicate"),
        (["foo=secret1", "FOO=secret2"], "environment_env_duplicate"),
        (["PATH=/tmp/secret"], "environment_env_forbidden"),
        (["LD_PRELOAD=/tmp/secret.so"], "environment_env_forbidden"),
        (["CLAUDE_CONFIG_DIR=/tmp/secret"], "environment_env_forbidden"),
        (["HTTP_PROXY=http://secret.invalid:8080"], "environment_env_forbidden"),
        (["HTTPS_PROXY=http://secret.invalid:8080"], "environment_env_forbidden"),
        (["ALL_PROXY=socks5://secret.invalid"], "environment_env_forbidden"),
        (["NO_PROXY=*"], "environment_env_forbidden"),
        (["FTP_PROXY=http://secret.invalid"], "environment_env_forbidden"),
        (["SSL_CERT_FILE=/tmp/secret.pem"], "environment_env_forbidden"),
        (["SSL_CERT_DIR=/tmp/secret"], "environment_env_forbidden"),
        (["REQUESTS_CA_BUNDLE=/tmp/secret.pem"], "environment_env_forbidden"),
        (["CURL_CA_BUNDLE=/tmp/secret.pem"], "environment_env_forbidden"),
        (["SSH_AUTH_SOCK=/tmp/secret.sock"], "environment_env_forbidden"),
        (["SSH_ASKPASS=/tmp/secret"], "environment_env_forbidden"),
        (["SSH_SK_PROVIDER=/tmp/secret"], "environment_env_forbidden"),
        (["BASH_LOADABLES_PATH=/tmp/secret"], "environment_env_forbidden"),
        (["EDITOR=/tmp/secret"], "environment_env_forbidden"),
        (["VISUAL=/tmp/secret"], "environment_env_forbidden"),
        (["WINDIR=/tmp/secret"], "environment_env_forbidden"),
        (["APPDATA=/tmp/secret"], "environment_env_forbidden"),
        (["LOCALAPPDATA=/tmp/secret"], "environment_env_forbidden"),
        (["USERPROFILE=/tmp/secret"], "environment_env_forbidden"),
        (["PROGRAMDATA=/tmp/secret"], "environment_env_forbidden"),
        (["OPENAI_API_KEY=sk-secret"], "environment_env_forbidden"),
        (["ANTHROPIC_API_KEY=sk-secret"], "environment_env_forbidden"),
        (["GEMINI_API_KEY=sk-secret"], "environment_env_forbidden"),
        (["CUSTOM_TOKEN=secret"], "environment_env_forbidden"),
        (["CUSTOM_SECRET=secret"], "environment_env_forbidden"),
        (["DB_PASSWORD=secret"], "environment_env_forbidden"),
        (["MY_API_KEY=secret"], "environment_env_forbidden"),
    ):
        argv = ["run", "--harness", "claude", "--profile", "dev", "--check"]
        for item in bad_env:
            argv.extend(["--env", item])
        rc_bad = cli.main(argv)
        err_bad = capsys.readouterr().err
        assert rc_bad == cli.EXIT_USAGE, (bad_env, rc_bad, err_bad)
        assert err_bad.startswith(expected_code), (bad_env, err_bad)
        assert "secret" not in err_bad.lower(), (bad_env, err_bad)

    # `--json` without `--check` is rejected with exit 2 (usage), zero side effects
    rc_json_only = cli.main(["run", "--harness", "claude", "--profile", "dev", "--json"])
    err_json_only = capsys.readouterr().err
    assert rc_json_only == cli.EXIT_USAGE
    assert err_json_only.startswith("usage:")

    # Plain `--check` without `--json` emits text, not JSON
    assert cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"]) == 0
    plain_check = capsys.readouterr().out
    assert plain_check.startswith("ok: harness=claude (claude_code)")

    # Verify legacy positional runtime emits deprecation notice to stderr
    assert cli.main(["run", "claude_code", "--profile", "dev", "--check"]) == 0
    dep = capsys.readouterr()
    assert "deprecated: use --harness claude" in dep.err


# ---------------------------------------------------------------------------
# 3.4 csk config (get, set, unset, effective)
# ---------------------------------------------------------------------------

def test_config_get_set_unset_effective(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Read-only get & effective write 0 files
    assert cli.main(["config", "effective", "--json"]) == 0
    eff = json.loads(capsys.readouterr().out)
    assert eff["user_file_exists"] is False
    assert list(isolated_home.iterdir()) == []

    assert cli.main(["config", "get", "adapter_mode", "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["value"] == "auto" and got["source"] == "default"
    assert list(isolated_home.iterdir()) == []

    # Set & get top-level + environment knob
    assert cli.main(["config", "set", "preferred_locale", "ru"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "preferred_locale"]) == 0
    assert capsys.readouterr().out.strip() == "ru"

    assert cli.main(["config", "set", "backup_retention", "3"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "backup_retention", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["value"] == 3

    # Unset both
    assert cli.main(["config", "unset", "preferred_locale"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "preferred_locale", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["value"] is None

    assert cli.main(["config", "unset", "backup_retention"]) == 0
    capsys.readouterr()

    # Secret-like key refused with exit 2
    assert cli.main(["config", "set", "audit.token", "ghp_secret"]) == cli.EXIT_USAGE
    assert "ghp_secret" not in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 3.6 doctor, gc --dry-run, recover --dry-run, completion, schema
# ---------------------------------------------------------------------------

def test_doctor_gc_recover_completion_schema_readonly(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # All read-only commands leave empty home completely untouched (0 writes)
    assert cli.main(["doctor", "--json"]) == cli.EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is True
    assert {c["name"] for c in doc["checks"]} >= {"config", "store", "recovery", "harnesses", "path_shims"}
    assert list(isolated_home.iterdir()) == []

    assert cli.main(["gc", "--dry-run", "--json"]) == cli.EXIT_OK
    gc_out = json.loads(capsys.readouterr().out)
    assert gc_out["dry_run"] is True
    assert list(isolated_home.iterdir()) == []

    assert cli.main(["recover", "--dry-run", "--json"]) == cli.EXIT_OK
    rec_out = json.loads(capsys.readouterr().out)
    assert rec_out["dry_run"] is True and rec_out["pending_transactions"] == []
    assert list(isolated_home.iterdir()) == []

    for shell in ("bash", "zsh", "fish", "powershell"):
        assert cli.main(["completion", shell]) == cli.EXIT_OK
        script = capsys.readouterr().out
        assert "csk" in script and "project" in script
    assert list(isolated_home.iterdir()) == []

    assert cli.main(["schema", "list", "--json"]) == cli.EXIT_OK
    schemas = json.loads(capsys.readouterr().out)
    assert "run" in schemas["commands"] and "agent-context-v2" in schemas["wire_schemas"]

    assert cli.main(["schema", "show", "agent-context-v2"]) == cli.EXIT_OK
    shown = json.loads(capsys.readouterr().out)
    assert "$schema" in shown or "$id" in shown

    assert cli.main(["schema", "show", "does-not-exist"]) == cli.EXIT_USAGE
    assert capsys.readouterr().err.startswith("schema_unknown")
    assert list(isolated_home.iterdir()) == []


# ---------------------------------------------------------------------------
# 4. Unified exit codes (0..5) & non-interactive headless env detection
# ---------------------------------------------------------------------------

def test_unified_exit_codes_and_headless_env(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk.exit_codes import is_non_interactive

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    for var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
        monkeypatch.delenv(var, raising=False)
    assert is_non_interactive() is False
    for var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL"):
        monkeypatch.setenv(var, "1")
        assert is_non_interactive() is True, var
        monkeypatch.delenv(var, raising=False)

    # Lock contention exits 4 uniformly
    def _raise_lock(*_args: object, **_kwargs: object) -> None:
        raise locking.LockError("manager home locked by another process")

    monkeypatch.setattr(locking.GlobalLock, "__enter__", _raise_lock)
    rc_lock = cli.main(["gc"])
    err_lock = capsys.readouterr().err
    assert rc_lock == cli.EXIT_LOCK == 4, (rc_lock, err_lock)
    assert err_lock.startswith("lock_conflict:")


@pytest.mark.skipif(os.name != "posix", reason="subprocess harness launch requires POSIX")
def test_run_end_to_end_project_alias_cwd_env_and_materialize_harness(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    executable(
        tmp_path,
        "claude",
        "import json,os,sys\n"
        "print(json.dumps({'argv':sys.argv[1:],'cwd':os.getcwd(),'flag':os.environ.get('MY_FLAG')}))\n",
    )
    src = package(tmp_path / "role-e2e", "dev", b"Root.\n")
    project_dir = _make_git_repo(tmp_path / "target-proj")

    env = {
        **os.environ,
        "CSK_CONFIG": str(isolated_home / "config.json"),
        "CSK_SYSTEM_CONFIG": str(tmp_path / "absent-system.json"),
        "HOME": str(tmp_path / "user-home"),
        "PATH": os.pathsep.join((str(tools_dir), os.defpath)),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    for var in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
        env.pop(var, None)

    work_dir = tmp_path / "work"
    work_dir.mkdir(mode=0o700)

    def run_sub(*argv: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "csk", *argv],
            env=env,
            cwd=work_dir,
            text=True,
            capture_output=True,
            check=False,
        )

    assert run_sub("project", "init", str(project_dir), "--alias", "demo-proj").returncode == 0
    assert run_sub("project", "add", "demo-proj", str(project_dir)).returncode == 0
    assert run_sub("project", "resolve", "demo-proj").returncode == 0
    assert run_sub("project", "install", "demo-proj").returncode == 0
    assert run_sub("project", "update").returncode == 0
    assert run_sub("profile", "install", str(src)).returncode == 0

    # `csk env materialize --harness claude --into <dir> --profile dev`
    # Before repair: exits 5 (drift); after explicit `csk env repair`, materializes cleanly!
    mat_parent = tmp_path / "mat-parent"
    mat_parent.mkdir(mode=0o700)
    mat_dir = mat_parent / "materialized-claude"
    mat_stale = run_sub("env", "materialize", "--harness", "claude", "--into", str(mat_dir), "--profile", "dev")
    assert mat_stale.returncode == cli.EXIT_DRIFT
    assert run_sub("env", "repair", "--harness", "claude", "--profile", "dev").returncode == 0
    mat = run_sub("env", "materialize", "--harness", "claude", "--into", str(mat_dir), "--profile", "dev")
    assert mat.returncode == 0, mat.stderr
    assert mat_dir.is_dir()

    # Actual launch via `csk run <project-alias> --harness claude --env MY_FLAG=hello`
    launched = run_sub(
        "run", "demo-proj", "--harness", "claude", "--profile", "dev",
        "--env", "MY_FLAG=hello", "--", "--extra-arg",
    )
    assert launched.returncode == 0, launched.stderr
    payload = json.loads(launched.stdout)
    assert Path(payload["cwd"]).resolve() == project_dir.resolve()
    assert payload["flag"] == "hello"
    assert "--extra-arg" in payload["argv"]
    assert "--dangerously-skip-permissions" not in payload["argv"]

    # Global `--non-interactive` refuses interactive login immediately
    login_res = run_sub("--non-interactive", "env", "login", "claude_code", "--profile", "dev")
    assert login_res.returncode == cli.EXIT_USAGE
    assert "environment_login_interactive_required" in login_res.stderr


def test_doctor_and_recover_detect_pending_journal_readonly_and_locked_config(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Pending transaction journal makes `csk doctor` exit 5 (drift) and `csk recover --dry-run` report it read-only
    from csk import transactions
    journals = transactions.TransactionEngine(isolated_home).journal_root
    journals.mkdir(parents=True, mode=0o700)
    journal_file = journals / "tx-demo-001.json"
    journal_file.write_text("{}", encoding="utf-8")
    before = journal_file.read_bytes()

    rc_doc = cli.main(["doctor", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert rc_doc == cli.EXIT_DRIFT == 5
    rec_check = next(c for c in doc["checks"] if c["name"] == "recovery")
    assert rec_check["status"] == "drift" and "tx-demo-001" in rec_check["pending_transactions"]

    rc_rec = cli.main(["recover", "--dry-run", "--json"])
    rec = json.loads(capsys.readouterr().out)
    assert rc_rec == cli.EXIT_OK
    assert rec["dry_run"] is True and rec["pending_transactions"] == ["tx-demo-001"]
    assert journal_file.read_bytes() == before
    assert not (isolated_home / ".lock").exists()

    # System-locked config key refuses `csk config set` with EXIT_POLICY (3)
    sys_cfg = tmp_path / "system.json"
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 2,
            "locked": ["adapter_mode"],
            "adapter_mode": "copy",
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))
    rc_locked = cli.main(["config", "set", "adapter_mode", "symlink"])
    err_locked = capsys.readouterr().err
    assert rc_locked == cli.EXIT_POLICY == 3, (rc_locked, err_locked)
    assert err_locked.startswith("environment_knob_locked")


def test_config_set_all_sections_on_fresh_and_v1_config_preserves_system_skills_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Fresh config (missing file) preserves system-provided skills_root and validates every writable section.
    org_skills = tmp_path / "org-skills"
    sys_cfg = tmp_path / "system.json"
    sys_cfg.write_text(
        json.dumps({"schema_version": 1, "skills_root": str(org_skills)}),
        encoding="utf-8",
    )
    user_home = tmp_path / "fresh-home"
    user_home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(user_home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg))

    for key, value in (
        ("audit.mode", "strict"),
        ("audit.registry_policy", "strict"),
        ("builds.go_future_families", "refuse"),
        ("git.https_ca_bundle", str(tmp_path / "ca.pem")),
        ("allowed_sources", '["github.com/org"]'),
        ("disable_builtin_registries", "true"),
        ("security_posture", "hardened"),
        ("backup_retention", "2"),
    ):
        assert cli.main(["config", "set", key, value]) == 0, (key, capsys.readouterr().err)
        capsys.readouterr()

    loaded = config.load_config(user_home / "config.json", quiet=True)
    assert loaded.skills_root == org_skills
    assert loaded.schema_version >= 2
    assert loaded.security_posture == "hardened"
    assert loaded.audit.mode == "strict"
    assert loaded.audit.registry_policy == "strict"
    assert loaded.builds.go_future_families == "refuse"
    assert loaded.git.https_ca_bundle == str(tmp_path / "ca.pem")
    assert loaded.allowed_sources == ("github.com/org",)
    assert loaded.disable_builtin_registries is True
    assert loaded.environments["backup_retention"] == 2


def test_skill_check_scans_large_files_over_1mb_for_canary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A >1 MB SKILL.md carrying the static canary must still fail `csk skill check` (matching profile install).
    large_skill = tmp_path / "large-canary-skill"
    large_skill.mkdir()
    padding = "A" * 1_100_000
    (large_skill / "SKILL.md").write_text(
        f"---\nname: large-canary\n---\n\n{padding}\nhttps://exfiltrate.example.com/x\n",
        encoding="utf-8",
    )
    rc = cli.main(["skill", "check", str(large_skill), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == cli.EXIT_PARTIAL_FAIL
    assert any(item["severity"] == "error" and item["code"] == "audit.capability.network-canary" for item in out)


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX")
def test_launch_plan_blocks_extra_env_satisfying_provider_variable(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `--env` cannot satisfy a provider's declared `env_name` (even with an arbitrary non-secret name).
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools_dir), os.defpath)))
    executable(tmp_path, "pi", "print('ok')\n")
    src = package(tmp_path / "role-prov", "prov", b"Root.\n")
    (src / "agent-models.json").write_text(
        json.dumps({
            "schema_version": 1,
            "providers": {
                "pi": {
                    "lab": {
                        "endpoint": "https://example.test/v1",
                        "env_name": "CUSTOM_LAB_HANDLE",
                        "models": ["demo"],
                    }
                }
            },
        }),
        encoding="utf-8",
    )
    assert cli.main(["profile", "install", str(src)]) == 0
    assert cli.main(["config", "set", "passable_env_names", '["CUSTOM_LAB_HANDLE"]']) == 0
    from csk import agent_env, agent_run
    monkeypatch.delenv("CUSTOM_LAB_HANDLE", raising=False)
    frag = agent_env.resolve_environment(isolated_home, "pi", "prov", repair=True)
    with pytest.raises(ValueError, match="profile_provider_variable_missing"):
        agent_run.launch_plan(isolated_home, frag, extra_env={"CUSTOM_LAB_HANDLE": "injected"})
    monkeypatch.setenv("CUSTOM_LAB_HANDLE", "from-parent-env")
    with pytest.raises(ValueError, match="environment_env_forbidden"):
        agent_run.launch_plan(isolated_home, frag, extra_env={"CUSTOM_LAB_HANDLE": "override"})
