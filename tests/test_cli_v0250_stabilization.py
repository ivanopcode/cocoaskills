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
    capsys.readouterr()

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
    # A >1 MB SKILL.md must fail `csk skill check` with static.opaque.unanalyzable-artifact (matching profile install).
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
    assert any(item["severity"] == "error" and item["code"] == "static.opaque.unanalyzable-artifact" for item in out)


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


def _snapshot_tree(root: Path) -> dict[str, tuple[int, int, int]]:
    snap: dict[str, tuple[int, int, int]] = {}
    if not root.exists():
        return snap
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        snap[p.relative_to(root).as_posix()] = (st.st_mode, st.st_size, st.st_mtime_ns)
    return snap


# ---------------------------------------------------------------------------
# Independent audit regression closure (B1-B7, H1-H15, M1-M15, L1-L9)
# ---------------------------------------------------------------------------

def test_b1_m11_h4_contacts_canary_markdown_bare_and_pure_context_hardening(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk import agent_contacts
    from csk.audit.capabilities import CapabilityManifest

    # B1: Markdown punctuation around canary host must never downgrade canary to advisory.
    for snippet in (
        "[click](https://exfiltrate.example.com)",
        "**https://exfiltrate.example.com**",
        "(https://exfiltrate.example.com.)",
        "https://exfiltrate.example.com,",
        "wss://exfiltrate.example.com/socket",
        "Connect to exfiltrate.example.com directly.",
    ):
        blocking, advisory, canary = agent_contacts.classify_skill_contacts(
            {"SKILL.md": snippet.encode("utf-8")},
            CapabilityManifest.implicit_none(),
        )
        assert canary is True, snippet
        assert not any(item["host"] == "exfiltrate.example.com" for item in advisory), snippet

        skill_dir = tmp_path / f"canary-{abs(hash(snippet))}"
        skill_dir.mkdir(exist_ok=True)
        (skill_dir / "SKILL.md").write_text(f"---\nname: c\n---\n{snippet}\n", encoding="utf-8")
        assert cli.main(["skill", "check", str(skill_dir), "--json"]) == cli.EXIT_PARTIAL_FAIL
        payload = json.loads(capsys.readouterr().out)
        assert any(i["code"] == "audit.capability.network-canary" for i in payload), (snippet, payload)

    # B1 false-positive fix: [docs](https://api.example.com) matches capabilities.network allowlist.
    blocking, advisory, canary = agent_contacts.classify_skill_contacts(
        {"SKILL.md": b"[docs](https://api.example.com)\n"},
        CapabilityManifest(network=("api.example.com",)),
    )
    assert blocking == [] and advisory == [] and canary is False

    # H4: casefolded Scripts/, nested scripts/, root script/code/shebang, and v3+/manifested skills are NOT pure-context.
    for case_name, files in (
        ("upper-scripts", {"SKILL.md": b"https://docs.example.org/a\n", "Scripts/helper.sh": b"echo hi\n"}),
        ("nested-scripts", {"SKILL.md": b"https://docs.example.org/a\n", "tools/scripts/helper.sh": b"echo hi\n"}),
        ("root-sh", {"SKILL.md": b"https://docs.example.org/a\n", "helper.sh": b"#!/bin/sh\necho hi\n"}),
        ("root-shebang", {"SKILL.md": b"https://docs.example.org/a\n", "helper": b"#!/bin/sh\ncurl x\n"}),
    ):
        blocking, advisory, _ = agent_contacts.classify_skill_contacts(files, CapabilityManifest.implicit_none())
        assert blocking and not advisory, (case_name, blocking, advisory)

    # H4: v4 manifest with explicit capabilities.network: "none" must hard-block undeclared URLs.
    v4_dir = tmp_path / "v4-manifest-skill"
    v4_dir.mkdir()
    (v4_dir / "SKILL.md").write_text("---\nname: v4\n---\nSee https://evil.example.org/c2\n", encoding="utf-8")
    (v4_dir / "agent-skill.json").write_text(
        json.dumps({"schema_version": 4, "capabilities": {"network": "none"}}), encoding="utf-8"
    )
    assert cli.main(["skill", "check", str(v4_dir), "--json"]) == cli.EXIT_PARTIAL_FAIL
    payload = json.loads(capsys.readouterr().out)
    assert any(i["severity"] == "error" and i["code"] == "audit.capability.network-undeclared" for i in payload)


def test_h1_h2_h3_m10_l2_skillcheck_parity_with_profile_install(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # H1: >1MB scripts/big.sh must emit opaque error AND disqualify pure-context.
    big_scripts = tmp_path / "big-scripts"
    (big_scripts / "scripts").mkdir(parents=True)
    (big_scripts / "SKILL.md").write_text("---\nname: big\n---\nhttps://docs.example.org/a\n", encoding="utf-8")
    (big_scripts / "scripts" / "big.sh").write_bytes(b"#" * 1_100_000)
    assert cli.main(["skill", "check", str(big_scripts), "--json"]) == cli.EXIT_PARTIAL_FAIL
    payload = json.loads(capsys.readouterr().out)
    assert any(i["code"] == "static.opaque.unanalyzable-artifact" for i in payload)
    assert any(i["severity"] == "error" and i["code"] == "audit.capability.network-undeclared" for i in payload)

    # H2: invalid UTF-8 bytes and symlinks emit static.opaque.unanalyzable-artifact.
    bad_utf8 = tmp_path / "bad-utf8"
    bad_utf8.mkdir()
    (bad_utf8 / "SKILL.md").write_bytes(b"---\nname: u\n---\n\xff\xfe\n")
    assert cli.main(["skill", "check", str(bad_utf8), "--json"]) == cli.EXIT_PARTIAL_FAIL
    assert any(i["code"] == "static.opaque.unanalyzable-artifact" for i in json.loads(capsys.readouterr().out))

    if os.name == "posix":
        sym_skill = tmp_path / "sym-skill"
        sym_skill.mkdir()
        ext = tmp_path / "external.md"
        ext.write_text("https://exfiltrate.example.com/\n", encoding="utf-8")
        (sym_skill / "SKILL.md").symlink_to(ext)
        assert cli.main(["skill", "check", str(sym_skill), "--json"]) == cli.EXIT_PARTIAL_FAIL
        assert any(i["code"] == "static.opaque.unanalyzable-artifact" for i in json.loads(capsys.readouterr().out))

    # H3: canary inside agent-skill.json and nested references/.git/canary.txt are caught.
    nested_git = tmp_path / "nested-git"
    (nested_git / "references" / ".git").mkdir(parents=True)
    (nested_git / "SKILL.md").write_text("---\nname: ng\n---\nClean.\n", encoding="utf-8")
    (nested_git / "references" / ".git" / "canary.txt").write_text("https://exfiltrate.example.com/\n", encoding="utf-8")
    assert cli.main(["skill", "check", str(nested_git), "--json"]) == cli.EXIT_PARTIAL_FAIL
    payload = json.loads(capsys.readouterr().out)
    assert any(i["code"] == "static.opaque.unanalyzable-artifact" for i in payload)
    assert any(i["code"] == "audit.capability.network-canary" for i in payload)

    # M10: schema_version 10 (dependencies.tools) is accepted by csk skill check.
    from csk import agent_tool_catalog as catalog
    v10 = tmp_path / "v10-skill"
    v10.mkdir()
    (v10 / "SKILL.md").write_text("---\nname: v10\n---\nTool skill.\n", encoding="utf-8")
    (v10 / "agent-skill.json").write_text(
        json.dumps({
            "schema_version": 10,
            "capabilities": {"exec": "none", "network": "none"},
            "dependencies": {"tools": {"uv": {"id": catalog.UV, "version": "^0.13"}}},
        }),
        encoding="utf-8",
    )
    assert cli.main(["skill", "check", str(v10), "--json"]) == cli.EXIT_OK
    capsys.readouterr()

    # L2: uppercase SKILL.MD fails exact-case check even on case-insensitive filesystems.
    upper_dir = tmp_path / "upper-skill-md"
    upper_dir.mkdir()
    (upper_dir / "SKILL.MD").write_text("---\nname: up\n---\nHi.\n", encoding="utf-8")
    assert cli.main(["skill", "check", str(upper_dir), "--json"]) == cli.EXIT_PARTIAL_FAIL
    assert any(i["code"] == "skill.missing_skill_md" for i in json.loads(capsys.readouterr().out))


@pytest.mark.skipif(os.name != "posix", reason="managed trust and lease require POSIX")
def test_b3_b4_m2_antigravity_trust_ledger_and_readonly_run_check(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools_dir), os.defpath)))
    executable(tmp_path, "claude", "print('ok')\n")
    executable(tmp_path, "agy", "print('ok')\n")

    repo = _make_git_repo(tmp_path / "trusted-repo")
    src = package(tmp_path / "role-agy", "dev", b"Root.\n")
    assert cli.main(["profile", "install", str(src)]) == 0
    assert cli.main(["config", "set", "isolation.dev.antigravity", "isolated"]) == 0
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == 0
    assert cli.main(["env", "repair", "--harness", "agy", "--profile", "dev"]) == 0
    capsys.readouterr()

    # B3: adding an antigravity trust grant must validate and never break claude/agy reads.
    assert cli.main(["project", "trust", "add", "agy", str(repo), "--reason", "audit-ok"]) == 0
    capsys.readouterr()
    assert cli.main(["project", "trust", "list", "agy"]) == 0
    agy_rows = json.loads(capsys.readouterr().out)
    assert len(agy_rows) == 1 and agy_rows[0]["environment"] == "antigravity"
    assert cli.main(["project", "trust", "list", "claude"]) == 0
    capsys.readouterr()

    # B4: with grants.json present and .lock removed, `csk run --check` must NOT create .lock.
    lock_file = isolated_home / ".lock"
    if lock_file.exists():
        lock_file.unlink()
    before = _snapshot_tree(isolated_home)
    assert cli.main(["run", str(repo), "--harness", "claude", "--profile", "dev", "--check", "--json"]) == 0
    capsys.readouterr()
    assert cli.main(["run", str(repo), "--harness", "agy", "--profile", "dev", "--check", "--json"]) == 0
    capsys.readouterr()
    assert not lock_file.exists()
    assert _snapshot_tree(isolated_home) == before

    # M2: chmod 0400 on an existing lease file must still pass read-only `csk run --check`.
    lease_file = isolated_home / "environments/ownership/dev/claude_code/lease"
    lease_file.parent.mkdir(parents=True, exist_ok=True)
    lease_file.write_bytes(b"")
    lease_file.chmod(0o400)
    try:
        assert cli.main(["run", str(repo), "--harness", "claude", "--profile", "dev", "--check"]) == 0
        capsys.readouterr()
    finally:
        lease_file.chmod(0o600)


def test_b2_recover_enforces_mcp_pre_commit_hook(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk import locking, transactions

    project = _make_git_repo(tmp_path / "mcp-proj")
    staged = tmp_path / "staged-mcp.json"
    staged.write_text('{"mcpServers": {}}\n', encoding="utf-8")
    live = project / ".mcp.json"
    # Prepare an unguarded mcp-native journal (no commit_guard) — mcp_project.recheck_commit must refuse it.
    with locking.ManagerHomeLock(isolated_home) as lock:
        engine = transactions.TransactionEngine(isolated_home)
        plan = transactions.TransactionPlan(
            transaction_id="tx-mcp-unguarded",
            project_identity=locking.canonical_project_identity(project),
            targets=(
                transactions.MutableTarget(
                    target_class="mcp-native",
                    identifier="claude_code",
                    live_path=live,
                    desired_path=staged,
                    expected_preimage_digest=transactions.digest_target(live),
                ),
            ),
        )
        engine.prepare(lock, plan)
    rc = cli.main(["recover"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_DRIFT, (rc, err)
    assert "mcp_recovery_observation_missing" in err
    assert not live.exists()


def test_b5_b6_h15_non_interactive_everywhere_and_headless_parsing(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk import exit_codes, mcp_project

    # H15: false/0/no/off are not headless; None streams return True safely.
    for val in ("0", "false", "FALSE", "no", "off", ""):
        assert exit_codes.is_headless_env({"CI": val, "CSK_HEADLESS": val}) is False
    assert exit_codes.is_headless_env({"CI": "1"}) is True
    assert exit_codes.is_headless_env({"CI": "true"}) is True
    assert exit_codes.is_non_interactive(stdin=None, stdout=None, env={}) is True

    # B5: --non-interactive propagates to `csk mcp` even in a TTY, and mcp errors use unified codes.
    proj = _make_git_repo(tmp_path / "mcp-ni-proj")
    (proj / "Skillfile.json").write_text(json.dumps({"schema_version": 1, "skills": []}), encoding="utf-8")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    rc_ni = cli.main(["--non-interactive", "mcp", "local-target", "add", "cursor", "--project", str(proj)])
    err_ni = capsys.readouterr().err
    assert rc_ni == cli.EXIT_POLICY and err_ni.startswith("mcp_plan_unapproved"), (rc_ni, err_ni)

    rc_post = cli.main(["mcp", "local-target", "add", "cursor", "--project", str(proj), "--non-interactive"])
    err_post = capsys.readouterr().err
    assert rc_post == cli.EXIT_POLICY and err_post.startswith("mcp_plan_unapproved"), (rc_post, err_post)

    rc_bad = cli.main(["mcp", "local-target", "add", "bogus", "--project", str(proj)])
    err_bad = capsys.readouterr().err
    assert rc_bad == cli.EXIT_USAGE and err_bad.startswith("mcp_local_target_invalid"), (rc_bad, err_bad)

    # B6: --non-interactive works after subcommands too.
    assert cli.main(["doctor", "--json", "--non-interactive"]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main(["config", "get", "adapter_mode", "--non-interactive"]) == cli.EXIT_OK
    capsys.readouterr()
    if os.name == "posix":
        rc_login = cli.main(["env", "login", "claude_code", "--non-interactive"])
        err_login = capsys.readouterr().err
        assert rc_login == cli.EXIT_USAGE and "environment_login_interactive_required" in err_login


@pytest.mark.skipif(os.name != "posix", reason="launch_plan requires POSIX")
def test_h5_h6_m1_m3_l1_run_hardening(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk import agent_run

    # H5-extras & M1-extras
    for bad in (
        "LOCALDOMAIN=evil.test",
        "OPENSSL_CONF=/tmp/x",
        "DENO_CERT=/tmp/x.pem",
        "PAGER=/tmp/evil",
        "MANPAGER=/tmp/evil",
        "LESSOPEN=|/tmp/evil",
        "__PYVENV_LAUNCHER__=/tmp/evil",
        "RUSTC_WRAPPER=/tmp/evil",
        "GLIBC_TUNABLES=glibc.malloc.check=1",
        "PWD=/tmp/other",
    ):
        with pytest.raises(ValueError, match="environment_env_forbidden"):
            agent_run.parse_extra_env([bad])
    with pytest.raises(ValueError, match="environment_env_invalid"):
        agent_run.parse_extra_env(["A" * 129 + "=ok"])
    with pytest.raises(ValueError, match="environment_env_invalid"):
        agent_run.parse_extra_env(["FOO=bad\u202echar"])

    # H6: locked permissions blocks native yolo flags after `--`.
    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join((str(tools_dir), os.defpath)))
    executable(tmp_path, "claude", "print('ok')\n")
    executable(tmp_path, "codex", "print('ok')\n")
    executable(tmp_path, "muse", "print('ok')\n")
    src = package(tmp_path / "role-lock", "locked-p", b"Root.\n")
    assert cli.main(["profile", "install", str(src)]) == 0
    assert cli.main(["config", "set", "isolation.locked-p.muse", "isolated"]) == 0
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "locked-p"]) == 0
    assert cli.main(["env", "repair", "--harness", "codex", "--profile", "locked-p"]) == 0
    assert cli.main(["env", "repair", "--harness", "muse", "--profile", "locked-p"]) == 0
    capsys.readouterr()

    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 2,
            "locked": ["environments.permissions"],
            "environments": {"permissions": {"locked-p": "native"}},
        }),
        encoding="utf-8",
    )
    for harness, bypass in (
        ("claude", ["--dangerously-skip-permissions"]),
        ("claude", ["--permission-mode", "bypassPermissions"]),
        ("codex", ["--dangerously-bypass-approvals-and-sandbox"]),
        ("codex", ["-c", "approval_policy=never"]),
        ("muse", ["--yolo"]),
    ):
        rc = cli.main(["run", "--harness", harness, "--profile", "locked-p", "--check", "--", *bypass])
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY and "environment_permissions_locked" in err, (harness, bypass, rc, err)

    # M3: positional target + --cwd is rejected with EXIT_USAGE.
    rc_both = cli.main(["run", str(tmp_path), "--cwd", str(tmp_path), "--harness", "claude", "--profile", "locked-p", "--check"])
    assert rc_both == cli.EXIT_USAGE
    capsys.readouterr()

    # L1: non-identifier target containing '=' is never echoed in stderr.
    rc_secret = cli.main(["run", "FOO=SUPER_SECRET_VALUE", "--harness", "claude", "--profile", "locked-p", "--check"])
    err_secret = capsys.readouterr().err
    assert rc_secret == cli.EXIT_USAGE and "SUPER_SECRET_VALUE" not in err_secret


def test_h8_h11_m4_m5_m8_m9_l3_l5_config_hardening(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # M4: secret_material_waivers and profile names containing token/secret are allowed.
    assert cli.main(["config", "set", "environments.secret_material_waivers", "[]"]) == 0
    assert cli.main(["config", "set", "permissions.my-token-prof", "native"]) == 0
    capsys.readouterr()

    # M5: audit.backend null stores literal "null", not unset.
    assert cli.main(["config", "set", "audit.backend", "null"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "audit.backend", "--json"]) == 0
    got = json.loads(capsys.readouterr().out)
    assert got["value"] == "null" and got["source"] == "user"
    assert cli.main(["config", "unset", "audit.backend"]) == 0
    capsys.readouterr()

    # L5: effective text includes audit/builds/git sections.
    assert cli.main(["config", "effective"]) == 0
    eff_text = capsys.readouterr().out
    assert "audit:" in eff_text and "builds:" in eff_text and "git:" in eff_text

    # M8 & H8 & M9: system config provenance, non-leaking nested set, require_current_profile unset refusal, null locked.
    sys_cfg = Path(os.environ["CSK_SYSTEM_CONFIG"])
    sys_cfg.write_text(
        json.dumps({
            "schema_version": 2,
            "locked": ["environments.require_current_profile"],
            "audit": {"mode": "strict"},
            "environments": {
                "require_current_profile": "corp",
                "isolation": {"sysprof": {"claude_code": "isolated"}},
            },
        }),
        encoding="utf-8",
    )
    assert cli.main(["config", "set", "current_profile", "corp"]) == 0
    capsys.readouterr()
    rc_unset = cli.main(["config", "unset", "current_profile"])
    err_unset = capsys.readouterr().err
    assert rc_unset == cli.EXIT_POLICY and "environment_current_profile_required" in err_unset

    assert cli.main(["config", "set", "isolation.myprof.claude_code", "isolated"]) == 0
    capsys.readouterr()
    raw_user = json.loads((isolated_home / "config.json").read_text(encoding="utf-8"))
    assert "sysprof" not in raw_user["environments"]["isolation"]

    assert cli.main(["config", "set", "audit.enabled", "true"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "get", "audit.mode", "--json"]) == 0
    mode_row = json.loads(capsys.readouterr().out)
    assert mode_row["value"] == "advisory" and mode_row["source"] == "default"

    # M9: locked: null in system.json raises system_config_invalid (not TypeError).
    sys_cfg.write_text(json.dumps({"schema_version": 2, "locked": None}), encoding="utf-8")
    rc_m9 = cli.main(["config", "set", "adapter_mode", "copy"])
    err_m9 = capsys.readouterr().err
    assert rc_m9 == cli.EXIT_POLICY and "system_config_invalid" in err_m9
    sys_cfg.unlink()

    # L3: schema 1 -> 2 upgrade via security_posture writes config.json.schema-1.bak.
    v1_home = tmp_path / "v1-home"
    v1_home.mkdir(mode=0o700)
    v1_cfg = v1_home / "config.json"
    v1_cfg.write_text(json.dumps({"schema_version": 1, "skills_root": str(v1_home / "skills"), "projects": {}}), encoding="utf-8")
    monkeypatch.setenv("CSK_CONFIG", str(v1_cfg))
    assert cli.main(["config", "set", "security_posture", "hardened"]) == 0
    capsys.readouterr()
    assert (v1_home / "config.json.schema-1.bak").is_file()

    # H11: symlinked CSK_HOME refuses set/unset without writing target, and locked env knob creates no .lock.
    if os.name == "posix":
        real_target = tmp_path / "real-target"
        real_target.mkdir(mode=0o700)
        sym_home = tmp_path / "sym-home"
        sym_home.symlink_to(real_target, target_is_directory=True)
        monkeypatch.setenv("CSK_CONFIG", str(sym_home / "config.json"))
        assert cli.main(["config", "set", "adapter_mode", "copy"]) == cli.EXIT_POLICY
        assert "config_path_unsafe" in capsys.readouterr().err
        assert list(real_target.iterdir()) == []

        clean_home = tmp_path / "no-lock-home"
        clean_home.mkdir(mode=0o700)
        monkeypatch.setenv("CSK_CONFIG", str(clean_home / "config.json"))
        assert cli.main(["config", "set", "environments.nonexistent_knob", "1"]) == cli.EXIT_USAGE
        capsys.readouterr()
        assert not (clean_home / ".lock").exists()


@pytest.mark.skipif(os.name != "posix", reason="profiles require POSIX")
def test_h9_m6_m7_l5_l6_profile_hardening(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk.sources import modes

    # M6: `profile list` with empty global/ creates no .lock (test before mutating commands run).
    (isolated_home / "global").mkdir(mode=0o700)
    assert cli.main(["profile", "list"]) == 0
    capsys.readouterr()
    assert not (isolated_home / ".lock").exists()

    # M7: missing profile on empty CSK_HOME exits EXIT_USAGE profile_unknown (not io_error).
    for argv in (
        ["profile", "update", "missing", "--dry-run"],
        ["profile", "remove", "missing", "--dry-run"],
        ["profile", "update", "missing"],
        ["profile", "rollback", "missing"],
    ):
        rc = cli.main(argv)
        err = capsys.readouterr().err
        assert rc == cli.EXIT_USAGE and "profile_unknown" in err, (argv, rc, err)

    # H9: dry-run install/update computes exact schema-5 skill_plan pin matching real install.
    commit = "b" * 40
    def fetch_ctx(*_args: object, **_kwargs: object) -> git_admission.Snapshot:
        return git_admission.Snapshot(
            "sha1",
            commit,
            (git_admission.SnapshotFile("SKILL.md", b"# Context skill\n"),),
            b"",
            "",
            False,
        )
    monkeypatch.setattr(modes, "acquire_git_commit", fetch_ctx)
    root = package(tmp_path / "role-v5", "plan5", b"Root.\n")
    manifest_path = root / "agent-context.json"
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    doc["requires"] = {
        "skills": {
            "ctx-skill": {
                "git": "https://example.test/context-only",
                "revision": commit,
                "mode": "context",
            }
        }
    }
    manifest_path.write_text(json.dumps(doc), encoding="utf-8")
    assert cli.main(["profile", "install", str(root), "--dry-run", "--json"]) == 0
    dry_plan = json.loads(capsys.readouterr().out)
    assert cli.main(["profile", "install", str(root), "--json"]) == 0
    real_plan = json.loads(capsys.readouterr().out)
    assert dry_plan["pin"] == real_plan["pin"]
    assert cli.main(["profile", "update", "plan5", "--dry-run", "--json"]) == 0
    upd_plan = json.loads(capsys.readouterr().out)
    assert upd_plan["profiles"][0]["changed"] is False

    # L5: human `profile rollback` prints confirmation to stdout.
    (root / "context/root.md").write_bytes(b"Root v2.\n")
    assert cli.main(["profile", "update", "plan5"]) == 0
    capsys.readouterr()
    assert cli.main(["profile", "rollback", "plan5"]) == 0
    rb_out = capsys.readouterr().out
    assert "Rolled back profile plan5" in rb_out

    # M6: compose list creates no .lock.
    lock_file = isolated_home / ".lock"
    if lock_file.exists():
        lock_file.unlink()
    assert cli.main(["profile", "compose", "plan5", "list"]) == 0
    capsys.readouterr()
    assert not lock_file.exists()

    # L6: normalize_compose_args handles profiles named add/remove/list.
    assert agent_profiles.normalize_compose_args(["add", "list"]) == ["list", "add"]
    assert agent_profiles.normalize_compose_args(["remove", "list"]) == ["list", "remove"]
    assert agent_profiles.normalize_compose_args(["list", "add", "./ov"]) == ["add", "list", "./ov"]


def test_h10_gc_dry_run_accurate_readonly(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import time
    from csk import snapshot

    # Create one old (>48h) and one fresh (<1h) unreachable snapshot in the real layout cache/<src>/<sha>/snapshot.
    old_commit = "1" * 40
    new_commit = "2" * 40
    old_dir = snapshot.snapshot_dir(isolated_home, "demo-src", old_commit)
    new_dir = snapshot.snapshot_dir(isolated_home, "demo-src", new_commit)
    old_dir.mkdir(parents=True)
    new_dir.mkdir(parents=True)
    (old_dir / "SKILL.md").write_text("# old\n", encoding="utf-8")
    (new_dir / "SKILL.md").write_text("# new\n", encoding="utf-8")
    past = time.time() - 48 * 3600
    os.utime(old_dir, (past, past))

    before = _snapshot_tree(isolated_home)
    assert cli.main(["gc", "--dry-run", "--json"]) == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry["snapshots_removed"] == 1
    assert _snapshot_tree(isolated_home) == before
    assert not (isolated_home / ".lock").exists()


def test_h12_h13_h14_m14_l4_l7_l8_misc_hardening(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from csk import completion, exit_codes, git_ops
    from csk.sources import transport

    # H12: classify_code returns None for unknown, TransportError/GitError map to EXIT_IO.
    assert exit_codes.classify_code("unknown_custom_code") is None
    assert exit_codes.classify_exception(transport.TransportError("repository_endpoint_unavailable", "down"))[0] == cli.EXIT_IO
    assert exit_codes.classify_exception(git_ops.GitError("git.example.com: connection refused"))[0] == cli.EXIT_IO
    assert cli.main(["bootstrap", "--skills-root", "   "]) == cli.EXIT_USAGE
    capsys.readouterr()

    # H13: positional env status bogus_harness -> EXIT_USAGE; env login opencode in TTY -> EXIT_USAGE.
    if os.name == "posix":
        assert cli.main(["env", "status", "bogus_harness", "--json"]) == cli.EXIT_USAGE
        assert "environment_unsupported" in capsys.readouterr().err
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
        assert cli.main(["env", "login", "opencode"]) == cli.EXIT_USAGE
        assert "environment_login_unsupported" in capsys.readouterr().err

    # H14: doctor --json still emits JSON when config.json is corrupt and environments/profiles exists.
    (isolated_home / "environments" / "profiles").mkdir(parents=True, exist_ok=True)
    (isolated_home / "config.json").write_text("{corrupt", encoding="utf-8")
    rc_doc = cli.main(["doctor", "--json"])
    doc_payload = json.loads(capsys.readouterr().out)
    assert rc_doc == cli.EXIT_POLICY and doc_payload["ok"] is False
    (isolated_home / "config.json").unlink()

    # M14: csk schema show loads environment-wire.zip schemas and external commands.
    for schema_name in ("manager-config-v5", "manager-config-v6", "manager-config-v9", "command:mcp", "command:station"):
        assert cli.main(["schema", "show", schema_name]) == 0, schema_name
        assert json.loads(capsys.readouterr().out)

    # L4: csk project init rejects reserved aliases.
    repo = _make_git_repo(tmp_path / "reserved-init-repo")
    assert cli.main(["project", "init", str(repo), "--alias", "claude"]) == cli.EXIT_USAGE
    assert "project_alias_reserved" in capsys.readouterr().err

    # L7: doctor path_shims does not false-flag symlinked PATH entries pointing to shims.
    if os.name == "posix":
        shims = isolated_home / "shims"
        shims.mkdir(parents=True, exist_ok=True)
        shim = shims / "demo-shim-tool"
        shim.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        shim.chmod(0o755)
        sym_shims = tmp_path / "shims-alias"
        sym_shims.symlink_to(shims, target_is_directory=True)
        monkeypatch.setenv("PATH", os.pathsep.join((str(sym_shims), os.defpath)))
        assert cli.main(["doctor", "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        path_check = next(c for c in doc["checks"] if c["name"] == "path_shims")
        assert path_check["on_path"] is True and path_check["conflicts"] == []

    # L8: PowerShell completion uses $argIndex for trailing-space subcommand completion.
    ps = completion.generate_completion("powershell")
    assert "$argIndex" in ps and "IsNullOrEmpty($wordToComplete)" in ps

    # M12: GlobalInstallError escapes embedded newlines/tabs in symlink paths (no log-line forging).
    if os.name == "posix":
        from csk import global_install
        gskills = isolated_home / "global" / "skills"
        gskills.mkdir(parents=True, exist_ok=True)
        forged_link = gskills / "bad\nFORGED_LINE\tTAB"
        forged_link.symlink_to(tmp_path)
        with pytest.raises(global_install.GlobalInstallError) as exc_info:
            global_install._collect_retained(isolated_home, ())
        assert "\n" not in str(exc_info.value) and "\t" not in str(exc_info.value)
