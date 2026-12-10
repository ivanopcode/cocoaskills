"""Targeted regression tests for Round 2 CLI, exit code, MCP, hook, and non-interactive fixes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from conftest import make_config, make_project, make_skill_repo, write_skillfile
from csk import agent_cli, cli, config, exit_codes, git_ops, hook_trust, mcp_settings
from csk.agent_profiles_store import ProfileError
from csk.audit import pipeline as audit_pipeline
from csk.audit import runner as audit_runner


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
# R2-H3: parser-native --non-interactive (no blind stripping)
# ---------------------------------------------------------------------------

def test_r2_h3_profile_exec_preserves_non_interactive_for_child_tool() -> None:
    parser = cli.build_parser()
    ns = parser.parse_args(["profile", "exec", "demo", "mytool", "--non-interactive", "--flag"])
    assert ns.command == "profile"
    assert ns.profile_action == "exec"
    assert ns.name == "demo"
    assert ns.argv == ["mytool", "--non-interactive", "--flag"]
    assert ns.non_interactive is False

    # Leading --non-interactive before profile or exec still sets the outer flag without stealing child args.
    ns_before_exec = parser.parse_args(["profile", "--non-interactive", "exec", "demo", "mytool", "--non-interactive"])
    assert ns_before_exec.non_interactive is True
    assert ns_before_exec.argv == ["mytool", "--non-interactive"]

    ns_before_root = parser.parse_args(["--non-interactive", "profile", "exec", "demo", "mytool", "--non-interactive"])
    assert ns_before_root.non_interactive is True
    assert ns_before_root.argv == ["mytool", "--non-interactive"]

    # Direct agent_cli parser also preserves REMAINDER untouched.
    direct = agent_cli.command_parser("profile").parse_args(["exec", "demo", "mytool", "--non-interactive"])
    assert direct.argv == ["mytool", "--non-interactive"]
    assert direct.non_interactive is False


@pytest.mark.skipif(os.name != "posix", reason="profiles require POSIX")
def test_r2_h3_profile_exec_dispatch_passes_non_interactive_to_tool(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from csk import agent_profiles

    seen: list[tuple[str, list[str], bool]] = []

    def fake_command(args: object) -> int:
        seen.append((
            str(getattr(args, "name")),
            list(getattr(args, "argv")),
            bool(getattr(args, "non_interactive", False)),
        ))
        return 0

    monkeypatch.setattr(agent_profiles, "command", fake_command)

    # Without `--`, `--non-interactive` belongs to `mytool`, not `csk`.
    assert cli.main(["profile", "exec", "demo", "mytool", "--non-interactive", "arg2"]) == 0
    assert cli.main(["--non-interactive", "profile", "exec", "demo", "mytool", "--non-interactive"]) == 0
    assert cli.main(["profile", "--non-interactive", "exec", "demo", "mytool", "--non-interactive"]) == 0
    assert seen == [
        ("demo", ["mytool", "--non-interactive", "arg2"], False),
        ("demo", ["mytool", "--non-interactive"], True),
        ("demo", ["mytool", "--non-interactive"], True),
    ]


def test_r2_h3_option_values_are_never_stolen(
    isolated_home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_git_repo(tmp_path / "opt-repo")
    (repo / "Skillfile.json").write_text(json.dumps({"schema_version": 1, "skills": []}), encoding="utf-8")

    # --reason --non-interactive must NOT steal --non-interactive and bind `claude` as --reason!
    assert cli.main(["project", "trust", "add", "--reason", "--non-interactive", "claude", str(repo)]) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "argument --reason: expected one argument" in err

    assert cli.main(["project", "trust", "add", "claude", str(repo), "--reason", "--non-interactive"]) == cli.EXIT_USAGE
    assert "argument --reason: expected one argument" in capsys.readouterr().err

    if os.name == "posix":
        assert cli.main(["project", "trust", "add", "claude", str(repo), "--reason=--non-interactive"]) == cli.EXIT_OK
        grant = json.loads(capsys.readouterr().out)
        assert grant["reason"] == "--non-interactive"

    # config set preferred_locale --non-interactive must reject missing value, while `-- --non-interactive` passes it as value.
    assert cli.main(["config", "set", "preferred_locale", "--non-interactive"]) == cli.EXIT_USAGE
    assert "the following arguments are required: value" in capsys.readouterr().err
    assert cli.main(["config", "set", "preferred_locale", "--", "--non-interactive"]) == cli.EXIT_POLICY
    assert "preferred_locale" in capsys.readouterr().err

    # run --env --non-interactive must NOT steal --non-interactive and swallow the positional target!
    assert cli.main(["run", "--env", "--non-interactive", str(repo), "--harness", "claude", "--check"]) == cli.EXIT_USAGE
    assert "argument --env: expected one argument" in capsys.readouterr().err

    # mcp local-target list/add --server --non-interactive must NOT steal --non-interactive!
    assert cli.main(["mcp", "local-target", "list", "--server", "--non-interactive", "--project", str(repo)]) == cli.EXIT_USAGE
    assert "argument --server: expected one argument" in capsys.readouterr().err

    assert cli.main(["mcp", "local-target", "add", "--server", "--non-interactive", "cursor", "--project", str(repo)]) == cli.EXIT_USAGE
    assert "argument --server: expected one argument" in capsys.readouterr().err

    assert cli.main(["mcp", "local-target", "list", "--server=--non-interactive", "--project", str(repo)]) == cli.EXIT_OK
    capsys.readouterr()

    # Positive controls: --non-interactive still works before and after subcommands, even on a TTY!
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    for var in exit_codes.HEADLESS_ENV_VARS:
        monkeypatch.delenv(var, raising=False)

    ns_install = cli.build_parser().parse_args(["install", "--non-interactive"])
    assert ns_install.non_interactive is True

    ns_parent_child = cli.build_parser().parse_args(["--non-interactive", "run", "--harness", "claude", "--check"])
    assert ns_parent_child.non_interactive is True

    ns_init_parent = cli.build_parser().parse_args(["project", "--non-interactive", "init", str(repo)])
    assert ns_init_parent.non_interactive is True

    for mcp_argv in (
        ["--non-interactive", "mcp", "local-target", "add", "cursor", "--project", str(repo)],
        ["mcp", "--non-interactive", "local-target", "add", "cursor", "--project", str(repo)],
        ["mcp", "local-target", "add", "cursor", "--project", str(repo), "--non-interactive"],
    ):
        rc = cli.main(mcp_argv)
        err = capsys.readouterr().err
        assert rc == cli.EXIT_POLICY and err.startswith("mcp_plan_unapproved:"), (mcp_argv, rc, err)

    if os.name == "posix":
        for login_argv in (
            ["--non-interactive", "env", "login", "claude_code"],
            ["env", "--non-interactive", "login", "claude_code"],
            ["env", "login", "claude_code", "--non-interactive"],
        ):
            rc = cli.main(login_argv)
            err = capsys.readouterr().err
            assert rc == cli.EXIT_USAGE and "environment_login_interactive_required" in err, (login_argv, rc, err)


# ---------------------------------------------------------------------------
# R2-M7: csk recover --rollback <id> validates syntax and pending membership
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_id",
    ["../config", "../../etc/passwd", "dir/tx", "a..b", "", "-leading", "nonexistent-tx-123"],
)
def test_r2_m7_recover_rollback_validates_id_and_pending_without_lock(
    isolated_home: Path, capsys: pytest.CaptureFixture[str], bad_id: str
) -> None:
    rc_real = cli.main(["recover", f"--rollback={bad_id}"])
    err_real = capsys.readouterr().err
    assert rc_real == cli.EXIT_USAGE, (bad_id, rc_real, err_real)
    assert err_real.startswith("transaction_unknown:"), (bad_id, err_real)

    rc_dry = cli.main(["recover", "--dry-run", f"--rollback={bad_id}"])
    err_dry = capsys.readouterr().err
    assert rc_dry == cli.EXIT_USAGE, (bad_id, rc_dry, err_dry)
    assert err_dry.startswith("transaction_unknown:"), (bad_id, err_dry)

    # Empty home must remain completely untouched (no .lock created).
    assert list(isolated_home.iterdir()) == []


# ---------------------------------------------------------------------------
# R2-M8: csk audit returns EXIT_POLICY (3) when errors is non-empty
# ---------------------------------------------------------------------------

def test_r2_m8_audit_all_errors_return_exit_policy(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    skills = tmp_path / "skills"
    skills.mkdir()
    project = make_project(tmp_path)
    make_skill_repo(skills, "sample", {}, tag="v1")
    write_skillfile(project, {"schema_version": 1, "skills": [{"name": "sample", "tag": "v1"}]})
    cfg = make_config(isolated_home, skills, project)
    config.save_config(cfg)

    rc = cli.main(["audit", "--all", "--json"])
    captured = capsys.readouterr()
    assert rc == cli.EXIT_POLICY == 3, (rc, captured.err)
    payload = json.loads(captured.out)
    assert [r["skill"] for r in payload["reports"]] == ["sample"]
    assert payload["errors"]
    assert "audit_refused:" in captured.err


# ---------------------------------------------------------------------------
# R2-M9: exit_codes.py, _cmd_config_show symlinks, hook_trust policy errors
# ---------------------------------------------------------------------------

def test_r2_m9_exit_code_classification_io_and_git_errors() -> None:
    for io_code in (
        "tool_provisioning_pypi_failed",
        "tool_offline_artifact_missing",
        "launch_path_unavailable",
    ):
        assert exit_codes.classify_code(io_code) == cli.EXIT_IO
        rc, code = exit_codes.classify_exception(ProfileError(io_code))
        assert rc == cli.EXIT_IO and code == io_code

    # Untyped GitError starting with git_ / repository_ must fall back to EXIT_IO (1).
    for msg in (
        "git_fetch_failed: connection reset",
        "repository_unreachable: dial tcp timeout",
        "git.example.com: refused",
    ):
        rc, _ = exit_codes.classify_exception(git_ops.GitError(msg))
        assert rc == cli.EXIT_IO, msg

    # Typed GitError with git_trust_refused / git_trust_anchor_invalid preserves EXIT_POLICY (3).
    for policy_code in ("git_trust_refused", "git_trust_anchor_invalid"):
        err = git_ops.GitError(f"{policy_code}: certificate rejected")
        err.code = policy_code
        rc, code = exit_codes.classify_exception(err)
        assert rc == cli.EXIT_POLICY and code == policy_code


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink refusal test")
@pytest.mark.parametrize("kind", ["valid-symlink", "broken-symlink"])
def test_r2_m9_config_show_refuses_symlinks_with_exit_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    cfg_path = home / "config.json"
    if kind == "valid-symlink":
        target = tmp_path / "real.json"
        target.write_text('{"schema_version": 1, "projects": {}}\n', encoding="utf-8")
        cfg_path.symlink_to(target)
    else:
        cfg_path.symlink_to(tmp_path / "missing-target.json")

    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    rc = cli.main(["config", "show"])
    captured = capsys.readouterr()
    assert rc == cli.EXIT_POLICY == 3, (kind, rc, captured.err)
    assert captured.err.startswith("config_path_unsafe:"), (kind, captured.err)


@pytest.mark.skipif(os.name == "nt", reason="POSIX hook trust test")
def test_r2_m9_hook_unsafe_and_corrupt_vs_missing(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _make_git_repo(tmp_path / "hook-proj")
    agents = project / ".agents"
    agents.mkdir()
    script = agents / "env.sh"
    script.write_bytes(b"export A=1\n")

    assert cli.main(["hook", "approve", str(script)]) == 0
    capsys.readouterr()

    # Corrupt non-JSON registry -> EXIT_POLICY + hook_registry_invalid
    state = isolated_home / hook_trust.STATE_FILE
    state.write_text("{corrupt", encoding="utf-8")
    assert cli.main(["hook", "approve", str(script)]) == cli.EXIT_POLICY
    assert "hook_registry_invalid:" in capsys.readouterr().err

    # Missing fragment -> still EXIT_IO + io_error
    state.unlink()
    script.unlink()
    assert cli.main(["hook", "approve", str(script)]) == cli.EXIT_IO
    assert "io_error:" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# R2-L6: path escaping, update --help epilog, structured bootstrap/build errors
# ---------------------------------------------------------------------------

def test_r2_l6_audit_runner_escapes_embedded_newlines_in_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: object, **_kwargs: object) -> list[object]:
        raise audit_pipeline.AuditInputTooLarge("too large at /tmp/bad\nFORGED_LINE\u202e")

    monkeypatch.setattr(audit_runner, "audit_plans", boom)
    fake_plan = type("Plan", (), {"decl": type("Decl", (), {"name": "skill\nFORGED"})()})()
    errors: list[str] = []
    audit_runner._audit_each([fake_plan], None, scope="scope\nFORGED", errors=errors)  # type: ignore[arg-type,list-item]
    assert len(errors) == 1
    assert "\n" not in errors[0]
    assert "\u202e" not in errors[0]
    assert r"\n" in errors[0]


def test_r2_l6_update_help_includes_state_drift_and_structured_stderr(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["update", "--help"]) == 0
    help_out = capsys.readouterr().out
    assert "5 state drift" in help_out

    # Bootstrap existing config emits machine code `config_exists:` (not legacy `error:`)
    assert cli.main(["bootstrap", "--non-interactive", "--skills-root", str(tmp_path / "skills")]) == 0
    capsys.readouterr()
    rc_exists = cli.main(["bootstrap", "--non-interactive", "--skills-root", str(tmp_path / "skills")])
    err_exists = capsys.readouterr().err
    assert rc_exists == cli.EXIT_CONFIG
    assert err_exists.startswith("config_exists:") and "--force" in err_exists

    # build-ssh / build-https errors emit structured machine codes
    assert cli.main(["config", "build-ssh", "add", "example.test/g"]) == cli.EXIT_CONFIG
    assert capsys.readouterr().err.startswith("invalid_argument:")
    assert cli.main(["config", "build-ssh", "remove", "missing.example/g"]) == cli.EXIT_CONFIG
    assert capsys.readouterr().err.startswith("invalid_argument:")
    assert cli.main(["config", "build-https", "add", "example.test/g"]) == cli.EXIT_CONFIG
    assert capsys.readouterr().err.startswith("invalid_argument:")
    assert cli.main(["config", "build-https", "remove", "missing.example/g"]) == cli.EXIT_CONFIG
    assert capsys.readouterr().err.startswith("invalid_argument:")


def test_r2_l6_cli_init_escapes_control_chars_in_path_errors(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    forged = tmp_path / "bad\nFORGED_LINE"
    rc = cli.main(["init", str(forged)])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_POLICY
    assert "\nFORGED_LINE" not in err
    assert r"\nFORGED_LINE" in err


# ---------------------------------------------------------------------------
# R2-L7: colab-profile.yml paths & derived alias disambiguation in _cmd_init
# ---------------------------------------------------------------------------

def test_r2_l7_colab_workflow_includes_build_repository_glob() -> None:
    workflow = Path(__file__).resolve().parents[1] / ".github/workflows/colab-profile.yml"
    text = workflow.read_text(encoding="utf-8")
    assert text.count('"src/csk/build_repository*.py"') == 2


@pytest.mark.parametrize(
    "dir_name",
    ["claude", "project", "init", "status", "proj-demo", "ses-123", "550e8400-e29b-41d4-a716-446655440000"],
)
def test_r2_l7_init_derived_reserved_alias_disambiguates_and_explicit_refuses(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], dir_name: str
) -> None:
    repo = _make_git_repo(tmp_path / dir_name)

    # Explicit reserved --alias remains a hard EXIT_USAGE (2) refusal.
    rc_explicit = cli.main(["init", str(repo), "--alias", dir_name])
    err_explicit = capsys.readouterr().err
    assert rc_explicit == cli.EXIT_USAGE, (dir_name, rc_explicit, err_explicit)
    assert err_explicit.startswith("project_alias_reserved:"), (dir_name, err_explicit)
    assert not (repo / "Skillfile.json").exists()

    # Omitted --alias auto-disambiguates to a guaranteed valid, non-reserved alias.
    rc_derived = cli.main(["init", str(repo)])
    captured = capsys.readouterr()
    assert rc_derived == cli.EXIT_OK, (dir_name, rc_derived, captured.err)
    doc = json.loads((repo / "Skillfile.json").read_text(encoding="utf-8"))
    written_alias = doc["project"]["alias"]
    assert written_alias != dir_name
    assert cli._project_alias_error(written_alias) is None, written_alias


# ---------------------------------------------------------------------------
# R3-M3, R3-L3, R3-L4: profile compose + --non-interactive, config show parent symlink, init "---"
# ---------------------------------------------------------------------------

def test_r3_m3_profile_compose_name_first_with_interleaved_non_interactive(
    isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Both interleaved forms must normalize to verb-first without argparse rejecting the verb.
    from csk import agent_cli
    assert agent_cli._normalize_argv("profile", ["profile", "--non-interactive", "compose", "demo", "list"]) == [
        "profile", "--non-interactive", "compose", "list", "demo"
    ]
    assert agent_cli._normalize_argv("profile", ["profile", "compose", "--non-interactive", "demo", "list"]) == [
        "profile", "compose", "--non-interactive", "list", "demo"
    ]
    assert agent_cli._normalize_argv("profile", ["profile", "--non-interactive", "compose", "demo", "add", "/tmp/s"]) == [
        "profile", "--non-interactive", "compose", "add", "demo", "/tmp/s"
    ]
    parser = agent_cli.command_parser("profile")
    for argv in (
        ["--non-interactive", "compose", "list", "demo"],
        ["compose", "--non-interactive", "list", "demo"],
        ["compose", "list", "demo", "--non-interactive"],
    ):
        ns = parser.parse_args(argv)
        assert ns.action == "list" and ns.name == "demo"
        assert getattr(ns, "non_interactive", False) is True

    if os.name == "posix":
        # End-to-end through cli.main: parses cleanly to compose list (reaches profile_unknown, not invalid choice).
        for cli_argv in (
            ["profile", "--non-interactive", "compose", "demo", "list"],
            ["profile", "compose", "--non-interactive", "demo", "list"],
        ):
            rc = cli.main(cli_argv)
            captured = capsys.readouterr()
            assert "invalid choice" not in captured.err, (cli_argv, rc, captured.err)
            assert rc == cli.EXIT_USAGE and "profile_unknown" in captured.err and "demo" in captured.err, (
                cli_argv, rc, captured.err
            )


@pytest.mark.skipif(os.name != "posix", reason="symlinks require POSIX")
def test_r3_l3_config_show_refuses_symlinked_parent_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_dir = tmp_path / "real-home"
    real_dir.mkdir(mode=0o700)
    (real_dir / "config.json").write_text('{"schema_version": 1, "skills_root": "/tmp", "projects": {}}\n', encoding="utf-8")
    link_dir = tmp_path / "link-home"
    link_dir.symlink_to(real_dir)
    monkeypatch.setenv("CSK_CONFIG", str(link_dir / "config.json"))
    rc = cli.main(["config", "show"])
    err = capsys.readouterr().err
    assert rc == cli.EXIT_POLICY
    assert err.startswith("config_path_unsafe:")


def test_r3_l4_init_punctuation_only_dir_falls_back_to_repo(
    isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_git_repo(tmp_path / "---")
    # Explicit punctuation-only --alias still refuses.
    rc_explicit = cli.main(["init", str(repo), "--alias=---"])
    assert rc_explicit == cli.EXIT_POLICY
    capsys.readouterr()
    assert not (repo / "Skillfile.json").exists()

    # Omitted --alias falls back cleanly to "repo".
    rc_derived = cli.main(["init", str(repo)])
    captured = capsys.readouterr()
    assert rc_derived == cli.EXIT_OK, captured.err
    doc = json.loads((repo / "Skillfile.json").read_text(encoding="utf-8"))
    assert doc["project"]["alias"] == "repo"
