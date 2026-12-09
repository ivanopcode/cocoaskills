from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
import subprocess
import sys

import pytest

from csk.station_control import module_argv
from test_agent_run import command, executable, role


# A failed trust-root lookup must never execute a PATH-only candidate.
def test_external_command_resolution(tmp_path, role):
    _, _, env = role
    args = ["literal argument", "--untouched"]
    program = "import json,sys; print(json.dumps(sys.argv[1:]))"
    if os.name == "nt":
        # A renamed base interpreter supplies a real PE provider for CreateProcess.
        interpreter = Path(getattr(sys, "_base_executable", sys.executable)).resolve(strict=True)
        shutil.copy2(interpreter, tmp_path / "tools/csk-reporter.exe")
        env["PATH"] = os.pathsep.join((env["PATH"], str(interpreter.parent)))
        env["PYTHONHOME"] = sys.base_prefix
        provider_args = ["-c", program, *args]
    else:
        executable(tmp_path, "csk-reporter", program)
        provider_args = args
    blocked = command(env, "reporter", "literal argument", check=False)
    assert blocked.returncode and "subcommand_provider_untrusted" in blocked.stderr and not blocked.stdout
    command(env, "env", "config", "set", "provider_directories", json.dumps([str(tmp_path / "tools")]))
    allowed = command(env, "reporter", *provider_args)
    assert json.loads(allowed.stdout) == args


# A noninteractive login leaves the home absent. The attended fake vendor gets only its managed target.
@pytest.mark.skipif(os.name != "posix", reason="POSIX pseudo-terminal fixture")
def test_login_terminal_and_metadata(tmp_path, role):
    import pty
    source, root, env = role
    env.pop("CI", None)
    env.pop("GITHUB_ACTIONS", None)
    command(env, "profile", "install", str(source))
    refused = command(env, "env", "login", "codex_cli", "--profile", "dev", check=False)
    assert refused.returncode == 2 and "environment_login_interactive_required" in refused.stderr
    assert not (root / "environments/homes/dev/codex_cli").exists()
    command(env, "env", "config", "set", "isolation", '{"dev":{"codex_cli":"isolated"}}')
    command(env, "env", "resolve", "codex_cli", "--profile", "dev", "--repair", "--format", "json")
    executable(tmp_path, "codex", """import os,sys
from pathlib import Path
assert sys.argv[1:] == ['login'] and Path.cwd().name.startswith('csk-login-')
with os.fdopen(os.open(Path(os.environ['CODEX_HOME']) / 'auth.json', os.O_CREAT|os.O_WRONLY|os.O_EXCL,0o600),'w') as out:
    out.write('fixture')
""")
    master, slave = pty.openpty()
    try:
        result = subprocess.run(module_argv("csk.__main__", "env", "login", "codex_cli", "--profile", "dev"),
                                env=env, stdin=slave, stdout=slave, stderr=subprocess.PIPE, timeout=10)
        assert result.returncode == 0, result.stderr
        assert json.loads(os.read(master, 4096))["login"] == "present"
    finally:
        os.close(slave)
        os.close(master)
    assert not (Path(env["HOME"]) / ".codex/auth.json").exists()


# MCP facade pulls the chosen backend, and a transport cannot be smuggled into an ordinary mailbox record.
@pytest.mark.skipif(os.name != "posix", reason="mail facade test creates a local Unix station")
def test_mail_facade(tmp_path, role):
    from csk.station_store import load
    from csk.station_mail import mail_op
    _, root, env = role
    repo = tmp_path / "project"
    subprocess.run(["git", "init", "-q", str(repo)], check=True, env=env)
    argv = ["--project", str(repo), "--agent", "pi", "--profile", "dev"]
    command(env, "station", "create", "one", *argv, "--mail", "mcp", "--mail-backend", "file-queue")
    path = root / "stations/one"
    rec = load(path)
    assert rec["mail"] == {"plugin": "mcp", "backend": "file-queue", "address": "one"}
    assert mail_op(path, rec, "mail_status", {})["unread"] == 0
    rejected = command(env, "station", "create", "bad", *argv, "--mail", "none", "--mail-backend", "a2a", check=False)
    assert rejected.returncode and "station_mail_invalid" in rejected.stderr and not (root / "stations/bad").exists()


# Node custody is a named owner-dependent stub. Refusal never reads stdin or establishes a node directory.
def test_node_enrolment_refuses_before_input(tmp_path, role, capsys):
    from csk import cli
    from unittest.mock import patch
    _, root, env = role
    with patch.dict(os.environ, env, clear=True), patch("sys.stdin.read", side_effect=AssertionError("read forbidden")):
        assert cli.main(["env", "credential", "enrol", "claude_code", "--node", "lab", "--token-stdin"]) == 2
    assert "credential_node_custody_stub" in capsys.readouterr().err
    assert not (root / "auth").exists()


# A launcher that exits before the actual agent must not leave an untracked home behind.
def test_detached_native_route_refuses_before_provision(role):
    _, root, env = role
    res = command(env, "run", "claude_code", "--profile", "dev", "--", "--bg", check=False)
    expected = "environment_detached_lease_unverified" if os.name == "posix" else "environment_platform_unsupported"
    assert res.returncode == (3 if os.name == "posix" else 2) and expected in res.stderr
    assert not (root / "environments").exists()

# Optional secret and control transports expose their exact pending-owner refusal without creating state.
def test_unqualified_transports_cannot_report_success(tmp_path):
    from csk.agent_models import validate
    from csk.live_runtime import open_runtime
    with pytest.raises(ValueError, match="^profile_provider_keyring_stub$"):
        validate({"schema_version": 1, "providers": {"pi": {"test": {
            "endpoint": "https://test.example", "keyring": "fixture-ref", "models": ["demo"]}}}})
    with pytest.raises(ValueError, match="^station_muse_idle_evidence_stub$"):
        open_runtime({"runtime": "muse-session-message"}, {}, tmp_path, lease_fd=-1)
    assert list(tmp_path.iterdir()) == []


# Unknown provider names and malformed new command arguments cannot echo user-supplied credential-like values.
def test_unknown_provider_and_parser_redaction(role):
    _, _, env = role
    for argv in (["private-marker-unknown", "--token", "private-marker-value"],
                 ["env", "resolve", "--private-marker-option", "private-marker-value"]):
        result = command(env, *argv, check=False)
        assert result.returncode and "private-marker" not in result.stdout + result.stderr
