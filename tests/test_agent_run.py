from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

import pytest

from csk.station_control import module_argv


def command(env, *args, check=True, cwd=None):
    p = subprocess.run(module_argv("csk.__main__", *args), env=env, cwd=cwd, text=True, capture_output=True, timeout=20)
    if check:
        assert p.returncode == 0, (p.stdout, p.stderr)
    return p


@pytest.fixture
def role(tmp_path):
    src = tmp_path / "role"
    src.mkdir()
    pkg = {"schema_version": 1, "name": "dev", "version": "1.0.0"}
    (src / "agent-context.json").write_text(json.dumps(pkg))
    home = tmp_path / "user"
    home.mkdir(mode=0o700)
    mgr = tmp_path / "manager"
    mgr.mkdir(mode=0o700)
    (tmp_path / "tools").mkdir()
    return src, mgr, {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "CSK_CONFIG": str(mgr/"config.json"),
                      "CSK_SYSTEM_CONFIG": str(tmp_path/"system"), "PATH": os.pathsep.join((str(tmp_path/"tools"), os.defpath))}


def executable(tmp_path, name, code):
    path = tmp_path / "tools" / name
    path.write_text("#!" + sys.executable + "\n" + code)
    path.chmod(0o700)


# Verify the observed child and exit status, memberwise precedence, native suffix and the locked refusal before exec.
@pytest.mark.skipif(os.name != "posix", reason="launch requires a materialized POSIX profile")
def test_run_native_receipt(tmp_path, role):
    src, mgr, env = role
    (src / "agent-models.json").write_text(json.dumps({"schema_version": 1, "models": {"claude_code": {"model": "profile-model"}}}))
    (mgr / "launch-defaults.json").write_text(json.dumps({"schema_version": 1, "defaults": {
        "claude_code": {"model": "machine-model", "effort": "medium"}}}))
    executable(tmp_path, "claude", "import os,sys,json\nfrom pathlib import Path\na=sys.argv[1:]\n"
               "pin=json.loads(Path(a[1]).read_text()) if a[:1]==['--settings'] else None\n"
               "print(json.dumps([a,os.environ['CLAUDE_CONFIG_DIR'],pin]))\nsys.exit(17)")
    command(env, "profile", "install", str(src), cwd=tmp_path)
    row = command(env, "run", "claude_code", "--profile", "dev", "--permissions", "native", "--", "two words", check=False, cwd=tmp_path)
    assert row.returncode == 17, row.stderr
    argv, home, pin = json.loads(row.stdout)
    # Every Claude launch carries the managed --settings escalation pin first.
    assert argv[0] == "--settings" and not Path(argv[1]).exists()
    assert pin == {"env": {"CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS": ""}}
    assert argv[2:] == ["--model", "profile-model", "--effort", "medium", "two words"]
    assert Path(home).is_relative_to(mgr)
    row = command(env, "run", "claude_code", "--profile", "dev", "--effort", "low", "--", "--model", "user", check=False, cwd=tmp_path)
    assert row.returncode == 17
    assert json.loads(row.stdout)[0][2:] == ["--effort", "low", "--model", "user"]
    Path(env["CSK_SYSTEM_CONFIG"]).write_text(json.dumps({"schema_version": 2, "locked": ["environments.permissions"],
                                                          "environments": {"permissions": {"dev": "native"}}}))
    # A child process never inherits owner custody from ambient PYTEST_CURRENT_TEST, so the
    # user-owned temp system config is refused as untrusted before exec ...
    row = command(env, "run", "claude_code", "--profile", "dev", "--permissions", "yolo", check=False, cwd=tmp_path)
    assert row.returncode == 3 and "system_config_untrusted" in row.stderr and not row.stdout
    # ... and with the explicit in-process test-mode hook the locked permissions refusal still applies.
    source = str(Path(__file__).resolve().parents[1] / "src")
    hooked = [sys.executable, "-I", "-c",
              f"import runpy,sys; sys.path.insert(0,{source!r}); from csk import config; "
              "config.set_system_config_test_mode(True); runpy.run_module('csk.__main__',run_name='__main__')",
              "run", "claude_code", "--profile", "dev", "--permissions", "yolo"]
    row = subprocess.run(hooked, env=env, cwd=tmp_path, text=True, capture_output=True, timeout=20)
    assert row.returncode == 3 and "environment_permissions_locked" in row.stderr and not row.stdout


# An addressed native queue needs a live binding and a unique new session in the selected Muse registry.
@pytest.mark.skipif(os.name != "posix", reason="launch requires a materialized POSIX profile")
def test_native_muse_target_and_down(tmp_path, role):
    src, mgr, env = role
    repo = tmp_path / "project"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], env=env, check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=qa@example.test",
                    "commit", "-q", "--allow-empty", "-m", "Fixture root"], env=env, check=True)
    session = str(uuid.uuid4())
    executable(tmp_path, "muse", """import json,os,sys,time
from pathlib import Path
project=Path(os.environ["TEST_PROJECT"])
alive=project/"alive"
if sys.argv[1:3] == ["sessions","--json"]:
    print(json.dumps({"sessions":[{"sessionId":os.environ["TEST_ID"]}] if alive.exists() else []}))
elif sys.argv[1:3] == ["session-message","send"]:
    (project/"delivered").write_text(sys.stdin.read())
else:
    alive.touch()
    while not (project/"release").exists(): time.sleep(.02)
""")
    env.update(TEST_PROJECT=str(repo), TEST_ID=session)
    command(env, "profile", "install", str(src))
    command(env, "env", "config", "set", "isolation", '{"dev":{"muse":"isolated"}}')
    command(env, "station", "create", "native", "--agent", "muse", "--project", str(repo), "--profile", "dev", "--mail", "none")
    with subprocess.Popen(module_argv("csk.__main__", "run", "muse", "--station", "native", "--", "exec", "--session-id", session),
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as native:
        try:
            until = time.monotonic() + 10
            while not (repo / "alive").exists() and native.poll() is None and time.monotonic() < until:
                time.sleep(.02)
            assert (repo / "alive").exists(), native.stderr.read() if native.poll() is not None else "startup timeout"
            wrong = command(env, "station", "deliver", "native", "--native-session", str(uuid.uuid4()), "no", check=False)
            assert wrong.returncode and "station_native_target_unconfirmed" in wrong.stderr and not (repo/"delivered").exists()
            receipt = command(env, "station", "deliver", "native", "--native-session", session, "hello")
            assert json.loads(receipt.stdout)["state"] == "submitted" and '"hello"' in (repo/"delivered").read_text()
        finally:
            (repo / "release").touch()
            native.wait(timeout=3)
    down = command(env, "station", "deliver", "native", "--native-session", session, "later", check=False)
    assert down.returncode and "station_native_session_down" in down.stderr
