import json
import os
from pathlib import Path
import subprocess
import time
import sys
import zipfile

import pytest

from test_agent_run import command, executable, role
from csk.station_control import module_argv


# External reservation replay, refused release, explicit break, and terminal replay preserve one binding/event.
@pytest.mark.skipif(os.name != "posix", reason="launch requires a materialized POSIX profile")
def test_reservation_lifetime(role):
    source, root, env = role
    command(env, "profile", "install", str(source))
    row = json.loads(command(env, "env", "resolve", "claude_code", "--profile", "dev", "--repair", "--format", "json").stdout)
    pin = row["profile"]["lock_sha256"]
    holder = {"kind": "prepared", "launcher": "curator-run", "request_id": "r1", "manager_id": "manager",
              "manager_registered_at": "2026-10-27T00:00:00Z", "werkstatt": None, "session": None, "generation": None, "process": None}
    acquire = ["env", "lease", "acquire", "--env", "claude_code", "--profile", "dev",
               "--lock-sha256", pin, "--request-id", "r1", "--holder", json.dumps(holder)]
    a = json.loads(command(env, *acquire).stdout)
    assert a["reason"] == "acquired" and a["result"]["changed"]
    ident = a["result"]["lease"]["lease_id"]
    assert not json.loads(command(env, *acquire).stdout)["result"]["changed"]
    release = json.loads(command(env, "env", "lease", "release", "--lease", ident, check=False).stdout)
    assert release["code"] == "environment_lease_release_unconfirmed"
    breaker = ["env", "lease", "break", "--lease", ident, "--if-revision", "1", "--reason", "Fixture ended."]
    bad = json.loads(command(env, *breaker, check=False).stdout)
    assert bad["reason"] == "operator_confirmation_required" and not (root/"state/home-leases/v1/events").exists()
    assert json.loads(command(env, *breaker, "--operator").stdout)["reason"] == "broken"
    replay = json.loads(command(env, *acquire).stdout)
    assert replay["reason"] == "already_broken" and replay["result"]["changed"] is False
    assert len(list((root / "state/home-leases/v1/events").iterdir())) == 1


# A direct process closing inherited handles still blocks another native launch until the exact incarnation terminates.
@pytest.mark.skipif(os.name != "posix", reason="launch requires a materialized POSIX profile")
def test_vendor_closes_lease_fds(role, tmp_path):
    source, root, env = role
    command(env, "profile", "install", str(source))
    ready = tmp_path / "ready"
    release = tmp_path / "release"
    env.update(READY=str(ready), RELEASE=str(release))
    executable(tmp_path, "claude", """import os,time
from pathlib import Path
os.closerange(3, 2048)
Path(os.environ["READY"]).touch()
while not Path(os.environ["RELEASE"]).exists(): time.sleep(.02)
""")
    argv = ["run", "claude_code", "--profile", "dev", "--permissions", "native"]
    with subprocess.Popen(module_argv("csk.__main__", *argv), env=env, stderr=subprocess.PIPE) as child:
        try:
            stop = time.monotonic() + 45
            while not ready.exists() and child.poll() is None and time.monotonic() < stop:
                time.sleep(.02)
            assert ready.exists(), child.stderr.read() if child.poll() is not None else "no fake-process readiness before deadline"
            attempt = command(env, *argv, "--check", check=False)
            assert attempt.returncode and "environment_home_leased" in attempt.stderr
        finally:
            release.touch()
            child.wait(timeout=3)
    assert command(env, *argv, "--check").returncode == 0


# Request syntax and the unavailable authority both refuse before reading or creating any manager state.
@pytest.mark.parametrize(("argv", "exit_code", "code", "reason"), [
    (["list", "--profile", "bad selector"], 2, "usage", "invalid_selector"),
    (["bind", "--lease", "fixture", "--if-revision", "1", "--holder", "{}"], 2, "usage", "invalid_holder"),
    (["release", "--lease", "fixture"], 1, "environment_lease_authority_refused", "authority_unavailable"),
    (["list", "--profile", "fixture"], 1, "environment_lease_authority_refused", "authority_unavailable"),
])
def test_unavailable_external_authority(tmp_path, monkeypatch, capsys, argv, exit_code, code, reason):
    from types import SimpleNamespace
    from csk import agent_leases, cli

    root = tmp_path / "manager"
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setattr(agent_leases, "os", SimpleNamespace(name="nt"))
    assert cli.main(["env", "lease", *argv]) == exit_code
    output = capsys.readouterr()
    assert output.err == ""
    assert json.loads(output.out) == {
        "schema_version": 1, "operation": argv[0], "ok": False, "exit": exit_code,
        "code": code, "reason": reason, "result": None,
        "details": {"lease_id": None, "revision": None, "holders": [], "count": 0},
    }
    assert not root.exists()

# A prepared holder is valid on the wire but cannot identify a bound process.
@pytest.mark.parametrize(("kind", "expected"), [("prepared", "invalid_holder"), ("bound", "authority_unavailable")])
def test_bind_validates_holder_kind_before_authority(tmp_path, monkeypatch, capsys, kind, expected):
    from types import SimpleNamespace
    from csk import agent_leases, cli

    with zipfile.ZipFile(Path(__file__).parent / "fixtures/agent_vectors/corpus.zip") as corpus:
        pairs = json.loads(corpus.read("home-leases-v1/schema-cases.json"))["pairs"]
    holder = next(row["positive"] for row in pairs if row["name"] == f"holder-{kind}-missing-kind")
    root = tmp_path / "machine"
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setattr(agent_leases, "os", SimpleNamespace(name="nt"))
    rc = cli.main(["env", "lease", "bind", "--lease", "fixture", "--if-revision", "1", "--holder", holder])
    response = json.loads(capsys.readouterr().out)
    assert (rc, response["code"], response["reason"]) == (
        (2, "usage", expected) if kind == "prepared" else (1, "environment_lease_authority_refused", expected)
    )
    assert response["result"] is None and not root.exists()
