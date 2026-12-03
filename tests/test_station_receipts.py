from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import pytest

from csk.station_store import database, snapshot, state
from test_station import csk, eventually, launch, station


# A private body reaches stdin only. Both vendors must supply positive, correlated receipts even after exit zero.
@pytest.mark.parametrize("env_id,vendor", [("pi", "pi"), ("antigravity", "agy")])
def test_private_headless_receipts(launch, env_id, vendor):
    initial, rec, env = launch
    project = Path(rec["project"])
    binary = Path(env["PATH"].split(":")[0]) / vendor
    binary.write_text("#!" + sys.executable + "\n" + '''
import json,sys
from pathlib import Path
args=sys.argv[1:]
body=sys.stdin.read()
with Path("observed").open("a") as stream:
    stream.write(json.dumps([args,body])+"\\n")
def send(**kw): print(json.dumps(kw))
if "--session-id" in args:
    sid=args[args.index("--session-id")+1]
    if not Path("bad").exists():
        send(type="session",cwd=str(Path.cwd()),id=sid)
        send(type="agent_start")
        send(type="message_end",message={"role":"assistant","stopReason":"stop"})
        send(type="agent_end")
else:
    assert json.loads(body)["event"]=="user"
    send(event="init",conversation_id="known",init={"model":"fixture"})
    send(event="result",result={"conversation_id":"other" if Path("bad").exists() else "known","status":"SUCCESS"})
''')
    binary.chmod(0o700)
    csk(env, "env", "config", "set", "isolation", json.dumps({"verified": {env_id: "isolated"}}))
    csk(env, "station", "create", "receipt", "--project", str(project), "--profile", "verified", "--agent", env_id,
        "--mail", "none", "--min-interval", "0", "--debounce", "0")
    path = initial.parent / "receipt"
    csk(env, "station", "up", "receipt")
    try:
        csk(env, "station", "deliver", "receipt", "--request-id", "first", "private example")
        eventually(lambda: snapshot(path)["applied"] == 1)
        (project / "bad").touch()
        csk(env, "station", "deliver", "receipt", "--request-id", "second", "private example")
        eventually(lambda: snapshot(path)["last_error"] == "station_turn_unconfirmed")
        assert snapshot(path)["unknown"] == 1 and snapshot(path)["applied"] == 1
        for args, body in map(json.loads, (project / "observed").read_text().splitlines()):
            assert "private example" in body and "private example" not in json.dumps(args)
    finally:
        csk(env, "station", "down", "receipt")


# The dispatcher cannot accept a new plugin identity or a bare acknowledgement for an existing session.
@pytest.mark.parametrize("reply", ["different", None, "original"])
def test_external_identity_is_immutable(station, reply):
    from types import SimpleNamespace
    import time
    from csk.station_host import Host
    from csk.station_store import enqueue, reserve, put
    path, rec = station
    with database(path) as db:
        put(db, "session", "original")
        enqueue(db, "one", "payload", "next_turn", "control", "")
    with database(path) as db:
        batch = reserve(db, rec, time.time() + 1)
    Host(path, rec, SimpleNamespace(deliver=lambda *_: reply)).turn(batch, "original")
    with database(path) as db:
        assert state(db, "session") == "original"
    assert snapshot(path)["applied"] == (1 if reply == "original" else 0)
    assert snapshot(path)["unknown"] == (0 if reply == "original" else 1)


# Rollover replaces only manager-owned hook commands and leaves a reusable ownership receipt.
def test_codex_hook_rollover(station, monkeypatch):
    from csk import agent_env, station_hooks
    path, rec = station
    rec["agent"]["env_id"] = "codex_cli"
    root = path.parent.parent
    home = agent_env.managed_home(root, "codex_cli", rec["profile"])
    home.mkdir(parents=True, mode=0o700)
    fragment = {"env": {"CODEX_HOME": str(home)}}
    user = {"hooks": [{"type": "command", "command": "user-tool"}]}
    (home / "hooks.json").write_text(json.dumps({"hooks": {"Stop": [user]}}))
    for cmd in ("old-tool", "new-tool", "new-tool"):
        group = {"Stop": [{"hooks": [{"type": "command", "command": cmd}]}]}
        monkeypatch.setattr(station_hooks, "groups", lambda: group)
        station_hooks.install(path, rec, fragment, ["codex"], {})
        receipt = agent_env._state(root, rec["profile"], "codex_cli") / "station-hooks.json"
        assert json.loads(receipt.read_bytes()) == group
        assert json.loads((home / "hooks.json").read_bytes())["hooks"]["Stop"] == [user, *group["Stop"]]


# A pre-spawn reservation rejection cannot publish an active PID or call the external runtime.
def test_reservation_failure_before_start(launch, monkeypatch):
    import io
    from types import SimpleNamespace
    from csk import station_host, agent_process_lease
    from csk.station_store import create, StationError
    path, rec, env = launch
    for key in ("CSK_CONFIG", "PATH"):
        monkeypatch.setenv(key, env[key])
    rec = {**rec, "id": "unstarted", "mail": {"plugin": "none", "address": "unstarted"}, "runtime": "claude-stream-json"}
    target = create(path.parent.parent, rec)
    def forbidden():
        raise AssertionError("runtime was invoked before reservation")
    monkeypatch.setattr(station_host, "make_runtime", lambda *_: SimpleNamespace(stop=forbidden, start=forbidden))
    def refuse(*args, **kwargs):
        raise StationError("reservation_fixture_refusal")
    monkeypatch.setattr(agent_process_lease, "station_reservation", refuse)
    with pytest.raises(StationError, match="reservation_fixture_refusal"):
        station_host.serve(target, io.BytesIO())
    with database(target) as db:
        assert not state(db, "active")


# POSIX refuses overflow while the child is live. An unsupported transport leaves the pipes untouched.
@pytest.mark.parametrize("pipe_platform", ["posix", "nt"] if os.name == "posix" else [os.name])
def test_headless_output_bound(tmp_path, monkeypatch, pipe_platform):
    import subprocess
    from unittest.mock import Mock
    from csk import station_pipes
    from csk.station_store import StationError

    if pipe_platform != os.name:
        platform_os = Mock(wraps=os)
        platform_os.name = pipe_platform
        monkeypatch.setattr(station_pipes, "os", platform_os)
    monkeypatch.setattr(station_pipes, "MAX_RECEIPT", 2048)
    program = """
import sys, time
payload = sys.stdin.buffer.read()
if payload == b'control':
    sys.stdout.buffer.write(payload)
else:
    sys.stdout.buffer.write(b'x' * 4096)
    sys.stdout.buffer.flush()
    time.sleep(20)
"""
    with subprocess.Popen([sys.executable, "-I", "-c", program],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=tmp_path) as child:
        try:
            if pipe_platform == "posix":
                with pytest.raises(StationError, match="^station_result_oversize$"):
                    station_pipes.exchange_turn(child, b"synthetic")
                assert child.poll() is None
            else:
                with pytest.raises(StationError, match="^station_named_pipe_unsupported$"):
                    station_pipes.exchange_turn(child, b"synthetic")
                assert child.poll() is None
                stdout, _ = child.communicate(b"control", timeout=5)
                assert child.returncode == 0 and stdout == b"control"
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=3)


# Output overflow stops the offending child; explicit reconciliation can retry through the same live host.
def test_headless_overflow_retry(launch):
    path, rec, env = launch
    target = Path(env["PATH"].split(":")[0]) / "claude"
    target.write_text("#!" + sys.executable + "\n" + '''
import json,sys,time
from pathlib import Path
sys.stdin.read()
if not Path("ready").exists():
    sys.stdout.buffer.write(b'x' * (9 * 1024 * 1024))
    sys.stdout.buffer.flush()
    time.sleep(30)
else:
    print(json.dumps({"type":"result","subtype":"success","is_error":False,"session_id":"verified"}))
''')
    target.chmod(0o700)
    csk(env, "station", "up", "bench")
    try:
        csk(env, "station", "deliver", "bench", "--request-id", "recover", "example")
        eventually(lambda: snapshot(path)["last_error"] == "station_turn_unconfirmed")
        csk(env, "station", "pause", "bench")
        (Path(rec["project"]) / "ready").touch()
        csk(env, "station", "reconcile", "bench", "--item", "recover", "--if-attempt", "1", "--outcome", "retry",
            "--checked-effects", "--evidence", "fixture-no-effect")
        csk(env, "station", "resume-mail", "bench")
        eventually(lambda: snapshot(path)["applied"] == 1)
        assert snapshot(path)["unknown"] == 0
    finally:
        csk(env, "station", "down", "bench")


# The role selected by the operator controls headless permission argv. Mail text cannot select a mode.
def test_headless_uses_role_permission(launch):
    path, rec, env = launch
    csk(env, "env", "config", "set", "permissions.verified", "yolo")
    csk(env, "station", "up", "bench")
    try:
        csk(env, "station", "deliver", "bench", "--request-id", "policy", "ordinary mail")
        eventually(lambda: snapshot(path)["applied"] == 1)
        argv = json.loads((Path(rec["project"]) / "turns").read_text().splitlines()[0])[0]
        assert argv.count("--dangerously-skip-permissions") == 1 and "ordinary mail" not in argv
    finally:
        csk(env, "station", "down", "bench")
