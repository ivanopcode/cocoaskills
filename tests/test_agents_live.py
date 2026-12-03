"""Exercise complete protocol exchanges over actual subprocess pipes."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from csk.live_agy import Agy
from csk.live_protocol import ACP, Claude, Codex, Pi, Wire
from csk.station_store import StationError


SERVER = r"""
import json,sys
kind, plant = sys.argv[1:]
def send(**item):
    print(json.dumps(item),flush=True)
initialized = False
for raw in sys.stdin:
    req=json.loads(raw)
    m=req.get("method",req.get("type"))
    id=req.get("id")
    if kind=="codex":
        if m=="initialize":
            send(id=id,result=dict(userAgent="fixture",platformFamily="unix",platformOs="test"))
        elif m=="thread/start":
            send(id=id,result={"thread":{"id":"mine","status":{"type":"idle"}}})
        elif m=="turn/start":
            send(id=id,result={"turn":{"id":"turn1","status":"inProgress"}})
            send(method="turn/completed",params={"turn":{"id":"other" if plant else "turn1","status":"completed"},"threadId":"mine"})
    elif kind=="claude":
        if m=="control_request":
            send(type="control_response",response={"request_id":req["request_id"],"subtype":"success"})
        else:
            send(type="result",subtype="success",is_error=False,session_id="other" if plant else "mine")
    elif kind=="pi":
        if m=="get_state":
            send(type="response",command=m,id=id,success=True,data={"isStreaming":False,"isCompacting":False,"pendingMessageCount":0,"sessionId":"mine"})
        else:
            send(type="response",command=m,id=id,success=True)
            send(type="agent_end")
            if plant:
                break
            send(type="agent_settled")
    elif kind=="agy":
        if not initialized:
            send(event="init",conversation_id="mine",init={"model":"fixture"})
            initialized=True
        send(event="result",result={"conversation_id":"mine", "status":"ERROR" if plant else "SUCCESS"})
    elif kind=="acp":
        if m=="initialize":
            result={"protocolVersion":1,"agentCapabilities":{}}
        elif m=="session/new":
            result={"sessionId":"mine"}
        elif m=="session/prompt":
            result={"stopReason":"cancelled" if plant else "end_turn"}
        send(jsonrpc="2.0",id=id,result=result)
"""


# A matching terminal receipt is necessary. Wrong IDs, a low-level pi end, and an ACP cancel cannot apply the item.
@pytest.mark.parametrize("kind,cls", [("codex", Codex), ("claude", Claude), ("pi", Pi), ("acp", ACP), ("agy", Agy)])
@pytest.mark.parametrize("plant", [False, True])
def test_protocol_turn(tmp_path, kind, cls, plant):
    server = tmp_path / "server.py"
    server.write_text(SERVER)
    with subprocess.Popen([sys.executable, "-I", str(server), kind, "1" if plant else ""], cwd=tmp_path,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        try:
            if os.name != "posix":
                with pytest.raises(StationError, match="^station_named_pipe_unsupported$"):
                    Wire(child)
                assert child.poll() is None
                return
            wire = Wire(child)
            record = {"project": str(tmp_path), "agent": {"model": None, "effort": None}}
            if cls is ACP:
                protocol = cls(wire, record, None, [])
            else:
                protocol = cls(wire, record, "mine" if cls is Claude else None)
            assert protocol.session == ("" if cls is Agy else "mine")
            if plant:
                expected = "station_turn_identity_conflict" if kind in {"codex", "claude"} else (
                    "station_stream_closed" if kind == "pi" else "station_completion_unconfirmed")
                with pytest.raises(StationError, match=expected):
                    protocol.deliver("test turn")
            else:
                protocol.deliver("test turn")
                protocol.deliver("second turn")
        finally:
            child.stdin.close()
            child.wait(timeout=3)


# Enter each persistent runtime via station up. Observe two durable receipts on one native conversation.
@pytest.mark.parametrize("runtime,environment,kind", [
    ("codex-app-server", "codex_cli", "codex"), ("claude-stream-json", "claude_code", "claude"),
    ("pi-rpc", "pi", "pi"), ("acp", "antigravity", "acp"), ("agy-stream-json", "antigravity", "agy")])
def test_live_station_cli(launch, runtime, environment, kind):
    import sys
    from pathlib import Path
    from test_station import csk, eventually
    from csk.station_store import snapshot
    path, record, env = launch
    tools = Path(env["PATH"].split(":")[0])
    binary = tools / {"codex": "codex", "claude": "claude", "pi": "pi", "acp": "agy", "agy": "agy"}[kind]
    server = SERVER.replace("kind, plant = sys.argv[1:]", f"kind, plant = {kind!r}, False")
    if kind == "claude":
        server = server.replace('else "mine"', 'else sys.argv[sys.argv.index("--session-id")+1]')
    binary.write_text("#!" + sys.executable + "\n" + server)
    binary.chmod(0o700)
    csk(env, "env", "config", "set", "isolation", '{"verified":{"' + environment + '":"isolated"}}')
    csk(env, "station", "create", "live", "--project", record["project"], "--profile", "verified",
        "--agent", environment, "--runtime", runtime, "--mail", "none", "--debounce", "0", "--min-interval", "0")
    live = path.parent / "live"
    csk(env, "station", "up", "live")
    try:
        for i in range(2):
            csk(env, "station", "deliver", "live", "--request-id", "letter" + str(i), "fixture")
            eventually(lambda: snapshot(live)["applied"] == i + 1)
    finally:
        csk(env, "station", "down", "live")


from test_station import launch, station
