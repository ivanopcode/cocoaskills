"""Owned loopback server protocol transcript tests with no model or provider access."""
import json
import os
from pathlib import Path
import sys
import textwrap

import pytest

from csk import agent_opencode as api

pytestmark = pytest.mark.skipif(os.name != "posix", reason="station uses a POSIX process group")

FAKE = """
import base64, json, os
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer

class Endpoint(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def send(self, obj, code=200):
        blob=json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Length",str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)
    def authenticated(self):
        pair = ("opencode:" + os.environ["OPENCODE_SERVER_PASSWORD"]).encode()
        if self.headers.get("Authorization") == "Basic " + base64.b64encode(pair).decode(): return True
        self.send({}, 401)
        return False
    def do_GET(self):
        if not self.authenticated(): return
        cfg=json.loads(Path("case.json").read_text())
        if self.path == "/global/health": self.send({"healthy":True,"version":cfg.get("version","1.18.30")})
        elif self.path == "/session/status": self.send(cfg.get("status",{}))
        elif self.path == "/session/ses_one": self.send({"id":"ses_one", "directory":cfg.get("directory",os.getcwd())})
        else: self.send({},404)
    def do_POST(self):
        if not self.authenticated(): return
        item=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path=="/session": self.send({"id":"ses_one"})
        elif self.path=="/session/ses_one/message":
            with open("messages","a") as out: print(json.dumps(item),file=out)
            self.send({"info":{"id":"msg_done","role":"assistant","sessionID":"ses_one"}})
        else: self.send({},404)

# TCPServer binds the numeric loopback address without a reverse DNS lookup before readiness.
with TCPServer(("127.0.0.1", 0), Endpoint) as server:
    print("opencode server listening on http://127.0.0.1:" + str(server.server_address[1]), flush=True)
    server.serve_forever()
"""


@pytest.fixture()
def server(tmp_path, monkeypatch):
    prog = tmp_path / "opencode"
    prog.with_suffix(".py").write_text(textwrap.dedent(FAKE))
    prog.write_text('#!/bin/sh\nexec "$CSK_TEST_PYTHON" -I "$0.py" "$@"\n')
    prog.chmod(0o700)
    record = {"agent": {"env_id": "opencode", "model":"provider/fake", "effort": None}, "project": str(tmp_path),
              "mail": {"plugin":"none"}}
    def plan(*args, protocol_selection, **kwargs):
        protocol_selection.update(model="provider/fake", effort="high")
        return [str(prog)], {"PATH": os.defpath, "CSK_TEST_PYTHON": sys.executable}
    monkeypatch.setattr(api, "launch_plan", plan)
    (tmp_path / "case.json").write_text("{}")
    with (tmp_path / "lease").open("w") as lease:
        runtime = api.open_runtime(record, {}, tmp_path, lease.fileno())
        try:
            yield runtime, tmp_path
        finally:
            assert runtime.stop()


# A fake authenticated server establishes readiness, resumes exactly the named session, and commits each turn once.
def test_server_delivery(server):
    runtime, project = server
    runtime.start()
    assert runtime.status() == "idle"
    assert runtime.deliver("fixture one", "next_turn", None) == "ses_one"
    assert runtime.deliver("fixture two", "next_turn", "ses_one") == "ses_one"
    messages = [json.loads(row) for row in (project / "messages").read_text().splitlines()]
    assert [x["parts"] for x in messages] == [[{"type":"text","text":"fixture one"}],[{"type":"text","text":"fixture two"}]]
    assert all(x["model"] == {"providerID":"provider","modelID":"fake"} and x["variant"] == "high" for x in messages)


# Busy, unknown, foreign-directory and invalid-mode observations cannot deliver a message.
@pytest.mark.parametrize("case,mode,code", [
    ({"status":{"ses_one":{"type":"busy"}}}, "next_turn", "station_not_idle"),
    ({"status":False}, "next_turn", "station_server_response_unknown"),
    ({"directory":"/foreign"}, "next_turn", "station_session_mismatch"),
    ({}, "steer", "station_mode_unsupported"),
])
def test_failed_delivery(server, case, mode, code):
    runtime, project = server
    (project / "case.json").write_text(json.dumps(case))
    runtime.start()
    with pytest.raises(ValueError, match=code):
        runtime.deliver("fixture", mode, "ses_one")
    assert not (project / "messages").exists()


# Version-sensitive idle inference is unavailable on a server with a different contract.
def test_installed_version(server):
    runtime, project = server
    (project / "case.json").write_text('{"version":"1.0.0"}')
    with pytest.raises(ValueError, match="station_server_version_unsupported"):
        runtime.start()
    assert runtime.status() == "down"


def test_read_only_attach_is_scoped_to_protocol_receipts(server):
    # The observer sees only correlated session/phase events. Reading does not submit another turn.
    runtime, project = server
    runtime.start()
    assert "observe:protocol" in runtime.capabilities()
    initial = runtime.observe("", 0)
    assert initial["events"] == []
    assert runtime.deliver("PRIVATE-BODY", "next_turn", None) == "ses_one"
    batch = runtime.observe(initial["epoch"], 0)
    assert [(e["event"], e["session"]) for e in batch["events"]] == [
        ("session.idle", "ses_one"), ("message.assistant.completed", "ses_one")]
    assert "PRIVATE-BODY" not in json.dumps(batch)
    assert runtime.env["OPENCODE_SERVER_PASSWORD"] not in json.dumps([batch, runtime.attach()])
    assert runtime.observe(batch["epoch"], batch["sequence"])["events"] == []
    with pytest.raises(ValueError, match="station_observer_epoch_changed"):
        runtime.observe("retired", 0)
    assert len((project / "messages").read_text().splitlines()) == 1
