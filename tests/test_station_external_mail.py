from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import threading

import pytest

from csk.station import record_for
from csk.station_mail import mail_op, mailbox
from csk.station_store import StationError, create, snapshot

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX local station")


@pytest.fixture
def external(tmp_path):
    plugin = tmp_path / "mail-fixture"
    plugin.write_text("#!" + sys.executable + """
import json,sys
from pathlib import Path
req=json.load(sys.stdin)
assert req["protocol"]=="csk-station-plugin/1" and req["payload"]["address"]=="inbox"
op=req["operation"]
with Path("trace").open("a") as out:
    out.write(op+"\\n")
state=Path("consumed")
if op=="capabilities":
    result=["mail:"+v for v in ("count","list","read","ack","send")]
elif op=="count":
    result={"unread": int(not state.exists())}
elif op=="list":
    result=[] if state.exists() else [{"id":"remote1"}]
elif op=="read":
    result={"id":"remote1","sender":"alice","text":"hello"}
elif op=="ack":
    state.touch()
    result={"id":"remote1","acked": True}
elif op=="send":
    result={"id":"sent1"}
else:
    raise SystemExit(4)
print(json.dumps({"protocol":req["protocol"],"ok":True,"result":result}))
""")
    plugin.chmod(0o700)
    project = tmp_path / "project"
    project.mkdir()
    args = argparse.Namespace(id="ext",profile="role",agent="codex_cli",kind="cli",context_mode="continue",
        model=None,effort=None,runtime=None,mail="external:"+str(plugin),address="inbox",allow_sender=[],
        paused=False,min_interval=0,max_per_hour=20,poll_interval=.1,debounce=.1,project=project)
    # A private project clone is part of the normal station creation contract.
    import subprocess
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    rec = record_for(args)
    return create(tmp_path / "manager", rec), rec, plugin


def test_external_watch_and_replay(external):
    # Only durably imported rows ring. An unacknowledged remote replay retains its local ID.
    path, rec, _ = external
    event = threading.Event()
    plugin = mailbox(path, rec)
    plugin.watch(event, event.set)
    assert event.is_set() and snapshot(path)["queued"] == 1
    (path / "consumed").unlink()
    assert mail_op(path, rec, "mail_status", {}) == {"unread": 1}
    listed = mail_op(path, rec, "mail_list", {})
    item = mail_op(path, rec, "mail_read", {"id": listed[0]["id"]})
    assert item["sender"] == "alice" and item["body"] == "hello"
    assert mail_op(path, rec, "mail_ack", {"id": item["id"]})["acked"]
    assert mail_op(path, rec, "mail_send", {"address":"peer","text":"out"}) == {"id":"sent1"}
    assert (path / "trace").read_text().splitlines().count("read") == 2


def test_external_refuses_incompatible_response(external):
    # A wrong response version never acknowledges, enqueues or creates a remote side effect.
    path, rec, exe = external
    exe.write_text("#!" + sys.executable + "\n" + 'print(\'{"protocol":"other","ok":true,"result":[]}\')\n')
    with pytest.raises(StationError, match="station_plugin_response_invalid"):
        mail_op(path, rec, "mail_list", {})
    assert snapshot(path)["queued"] == 0 and not (path / "consumed").exists()
