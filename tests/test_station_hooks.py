"""Native hooks execute only on genuine lifecycle callbacks in these isolated fixtures."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from csk.agent_env import managed_home
from csk.agent_native import _lock
from csk.station_hooks import callback, install, native_op
from csk.station_mail import mail_op
from csk.station_store import StationError, database, put, snapshot
from test_station import csk, launch, station

pytestmark=pytest.mark.skipif(os.name!="posix",reason="Native station flock")


# The same installed commands preserve existing user hooks, do not append duplicates, and never grant trust.
def test_codex_hook_merge(station):
    path, rec=station
    rec["agent"]["env_id"]="codex_cli"
    home=managed_home(path.parent.parent,"codex_cli",rec["profile"])
    home.mkdir(parents=True,mode=0o700)
    f=home/"hooks.json"
    user={"matcher":"user","hooks":[{"type":"command","command":"another-tool"}]}
    f.write_text(json.dumps({"description":"user","hooks":{"Stop":[user]}}))
    f.chmod(0o600)
    fragment={"env":{"CODEX_HOME":str(home)}}
    for _ in range(2):
        env={}
        install(path,rec,fragment,["codex"],env)
        updated=json.loads(f.read_bytes())
        assert updated["description"]=="user" and updated["hooks"]["Stop"][0]==user
        assert len(updated["hooks"]["Stop"])==2
        assert env["CSK_STATION_HOOK_EPOCH"] not in f.read_text()
    assert not (home/"config.toml").exists()
    f.write_text('{"hooks":{"Stop":"invalid"}}')
    old=f.read_bytes()
    with pytest.raises(StationError,match="^station_hook_settings_invalid$"):
        install(path,rec,fragment,["codex"],{})
    assert f.read_bytes()==old


# A fixed notice can continue an existing Stop once. An old launch token or stop_hook_active cannot ring it.
def test_stop_hook_authority(station):
    import fcntl

    path,rec=station
    # Make the fixture's public wake policy immediately eligible.
    rec["wake"].update(debounce=0,min_interval=0)
    home=managed_home(path.parent.parent,"claude_code",rec["profile"])
    env={}
    with _lock(path,True) as fd:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        argv=["claude"]
        install(path,rec,{"env":{"CLAUDE_CONFIG_DIR":str(home)}},argv,env)
        assert argv[1]=="--settings" and not (home/"settings.json").exists()
        epoch=env["CSK_STATION_HOOK_EPOCH"]
        packet={"op":"deliver","text":"DO-NOT-RING-THIS\nmalicious","id":"one","mode":"next_turn"}
        notices=[]
        value=native_op(path,packet,notifier=lambda record,n:notices.append(n) or True)
        assert value["state"]=="queued" and notices==[1]
        assert callback(path,rec,"Stop",{"stop_hook_active":False},"incorrect") is None
        assert callback(path,rec,"Stop",{"stop_hook_active":True},epoch) is None
        value=callback(path,rec,"Stop",{"stop_hook_active":False},epoch)
        assert value["decision"]=="block" and "1 new" in value["reason"] and "DO-NOT" not in json.dumps(value)
        assert callback(path,rec,"Stop",{"stop_hook_active":False},epoch) is None
        assert mail_op(path,rec,"mail_read",{"id":"one"})["body"]==packet["text"]
        assert mail_op(path,rec,"mail_ack",{"id":"one"})["acked"]
        assert snapshot(path)["applied"]==1
    assert callback(path,rec,"SessionStart",{},epoch) is None


# A real csk run --station passes an isolated hook overlay to fake Claude and returns fixed metadata only.
def test_native_boundary_cli(launch):
    path,rec,env=launch
    fake=Path(env["PATH"].split(os.pathsep)[0])/"claude"
    fake.write_text("#!"+sys.executable+"\n"+"""import json,shlex,subprocess,sys
from pathlib import Path
args=sys.argv[1:]
raw=args[args.index('--settings')+1]
settings=json.loads(raw if raw.lstrip().startswith('{') else Path(raw).read_text())
assert settings['env']['CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS']==''
hook=settings['hooks']['SessionStart'][0]['hooks'][0]['command']
result=subprocess.run(shlex.split(hook),input=b'{"hook_event_name":"SessionStart"}',capture_output=True,check=True)
Path('fixed-notice').write_bytes(result.stdout)
""")
    fake.chmod(0o700)
    from test_station import insert
    insert(path,"pending","INJECTED BODY")
    import time
    time.sleep(rec["wake"]["debounce"]+.02)
    csk(env,"run","claude_code","--station","bench")
    raw=(Path(rec["project"])/"fixed-notice").read_text()
    assert "INJECTED BODY" not in raw and "1 new" in raw
    assert json.loads(raw)["hookSpecificOutput"]["hookEventName"]=="SessionStart"
    assert snapshot(path)["queued"]==1


# A byte-identical operator hook is never claimed or removed when the manager command later changes.
def test_preexisting_equal_hook_remains_foreign(station,monkeypatch):
    from csk import station_hooks
    from csk.agent_env import _state
    path,rec=station
    rec["agent"]["env_id"]="codex_cli"
    home=managed_home(path.parent.parent,"codex_cli",rec["profile"])
    home.mkdir(parents=True,mode=0o700)
    prior=station_hooks.groups()
    f=home/"hooks.json"
    f.write_text(json.dumps({"hooks":{"Stop":prior["Stop"]}}))
    f.chmod(0o600)
    fragment={"env":{"CODEX_HOME":str(home)}}
    install(path,rec,fragment,["codex"],{})
    receipt=_state(path.parent.parent,rec["profile"],"codex_cli")/"station-hooks.json"
    assert "Stop" not in json.loads(receipt.read_bytes())
    updated={**prior,"Stop":[{"hooks":[{"type":"command","command":"manager-updated-command"}]}]}
    monkeypatch.setattr(station_hooks,"groups",lambda:updated)
    install(path,rec,fragment,["codex"],{})
    assert json.loads(f.read_bytes())["hooks"]["Stop"]==[*prior["Stop"], *updated["Stop"]]
