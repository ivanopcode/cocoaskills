"""Structured live control against two real child processes speaking fixture protocols."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from csk.live_protocol import Codex, Pi, Wire
from csk.station_busy import BusyControl
from csk.station_runtime import frame
from csk.station_store import StationError, database, put, reserve, snapshot
from test_station import station, eventually

SERVER = r"""
import json,sys
kind,plant=sys.argv[1:]
def send(**v): print(json.dumps(v), flush=True)
for raw in sys.stdin:
    r=json.loads(raw)
    m=r.get("method",r.get("type"))
    i=r.get("id")
    if kind=="codex":
        if m=="initialize": send(id=i,result=dict(userAgent="fixture",platformFamily="unix",platformOs="test"))
        if m=="thread/start": send(id=i,result={"thread":{"id":"mine","status":{"type":"idle"}}})
        if m=="turn/start": send(id=i,result={"turn":{"id":"active","status":"inProgress"}})
        if m=="turn/steer":
            assert r["params"]["expectedTurnId"]=="active" and r["params"]["threadId"]=="mine"
            assert "untrusted" in r["params"]["input"][0]["text"]
            send(id=i,result={"turnId":"other" if plant=="stale" else "active"})
            send(method="turn/completed",params={"threadId":"mine","turn":{"id":"active","status":"completed"}})
        if m=="turn/interrupt":
            assert r["params"]=={"threadId":"mine","turnId":"active"}
            send(method="turn/completed",params={"threadId":"mine","turn":{"id":"active","status":"completed" if plant=="stale" else "interrupted"}})
            send(id=i,result={})
    if kind=="pi":
        if m=="get_state":
            send(type="response",command=m,id=i,success=True,data=dict(sessionId="mine",pendingMessageCount=0,isCompacting=False,isStreaming=False))
        if m=="prompt":
            send(type="agent_start")
            send(type="response",id=i,command=m,success=True)
        if m=="steer":
            assert "untrusted" in r["message"]
            send(type="response",id=i,command=m,success=True)
            send(type="message_end",message={"role":"user","content":[{"type":"text","text":"wrong" if plant=="stale" else r["message"]}]})
            send(type="agent_settled")
        if m=="abort":
            send(type="message_end",message={"role":"assistant","stopReason":"stop" if plant=="stale" else "aborted"})
            send(type="agent_settled")
            send(type="response",id=i,command=m,success=True)
"""


# Each adjustment is bound to a live epoch and matching receipt. The plant changes only
# the turn ID, cancellation outcome or consumed message and must leave the request unknown.
@pytest.mark.skipif(os.name!="posix",reason="Anonymous POSIX pipes")
@pytest.mark.parametrize("kind",["pi","codex"])
@pytest.mark.parametrize("mode",["steer","interrupt"])
@pytest.mark.parametrize("plant",["good","stale"])
def test_busy_receipts(station,tmp_path,kind,mode,plant):
    path, rec = station
    rec["busy_modes"]=[mode]
    busy=BusyControl(path,rec)
    fixture=tmp_path/"fixture.py"
    fixture.write_text(SERVER)
    with subprocess.Popen([sys.executable,"-I",str(fixture),kind,plant],stdin=subprocess.PIPE,stdout=subprocess.PIPE,bufsize=0) as child:
        try:
            proto=(Codex if kind=="codex" else Pi)(Wire(child),rec,None)
            proto.busy=busy
            failure=[]
            def turn():
                try: proto.deliver("first")
                except Exception as exc: failure.append(str(exc))
            with pytest.raises(StationError,match="^station_busy_target_unknown$"):
                busy.submit("late","second",mode)
            worker=threading.Thread(target=turn)
            worker.start()
            try:
                eventually(lambda:busy.active)
                assert busy.submit("op","second",mode)["state"]=="unknown"
                with pytest.raises(StationError,match="^station_request_conflict$"):
                    busy.submit("op","changed",mode)
                worker.join(5)
                assert not worker.is_alive()
            finally:
                if worker.is_alive():
                    child.terminate()
                    worker.join(4)
            status=snapshot(path)
            if plant=="stale":
                assert failure==["station_busy_control_unknown"]
                assert status["unknown"]==1 and status["applied"]==0 and status["queued"]==0
            elif mode=="steer":
                assert not failure and status["applied"]==1 and status["queued"]==0
                assert busy.submit("op","second",mode)["state"]=="applied"
            else:
                assert not failure and status["queued"]==1 and status["applied"]==0
                with database(path) as db:
                    put(db,"paused","1")
                with database(path) as db:
                    assert reserve(db,rec,time.time()+3)==[]
                    put(db,"paused","0")
                with database(path) as db:
                    batch=reserve(db,rec,time.time()+3)
                assert [r["id"] for r in batch]==["op"] and json.loads(frame(rec,batch).split("\n",1)[1])[0]["text"]=="second"
        finally:
            child.stdin.close()
            child.wait(timeout=5)


# A station needs opt-in and active correlation. Paused or disabled controls do not allocate queue entries.
def test_busy_policy(station):
    path,rec=station
    busy=BusyControl(path,rec)
    busy.begin("s","t")
    with pytest.raises(StationError,match="^station_mode_unsupported$"):
        busy.submit("disabled","reason","interrupt")
    rec["busy_modes"]=["steer"]
    with database(path) as db: put(db,"paused","1")
    with pytest.raises(StationError,match="^station_paused$"):
        busy.submit("paused","text","steer")
    assert snapshot(path)["unknown"]==snapshot(path)["queued"]==0


# Real CLI and socket: interruption targets the first active turn and delivers the text only to its successor.
def test_interrupt_through_host(launch):
    from test_station import csk
    path, rec, env = launch
    project = Path(rec["project"])
    fake = Path(env["PATH"].split(os.pathsep)[0]) / "codex"
    fake.write_text("#!"+sys.executable+"\n"+r"""import json,sys
from pathlib import Path
seq=0
def emit(**r): print(json.dumps(r),flush=True)
for line in sys.stdin:
    q=json.loads(line)
    m=q.get('method')
    if m=='initialize': emit(id=q['id'],result={'userAgent':'fixture','platformFamily':'unix','platformOs':'test'})
    elif m=='thread/start': emit(id=q['id'],result={'thread':{'id':'s','status':{'type':'idle'}}})
    elif m=='turn/start':
        seq+=1
        with Path('busy-writes').open('a') as out: out.write(json.dumps(q['params']['input'])+'\n')
        emit(id=q['id'],result={'turn':{'id':str(seq),'status':'inProgress'}})
        if seq==2: emit(method='turn/completed',params={'threadId':'s','turn':{'id':'2','status':'completed'}})
    elif m=='turn/interrupt':
        assert q['params']=={'threadId':'s','turnId':'1'}
        emit(id=q['id'],result={})
        emit(method='turn/completed',params={'threadId':'s','turn':{'id':'1','status':'interrupted'}})
""")
    fake.chmod(0o700)
    csk(env,"env","config","set","isolation",'{"verified":{"codex_cli":"isolated"}}')
    csk(env,"station","create","active","--agent","codex_cli","--runtime","codex-app-server","--allow-busy","interrupt",
        "--project",str(project),"--profile","verified","--mail","none","--debounce","0","--min-interval","0")
    active=path.parent/"active"
    csk(env,"station","up","active")
    try:
        rc=csk(env,"station","deliver","active","--mode","interrupt","--request-id","early","x",check=False)
        assert rc.returncode==1 and "station_busy_target_unknown" in rc.stderr
        csk(env,"station","deliver","active","--request-id","first","one")
        eventually((project/"busy-writes").exists)
        forbidden=csk(env,"station","deliver","active","--mode","steer","--request-id","bad","ignored",check=False)
        assert forbidden.returncode==1 and "station_mode_unsupported" in forbidden.stderr
        csk(env,"station","deliver","active","--mode","interrupt","--request-id","replace","two")
        eventually(lambda:snapshot(active)["applied"]==2)
        csk(env,"station","deliver","active","--mode","interrupt","--request-id","replace","two")
        writes=[json.loads(line)[0]["text"] for line in (project/"busy-writes").read_text().splitlines()]
        assert [json.loads(w.split("\n",1)[1])[0]["id"] for w in writes]==["first","replace"]
        with database(active) as db:
            assert db.execute("SELECT count(*) FROM events WHERE kind='interrupt_followup'").fetchone()[0]==1
    finally:
        csk(env,"station","down","active")


from test_station import launch
