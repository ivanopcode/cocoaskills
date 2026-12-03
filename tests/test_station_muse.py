"""Exact MSP receipts and local station start against offline fake Muse."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from csk.live_muse import MSP
from csk.live_protocol import Wire
from csk.station_store import StationError, snapshot
from test_station import csk, eventually, launch, station

pytestmark=pytest.mark.skipif(os.name!="posix",reason="Private stdio host")

FAKE=r"""
import json,sys,os
from pathlib import Path
sid=''
turn=''
workspace=str(Path.cwd())
plant=os.environ.get('MSP_FIXTURE','good')
def send(**x): print(json.dumps(dict(jsonrpc='2.0',**x)),flush=True)
def session():
    return {'sessionId':sid,'workspaceRoot':workspace,'status':'running' if plant=='busy' else 'idle','activeTurnId':None,'modelId':'fixture'}
for raw in sys.stdin:
    q=json.loads(raw)
    assert q['jsonrpc']=='2.0'
    m=q['method']
    p=q.get('params',{})
    if m=='initialize':
        result={'serverInfo':{'name':'muse','version':'1.4.25'},'grantedCapabilities':['sessionMcp'],
                'schema':{'version':1,'fingerprint':'sha256:'+'0'*64},'sessionDurability':'durable',
                'museHome':str(Path(os.environ['XDG_DATA_HOME'])/'muse') if plant!='home' else str(Path(os.environ['XDG_DATA_HOME'])/'wrong-sibling')}
    elif m=='initialized':
        assert 'params' not in q
        continue
    elif m in ('session/start','session/resume'):
        import uuid
        assert uuid.UUID(p['commandId']).version==7
        sid=p['sessionId']
        assert uuid.UUID(sid).version==7
        assert p.get('workspaceRoot',workspace)==workspace
        result={'session':session(),'viewCursor':'view'}
    elif m=='session/read':
        result={'session':session(),'viewCursor':'view','pendingRequests':[],'history':[]}
        if turn: result['lastTurn']={'turnId':'other' if plant=='last' else turn,'terminal':'completed'}
    elif m=='turn/start':
        turn=p['commandId']
        assert p['sessionId']==sid and p['input'][0]['type']=='text'
        assert p['ifBusy']=='queue'
        with Path('msp-inputs').open('a') as log: log.write(json.dumps([sid,turn,p['input'][0]['text']])+'\n')
        result={'commandId':turn,'turnId':turn,'disposition':'queued' if plant=='queue' else 'started',
                'status':'accepted','startedNewTurn':True}
        terminal={'sessionId':sid,'turnId': 'other' if plant=='other' else turn,'terminal':'failed' if plant=='failed' else 'completed','viewCursor':'after'}
        if plant in ('good','last'):
            send(method='turn/completed',params=terminal)
            send(id=q['id'],result=result)
        else:
            send(id=q['id'],result=result)
            send(method='turn/completed',params=terminal)
        continue
    else: sys.exit(3)
    send(id=q['id'],result=result)
"""


# Reads must establish idle in the exact managed home. Changed acknowledgements or terminal observations park.
@pytest.mark.parametrize("plant,diagnostic",[("good",None),("other","station_turn_identity_conflict"),
    ("queue","station_msp_admission_unconfirmed"),("busy","station_readiness_unknown"),
    ("home","station_msp_home_mismatch"),("failed","station_completion_unconfirmed"),("last","station_completion_unconfirmed")])
def test_msp_receipts(tmp_path,plant,diagnostic):
    app=tmp_path/"fake.py"
    app.write_text(FAKE)
    record={"agent":{"env_id":"muse","model":"fixture","effort":"high"},"project":str(tmp_path),"muse_home":str(tmp_path/"data"/"muse")}
    env={**os.environ,"XDG_DATA_HOME":str(tmp_path/"data"),"MSP_FIXTURE":plant}
    with subprocess.Popen([sys.executable,"-I",str(app)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          cwd=tmp_path,env=env,bufsize=0) as child:
        try:
            def run():
                msp=MSP(Wire(child),record,None,None)
                msp.deliver("fixture")
                return msp.session
            if diagnostic:
                with pytest.raises(StationError,match="^"+diagnostic+"$"):
                    run()
            else:
                sid=run()
                assert json.loads((tmp_path/"msp-inputs").read_text())[0]==sid
            if plant in ("busy","home"):
                assert not (tmp_path/"msp-inputs").exists()
        finally:
            child.stdin.close()
            child.wait(timeout=3)


# A private Muse station uses serve without enabling attach/daemon flags, and a restart resumes its stored session ID.
def test_msp_station(launch):
    path,rec,env=launch
    fake=Path(env["PATH"].split(os.pathsep)[0])/"muse"
    fake.write_text("#!"+sys.executable+"\n"+"import sys\nassert sys.argv[1:]==['serve']\n"+FAKE)
    fake.chmod(0o700)
    csk(env,"env","config","set","isolation",'{"verified":{"muse":"isolated"}}')
    csk(env,"station","create","msp","--runtime","muse-msp","--agent","muse","--model","fixture","--effort","high",
        "--profile","verified","--project",rec["project"],"--debounce","0","--min-interval","0")
    dst=path.parent/"msp"
    ids=[]
    for n in (1,2):
        csk(env,"station","up","msp")
        try:
            csk(env,"station","deliver","msp","--request-id","item"+str(n),"untrusted "+str(n))
            eventually(lambda:snapshot(dst)["applied"]==n)
            ids.append(snapshot(dst)["session"])
        finally:
            csk(env,"station","down","msp")
    assert ids[0] and ids[0]==ids[1]
