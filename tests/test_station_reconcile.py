"""Operator recovery and external runtime custody are verified without a real provider."""
import json
import os
from pathlib import Path
import sys

import pytest

from csk.station_reconcile import decide
from csk.station_runtime import External
from csk.station_store import StationError, database, enqueue, put, snapshot
from test_station import csk, eventually, launch, station

pytestmark=pytest.mark.skipif(os.name!="posix",reason="Private POSIX runtime")


def payload(**changes):
    req={"op":"reconcile","id":"lost","attempt":3,"outcome":"retry","evidence":"receipt-check-1","checked":True}
    return {**req,**changes}


# Only a paused host, positive idle observation and exact attempt may settle an unknown input.
def test_reconcile_guards(station):
    path,_=station
    with database(path) as db:
        enqueue(db,"lost","pending","next_turn","control","")
        db.execute("UPDATE items SET state='unknown',attempt=3")
    with pytest.raises(StationError,match="station_reconcile_pause_required"):
        decide(path,payload(),lambda:"idle")
    with database(path) as db: put(db,"paused","1")
    for req,status,code in ((payload(),"unknown","station_reconcile_idle_unconfirmed"),
                            (payload(attempt=2),"idle","station_reconcile_attempt_conflict"),
                            (payload(checked=False),"idle","station_reconcile_confirmation_required")):
        with pytest.raises(StationError,match="^"+code+"$"):
            decide(path,req,lambda:status)
    assert snapshot(path)["unknown"]==1
    assert decide(path,payload(outcome="applied"),lambda:"idle")["state"]=="applied"
    with pytest.raises(StationError,match="station_reconcile_state_conflict"):
        decide(path,payload(outcome="applied"),lambda:"idle")
    with database(path) as db:
        assert db.execute("SELECT count(*) FROM events WHERE kind='reconcile'").fetchone()[0]==1


def fixture(path, body):
    path.write_text("#!"+sys.executable+"\n"+body)
    path.chmod(0o700)


# An operation cannot execute a replacement inode; a streaming producer exceeding the cap gets stopped.
def test_external_pin_and_size(station):
    path,rec=station
    exe=path/"plugin"
    good="""import json,sys
req=json.load(sys.stdin)
print(json.dumps(dict(protocol=req['protocol'],ok=True,result=['resume','deliver:next_turn'])))
"""
    fixture(exe,good)
    rec["runtime"]="external:"+str(exe)
    with (path/"host.lock").open() as lock:
        plugin=External(rec,{},path,lock.fileno())
        assert plugin.op("capabilities")==["resume","deliver:next_turn"]
        other=path/"other"
        fixture(other,"from pathlib import Path\nPath('unexpected-execution').touch()")
        other.replace(exe)
        with pytest.raises(StationError,match="^station_plugin_executable_changed$"):
            plugin.op("capabilities")
        assert not (Path(rec["project"])/"unexpected-execution").exists()
        fixture(exe,"import os\nwhile True: os.write(1,b'x'*8192)")
        with pytest.raises(StationError,match="^station_plugin_response_oversize$"):
            External(rec,{},path,lock.fileno()).op("capabilities")


# A denied group signal preserves the overflow refusal only after the child is reaped and its group is gone.
@pytest.mark.parametrize("group_gone", [True, False])
def test_external_overflow_group_signal_denied(station, monkeypatch, group_gone):
    import signal
    from csk import station_plugin_rpc

    path, rec = station
    exe = path / "plugin"
    fixture(exe, """import os, time
try:
    while True:
        os.write(1, b'x' * 8192)
except BrokenPipeError:
    time.sleep(60)
""")
    rec["runtime"] = "external:" + str(exe)
    calls = []

    def group_signal(pid, sig):
        calls.append((pid, sig))
        if sig == signal.SIGKILL:
            raise PermissionError()
        assert sig == 0
        if group_gone:
            raise ProcessLookupError()
        raise PermissionError()

    monkeypatch.setattr(station_plugin_rpc.os, "killpg", group_signal)
    error = "station_plugin_response_oversize" if group_gone else "station_termination_unconfirmed"
    with (path / "host.lock").open() as lock:
        with pytest.raises(StationError, match=f"^{error}$"):
            External(rec, {}, path, lock.fileno()).op("capabilities")
    pid, _ = calls[0]
    assert calls == [(pid, signal.SIGKILL), (pid, 0)]
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)


# The public interface settles an uncertain attempt, leaves it paused, then retries once with the caution.
# A later restart with a stored conversation explicitly negotiates and calls resume before delivery.
def test_external_resume_and_reconcile(launch):
    path,rec,env=launch
    repo=Path(rec["project"])
    exe=repo.parent/"external"
    fixture(exe,"""import json,sys
from pathlib import Path
r=json.load(sys.stdin)
op,p=r['operation'],r['payload']
if op in ('start','resume','deliver'):
    with Path('ops').open('a') as out: out.write(json.dumps([op,p.get('session'),p.get('item')])+'\\n')
if op=='capabilities': val=['resume','deliver:next_turn']
elif op=='resume': val={'session':p['session']}
elif op=='status': val='idle'
elif op=='deliver':
    if not Path('ready').exists(): sys.exit(1)
    val='saved'
else: val=True
print(json.dumps(dict(protocol=r['protocol'],ok=True,result=val)))
""")
    csk(env,"station","create","ext","--project",str(repo),"--profile","verified","--agent","claude_code",
        "--runtime","external:"+str(exe),"--mail","none","--min-interval","0","--debounce","0")
    dst=path.parent/"ext"
    csk(env,"station","up","ext")
    try:
        csk(env,"station","deliver","ext","--request-id","lost","first")
        eventually(lambda:snapshot(dst)["last_error"]=="station_turn_unconfirmed")
        csk(env,"station","pause","ext")
        listed=json.loads(csk(env,"station","reconcile","ext").stdout)
        assert listed["unknown"]==[{"id":"lost","attempt":1,"mode":"next_turn"}]
        (repo/"ready").touch()
        csk(env,"station","reconcile","ext","--item","lost","--if-attempt","1","--outcome","retry",
            "--checked-effects","--evidence","checked-output")
        assert snapshot(dst)["queued"]==1 and snapshot(dst)["paused"]
        csk(env,"station","resume-mail","ext")
        eventually(lambda:snapshot(dst)["applied"]==1)
    finally:
        csk(env,"station","down","ext")
    csk(env,"station","up","ext")
    try:
        ops=[json.loads(line) for line in (repo/"ops").read_text().splitlines()]
        assert [op[0] for op in ops]==["start","deliver","deliver","resume"]
        assert "Check state before repeating any side effect" in ops[2][2]
        assert ops[3][1]=="saved"
    finally:
        csk(env,"station","down","ext")


# An executable image handles the same input as its authenticated source and preserves OS-native binary loading.
def test_pinned_native_image(station):
    import shutil
    from csk.station_plugin_rpc import fingerprint, pinned_image, _identity
    path,_=station
    exe=path/"binary-fixture"
    import subprocess
    cc=shutil.which("cc",path=os.defpath)
    if not cc:
        pytest.skip("native image fixture requires an installed C compiler")
    scratch=path/"compiler"
    scratch.mkdir(mode=0o700)
    subprocess.run([cc,"-x","c","-","-o",str(exe)],cwd=scratch,
                   input=b'extern int puts(const char *); int main(void) { return puts("fixture") < 0; }',
                   env={"HOME":str(scratch),"USERPROFILE":str(scratch),"TMPDIR":str(scratch),
                        "XDG_CONFIG_HOME":str(scratch),"XDG_CACHE_HOME":str(scratch),
                        "CLANG_MODULE_CACHE_PATH":str(scratch),"PATH":os.defpath},check=True,timeout=30)
    exe.chmod(0o700)
    with exe.open("rb") as stream:
        fd=stream.fileno()
        sha=fingerprint(exe,_identity(fd))
        with pinned_image(fd,exe,sha,path) as image:
            import subprocess
            result=subprocess.run([str(exe)],executable=image,pass_fds=(fd,),input=b"fixture",stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL,check=True)
            assert result.stdout==b"fixture\n"
        with pytest.raises(StationError,match="station_plugin_executable_changed"):
            with pinned_image(fd,exe,"0"*64,path):
                pytest.fail("modified image was admitted")
