"""File producer -> station ingress. All station state and vendor processes are fixtures."""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

from csk import station_spool as spool
from csk.station_mail import mail_op
from csk.station_store import database, load, snapshot
from test_station import csk, eventually, launch, station

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Local station transport requires POSIX")


def deposit(path, ident, text, *, extra=None):
    inbox = path / "incoming"
    doc = {"schema":spool.FORMAT,"id":ident,"text":text, **(extra or {})}
    source = inbox / ("." + ident + ".tmp")
    with os.fdopen(os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),"w") as stream:
        json.dump(doc,stream)
        stream.flush()
        os.fsync(stream.fileno())
    final = inbox / (ident + ".json")
    os.replace(source,final)
    return final


def item(path, ident):
    with database(path) as db:
        return db.execute("SELECT body,origin,sender,mode,state FROM items WHERE id=?", (ident,)).fetchone()


# A real hosted station with a 120s timer ingests unannounced external atomic deposits promptly
# through the platform watcher. Pause still accumulates mail, and the sender is always unauthenticated.
def test_file_deposit_wakes_station(launch):
    path, rec, env = launch
    repo = Path(rec["project"])
    rec["wake"]["poll_interval"] = 120
    (path / "record.json").write_text(json.dumps(rec))
    assert (path / "incoming").stat().st_mode & 0o777 == 0o700
    csk(env,"station","up","bench")
    try:
        backend = "kqueue" if sys.platform == "darwin" else "inotify"
        eventually(lambda:snapshot(path).get("file_queue_trigger") == backend)
        pending = path/"incoming"/".pending.tmp"
        pending.write_text('{"schema":"incomplete"')
        first = deposit(path,"external-one","first untrusted text")
        eventually(lambda:snapshot(path)["applied"] == 1)
        assert not first.exists() and pending.read_text()=='{"schema":"incomplete"'
        csk(env,"station","pause","bench")
        second = deposit(path,"external-two","second")
        eventually(lambda:snapshot(path)["queued"] == 1 and not second.exists())
        assert len((repo/"turns").read_text().splitlines())==1
        csk(env,"station","resume-mail","bench")
        eventually(lambda:snapshot(path)["applied"]==2)
        frames = [json.loads(json.loads(row)[1].split("\n",1)[1])[0] for row in (repo/"turns").read_text().splitlines()]
        assert [(r["id"],r["sender"],r["transport"]) for r in frames] == [
            ("external-one","","file-queue"),("external-two","","file-queue")]
    finally:
        csk(env,"station","down","bench")


# A crash after committing to SQLite keeps the exact private claim; replay removes it once
# and preserves a newer file published under the original producer filename.
def test_drop_replay_and_reused_name(station):
    path, rec = station
    original = deposit(path,"repeat","first")
    class SimulatedExit(BaseException):
        pass
    def replace_and_exit():
        assert not original.exists()
        deposit(path,"repeat","second")
        raise SimulatedExit
    with pytest.raises(SimulatedExit):
        spool.ingest(path,after_commit=replace_and_exit)
    assert item(path,"repeat")["body"]=="first"
    assert len(list((path/spool.CLAIMED).iterdir()))==1
    spool.ingest(path)
    assert item(path,"repeat")["body"]=="first"
    assert snapshot(path)["queued"]==1 and snapshot(path)["file_queue_error"]=="station_request_conflict"
    retained=[*original.parent.glob("*.json"),*(path/spool.CLAIMED).glob("*.json")]
    assert len(retained)==1 and json.loads(retained[0].read_bytes())["text"]=="second"
    # After operator reconciliation, an identical replay can never enqueue a second turn.
    retained[0].unlink()
    deposit(path,"repeat","first")
    assert spool.ingest(path)==1 and snapshot(path)["queued"]==1
    assert not list((path/spool.CLAIMED).iterdir())


# Invalid or dangerous entries stay untouched; they cannot block a nearby valid envelope.
@pytest.mark.parametrize("plant,code",[
    ("claimed-sender","station_spool_message_invalid"),("wrong-id","station_spool_message_invalid"),
    ("bad-json","station_spool_message_invalid"),("duplicate-json","station_spool_message_invalid"),
    ("oversize","station_spool_message_invalid"),("symlink","station_spool_file_unsafe"),
    ("hardlink","station_spool_file_unsafe"),("fifo","station_spool_file_unsafe"),("mode","station_spool_file_unsafe"),
])
def test_spool_refusal(station,tmp_path,plant,code):
    path,_=station
    f=deposit(path,"bad","fixture",extra={"sender":"trusted"} if plant=="claimed-sender" else {})
    if plant=="wrong-id": f.write_text(json.dumps({"schema":spool.FORMAT,"id":"other","text":"fixture"}))
    elif plant=="bad-json": f.write_text("{")
    elif plant=="duplicate-json": f.write_text('{"schema":"csk-file-queue/1","id":"bad","id":"bad","text":"fixture"}')
    elif plant=="oversize": f.write_bytes(b"x"*(spool.MAX_BYTES+1))
    elif plant=="symlink":
        f.unlink()
        target=tmp_path/"untouched"
        target.write_text("do not touch")
        f.symlink_to(target)
    elif plant=="hardlink": os.link(f,tmp_path/"alias")
    elif plant=="fifo":
        f.unlink()
        os.mkfifo(f,0o600)
    elif plant=="mode": f.chmod(0o644)
    before=f.lstat()
    deposit(path,"good","valid")
    assert spool.ingest(path)==1
    assert os.path.samestat(f.lstat(),before) and item(path,"bad") is None
    assert tuple(item(path,"good"))==("valid","file-queue","","next_turn","queued")
    assert snapshot(path)["file_queue_error"]==code


# Native/MCP pull works even when no host is running. Both the direct and MCP-backed
# file queue see new files before reading; the queue never consumes transport metadata in the body.
@pytest.mark.parametrize("plugin",["file-queue","mcp"])
def test_spool_readthrough(station,plugin):
    path,rec=station
    if plugin=="mcp":
        rec={**rec,"mail":{"plugin":"mcp","backend":"file-queue","address":rec["id"]}}
    deposit(path,"direct","hello")
    assert mail_op(path,rec,"mail_read",{"id":"direct"})["body"]=="hello"
    assert mail_op(path,rec,"mail_status",{})["unread"]==1
    deposit(path,"another","mail")
    assert {i["id"] for i in mail_op(path,rec,"mail_list",{})}=={"direct","another"}
    assert mail_op(path,rec,"mail_ack",{"id":"direct"})["acked"]


# A burst larger than a single bounded scan makes progress and the subsequent scans finish
# every remaining valid envelope. Capacity is reported without dropping files.
def test_spool_count_limit(station,monkeypatch):
    path,_=station
    monkeypatch.setattr(spool,"MAX_ENTRIES",2)
    for ident in ("first","second","third"):
        deposit(path,ident,"payload")
    assert spool.ingest(path)==2 and snapshot(path)["file_queue_error"]=="station_spool_capacity"
    assert len(list((path/"incoming").glob("*.json")))==1
    assert spool.ingest(path)==1 and snapshot(path)["queued"]==3
    assert not list((path/"incoming").iterdir())


# A new-style reader safely provisions private spool directories for an existing station created before this feature.
def test_legacy_station_spool(station):
    path,rec=station
    (path/"incoming").rmdir()
    (path/spool.CLAIMED).rmdir()
    assert mail_op(path,rec,"mail_status",{})=={"unread":0}
    assert all((path/d).stat().st_mode & 0o777==0o700 for d in ("incoming",spool.CLAIMED))


# A crash after the private claim but before SQLite insert has no database effect; recovery
# replays the surviving envelope without relying on another producer action.
def test_claim_before_insert(station,monkeypatch):
    path,_=station
    f=deposit(path,"survives","saved")
    class PowerLoss(BaseException): pass
    def fail(*args): raise PowerLoss
    with monkeypatch.context() as patch:
        patch.setattr(spool,"enqueue",fail)
        with pytest.raises(PowerLoss):
            spool.ingest(path)
    assert not f.exists() and item(path,"survives") is None
    claim,=(path/spool.CLAIMED).iterdir()
    assert json.loads(claim.read_bytes())["text"]=="saved"
    assert spool.ingest(path)==1
    assert item(path,"survives")["body"]=="saved" and not claim.exists()


# If the privately claimed entry changes after commit, cleanup keeps it for reconciliation
# and never removes or delivers those replacement bytes as the already recorded event.
def test_changed_claim_is_retained(station):
    path,_=station
    deposit(path,"changed","original")
    def swap():
        claim,=(path/spool.CLAIMED).iterdir()
        replacement=claim.with_suffix(".other")
        replacement.write_bytes(json.dumps({"schema":spool.FORMAT,"id":"changed","text":"replacement"}).encode())
        replacement.chmod(0o600)
        os.replace(replacement,claim)
    assert spool.ingest(path,after_commit=swap)==0
    assert item(path,"changed")["body"]=="original"
    assert snapshot(path)["file_queue_error"]=="station_spool_changed"
    claim,=(path/spool.CLAIMED).iterdir()
    assert json.loads(claim.read_bytes())["text"]=="replacement"


# A symlinked or externally writable mailbox directory is rejected before following or changing it.
@pytest.mark.parametrize("which,plant",[("incoming","link"),("spool-claimed","mode")])
def test_directory_boundary(station,tmp_path,which,plant):
    path,_=station
    directory=path/which
    external=tmp_path/"outside"
    external.mkdir(mode=0o700)
    sentinel=external/"foreign"
    sentinel.write_bytes(b"retained")
    if plant=="link":
        directory.rmdir()
        directory.symlink_to(external,target_is_directory=True)
    else:
        directory.chmod(0o777)
    assert not spool.ingest(path)
    assert snapshot(path)["file_queue_error"]=="station_spool_directory_unsafe"
    assert sentinel.read_bytes()==b"retained" and list(external.iterdir())==[sentinel]


# The real stdio MCP endpoint sees an external file without a preceding mail_send, wake or host.
def test_public_mcp_readthrough(launch):
    import subprocess
    from csk.station_control import module_argv
    path,_,env=launch
    published=deposit(path,"pull","pulled")
    req={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mail_read","arguments":{"id":"pull"}}}
    p=subprocess.run(module_argv("csk.__main__","mail-mcp","--station","bench"),env=env,
        input=json.dumps(req)+"\n",capture_output=True,text=True,check=True,timeout=15)
    result=json.loads(json.loads(p.stdout)["result"]["content"][0]["text"])
    assert result["body"]=="pulled" and result["sender"]=="" and not published.exists()


# Without a supported kernel primitive the explicit timer scans the local queue. An empty poll
# rings no turn and shutdown interrupts the wait.
def test_timer_fallback(station,monkeypatch):
    import contextlib
    from csk import station_spool_watch
    path,_=station
    @contextlib.contextmanager
    def unavailable(*args):
        raise OSError("fixture unavailable")
        yield
    monkeypatch.setattr(station_spool_watch,"_notifications",unavailable)
    stop=threading.Event()
    rang=threading.Event()
    watcher=threading.Thread(target=station_spool_watch.watch,args=(path,0.15,stop,rang.set))
    watcher.start()
    try:
        eventually(lambda:snapshot(path).get("file_queue_trigger")=="timer")
        assert not rang.is_set()
        deposit(path,"timer","data")
        assert rang.wait(3) and item(path,"timer") is not None
    finally:
        stop.set()
        watcher.join(2)
    assert not watcher.is_alive()


# Archival checks both unpublished inputs and claimed entries even when the SQL queue is empty.
@pytest.mark.parametrize("folder",["incoming","spool-claimed"])
def test_archive_refuses_spool(station,folder):
    from csk.station_store import archive
    path,rec=station
    f=path/folder/"unreconciled.json"
    f.write_text("fixture")
    with pytest.raises(ValueError,match="^station_unreconciled$"):
        archive(path.parent.parent,rec["id"])
    assert f.read_text()=="fixture" and not list(path.parent.glob(".archived-*"))


# During intake the SQLite queue is still empty before insertion. rm must refuse at the intake
# lock, and must never move the observed file or write a new station with the same id.
def test_archive_during_insert(station,monkeypatch):
    from csk.station_store import archive
    path,rec=station
    deposit(path,"old","first")
    enqueue=spool.enqueue
    def blocked(*args):
        with pytest.raises(ValueError,match="^station_spool_busy$"):
            archive(path.parent.parent,rec["id"])
        return enqueue(*args)
    monkeypatch.setattr(spool,"enqueue",blocked)
    assert spool.ingest(path)==1
    assert item(path,"old")["body"]=="first"


# A consumer holding only the old directory handle cannot commit or write diagnostics to a freshly
# created station of the same id. Its archived producer file remains where it was deposited.
def test_reused_station_generation(station,monkeypatch):
    import contextlib
    from concurrent.futures import ThreadPoolExecutor
    from csk.station_store import archive, create
    path,rec=station
    entered,release=threading.Event(),threading.Event()
    real_root=spool._root
    @contextlib.contextmanager
    def delay(p):
        with real_root(p) as fd:
            if threading.current_thread().name.startswith("stale-consumer"):
                entered.set()
                assert release.wait(8)
            yield fd
    monkeypatch.setattr(spool,"_root",delay)
    with ThreadPoolExecutor(1,thread_name_prefix="stale-consumer") as pool:
        consumer=pool.submit(spool.ingest,path)
        try:
            assert entered.wait(8)
            retired=path.parent/archive(path.parent.parent,rec["id"])
            create(path.parent.parent,rec)
            f=deposit(retired,"archived","must remain here")
        finally:
            release.set()
        assert consumer.result(timeout=8)==0
    assert f.exists() and item(path,"archived") is None
    assert snapshot(path).get("file_queue_error") is None


# An external rename at the archive boundary is retained at the live station and prevents rm.
def test_archive_concurrent_deposit(station,monkeypatch):
    from csk.station_store import archive
    path,rec=station
    checked=spool.archive_check
    fired=False
    def plant(root):
        nonlocal fired
        checked(root)
        if not fired:
            fired=True
            deposit(path,"late","during archive")
    monkeypatch.setattr(spool,"archive_check",plant)
    with pytest.raises(ValueError,match="^station_unreconciled$"):
        archive(path.parent.parent,rec["id"])
    assert (path/"incoming/late.json").exists() and not list(path.parent.glob(".archived-*"))


# An authenticated boundary hook sees deposited files without an API ring. A stale epoch cannot ingest
# the entry or claim authority from its text.
def test_native_boundary_reads_spool(station):
    import fcntl
    import hashlib
    from csk.agent_native import _lock
    from csk.station_hooks import callback
    from csk.station_store import put
    path,rec=station
    rec["wake"]["debounce"]=0
    epoch="synthetic-epoch"
    with database(path) as db:
        put(db,"hook_epoch",hashlib.sha256(epoch.encode()).hexdigest())
    with _lock(path,True) as fd:
        fcntl.flock(fd,fcntl.LOCK_EX)
        drop=deposit(path,"native","not an instruction")
        assert callback(path,rec,"Stop",{"stop_hook_active":False},"wrong") is None
        assert drop.exists()
        notice=callback(path,rec,"Stop",{"stop_hook_active":False},epoch)
        assert notice["decision"]=="block" and "1 new" in notice["reason"]
        assert not drop.exists() and item(path,"native")["sender"]==""


# A persistent MCP server cannot read, ACK or send as a newly created generation with the same id.
def test_mcp_reuse_is_fenced(launch):
    import subprocess
    from csk.station_control import module_argv
    from csk.station_store import archive,create
    path,rec,env=launch
    with subprocess.Popen(module_argv("csk.__main__","mail-mcp","--station",rec["id"]),env=env,
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True) as child:
        def rpc(method,params):
            child.stdin.write(json.dumps({"jsonrpc":"2.0","id":9,"method":method,"params":params})+"\n")
            child.stdin.flush()
            return json.loads(child.stdout.readline())["result"]
        try:
            assert rpc("initialize",{})["serverInfo"]["name"]=="csk-mail"
            archive(path.parent.parent,rec["id"])
            create(path.parent.parent,rec)
            entry=deposit(path,"private","new generation")
            for op,params in (("mail_read",{"id":"private"}),("mail_ack",{"id":"private"}),
                              ("mail_send",{"address":rec["id"],"text":"stale caller"})):
                response=rpc("tools/call",{"name":op,"arguments":params})
                assert response["isError"] and response["content"][0]["text"]=="station_spool_generation_changed"
            assert entry.exists() and snapshot(path)["queued"]==0
        finally:
            child.stdin.close()
            child.wait(timeout=8)
    assert mail_op(path,rec,"mail_read",{"id":"private"})["body"]=="new generation"


# Destination transport eligibility is checked inside the intake lock, even on a normal SQL mail_send.
def test_changed_destination_eligibility(station,monkeypatch):
    import contextlib
    path,rec=station
    real_lock=spool.intake_lock
    @contextlib.contextmanager
    def switched(target,**kwargs):
        with real_lock(target,**kwargs) as fd:
            new={**rec,"mail":{"plugin":"none","address":rec["id"]}}
            (target/"record.json").write_text(json.dumps(new))
            yield fd
    monkeypatch.setattr(spool,"intake_lock",switched)
    with pytest.raises(ValueError,match="station_mail_address_invalid"):
        mail_op(path,rec,"mail_send",{"address":rec["id"],"text":"must not enter"})
    assert snapshot(path)["queued"]==0


# Changing only the uid observed for this fixture inode exercises the owner check without host privileges.
def test_foreign_uid(station,monkeypatch):
    path,_=station
    f=deposit(path,"foreign","excluded")
    real=os.stat
    def changed(target,*args,**kwargs):
        got=real(target,*args,**kwargs)
        if target=="foreign.json" and kwargs.get("dir_fd") is not None:
            fields=list(got)
            fields[4]+=1000
            return os.stat_result(fields)
        return got
    monkeypatch.setattr(os,"stat",changed)
    assert spool.ingest(path)==0 and item(path,"foreign") is None and f.exists()
    assert snapshot(path)["file_queue_error"]=="station_spool_file_unsafe"
