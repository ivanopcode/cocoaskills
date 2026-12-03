import json
import os
import subprocess
from pathlib import Path

import pytest

from csk import cli

pytestmark = pytest.mark.skipif(os.name != "posix",reason="Workspace grants use POSIX directory handles")


@pytest.fixture()
def tree(tmp_path, monkeypatch):
    repo = tmp_path / "project"
    repo.mkdir()
    role = repo / "profile"
    role.mkdir()
    (role/"agent-context.json").write_text('{"name":"writer","schema_version":1,"version":"1.0.0"}')
    home = tmp_path / "manager"
    operator = tmp_path / "operator"
    operator.mkdir()
    monkeypatch.setenv("HOME",str(operator))
    monkeypatch.setenv("CSK_CONFIG",str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    monkeypatch.chdir(repo)
    for args in (["init","--quiet"],["add","profile/agent-context.json"],
                 ["-c","user.name=Fixture","-c","user.email=fixture@example.invalid","-c","commit.gpgsign=false",
                  "commit","--quiet","-m","Fixture source"]):
        subprocess.run(["git",*args],check=True,capture_output=True)
    return home, role


def grants(home):
    return json.loads((home/"environments/trust/grants.json").read_bytes())["grants"]


# Install commits role and selected environment references together. Reusing a binding is idempotent;
# removing one binding preserves the other, and profile removal revokes its last reference.
def test_bind_lifecycle(tree, capsys):
    home, role = tree
    cmd = ["profile","install",str(role),"--env","pi","--env","codex_cli","--binding-id","first"]
    assert cli.main(cmd) == 0 and cli.main(cmd) == 0
    rows = grants(home)
    assert len(rows) == 2 and {r["environment"] for r in rows} == {"pi","codex_cli"}
    assert all(r["event"]=="implicit-bind" and r["path"]==str(role.parent) and
               r["binding"]["source_path"]==str(role) for r in rows)
    assert (home/"environments/profiles/writer.json").exists()
    assert cli.main([*cmd[:-1],"second"]) == 0
    assert len(grants(home)) == 4
    assert cli.main(["env","trust","unbind","first"]) == 0
    assert {r["binding"]["binding_id"] for r in grants(home) if r["state"]["status"]=="active"} == {"second"}
    assert cli.main(["profile","remove","writer"]) == 0
    assert all(r["state"]["status"]=="revoked" for r in grants(home))
    assert not (home/"environments/profiles/writer.json").exists()


# Pair revocation does not remove another environment or revive a grant on repeated install.
def test_revoked_retry(tree):
    home, role = tree
    cmd = ["profile","install",str(role),"--env","pi","--env","codex_cli"]
    assert cli.main(cmd) == 0
    assert cli.main(["env","trust","remove","pi",str(role.parent)]) == 0
    assert cli.main(cmd) == 0
    assert len(grants(home)) == 2
    assert [r["environment"] for r in grants(home) if r["state"]["status"]=="active"] == ["codex_cli"]
    assert cli.main(["env","trust","remove","pi",str(role.parent)]) == 0


# One bad target, a symlink alias, unproven Git identity or a non-repository source prevents
# every binding/reference and registration write, including the nearby valid environment.
@pytest.mark.parametrize("plant,code",[("env","workspace_trust_environment_unsupported"),("alias","workspace_trust_symlink"),
                                      ("remote","workspace_trust_repository_unverifiable"),("outside","workspace_trust_repository_required")])
def test_bind_preflight(tree, tmp_path, capsys, plant, code):
    home, role = tree
    second = "codex_cli"
    if plant == "env":
        second="unknown"
    elif plant == "alias":
        alias = tmp_path / "alias"
        alias.symlink_to(role, target_is_directory=True)
        role = alias
    elif plant == "remote":
        subprocess.run(["git","remote","add","origin","https://user:fixture@example.invalid/repo"],check=True)
    elif plant == "outside":
        role = tmp_path / "outside"
        role.mkdir()
    assert cli.main(["profile","install",str(role),"--as","writer","--env","pi","--env",second]) != 0
    diag=capsys.readouterr().err
    assert code in diag and "user:fixture" not in diag
    assert not (home/"environments/trust/grants.json").exists()
    assert not (home/"environments/profiles/writer.json").exists()


@pytest.mark.parametrize("stage",["prepared","partly-applied"])
def test_abandoned_binding_recovery(tree, monkeypatch, capsys, stage):
    # Interrupt on an actual journal boundary before completion. No trust reader can consume
    # abandoned references; recovery restores original state and a fresh retry commits once.
    from csk.locking import ManagerHomeLock
    from csk.transactions import TransactionEngine

    class StopPublish(BaseException):
        pass

    home, src = tree
    init = TransactionEngine.__init__
    def intercept(self, *args, **kwargs):
        def fault(event,target):
            if (stage == "prepared" and event == "prepared" or
                    stage == "partly-applied" and event == "target_committed" and
                    target.target_class == "workspace-binding-grant" and target.live_path.endswith("grants.json")):
                raise StopPublish
        init(self,*args,**kwargs,fault_hook=fault)
    cmd = ["profile","install",str(src),"--env","pi","--as","writer","--binding-id","request-one"]
    with monkeypatch.context() as patch:
        patch.setattr(TransactionEngine,"__init__",intercept)
        with pytest.raises(StopPublish):
            cli.main(cmd)
    capsys.readouterr()
    assert cli.main(["env","trust","list","pi"]) != 0
    err=capsys.readouterr().err
    assert "workspace_trust_ledger_unreadable" in err
    with ManagerHomeLock(home) as lock:
        TransactionEngine(home).recover(lock)
    assert not (home/"environments/profiles/writer.json").exists()
    assert not (home/"environments/trust/grants.json").exists()
    assert not (home/"environments/trust/bindings.json").exists()
    assert cli.main(cmd) == 0 and len(grants(home)) == 1


@pytest.mark.parametrize("plant",["registration-missing","grant-missing","binding-missing","retired","wrong-env","duplicate"])
def test_orphan_grants_never_authorize(tree, capsys, plant):
    # A valid-looking grant must join to its exact installed binding and role. Missing or conflicting
    # private state in either direction is a refusal even when no journal currently exists.
    home, src = tree
    assert cli.main(["profile","install",str(src),"--env","pi","--binding-id","first"]) == 0
    index = home/"environments/trust/bindings.json"
    ledger = index.with_name("grants.json")
    row, = grants(home)
    if plant == "registration-missing":
        (home/"environments/profiles/writer.json").unlink()
    elif plant == "grant-missing":
        ledger.unlink()
    elif plant == "binding-missing":
        index.unlink()
    elif plant == "retired":
        state = json.loads(index.read_bytes())
        state["bindings"]["first"]["installed"] = False
        index.write_text(json.dumps(state))
    elif plant == "wrong-env":
        row["environment"]="muse"
        ledger.write_text(json.dumps({"version":1,"grants":[row]}))
    elif plant == "duplicate":
        ledger.write_text(json.dumps({"version":1,"grants":[row,row]}))
    capsys.readouterr()
    assert cli.main(["env","trust","list","pi"]) != 0
    result = capsys.readouterr()
    assert not result.out and "workspace_trust_ledger_unreadable" in result.err


def test_profile_identity_changes_before_publication(tree, monkeypatch, capsys):
    # Replace the manifest after the binding precheck but before the real graph is captured.
    # The accepted graph's name cannot disagree with the registered grant.
    from csk import agent_profiles
    home, src = tree
    graph = agent_profiles.graph
    def replace(*args, **kwargs):
        path=src/"agent-context.json"
        doc=json.loads(path.read_bytes())
        doc["name"]="other"
        path.write_text(json.dumps(doc))
        return graph(*args,**kwargs)
    monkeypatch.setattr(agent_profiles,"graph",replace)
    assert cli.main(["profile","install",str(src),"--env","pi"]) != 0
    assert "workspace_trust_binding_conflict" in capsys.readouterr().err
    assert not (home/"environments/profiles/other.json").exists()
    assert not (home/"environments/trust/grants.json").exists()


def test_reader_rechecks_after_writer_begins(tree, monkeypatch):
    # The reader's first journal check sees no transaction. The writer then publishes only
    # grants.json before abandoning the commit. No uncommitted authority may escape the reader.
    import concurrent.futures
    import threading
    from csk.agent_env_trust import _read
    from csk.transactions import TransactionEngine
    home, src = tree
    initial_check, partial, release = threading.Event(), threading.Event(), threading.Event()
    check = TransactionEngine.check_recovery_for_plan
    init = TransactionEngine.__init__
    class Abandon(BaseException):
        pass
    def check_first(self):
        check(self)
        if threading.current_thread().name.startswith("grant-reader") and not initial_check.is_set():
            initial_check.set()
            assert partial.wait(8)
    def inject(self,*args,**kwargs):
        def fault(event,target):
            if (event=="target_committed" and target.target_class=="workspace-binding-grant" and
                    target.live_path.endswith("grants.json")):
                partial.set()
                assert release.wait(8)
                raise Abandon
        init(self,*args,**kwargs,fault_hook=fault)
    monkeypatch.setattr(TransactionEngine,"check_recovery_for_plan",check_first)
    monkeypatch.setattr(TransactionEngine,"__init__",inject)
    with concurrent.futures.ThreadPoolExecutor(1,thread_name_prefix="grant-reader") as readers, concurrent.futures.ThreadPoolExecutor(1) as writers:
        reader=readers.submit(_read,home)
        assert initial_check.wait(8)
        writer=writers.submit(cli.main,["profile","install",str(src),"--env","pi"])
        try:
            assert partial.wait(8)
            assert not (reader.done() and reader.exception() is None and reader.result()[1])
        finally:
            release.set()
        with pytest.raises(Abandon):
            writer.result(timeout=8)
        with pytest.raises((ValueError, RuntimeError), match="workspace_trust_ledger_unreadable|lock"):
            reader.result(timeout=8)
