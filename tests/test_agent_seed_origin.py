import hashlib
import json
import os
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

from csk import cli
from csk.agent_env import managed_home
from csk.agent_env_adapters import wire

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Managed homes require POSIX")
VECTORS=Path(__file__).parent/"fixtures/agent_vectors"
with zipfile.ZipFile(VECTORS/"corpus.zip") as z:
    pin=json.loads((VECTORS/"PIN.json").read_bytes())["entries"]
    def rows(name):
        raw=z.read(name)
        assert hashlib.sha256(raw).hexdigest()==pin[name]
        return json.loads(raw)
    SEED=rows("codex-seed-c-v1/cases.json")["cases"]
    AUTHORITY=rows("provisioning-origin-v1/authority-cases.json")


def create(tmp, monkey, capture, *, adapter="codex_cli", profile="sample", selector="present-value", native_cfg=None):
    operator, a, b = (tmp/n for n in ("operator","native-A","native-B"))
    project=tmp/"workspace"
    for p in (operator,a,b,project):
        p.mkdir(mode=0o700)
    root=tmp/"manager"
    monkey.setenv("CSK_CONFIG",str(root/"config.json"))
    monkey.setenv("CSK_SYSTEM_CONFIG",str(tmp/"system.json"))
    monkey.setenv("HOME",str(operator))
    monkey.chdir(project)
    key={"pi":"PI_CODING_AGENT_DIR","codex_cli":"CODEX_HOME","claude_code":"CLAUDE_CONFIG_DIR"}[adapter]
    if selector=="present-value":
        monkey.setenv(key,str(a))
    else:
        if selector=="absent":
            monkey.delenv(key,raising=False)
        else:
            monkey.setenv(key,"")
        a=operator/(".codex" if adapter=="codex_cli" else ".pi/agent")
        a.mkdir(parents=True,mode=0o700)
    if native_cfg is not None:
        (a/"config.toml").write_text(native_cfg)
    for d in (a,b):
        auth=d/"auth.json"
        auth.write_text("SYNTHETIC-NOT-FOR-OUTPUT")
        auth.chmod(0o600)
    (project/"agent-context.json").write_text(json.dumps({"schema_version":1,"name":profile,"version":"1.0.0"}))
    assert cli.main(["profile","install",str(project)])==0, capture.readouterr().err
    capture.readouterr()
    assert cli.main(["env","resolve",adapter,"--profile",profile,"--repair"])==0, capture.readouterr().err
    frag=json.loads(capture.readouterr().out)
    home=managed_home(root,adapter,profile)
    state=root/"environments/ownership"/profile/adapter
    return root,operator,a,b,home,state,"sha256:"+frag["profile"]["lock_sha256"],key


def entry_state(paths):
    return {str(p):(p.lstat().st_ino,p.lstat().st_mtime_ns,
                    os.readlink(p) if p.is_symlink() else p.read_bytes()) for p in paths if os.path.lexists(p)}


def no_auth_open(monkey):
    original=os.open
    def open_file(path,flags,*args,**kwargs):
        if isinstance(path,(str,Path)) and Path(path).name=="auth.json":
            raise AssertionError("credential payload was opened")
        return original(path,flags,*args,**kwargs)
    monkey.setattr(os,"open",open_file)
    import builtins
    import io
    for module in (builtins,io):
        api=module.open
        def checked(path,*args,_api=api,**kwargs):
            if isinstance(path,(str,Path)) and Path(path).name=="auth.json":
                raise AssertionError("credential payload was opened")
            return _api(path,*args,**kwargs)
        monkey.setattr(module,"open",checked)


# Load historical marker and native seed fixtures, then execute the present manager through both
# surfaces. mtime/inode, marker bytes, unknown vendor state, lock and home config must survive.
@pytest.mark.parametrize("row",[r for r in SEED if r["operation"] in {"repair","status"}],ids=lambda r:r["name"])
def test_old_seed_preservation(tmp_path, monkeypatch, capsys, row):
    root,_,a,_,home,state,_,_=create(tmp_path,monkeypatch,capsys,native_cfg="base = true\n")
    marker=home/".agent-environment.json"
    doc=json.loads(marker.read_bytes())
    doc["version"]=3
    for field in ("codex_settings","credential_source","codex_seed_record"):
        doc.pop(field,None)
    if row["record"] is not None:
        doc["codex_seed_record"]=row["record"]
        if row["record"]["revision"]=="C":
            doc.update(version=7,codex_settings={},credential_source={"mode":"per-home"})
    # The historical seed and record are the fixture; repair must never use today's native input to regenerate them.
    (home/"config.toml").write_text(row["config"])
    (a/"config.toml").write_text('new_native = "distinct"\n')
    (home/"private-note").write_text("vendor fixture")
    raw=wire(doc)
    marker.write_bytes(raw)
    (state/"marker.sha256").write_text(hashlib.sha256(raw).hexdigest())
    paths=[marker,state/"marker.sha256",state/"origin.json",home/"config.toml",home/"private-note",
           a/"config.toml",home/"auth.json",*list((root/"environments/locks").iterdir())]
    before=entry_state(paths)
    no_auth_open(monkeypatch)
    args=["env","status" if row["operation"]=="status" else "resolve","codex_cli","--profile","sample"]
    args+=["--json"] if row["operation"]=="status" else ["--repair"]
    assert cli.main(args)==0
    result=capsys.readouterr()
    expected=row["expected"]
    if row["operation"]=="status":
        observed,=json.loads(result.out)
        assert observed["current"] is True
        assert observed["codex_seed"]=={"shipped_revision":"C","recorded_revision":row["record"]["revision"] if row["record"] else None,
            "native_mcp_servers":expected["names"],"diagnostic":expected["diagnostic"],"reprovision_recommended":expected["diagnostic"]=="mcp_seed_unstripped"}
    else:
        assert json.loads(result.out)["profile"]["name"]=="sample"
        if expected["diagnostic"]:
            assert expected["diagnostic"] in result.err and all(n in result.err for n in expected["names"])
        else:
            assert not result.err
    assert entry_state(paths)==before
    assert (home/"config.toml").read_text()==expected["seed_config"]
    assert json.loads(marker.read_bytes()).get("codex_seed_record")==expected["record"]


# The authority corpus is relocated onto a real protected home. Every refusal preserves all
# inputs and emits no fragment; repair of an absent link restores only the originally bound source.
@pytest.mark.parametrize("case",AUTHORITY,ids=lambda r:r["name"])
def test_origin_authority_vectors(tmp_path,monkeypatch,capsys,case):
    env=case["adapter"]
    role=case["binding"]["profile"]
    root,operator,a,b,home,state,actual_pin,key=create(tmp_path,monkeypatch,capsys,adapter=env,profile=role)
    mapping={case["binding"]["managed_target"]:str(home),case["binding"]["lock_sha256"]:actual_pin,
             "/fixture/operator":str(operator),"/fixture/native-A":str(a),"/fixture/native-B":str(b)}
    def relocate(v):
        if isinstance(v,dict):
            return {k:relocate(val) for k,val in v.items()}
        if isinstance(v,str):
            for old,new in mapping.items():
                if v.startswith(old):
                    return new+v[len(old):]
            return v.replace("/fixture/",str(tmp_path)+"/")
        return v
    file=state/"origin.json"
    if case["record"] is None:
        file.unlink()
    else:
        file.write_bytes(wire(relocate(case["record"])))
    monkeypatch.setenv(key,relocate(case["current_selector"]))
    link=home/"auth.json"
    link.unlink(missing_ok=True)
    if case["credential_link"] is not None:
        link.symlink_to(relocate(case["credential_link"]))
    paths=[file,link,state/"marker.sha256",home/".agent-environment.json",*list((root/"environments/locks").iterdir())]
    before=entry_state(paths)
    no_auth_open(monkeypatch)
    args=["env","resolve",env,"--profile",role]+(["--repair"] if case["repair"] else [])
    rc=cli.main(args)
    result=capsys.readouterr()
    diagnostic=case["expected"]["diagnostic"]
    if diagnostic:
        assert rc!=0 and diagnostic in result.err and not result.out
    else:
        assert rc==0, result.err
        assert json.loads(result.out)["profile"]["name"]==role
        assert link.readlink()==a/"auth.json"
    after=entry_state(paths)
    if case["expected"]["writes"]:
        assert case["expected"]["writes"]==["link-to-recorded-origin"]
        after.pop(str(link))
    assert before==after
    assert "SYNTHETIC-NOT-FOR-OUTPUT" not in result.out+result.err


def adoption_args(operator,a,home,pin,state="present-value"):
    args=["env","origin","adopt","codex_cli","--profile","sample","--native-root",str(a),
          "--operator-home",str(operator),"--managed-target",str(home),"--lock-sha256",pin,"--selector-state",state]
    if state!="absent":
        args+=["--selector-value",str(a) if state=="present-value" else ""]
    return args


# The trusted operator supplies every selection. Ambient B cannot determine the adopted source.
# Observe exact provenance and idempotence for all three original selector states without opening auth files.
@pytest.mark.parametrize("selector",["absent","present-empty","present-value"])
def test_explicit_adoption(tmp_path,monkeypatch,capsys,selector):
    root,operator,a,b,home,state,pin,key=create(tmp_path,monkeypatch,capsys,selector=selector)
    origin=state/"origin.json"
    origin.unlink()
    monkeypatch.setenv(key,str(b))
    no_auth_open(monkeypatch)
    inputs=[home/"auth.json",home/".agent-environment.json",state/"marker.sha256"]
    before=entry_state(inputs)
    cmd=adoption_args(operator,a,home,pin,selector)
    assert cli.main(cmd)==0, capsys.readouterr().err
    record=json.loads(origin.read_bytes())
    assert record["native_root"]==str(a) and record["selector"]["state"]==selector
    assert record["capture"]["method"]=="adoption" and record["capture"]["authority"]=="explicit-operator-input"
    stable=entry_state([origin])
    assert cli.main(cmd)==0 and entry_state([origin])==stable
    assert cli.main(["env","origin","inspect","codex_cli","--profile","sample"])==0
    assert json.loads(capsys.readouterr().out)==record and entry_state(inputs)==before
    assert cli.main(adoption_args(operator,b,home,pin))!=0
    assert "environment_provisioning_origin_invalid" in capsys.readouterr().err and entry_state([origin])==stable


# Reject invalid bindings, incompatible paths, unsafe source metadata and an unowned marker.
# No case may create the missing record or change the candidate credential link, marker or file.
@pytest.mark.parametrize("plant,expected",[
    ("wrong-pin","environment_provisioning_origin_invalid"),("wrong-target","environment_provisioning_origin_invalid"),
    ("other-source","environment_credential_conflict"),("managed-source","environment_provisioning_origin_invalid"),
    ("foreign-marker","environment_foreign_manager_detected"),("credential-hardlink","environment_credential_conflict"),
    ("dangling","environment_credential_conflict"),("selector-conflict","environment_provisioning_origin_invalid"),
    ("source-dir-alias","environment_provisioning_origin_invalid"),
])
def test_refused_adoption(tmp_path,monkeypatch,capsys,plant,expected):
    root,operator,a,b,home,state,pin,key=create(tmp_path,monkeypatch,capsys)
    file=state/"origin.json"
    file.unlink()
    if plant=="wrong-pin":
        pin="sha256:"+"0"*64
    candidate=a
    if plant=="wrong-target":
        target=home.parent
    else:
        target=home
    if plant=="other-source":
        candidate=b
    elif plant=="managed-source":
        candidate=home
    elif plant=="foreign-marker":
        (state/"marker.sha256").unlink()
    elif plant=="credential-hardlink":
        os.link(a/"auth.json",tmp_path/"alias")
    elif plant=="dangling":
        (a/"auth.json").unlink()
    elif plant=="source-dir-alias":
        candidate=tmp_path/"native-alias"
        candidate.symlink_to(a,target_is_directory=True)
    cmd=adoption_args(operator,candidate,target,pin)
    if plant=="selector-conflict":
        cmd[cmd.index("--selector-state")+1]="absent"
    before=entry_state([home/".agent-environment.json",home/"auth.json",state/"marker.sha256"])
    no_auth_open(monkeypatch)
    assert cli.main(cmd)!=0
    result=capsys.readouterr()
    assert not result.out and expected in result.err
    assert not file.exists() and entry_state([home/".agent-environment.json",home/"auth.json",state/"marker.sha256"])==before


# The original A/B provisioning controls are predecessor evidence. Replay their outputs as
# installed states and verify today's manager preserves both decoded trust/MCP configuration and original bytes.
@pytest.mark.parametrize("row",[r for r in SEED if r["operation"]=="provision" and r["revision"] in {"A","B"}],ids=lambda r:r["name"])
def test_predecessor_seed_controls(tmp_path,monkeypatch,capsys,row):
    _,_,_,_,home,state,_,_=create(tmp_path,monkeypatch,capsys,native_cfg=row["config"])
    expected=row["expected"]
    old=tomllib.loads(expected["seed_config"])
    assert old.get("projects")==tomllib.loads(row["config"]).get("projects")
    assert ("mcp_servers" in old)==(row["revision"]=="A")
    seed=home/"config.toml"
    seed.write_text(expected["seed_config"])
    marker_file=home/".agent-environment.json"
    doc=json.loads(marker_file.read_bytes())
    doc.update(version=3,codex_seed_record=expected["record"])
    doc.pop("credential_source")
    doc.pop("codex_settings")
    raw=wire(doc)
    marker_file.write_bytes(raw)
    (state/"marker.sha256").write_text(hashlib.sha256(raw).hexdigest())
    before=entry_state([seed,marker_file,state/"marker.sha256"])
    assert cli.main(["env","resolve","codex_cli","--profile","sample","--repair"])==0
    assert expected["diagnostic"] in capsys.readouterr().err and entry_state([seed,marker_file,state/"marker.sha256"])==before


# Neither inspecting an absent origin nor adopting over an existing unreadable origin can fill the gap implicitly.
def test_missing_and_corrupt_origin(tmp_path,monkeypatch,capsys):
    _,operator,a,_,home,state,pin,_=create(tmp_path,monkeypatch,capsys)
    path=state/"origin.json"
    path.unlink()
    assert cli.main(["env","origin","inspect","codex_cli","--profile","sample"])!=0
    assert "environment_provisioning_origin_required" in capsys.readouterr().err and not path.exists()
    path.write_bytes(b"broken fixture")
    before=entry_state([path,home/".agent-environment.json",home/"auth.json",state/"marker.sha256"])
    cmd=adoption_args(operator,a,home,pin)
    no_auth_open(monkeypatch)
    for argv in (cmd, ["env","origin","inspect","codex_cli","--profile","sample"]):
        assert cli.main(argv)!=0
        output=capsys.readouterr()
        assert not output.out and "environment_provisioning_origin_invalid" in output.err
    assert entry_state([path,home/".agent-environment.json",home/"auth.json",state/"marker.sha256"])==before
