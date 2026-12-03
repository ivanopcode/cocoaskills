"""Pinned original cases translated to physical local profile operations on a synthetic sealed tool."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

import pytest

from csk import agent_profiles, agent_tool_catalog, cli
from csk.agent_command_path import assemble
from csk.agent_profiles_commands import RECEIPT, platform_id
from test_agent_profiles_tools import tools  # noqa: F401

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX local resource profiles")


def rows(family):
    folder = Path(__file__).parent/"fixtures/agent_vectors"
    name = family+"/cases.json"
    with zipfile.ZipFile(folder/"corpus.zip") as z:
        raw=z.read(name)
    assert hashlib.sha256(raw).hexdigest()==json.loads((folder/"PIN.json").read_bytes())["entries"][name]
    return json.loads(raw)


def install(fixture):
    home,src,archive,_,_=fixture
    assert cli.main(["profile","tools","stage","--archive",str(archive)])==0
    assert cli.main(["profile","install",str(src)])==0
    assert cli.main(["env","resolve","claude_code","--profile","demo","--repair"])==0
    return agent_profiles.load_profile(home,"demo")


@contextmanager
def plant(path,kind,temp):
    # Restore the original inodes as well as the bytes. An equal-byte copy is a different root.
    backup=temp/"preimage"
    if kind=="rewrite":
        original=path.read_bytes()
        mode=path.stat().st_mode & 0o777
        path.chmod(0o600)
        path.write_bytes(original+b"x")
        path.chmod(mode)
        try:yield
        finally:
            path.chmod(0o600)
            path.write_bytes(original)
            path.chmod(mode)
    elif kind.startswith("chmod-"):
        mode=path.stat().st_mode & 0o777
        path.chmod(int(kind[6:],8))
        try:yield
        finally:path.chmod(mode)
    elif kind=="extra":
        path.write_bytes(b"unregistered")
        try:yield
        finally:path.unlink()
    else:
        path.rename(backup)
        try:
            if kind=="symlink":
                path.symlink_to(backup)
            elif kind=="hardlink":
                os.link(backup,path)
            elif kind=="replace":
                if backup.is_dir():shutil.copytree(backup,path)
                else:shutil.copy2(backup,path)
            elif kind!="missing":
                raise AssertionError(kind)
            yield
        finally:
            if path.is_symlink() or path.is_file():path.unlink()
            elif path.is_dir():shutil.rmtree(path)
            backup.rename(path)


def test_physical_root_cases(tools,tmp_path,capsys):
    # Each original failure code is asserted at profile exec; every next control must execute the same tool.
    profile=install(tools)
    root=Path(profile["command_fragment"]["path_prepend"])
    control=["profile","exec","demo","--","uv","version"]
    assert cli.main(control)==0
    bank={case["id"]:case for case in rows("profile-command-roots-v1")["cases"]}
    assert bank["valid-root"]["expected"]=="accept"
    cases={
        "tampered-root":(root/"uv","rewrite"), "missing-root":(root,"missing"),
        "tampered-marker":(root.parent/"generation.json","rewrite"),
        "tampered-receipt":(root/RECEIPT,"rewrite"), "tampered-inventory":(root.parent/"inventory.json","rewrite"),
        "missing-marker":(root.parent/"generation.json","missing"), "linked-artifact":(root/"uv","symlink"),
        "hardlinked-artifact":(root/"uv","hardlink"), "unsafe-mode":(root,"chmod-777"), "readable-root":(root,"chmod-755"),
        "root-object-substitution":(root,"replace"), "file-object-substitution":(root/"uv","replace"),
        "missing-receipt":(root/RECEIPT,"missing"), "unlisted-helper":(root/"helper","extra"),
        "file-mode":(root/"uv","chmod-700"),
    }
    for key,(path,action) in cases.items():
        capsys.readouterr()
        with plant(path,action,tmp_path):
            rc=cli.main(control)
            text=capsys.readouterr()
            assert rc!=0 and bank[key]["expected"] in text.err,(key,text.err)
        assert cli.main(control)==0,key


def test_registration_and_scope_integrity(tools,tmp_path,monkeypatch,capsys):
    # The source plan still requires the command when the decision disappears; extra fragment keys cannot override native env.
    home,src,_,_,_=tools
    profile=install(tools)
    reg=home/"environments/profiles/demo.json"
    before=reg.read_bytes()
    original=json.loads(before)
    cases={row["id"]:row for row in rows("profile-command-roots-v1")["cases"]}
    targets={"tampered-pin":"lock_sha256","inventory-pin":"inventory_sha256","platform-substitution":"platform",
             "foreign-root":"path_prepend","unknown-fragment-field":"extra","missing-pin":"absent"}
    bin=tmp_path/"bin"; bin.mkdir()
    fake=bin/"claude";fake.write_text("#!/bin/sh\nexit 0\n");fake.chmod(0o700)
    monkeypatch.setenv("PATH",str(bin)+os.pathsep+os.defpath)
    for name,key in targets.items():
        obj=json.loads(before); cmd=obj["command_fragment"]
        if key=="absent":del obj["command_fragment"]
        elif key=="extra":cmd["env"]={"PATH":str(tmp_path)}
        elif key=="path_prepend":cmd[key]=str(tmp_path)
        else:cmd["command_root"][key]="0"*64
        reg.write_text(json.dumps(obj))
        capsys.readouterr()
        rc=cli.main(["run","claude_code","--profile","demo","--check"])
        assert rc!=0 and cases[name]["expected"] in capsys.readouterr().err,name
        reg.write_bytes(before)
    assert cli.main(["run","claude_code","--profile","demo","--check"])==0
    assert json.loads(reg.read_bytes())==original


def test_select_retained_root_and_exclude_from_inherited_path(tools,tmp_path,monkeypatch,capsys):
    # A→B→A reuses each retained image. A damaged B never poisons A or admits fallback on an explicit B switch.
    home,src,_,_,role=tools
    first=install(tools)
    a=Path(first["command_fragment"]["path_prepend"])
    source=(src/"agent-context.json").read_bytes()
    role("2")
    assert cli.main(["profile","update","demo"])==0
    second=agent_profiles.load_profile(home,"demo"); b=Path(second["command_fragment"]["path_prepend"])
    assert a!=b and a.is_dir() and b.is_dir()
    (src/"agent-context.json").write_bytes(source)
    assert cli.main(["profile","install",str(src)])==0
    assert Path(agent_profiles.load_profile(home,"demo")["command_fragment"]["path_prepend"])==a
    # Launch the real csk run entrypoint in a child, substituting only the deterministic transport fixture digest.
    vendor=tmp_path/"vendor";vendor.mkdir()
    output=tmp_path/"child-path"
    fake=vendor/"claude"
    fake.write_text("#!"+sys.executable+"\nimport os\nopen(os.environ['PATH_PROOF'],'w').write(os.environ['PATH'])\n")
    fake.chmod(0o700)
    assert cli.main(["profile","install",str(src),"--as","another-role"])==0
    foreign=Path(agent_profiles.load_profile(home,"another-role")["command_fragment"]["path_prepend"])
    assert foreign not in (a,b)
    alias=tmp_path/"retired-link"; alias.symlink_to(b, target_is_directory=True)
    bootstrap="from csk import agent_tool_catalog as c, cli; import json,os,sys; c.UV_ASSETS.update(json.loads(os.environ.pop('FIXTURE_PINS'))); sys.exit(cli.main(sys.argv[1:]))"
    env={**os.environ,"PATH":os.pathsep.join(map(str,(b,foreign,alias,a,vendor,vendor,Path('/usr/bin')))),
         "PATH_PROOF":str(output),"FIXTURE_PINS":json.dumps(agent_tool_catalog.UV_ASSETS)}
    proc=subprocess.run([sys.executable,"-c",bootstrap,"run","claude_code","--profile","demo"],env=env,
                        capture_output=True,text=True,timeout=20)
    assert proc.returncode==0,proc.stderr
    assert output.read_text().split(os.pathsep)==[str(a),str(vendor),"/usr/bin"]
    root_cases=rows("profile-command-roots-v1")["cases"]
    fail=next(r["expected"] for r in root_cases if r["id"]=="tampered-root")
    with plant(b/"uv","rewrite",tmp_path):
        assert cli.main(["profile","exec","demo","--","uv","version"])==0
        assert cli.main(["profile","generations","activate","demo",second["pin"]])!=0
        assert fail in capsys.readouterr().err
        assert agent_profiles.load_profile(home,"demo")["pin"]==first["pin"]
    assert cli.main(["profile","generations","activate","demo",second["pin"]])==0


def test_path_case_projection(tmp_path,monkeypatch,capsys):
    # Original Slice A admission facts use native directory probes here and the default host PATH as a separate control.
    bank={c["name"]:c for c in rows("profile-command-path")}
    home=tmp_path/"manager"; home.mkdir()
    good=tmp_path/"user-bin";good.mkdir(mode=0o700)
    alias=tmp_path/"alias";alias.symlink_to(good,target_is_directory=True)
    unsafe=tmp_path/"public";unsafe.mkdir();unsafe.chmod(0o777)
    try:
        for prefix,managed in (("interactive",False),("managed",True)):
            for suffix,component in (("parent-segment",str(good)+"/../user-bin"),("dot-segment",str(good)+"/."),
                                     ("newline",str(good)+"\n"),("del",str(good)+"\x7f"),("c1-control",str(good)+"\x85")):
                name=f"{prefix}-drop-{suffix}"
                assert bank[name]["expected"]["starts"]==1
                assert assemble(home,None,component+":"+str(good),managed=managed)==(str(good),str(good))
        for case,value,reason in (("managed-refuses-world-writable",unsafe,"world-writable"),
                                  ("managed-refuses-unreadable",tmp_path/"missing","unreadable")):
            assert bank[case]["expected"]["starts"]==0
            with pytest.raises(ValueError,match="launch_path_unsafe"):
                assemble(home,None,str(value)+":"+str(good),managed=True)
            assert reason in capsys.readouterr().err
        assert bank["interactive-drops"]["expected"]["starts"]==1
        assert assemble(home,None,os.pathsep.join(["","relative",str(good),str(good),str(alias),str(unsafe)]),managed=False)[1]==str(good)
    finally:
        unsafe.chmod(0o700)


def apply_case(data, edits):
    for edit in edits:
        parent=data
        for part in edit["path"][:-1]:
            parent=parent[part]
        key=edit["path"][-1]
        if edit.get("delete"):
            del parent[key]
        else:
            parent[key]=edit["value"]


def setup_plan(fixture,monkeypatch,case):
    from csk import git_admission
    from csk.sources import modes
    folder=Path(__file__).parent/"fixtures/agent_vectors"
    with zipfile.ZipFile(folder/"corpus.zip") as z:
        model=json.loads(z.read("profile-skill-plan-v1/baseline.json"))
    apply_case(model,case["patch"])
    home,src,archive,_,_=fixture
    def requirement(edge):
        ret={"git":"https://"+edge["source"],edge["ref"]["kind"]:edge["ref"]["value"]}
        for key in ("mode","commands"):
            if key in edge:
                ret[key]=edge[key]
        return ret
    facts={}
    for p in model["packages"]:
        reqs={r["provider"]:requirement(r) for r in p["requirements"]}
        if p["kind"]=="context":
            (src/"agent-context.json").write_text(json.dumps({"schema_version":2,"name":p["name"],"version":"1.0.0",
                                                             "requires":{"skills":reqs}}))
        else:
            # A checked, native catalog artifact stands in for the original hypothetical script/build images.
            res={n:{"id":agent_tool_catalog.UV,"version":"latest"} for n,kind in p["commands"].items() if kind!="system"}
            deps={"tools":res}
            if reqs:
                deps["skills"] = {r["provider"]:{"git":"https://"+r["source"],"ref":r["ref"],
                    **{k:r[k] for k in ("mode","commands") if k in r}} for r in p["requirements"]}
            manifest={"schema_version":10,"capabilities":{"exec":"none","network":["github.com"]},"dependencies":deps,
                      "commands":{n:{"type":"system","command":n} for n,k in p["commands"].items() if k=="system"}}
            facts[p["source"]]=[git_admission.SnapshotFile("SKILL.md",b"# Role\n"),
                                 git_admission.SnapshotFile("agent-skill.json",json.dumps(manifest).encode())]
    def fetch(*_,**req):
        return git_admission.Snapshot("sha1",req["commit"],tuple(facts[req["identity"]]),b"","")
    monkeypatch.setattr(modes,"acquire_git_commit",fetch)
    assert cli.main(["profile","tools","stage","--archive",str(archive)])==0
    return home,src


@pytest.mark.parametrize("case_id",["runtime-narrow-transitive","mode-full","mode-context","mode-runtime",
                                    "default-mode-full","selected-missing","selected-git","inactive-command-does-not-collide",
                                    "selected-command-conflict"])
def test_selected_plan_case(tools,monkeypatch,capsys,case_id):
    case=next(c for c in rows("profile-skill-plan-v1") if c["id"]==case_id)
    home,src=setup_plan(tools,monkeypatch,case)
    status=cli.main(["profile","install",str(src)])
    msg=capsys.readouterr()
    exp=case["expected"]
    if exp["diagnostic"]:
        assert status!=0 and exp["diagnostic"] in msg.err,(case_id,msg.err)
        assert not (home/"environments/profiles/sample-profile.json").exists()
        return
    assert status==0,(case_id,msg.err)
    data=agent_profiles.load_profile(home,"sample-profile")
    expected_context={name for name,a in exp["activation"].items() if a["context"]}
    names={name for a in exp["activation"].values() for name in a["commands"]}
    assert set(data["skills"])==expected_context
    assert cli.main(["env","resolve","claude_code","--profile","sample-profile","--repair"])==0
    if names:
        root=Path(data["command_fragment"]["path_prepend"])
        assert {p.name for p in root.iterdir() if p.name!=RECEIPT}==names
        assert cli.main(["profile","exec","sample-profile","--",sorted(names)[0],"version"])==0
    else:
        assert not data["command_fragment"]


def test_plan_tamper_cases(tools,monkeypatch,capsys):
    from csk import protocol_json
    from csk.agent_profiles_skills import hash_value
    bank={c["id"]:c for c in rows("profile-skill-plan-v1")}
    home,src=setup_plan(tools,monkeypatch,bank["runtime-narrow-transitive"])
    assert cli.main(["profile","install",str(src)])==0
    record_path=home/"environments/profiles/sample-profile.json"
    original=record_path.read_bytes()
    lock_dir=home/"environments/locks"
    lock_bytes=(lock_dir/json.loads(original)["lock"]).read_bytes()
    cases=["missing-node","duplicate-node","node-order","missing-transitive-edge","invented-edge","content-mismatch",
           "duplicate-edge","wrong-consumer","node-extra-field","unreachable-extra-node","selection-empty",
           "selection-duplicate","selection-unsorted","bad-plan-digest","tampered-selection-digest","revision-pin-disagreement"]
    for key in cases:
        case=bank[key]
        model={"lock":json.loads(lock_bytes)}
        edits=[patch for patch in case["patch"] if patch["path"][0]=="lock"]
        assert edits
        apply_case(model,edits)
        lock=model["lock"]
        if case["rebind"]:
            lock["skill_plan_sha256"]=hash_value(lock["skill_plan"])
        raw=protocol_json.canonical_bytes(lock); pin=hashlib.sha256(raw).hexdigest()
        assert raw!=lock_bytes,key
        (lock_dir/pin).write_bytes(raw)
        record_path.write_bytes(protocol_json.canonical_bytes({**json.loads(original),"lock":pin}))
        capsys.readouterr()
        status=cli.main(["env","resolve","claude_code","--profile","sample-profile","--repair"])
        msg=capsys.readouterr()
        assert status!=0 and case["expected"]["diagnostic"] in msg.err,(key,msg.err)
        record_path.write_bytes(original)
    assert cli.main(["profile","exec","sample-profile","--","memory","version"])==0


def test_bound_metadata_cannot_substitute_another_plan(tools,capsys):
    # Recompute every enclosing digest to exercise semantic checks independently of simple byte tampering.
    from csk import protocol_json
    bank={r["id"]:r for r in rows("profile-command-roots-v1")["cases"]}
    data=install(tools)
    home,*_=tools
    reg=home/"environments/profiles/demo.json"
    root=Path(data["command_fragment"]["path_prepend"])
    files={"registration":reg, "marker":root.parent/"generation.json", "receipt":root/RECEIPT,"inventory":root.parent/"inventory.json"}
    originals={name:p.read_bytes() for name,p in files.items()}
    def hash_record(value):
        return hashlib.sha256(protocol_json.canonical_bytes(value)).hexdigest()
    for case in ("marker-binding","receipt-binding","inventory-schema","marker-schema","receipt-schema","receipt-command",
                 "inventory-command","wrong-chain","plan-union"):
        values={n:json.loads(raw) for n,raw in originals.items()}
        registration,marker,receipt,inventory=(values[n] for n in ("registration","marker","receipt","inventory"))
        bound=registration["command_fragment"]["command_root"]
        if case=="marker-binding":marker["binding"]["plan_sha256"]="a"*64
        elif case=="receipt-binding":receipt["binding"]["lock_sha256"]="a"*64
        elif case.endswith("-schema"):values[case.split("-")[0]]["extra"]=True
        elif case=="receipt-command":receipt["commands"][0]["name"]="another"
        elif case=="inventory-command":inventory["commands"][0]["name"]="another"
        elif case=="wrong-chain":inventory["commands"][0]["chain"][0]["path"]=str(root.parent/"foreign")
        elif case=="plan-union":
            for obj in (bound,receipt["binding"],marker["binding"]):
                obj["plan_sha256"]="a"*64
        for obj in (bound,receipt["binding"],marker["binding"]):
            obj["inventory_sha256"]=hash_record(inventory)
        marker["receipt_sha256"]=bound["receipt_sha256"]=hash_record(receipt)
        bound["marker_sha256"]=hash_record(marker)
        for name,p in files.items():p.write_bytes(protocol_json.canonical_bytes(values[name]))
        capsys.readouterr()
        try:
            result=cli.main(["profile","exec","demo","--","uv","version"])
            assert result!=0 and bank[case]["expected"] in capsys.readouterr().err,case
        finally:
            for name,p in files.items():p.write_bytes(originals[name])
        assert cli.main(["profile","exec","demo","--","uv","version"])==0


def test_slice_a_availability_and_defaults(tmp_path,monkeypatch,capsys):
    from csk import agent_command_path as admission
    bank={c["name"]:c for c in rows("profile-command-path")}
    home=tmp_path/"manager";home.mkdir()
    system=tmp_path/"sys";system.mkdir()
    missing=tmp_path/"missing"
    active=home/"environments/role/commands/generation/posix/bin";active.mkdir(parents=True)
    foreign=home/"environments/other/commands/retired/posix/bin"
    monkeypatch.setattr(admission,"DEFAULT_PATH",(str(system),))
    for label,selected,inherited,managed in [
        ("current-native",active,str(system),False), ("no-export",None,str(system),False),
        ("managed-valid",active,str(system),True), ("user-writable-valid",active,str(system),False),
        ("foreign-root-excluded",active,str(foreign)+":"+str(system),False),
        ("no-export-safe-base",None,str(system),False), ("no-export-default-path",None,"relative",False),
        ("no-export-empty-base-default-path",None,"",False), ("managed-default-path",None,"relative",True),
        ("managed-drops",active,"relative::"+str(system)+":"+str(system),True),
        ("non-canonical-duplicate-spelling",active,str(system)+":"+str(system)+"/.",False),
    ]:
        assert bank[label]["expected"]["starts"]==1
        assert assemble(home,selected,inherited,managed=managed)[1]==os.pathsep.join(
            ([str(selected)] if selected else [])+[str(system)]),label
    monkeypatch.setattr(admission,"DEFAULT_PATH",(str(missing),))
    assert bank["active-root-without-base"]["expected"]["starts"]==1
    assert assemble(home,active,"relative",managed=False)[1]==str(active)
    assert bank["no-export-no-admitted-path"]["expected"]["starts"]==0
    with pytest.raises(ValueError,match="launch_path_unavailable"):
        assemble(home,None,"relative",managed=False)
    assert bank["managed-unsafe-default-path"]["expected"]["starts"]==0
    with pytest.raises(ValueError,match="launch_path_unsafe"):
        assemble(home,None,"relative",managed=True)
    monkeypatch.setattr(admission,"DEFAULT_PATH",(str(missing),str(system)))
    assert bank["partial-default-path"]["expected"]["starts"]==1
    assert assemble(home,None,"relative",managed=False)[1]==str(system)


@pytest.mark.parametrize("case_id",["overlap-full-union","overlap-conflict-source","overlap-conflict-commit","overlap-conflict-directory"])
def test_overlapping_machine_declaration(tools,monkeypatch,capsys,case_id):
    case = next(c for c in rows("profile-skill-plan-v1") if c["id"]==case_id)
    home,src=setup_plan(tools,monkeypatch,case)
    baseline_role=src.parent/"baseline-role"
    baseline_role.mkdir()
    (baseline_role/"agent-context.json").write_text(json.dumps({"schema_version":1,"name":"default","version":"1.0.0"}))
    assert cli.main(["profile","install",str(baseline_role)])==0
    direct=next(e["value"] for e in case["patch"] if e["path"]==["direct"])
    row=direct[0]
    declared={"name":row["name"],"git":"https://"+row["source"],row["ref"]["kind"]:row["ref"]["value"]}
    if case_id=="overlap-conflict-commit":
        # Exact revision is the concrete manager's direct selected commit field.
        declared["revision"]=row["commit"]
    if row["directory"]!=".":
        declared["directory"]=row["directory"]
    file=home/"global/Skillfile.json"
    file.parent.mkdir()
    original=json.dumps({"schema_version":1,"skills":[declared]}).encode()
    file.write_bytes(original)
    status=cli.main(["profile","install",str(src)])
    message=capsys.readouterr().err
    if case["expected"]["diagnostic"]:
        assert status!=0 and case["expected"]["diagnostic"] in message,(case_id,message)
        assert not (home/"environments/profiles/sample-profile.json").exists()
    else:
        assert status==0,message
        data=agent_profiles.load_profile(home,"sample-profile")
        assert "memory" in data["skills"]
        assert cli.main(["profile","exec","sample-profile","--","doctor","version"])==0
    assert file.read_bytes()==original


def test_omitted_fragment_refuses_at_consumer(tools):
    # A predecessor without a root is a valid wire shape but cannot launch a role that requires exports.
    from csk import agent_env, agent_run
    home=tools[0]
    install(tools)
    fragment=agent_env.resolve_environment(home,"claude_code","demo")
    case=next(r for r in rows("profile-command-roots-v1")["cases"] if r["id"]=="older-fragment")
    fragment["fragment"]=case["state"]["fragment"]["fragment"]
    with pytest.raises(ValueError,match="^"+case["expected"]+"$"):
        agent_run.launch_plan(home,fragment)
    for key in ("path_prepend","command_root"):
        del fragment[key]
    with pytest.raises(ValueError,match="^profile_command_root_invalid$"):
        agent_run.launch_plan(home,fragment)


@pytest.mark.parametrize("replacement",["driver","payload"])
def test_retained_catalog_evidence(tools,capsys,replacement):
    from csk import protocol_json
    home,_,_,_,role=tools
    first=install(tools)
    role("2")
    assert cli.main(["profile","update","demo"])==0
    second=agent_profiles.load_profile(home,"demo")
    history=home/"environments/history/demo"/first["pin"][7:]
    reg=json.loads(history.read_bytes())
    root=Path(reg["command_fragment"]["path_prepend"])
    bound=reg["command_fragment"]["command_root"]
    receipt=json.loads((root/RECEIPT).read_bytes())
    inventory=json.loads((root.parent/"inventory.json").read_bytes())
    marker=json.loads((root.parent/"generation.json").read_bytes())
    def digest(value): return hashlib.sha256(protocol_json.canonical_bytes(value)).hexdigest()
    if replacement=="driver":
        receipt["commands"][0]["driver"]="go-v1"
    else:
        image=root/"uv"
        image.chmod(0o700)
        image.write_bytes(b"#!/bin/sh\nexit 41\n")
        image.chmod(0o500)
        sha=hashlib.sha256(image.read_bytes()).hexdigest()
        receipt["commands"][0]["executable_sha256"]=sha
        inventory["commands"][0]["chain"][0]["sha256"]="sha256:"+sha
    for item in (bound,marker["binding"],receipt["binding"]):
        item["inventory_sha256"]=digest(inventory)
    marker["receipt_sha256"]=bound["receipt_sha256"]=digest(receipt)
    bound["marker_sha256"]=digest(marker)
    for path,value in ((root/RECEIPT,receipt),(root.parent/"generation.json",marker),(root.parent/"inventory.json",inventory),(history,reg)):
        path.write_bytes(protocol_json.canonical_bytes(value))
    capsys.readouterr()
    assert cli.main(["profile","generations","activate","demo",first["pin"]])!=0
    assert "profile_command_root_invalid" in capsys.readouterr().err
    assert agent_profiles.load_profile(home,"demo")["pin"]==second["pin"]
    assert cli.main(["profile","exec","demo","--","uv","version"])==0
