import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile

import pytest

from csk import agent_profiles, agent_tool_catalog as catalog, cli, git_admission, skillspec
from csk.agent_profiles_commands import platform_id
from csk.sources import modes

pytestmark=pytest.mark.skipif(os.name!="posix",reason="POSIX sealed catalog")


def archive(path, stem, members, *, link=False):
    with tarfile.open(path,"w:gz") as out:
        for name, raw in members.items():
            obj=tarfile.TarInfo(name)
            obj.size=len(raw)
            out.addfile(obj,io.BytesIO(raw))
        if link:
            obj=tarfile.TarInfo(stem+"/bad")
            obj.type=tarfile.SYMTYPE
            obj.linkname="/outside"
            out.addfile(obj)


@pytest.fixture
def tools(tmp_path,monkeypatch):
    home=tmp_path/"manager"
    home.mkdir(mode=0o700)
    src=tmp_path/"role"
    src.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG",str(home/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    monkeypatch.setenv("CSK_TOOLS_OFFLINE","1")
    stem="uv-test-platform"
    archive_path=tmp_path/"uv.tar.gz"
    # A fake sealed uv creates a fixture venv. Its output demonstrates isolation without installing a real package.
    fixture=("#!"+sys.executable+'''
import json, os, sys
from pathlib import Path
if sys.argv[1]=="venv":
    v = Path(sys.argv[-1])
    (v/"bin").mkdir(parents=True)
    assert os.environ["UV_OFFLINE"]=="1" and os.environ["UV_LINK_MODE"]=="copy"
    prefix=Path(os.environ["UV_PYTHON_INSTALL_DIR"])/"test-dist/bin"
    prefix.mkdir(parents=True,exist_ok=True)
    helper=prefix/"python"
    helper.write_text("#!/bin/sh\\nexec "+sys.executable+" \\"$@\\"\\n")
    helper.chmod(0o700)
    (v/"bin/python").symlink_to(helper)
    (v/"pyvenv.cfg").write_text("home = "+str(prefix)+"\\ninclude-system-site-packages = false\\n")
elif sys.argv[1:3]==["pip","install"]:
    assert "--require-hashes" in sys.argv and "--no-index" in sys.argv
    exe=Path(sys.argv[sys.argv.index("--python")+1]).with_name("colab")
    lock=exe.parent.parent/".lock"
    lock.touch()
    lock.chmod(0o666)
    exe.write_text("import sys; print(sys.argv[1]); sys.exit(19)\\n")
else:
    print("sealed uv")
''').encode()
    archive(archive_path,stem,{stem+"/uv":fixture,stem+"/uvx":b"#!/bin/sh\necho sealed-uvx\n"})
    checksum=hashlib.sha256(archive_path.read_bytes()).hexdigest()
    monkeypatch.setitem(catalog.UV_ASSETS,platform_id(),(stem,checksum))
    manifest={"schema_version":10,"capabilities":{"exec":"none","network":"none"},
              "dependencies":{"tools":{"uv":{"id":catalog.UV,"version":"^0.13"}}}}
    def fetch(*args,**kwargs):
        files=(git_admission.SnapshotFile("SKILL.md",b"# Tool\n"),
               git_admission.SnapshotFile("agent-skill.json",json.dumps(manifest).encode()))
        return git_admission.Snapshot("sha1",kwargs["commit"],files,b"","")
    monkeypatch.setattr(modes,"acquire_git_commit",fetch)
    def role(rev="1"):
        (src/"agent-context.json").write_text(json.dumps({"schema_version":2,"name":"demo","version":"1.0.0","requires":{"skills":{
            "resource":{"git":"https://example.test/resource","revision":rev*40}}}}))
    role()
    return home,src,archive_path,manifest,role


def test_offline_catalog_exec_and_tamper(tools,capsys):
    # A wrong digest and missing offline bytes publish no profile. The exact pinned fixture runs through PATH.
    home,src,path,manifest,role=tools
    assert cli.main(["profile","install",str(src)])!=0
    assert "tool_offline_artifact_missing" in capsys.readouterr().err
    assert not (home/"environments/profiles/demo.json").exists()
    wrong=src.parent/"bad.tgz"
    wrong.write_bytes(b"wrong")
    assert cli.main(["profile","tools","stage","--archive",str(wrong)])!=0
    assert "tool_archive_checksum_mismatch" in capsys.readouterr().err
    assert cli.main(["profile","tools","stage","--archive",str(path)])==0
    assert cli.main(["profile","install",str(src)])==0,capsys.readouterr().err
    assert cli.main(["profile","exec","demo","--","uv","version"])==0
    sealed=next((home/"tools/store").rglob("uv/"+catalog.UV_VERSION+"/*/uv"))
    sealed.chmod(0o700)
    sealed.write_bytes(b"wrong")
    assert cli.main(["profile","exec","demo","--","uv","version"])!=0
    assert "profile_command_root_invalid" in capsys.readouterr().err


def test_curated_pypi_uses_sealed_uv(tools,capsys,monkeypatch):
    # The curated fixture requires an isolated hashed wheel source; a different package or URL never invokes it.
    home,src,path,manifest,role=tools
    manifest["dependencies"]["tools"]={"colab":{"id":catalog.COLAB,"version":"latest"}}
    assert cli.main(["profile","tools","stage","--archive",str(path)])==0
    wheels=home/"tools/wheelhouse"
    wheels.mkdir()
    (wheels/"google-colab-cli.lock").write_text("--extra-index-url https://bad.test\n")
    assert cli.main(["profile","install",str(src)])!=0
    assert "tool_wheel_lock_invalid" in capsys.readouterr().err
    (wheels/"google-colab-cli.lock").write_text("google-colab-cli==0.8.0 --hash=sha256:"+"a"*64+"\n")
    assert cli.main(["profile","install",str(src)])==0,capsys.readouterr().err
    decoy=src.parent/"injected"
    decoy.mkdir()
    hit=decoy/"startup-ran"
    (decoy/"sitecustomize.py").write_text("from pathlib import Path\nPath("+repr(str(hit))+").touch()\n")
    with monkeypatch.context() as isolated:
        isolated.chdir(decoy)
        isolated.setenv("PYTHONPATH",str(decoy))
        assert cli.main(["profile","exec","demo","--","colab","two words"])==19
    assert not hit.exists()
    venv_cfg=next((home/"tools/store/pypi").rglob("pyvenv.cfg"))
    assert not (venv_cfg.parent / ".lock").exists()
    original=venv_cfg.read_bytes()
    venv_cfg.write_bytes(original.replace(b"false",b"true"))
    assert cli.main(["profile","exec","demo","--","colab","side-effect"])!=0
    venv_cfg.write_bytes(original.replace(b"home = ",b"home = /external"))
    assert cli.main(["profile","exec","demo","--","colab","side-effect"])!=0
    venv_cfg.write_bytes(original)
    pristine=agent_profiles.load_profile(home,"demo")["pin"]
    role("2")
    manifest["dependencies"]["tools"]["colab"]["id"]="pypi/unregistered"
    assert cli.main(["profile","update","demo"])!=0
    assert "tool_catalog_unknown" in capsys.readouterr().err
    assert agent_profiles.load_profile(home,"demo")["pin"]==pristine


def test_archive_links_and_legacy_schema(tools,tmp_path):
    # Even an approved digest cannot authorize a link extraction, and schema 8 rejects dependencies.tools.
    _,_,_,manifest,_=tools
    tgz=tmp_path/"link.tgz"
    dst=tmp_path/"unpack"
    dst.mkdir()
    archive(tgz,"s",{},link=True)
    with pytest.raises(ValueError,match="tool_archive_invalid"):
        catalog._unpack(tgz,dst,"s")
    assert not list(dst.iterdir())
    (dst/"agent-skill.json").write_text(json.dumps({**manifest,"schema_version":8}))
    with pytest.raises(skillspec.SkillSpecError):
        skillspec.load_skill_spec(dst,profile=True)
    (dst/"agent-skill.json").write_text(json.dumps(manifest))
    with pytest.raises(skillspec.SkillSpecError):
        skillspec.load_skill_spec(dst)


def test_reserved_alias_cannot_be_enrolled(tools):
    _,_,_,manifest,_=tools
    manifest["dependencies"]["tools"]={"csk-run":{"id":catalog.UV,"version":"latest"}}
    with pytest.raises(ValueError,match="environment_reserved_command_name"):
        catalog.tool_manifest(manifest)
