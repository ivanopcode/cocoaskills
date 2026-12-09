"""The 40 normative network-contact cases reach both profile entry points."""
import hashlib
import json
import os
from pathlib import Path
import zipfile

import pytest

from csk import cli, git_admission, hashing, install_marker
from csk.agent_contacts import inspect
from csk.agent_profiles import load_profile
from csk.audit.capabilities import CapabilityManifest, parse_capabilities
from csk.sources import modes
from test_agent_profiles import manager, package

FIXTURES=Path(__file__).parent/"fixtures/agent_vectors"
KEY="context-detectors/network-contacts.json"
with zipfile.ZipFile(FIXTURES/"corpus.zip") as archive:
    source=archive.read(KEY)
assert hashlib.sha256(source).hexdigest()==json.loads((FIXTURES/"PIN.json").read_text())["entries"][KEY]
CASES=json.loads(source)["cases"]


def legacy_marker(home):
    dest=home/"global/skills/network-skill"
    dest.mkdir(parents=True,mode=0o700)
    (dest/"SKILL.md").write_text("# Local rendered fixture\n")
    mark=install_marker.InstallMarkerV1(name="network-skill",source="fixture",git="https://example.test/skill",
        ref_kind="revision",ref="a"*40,commit="a"*40,content_sha256=hashing.content_sha256(dest),locale=None,
        agents=("codex_cli",),commands=(),dependencies=(),skill_schema_version=1,runtime_roots=(),installed_at="2026-10-06T00:00:00Z",
        files=("SKILL.md",))
    (dest/".csk-install.json").write_text(json.dumps(mark.to_json()))
    return dest


# Each case compares per-file normalized hosts and the independent static canary. The package's raw
# files come from a fake exact Git acquisition; actual install/migration and publication gates run.
@pytest.mark.parametrize("entry",["install","migrate-global"])
@pytest.mark.parametrize("row",CASES,ids=lambda row:row["name"])
def test_contact_vectors(manager,tmp_path,monkeypatch,capsys,row,entry):
    files={p:t.encode() for p,t in row["files"].items()}
    projection=row.get("manifest",{}).get("capabilities",{})
    caps=parse_capabilities(projection)
    findings,canary=inspect(files,caps)
    assert {"findings":findings,"static_canary_blocks":canary,"capability_check_passes":not findings}==row["expected"]
    files["SKILL.md"]=b"# Fixture\n"
    if "manifest" in row:
        files["agent-skill.json"]=json.dumps({"schema_version":4 if "capabilities" in row["manifest"] else 1,**row["manifest"]}).encode()
    def fetch(*args,**kw):
        assert kw["identity"]=="example.test/skill" and kw["commit"]=="a"*40
        return git_admission.Snapshot("sha1","a"*40,
            tuple(git_admission.SnapshotFile(p,b) for p,b in sorted(files.items())),b"","",False)
    monkeypatch.setattr(modes,"acquire_git_commit",fetch)
    if entry=="install":
        root=package(tmp_path/"root")
        path=root/"agent-context.json"
        doc=json.loads(path.read_text())
        doc["requires"]={"skills":{"network-skill":{"git":"https://example.test/skill","revision":"a"*40}}}
        path.write_text(json.dumps(doc))
        args=["profile","install",str(root)]
        profile="sample"
    else:
        legacy=legacy_marker(manager)
        before={p.name:p.read_bytes() for p in legacy.iterdir()}
        args=["profile","migrate-global"]
        profile="default"
    rc=cli.main(args)
    report=capsys.readouterr()
    reg=manager/"environments/profiles"/(profile+".json")
    if os.name != "posix":
        # The detector vectors remain portable. Publishing a profile requires a protected home.
        assert rc == 2 and "environment_platform_unsupported" in report.err
        assert not (manager / "environments").exists()
        if entry == "migrate-global":
            assert before == {p.name: p.read_bytes() for p in legacy.iterdir()}
        return
    if canary or findings:
        assert rc==cli.EXIT_POLICY and "profile_audit_blocked" in report.err,report.err
        assert not reg.exists()
        if findings:
            for item in findings:
                assert item["host"] in report.err and item["file"] in report.err
            assert "audit.capability.network-undeclared" in report.err and "capabilities.network" in report.err
        if canary:
            assert '"static_canary_blocks": true' in report.err
    else:
        assert rc==0,report.err
        loaded=load_profile(manager,profile)
        assert "network-skill" in loaded["skills"]
        if entry=="migrate-global":
            assert loaded["marker_profile"]["kind"]=="local" and loaded["root_context"] is None
    if entry=="migrate-global":
        assert before=={p.name:p.read_bytes() for p in legacy.iterdir()}


# Missing install markers cause an exact loss refusal instead of silently dropping or adopting an installed skill.
def test_migration_missing_marker(manager,capsys):
    legacy=legacy_marker(manager)
    (legacy/".csk-install.json").unlink()
    assert cli.main(["profile","list"])==(cli.EXIT_POLICY if os.name == "posix" else cli.EXIT_USAGE)
    expected = "environment_import_lossy" if os.name == "posix" else "environment_platform_unsupported"
    assert expected in capsys.readouterr().err
    assert not (manager/"environments/profiles/default.json").exists()
    assert (legacy/"SKILL.md").exists()


# First profile use preserves installed bytes and selects the contextless builtin once.
@pytest.mark.skipif(os.name != "posix", reason="first profile use materializes a POSIX home")
def test_first_profile_use(manager,tmp_path,monkeypatch,capsys):
    legacy=legacy_marker(manager)
    files=[git_admission.SnapshotFile("SKILL.md",b"# fixture\n")]
    pins=[]
    def fetch(*args,**kw):
        pins.append(kw["commit"])
        return git_admission.Snapshot("sha1",kw["commit"],tuple(files),b"","",False)
    monkeypatch.setattr(modes,"acquire_git_commit",fetch)
    assert cli.main(["profile","list"])==0,capsys.readouterr().err
    assert pins==["a"*40]
    assert cli.main(["profile","list"])==0
    assert pins==["a"*40]
    assert cli.main(["env","resolve","claude_code","--profile","default","--repair"])==0,capsys.readouterr().err
    assert legacy.is_dir()
    home=manager/"environments/homes/default/claude_code"
    assert (home/"skills/network-skill/SKILL.md").is_file()
    assert not (home/"CLAUDE.md").exists()


# A failed activation preflight cannot materialize an unrelated default profile before the failure.
def test_legacy_untouched_when_runtime_missing(manager,tmp_path,monkeypatch,capsys):
    legacy=legacy_marker(manager)
    monkeypatch.setenv("PATH",str(tmp_path/"no-tools"))
    assert cli.main(["profile","install",str(package(tmp_path/"new")),"--use"])==(cli.EXIT_IO if os.name == "posix" else cli.EXIT_USAGE)
    expected = "adapter_runtime_missing" if os.name == "posix" else "environment_platform_unsupported"
    assert expected in capsys.readouterr().err
    assert not (manager/"environments/profiles/default.json").exists()
    assert (legacy/".csk-install.json").is_file()


@pytest.mark.parametrize("activation,mode",[
    (None,"full"),
    ({"context":True,"commands":[]},"context"),
    ({"context":True,"commands":["tool-one"]},"full"),
    ({"context":False,"commands":["tool-one"]},"runtime"),
])
def test_migration_preserves_scope(manager,activation,mode):
    # Runtime-only and full markers can carry the same subset of commands but must project different context.
    from csk.agent_legacy_profile import inventory
    path=legacy_marker(manager)/".csk-install.json"
    mark=json.loads(path.read_text())
    mark["commands"]=["tool-one","tool-two"]
    if activation is not None:
        mark["activation"]=activation
    path.write_text(json.dumps(mark))
    if os.name != "posix":
        before = path.read_bytes()
        with pytest.raises(ValueError, match="environment_platform_unsupported"):
            inventory(manager)
        assert path.read_bytes() == before
        return
    result=inventory(manager)["network-skill"]
    assert result["mode"]==mode
    if activation and activation["commands"]:
        assert result["commands"]==activation["commands"]
