"""Pinned SemVer vector cases at the profile install entry point with synthetic Git."""
import hashlib
import json
import os
import pytest
from pathlib import Path
from types import SimpleNamespace
import zipfile

from csk import cli, git_admission
from csk import agent_profiles_versions as versions
from csk.sources import modes, transport


def vectors():
    root = Path(__file__).parent / "fixtures/agent_vectors"
    name = "v1/vectors/context-versions.json"
    with zipfile.ZipFile(root / "corpus.zip") as archive:
        data = archive.read(name)
    assert hashlib.sha256(data).hexdigest() == "167644293abb19f729efdacb7534bda63acf46517d9a7036dc9b64bddacf4bce"
    return json.loads(data)


def test_range_shapes():
    # The normalized comparator sets and ordering exactly match the independent pinned corpus.
    from csk.agent_profiles_store import ProfileError
    import pytest
    source = vectors()
    for row in source["range_cases"]:
        if row["valid"]:
            assert versions.comparator_sets(row["range"]) == row["comparator_sets"]
        else:
            with pytest.raises(ProfileError, match="profile_source_invalid"):
                versions.comparator_sets(row["range"])
    for row in source["ordering_cases"]:
        assert sorted(row["input"], key=versions.version_key) == row["expected_ascending"]


@pytest.mark.skipif(os.name != "posix", reason="profile store requires POSIX permission evidence")
def test_install_version_selection(tmp_path, monkeypatch, capsys):
    # Public CLI selects or refuses each supplied tag using only this frozen advertisement.
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    url = "https://example.test/role"
    def commit_for_tag():
        return hashlib.sha1(tag.encode()).hexdigest()

    def fake_ref(identity, ref_kind, ref, **kwargs):
        assert identity == "example.test/role" and kwargs["declared_url"] == url
        endpoint = SimpleNamespace(url=url, transport="https", identity=identity)
        return SimpleNamespace(lock=kwargs["attempt"](endpoint=endpoint, tool=True, limits=None))
    def git_ref(source, kind, ref, tool, **kwargs):
        selected = kwargs["select_version_tag"]((tag,))
        assert selected == tag
        return SimpleNamespace(hex=commit_for_tag(), object_format="sha1")
    def capture(*args, **kwargs):
        manifest = {"schema_version": 1, "name": "role", "version": tag[1:]}
        files = (git_admission.SnapshotFile("agent-context.json", json.dumps(manifest).encode()),)
        return git_admission.Snapshot("sha1", commit_for_tag(), files, b"", "", False)
    monkeypatch.setattr(transport, "resolve_ref", fake_ref)
    monkeypatch.setattr(transport, "_connection_target", lambda endpoint: None)
    monkeypatch.setattr(git_admission, "resolve_network_ref", git_ref)
    monkeypatch.setattr(modes, "acquire_git_commit", capture)
    source = vectors()
    for ix, row in enumerate(source["satisfies_cases"]):
        tag = "v"+row["version"]
        name = "case-"+str(ix)
        result = cli.main(["profile", "install", url, "--range", row["range"], "--as", name])
        err = capsys.readouterr().err
        registered = (home / "environments/profiles" / (name+".json")).exists()
        assert registered == row["satisfies"], (row, err)
        assert (result == 0) == row["satisfies"], (row, err)
        if not registered:
            assert "context_range_conflict" in err


@pytest.mark.skipif(os.name != "posix", reason="profile store requires POSIX permission evidence")
def test_pinned_graph_cases(tmp_path, monkeypatch, capsys):
    """The real CLI agrees with frozen context-only graph selections and exact refusals."""
    from csk import agent_profiles
    corpus = vectors()["resolution_cases"]
    for case in corpus:
        inp = case["input"]
        table = inp["packages"]
        # The abstract corpus assigns a synthetic digest to a path overlay without providing its bytes.
        # Skill version-tag inventory uses a different acquisition proof; this table exercises context graphs.
        if any(p["kind"] != "context" for p in table.values()) or any("path" in o for o in inp["overlays"]):
            continue
        home = tmp_path / case["name"]
        home.mkdir(mode=0o700)
        monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
        by_source = {info["source"]:(name,info) for name,info in table.items()}
        def fake_ref(identity, kind, ref, *args, **kwargs):
            if "attempt" in kwargs:
                endpoint = SimpleNamespace(url="https://"+identity,transport="https",identity=identity)
                value = kwargs["attempt"](endpoint=endpoint,tool=True,limits=None)
            else:
                value = SimpleNamespace(object_format="sha1",hex=by_source[identity][1]["tags"][ref])
            return SimpleNamespace(lock=value)
        def select_tag(source, _, ref, tool, **kwargs):
            tags = by_source[source.identity][1]["tags"]
            selected = kwargs["select_version_tag"](tuple(tags))
            return SimpleNamespace(object_format="sha1",hex=tags[selected])
        def fetch(*args, **kwargs):
            name, info = by_source[kwargs["identity"]]
            commit = kwargs["commit"]
            version = info["commits"][commit]
            manifest = {"schema_version":1,"name":name}
            for k in ("version","weight","weights"):
                if k in version:
                    manifest[k]=version[k]
            requirements = {}
            for r in version.get("requires", []):
                decl = {k:v for k,v in r.items() if k not in ("kind","name")}
                decl["git"] = "https://"+table[r["name"]]["source"]
                requirements.setdefault("contexts", {})[r["name"]] = decl
            if requirements:
                manifest["requires"] = requirements
            files = (git_admission.SnapshotFile("agent-context.json",json.dumps(manifest).encode()),)
            return git_admission.Snapshot("sha1",commit,files,b"","")
        monkeypatch.setattr(transport,"resolve_ref",fake_ref)
        monkeypatch.setattr(transport,"_connection_target",lambda _:None)
        monkeypatch.setattr(git_admission,"resolve_network_ref",select_tag)
        monkeypatch.setattr(modes,"acquire_git_commit",fetch)
        install = inp["install"]
        root = install["name"]
        if inp["overlays"]:
            rows = [{**{k:v for k,v in r.items() if k!="name"}, "source":"https://"+table[r["name"]]["source"]} for r in inp["overlays"]]
            assert cli.main(["env","config","set","overlays",json.dumps({root: rows})]) == 0
        cmd = ["profile","install","https://"+table[root]["source"]]
        for key in ("tag","revision","range"):
            if key in install:
                cmd.extend(["--"+key,install[key]])
        result=cli.main(cmd)
        expected=case["expected"]
        out=capsys.readouterr()
        if "error" in expected:
            assert result != 0 and expected["error"] in out.err, (case["name"],out.err)
            assert not (home/"environments/profiles"/(root+".json")).exists()
        else:
            assert result == 0,(case["name"],out.err)
            stored=agent_profiles.load_profile(home,root)["lock"]
            assert stored["members"]==expected["lock"]["members"],case["name"]


def test_selected_skill_directory_lock_and_audit(tmp_path,monkeypatch,capsys):
    # The frozen selected package supplies capabilities, context and identity. A sibling change is inert.
    from csk import agent_profiles
    root = Path(__file__).parent / "fixtures/agent_vectors"
    filename = "profile-skill-directories-v1/fixtures.json"
    pin = json.loads((root/"PIN.json").read_bytes())
    with zipfile.ZipFile(root/"corpus.zip") as archive:
        raw = archive.read(filename)
    assert hashlib.sha256(raw).hexdigest() == pin["entries"][filename]
    fixture = json.loads(raw)
    expected = fixture["candidate_lock"]
    ctx = next(m for m in expected["members"] if m["kind"]=="context")
    home=tmp_path/"manager"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("CSK_CONFIG",str(home/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    def fetch(*args,**kwargs):
        if kwargs["identity"]==ctx["source"]:
            files = {"agent-context.json":json.dumps(fixture["profile_manifest"])}
        else:
            files = fixture["snapshot"]["files"]
        captured = tuple(git_admission.SnapshotFile(k,v.encode()) for k,v in files.items())
        return git_admission.Snapshot("sha1",kwargs["commit"],captured,b"","")
    monkeypatch.setattr(modes,"acquire_git_commit",fetch)
    cmd=["profile","install","https://"+ctx["source"],"--revision",ctx["commit"]]
    agent_profiles.validate_profile_lock(expected)
    if os.name != "posix":
        assert cli.main(cmd) == 2
        assert capsys.readouterr().err.strip() == "environment_platform_unsupported"
        assert not list(home.iterdir())
        return
    # The corpus formatter declares this executable as a host prerequisite.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    formatter = bindir / "format"
    formatter.write_text("#!/bin/sh\nexit 1\n")
    formatter.chmod(0o700)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
    assert cli.main(cmd)==0,capsys.readouterr().err
    data=agent_profiles.load_profile(home,ctx["name"])
    assert data["lock"]==expected
    selected=data["skills"]["formatter"]
    assert (selected/"notes.md").read_text() == fixture["snapshot"]["files"]["skills/formatter/notes.md"]
    assert not (selected/"skills").exists()
    fixture["snapshot"]["files"]["unrelated/notes.md"]="Unrelated edit.\n"
    assert cli.main(cmd)==0,capsys.readouterr().err
    assert agent_profiles.load_profile(home,ctx["name"])["pin"]==data["pin"]


@pytest.mark.skipif(os.name != "posix", reason="profile store requires POSIX permission evidence")
def test_v5_skill_plan_uses_immutable_edges(tmp_path,monkeypatch,capsys):
    # A runtime-only edge excludes skills context. Rehashed edited selection still fails independent re-derivation.
    from csk import agent_profiles, protocol_json
    home = tmp_path/"manager"
    home.mkdir()
    monkeypatch.setenv("CSK_CONFIG",str(home/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system"))
    src=tmp_path/"src"
    src.mkdir()
    uri="https://example.test/skill"
    decl={"git":uri, "revision":"a"*40,"mode":"runtime"}
    (src/"agent-context.json").write_text(json.dumps({"schema_version":2,"name":"role","version":"1.0.0",
        "requires":{"skills":{"tool":decl}}}))
    files=(git_admission.SnapshotFile("SKILL.md",b"# Example\n"),
           git_admission.SnapshotFile("agent-skill.json",b'{"schema_version":3,"commands":{},"capabilities":{"network":"none"}}'))
    monkeypatch.setattr(modes,"acquire_git_commit",lambda *_,**__:git_admission.Snapshot("sha1","a"*40,files,b"",""))
    assert cli.main(["profile","install",str(src)])==0,capsys.readouterr().err
    data=agent_profiles.load_profile(home,"role")
    assert data["lock"]["schema_version"]==5 and data["skills"]=={}
    plan=data["lock"]["skill_plan"]
    assert plan["nodes"][0]["directory"]=="." and plan["edges"][0]["mode"]=="runtime"
    plan["edges"][0]["mode"]="full"
    tampered={**data["lock"],"skill_plan_sha256":"sha256:"+hashlib.sha256(protocol_json.canonical_bytes(plan)).hexdigest()}
    digest=hashlib.sha256(protocol_json.canonical_bytes(tampered)).hexdigest()
    (home/"environments/locks"/digest).write_bytes(protocol_json.canonical_bytes(tampered))
    reg=home/"environments/profiles/role.json"
    record=json.loads(reg.read_bytes())
    record["lock"]=digest
    reg.write_bytes(protocol_json.canonical_bytes(record))
    assert cli.main(["profile","list"])!=0
    assert "profile_skill_plan_invalid" in capsys.readouterr().err
