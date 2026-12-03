"""Exercise the default strict store path using the original semantic case selectors."""
import hashlib
import json
import os
from pathlib import Path
import shutil
from types import SimpleNamespace
import zipfile

import pytest

from csk import cli, git_admission
from csk.sources import modes

pytestmark = pytest.mark.skipif(os.name != "posix", reason="The managed store requires POSIX protection")
ARCHIVE = Path(__file__).parent / "fixtures/agent_vectors/corpus.zip"
with zipfile.ZipFile(ARCHIVE) as archive:
    case_path = "environment-store-verification-v2/vectors/environments-store-boundary.json"
    orig = archive.read(case_path)
    assert hashlib.sha256(orig).hexdigest() == json.loads((ARCHIVE.parent / "PIN.json").read_bytes())["entries"][case_path]
    CASES = json.loads(orig)


@pytest.fixture()
def installed(tmp_path, monkeypatch, capsys, request):
    case = request.node.callspec.params["case"]
    root = tmp_path / "manager"
    user = tmp_path / "operator"
    user.mkdir()
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "organization.json"))
    monkeypatch.chdir(tmp_path)
    remote = "https://example.test/"
    commit = "a" * 40
    source = lambda name: {"git":remote+name, "revision":commit}
    role = {"schema_version":1, "name":"role", "version":"1.0.0",
            "context":{"modules":[{"path":"root.md"}]},
            "requires":{"skills":{"extra":source("extra")}, "mcp":{"server":source("server")}}}
    if case["condition"] == "multiple-structural":
        role["requires"]["skills"] = {k:source(k) for k in ("skill-a","skill-b")}
    mcp = {"schema_version":1, "name":"server", "version":"1.0.0",
           "server":{"transport":"stdio","command":"fixture","args":[]}}
    packages = {"role":{"agent-context.json":json.dumps(role).encode(), "context/root.md":b"Role.\n"},
                "server":{"agent-mcp.json":json.dumps(mcp).encode()},
                "extra":{"SKILL.md":b"---\nname: extra\ndescription: fixture\n---\nFixture.\n"}}
    if case["condition"] == "multiple-structural":
        for key in ("skill-a","skill-b"):
            packages[key] = {"SKILL.md":f"---\nname: {key}\ndescription: fixture\n---\n{key} skill.\n".encode()}
    cut = [commit]
    def resolve(*args):
        ref = args[-1]
        return SimpleNamespace(commit=cut[0] if ref.identity.endswith("/role") else commit,
                               object_format="sha1", identity=ref.identity)
    monkeypatch.setattr(modes,"resolve_git_alias",resolve)
    def snapshot(*args, **kwargs):
        files = packages[kwargs["identity"].split("/")[-1]]
        return git_admission.Snapshot("sha1", kwargs["commit"], tuple(git_admission.SnapshotFile(k,v) for k,v in files.items()), b"", "", False)
    monkeypatch.setattr(modes,"acquire_git_commit",snapshot)
    ref_args = ["--tag","selected"] if case["home_state"] == "stale-old-marker" else ["--revision",commit]
    assert cli.main(["profile","install",remote+"role",*ref_args]) == 0, capsys.readouterr().err
    if case["home_state"] != "unprovisioned":
        assert cli.main(["env","resolve","pi","--profile","role","--repair"]) == 0, capsys.readouterr().err
    if case["home_state"] == "stale-old-marker":
        cut[0] = "b" * 40
        packages["role"]["context/root.md"] = b"Successor.\n"
        assert cli.main(["profile","update","role"]) == 0, capsys.readouterr().err
    capsys.readouterr()
    monkeypatch.setattr(modes,"acquire_git_commit",lambda *a,**kw: pytest.fail("A repair must not fetch"))
    reg = json.loads((root / "environments/profiles/role.json").read_bytes())
    return root, {r["kind"]:root / "environments/store" / r["digest"] for r in reg["entries"]}, reg


def _foreign_uid(path, monkeypatch):
    # No elevated uid or host-owned files are needed for an ownership failure:
    # override only syscall metadata for this exact fixture inode.
    expected = path.stat()
    for func in ("stat", "lstat", "fstat"):
        original = getattr(os, func)
        def changed(*args, _original=original, **kwargs):
            st = _original(*args, **kwargs)
            if st.st_dev != expected.st_dev or st.st_ino != expected.st_ino:
                return st
            fields = list(st)
            fields[4] = expected.st_uid + 1000
            return os.stat_result(fields)
        monkeypatch.setattr(os,func,changed)


def relevant(r):
    if 3 not in r["verification_levels"] or r["source_kind"] != "git":
        return False
    group = r["name"]
    if group.startswith("legacy-") and r["condition"] in {"ownership","intact","home-absent","pin-drift","home-stale"}:
        return True
    return (group.startswith("control-") or any(group.startswith(kind+"-") for kind in ("context","mcp","skill"))) and (
        r["condition"] in {"ownership","permissions","symlink","hardlink","special","containment","payload-absent","entry-absent","intact"}
        and r["home_state"] == "current")


# Each neighboring intact profile and actual planted directory entry reaches the CLI; diagnostics,
# lock bytes, marker bytes and preservation/repair of the specific planted entry are independent oracles.
@pytest.mark.parametrize("case",[r for r in CASES if relevant(r)],ids=lambda r:r["name"])
def test_store_vector(installed, case, tmp_path, capsys, monkeypatch):
    root, entries, registration = installed
    target = entries[case["member_kind"]]
    payload = next(p for p in sorted(target.rglob("*")) if p.is_file())
    before = payload.read_bytes()
    lock = root / "environments/locks" / registration["lock"]
    mark = root / "environments/homes/role/pi/.agent-environment.json"
    old_lock, old_mark = lock.read_bytes(), mark.read_bytes() if mark.exists() else None
    condition = case["condition"]
    if condition == "ownership":
        _foreign_uid(root / "environments" if "enclosing" in case["name"] else payload, monkeypatch)
    elif condition == "permissions":
        payload.chmod(0o666)
    elif condition == "symlink":
        payload.unlink()
        payload.symlink_to(target.parent / "nonexistent")
    elif condition == "containment":
        payload.unlink()
        payload.symlink_to(tmp_path / "outside")
    elif condition == "special":
        payload.unlink()
        os.mkfifo(payload)
    elif condition == "hardlink":
        os.link(payload, tmp_path / "second-name")
    elif condition == "payload-absent":
        payload.unlink()
    elif condition == "pin-drift":
        payload.write_bytes(b"changed but structurally regular")
    elif condition == "entry-absent":
        shutil.rmtree(target)
    op = case["operation"]
    args = ["env", "status" if op == "status" else "resolve", "pi", "--profile", "role"]
    if op in ("repair","dry-run"):
        args += ["--repair","--preserve-lock"]
    if op == "dry-run":
        args += ["--dry-run"]
    rc = cli.main(args)
    got = capsys.readouterr()
    want = case["expected"]
    assert lock.read_bytes() == old_lock
    if "marker" not in want["writes"]:
        assert (mark.read_bytes() if mark.exists() else None) == old_mark
    if op == "status":
        assert rc == 0 and json.loads(got.out)[0]["current"] == want["row_current"]
    elif want["diagnostic"] == "would-rebuild-untrusted-store":
        assert rc == 0 and want["diagnostic"] in got.out and not target.exists()
    elif want["diagnostic"]:
        assert rc != 0 and want["diagnostic"] in got.err and not got.out, (case["name"], got.err)
        if want["rule_named"]:
            named = root / "environments" if "enclosing" in case["name"] else target
            assert want["failing_check"] in got.err and str(named) in got.err, got.err
    elif op == "dry-run":
        assert rc == 0 and got.out.strip() == "current"
    else:
        assert rc == 0 and json.loads(got.out)["profile"]["name"] == "role"
        if want["store_rebuilt"]:
            assert payload.read_bytes() == before
    if want["plant_preserved"]:
        import stat
        if condition == "permissions":
            assert payload.lstat().st_mode & 0o022
        elif condition in {"symlink","containment"}:
            assert payload.is_symlink()
        elif condition == "special":
            assert stat.S_ISFIFO(payload.lstat().st_mode)
        elif condition == "hardlink":
            assert payload.lstat().st_nlink == 2
        elif condition == "payload-absent":
            assert not payload.exists()


# Original policy inputs exercise the semantic evaluator. This evidence does not authorize a startup
# level downgrade or contact a real verification centre.
@pytest.mark.parametrize("case",[r for r in CASES if r["condition"] == "verification-policy"],ids=lambda r:r["name"])
def test_verification_policy_cases(tmp_path, capsys, case):
    f = tmp_path / "evidence.json"
    f.write_text(json.dumps(case["policy"]))
    code = cli.main(["env","verify-policy",str(f)])
    text = capsys.readouterr()
    if case["expected"]["diagnostic"]:
        assert code != 0 and case["expected"]["diagnostic"] in text.err and not text.out
    else:
        result = json.loads(text.out)
        assert code == 0 and result["launch_authorized"] is False
        assert result["warning"] == case["expected"]["warning_emitted"]


def want_rule(case):
    return case["expected"]["failing_check"]


def _legacy(case):
    if 3 not in case["verification_levels"] or case["source_kind"] != "path":
        return False
    return (case["name"].startswith("legacy-") and case["condition"] in {
        "intact","ownership","pin-drift","permissions","containment","symlink","special","home-absent","marker-unreadable","home-stale",
    }) or case["name"] in {"context-path-dry-run-strict", "context-path-repair-strict"}


# Older path-root arrangements are replayed through real profile updates, stale markers, no-follow
# entries and unreadable/missing state. Wrong-owner cases inject only observed uid metadata on one inode.
@pytest.mark.parametrize("case",[r for r in CASES if _legacy(r)],ids=lambda r:r["name"])
def test_original_path_rows(tmp_path, monkeypatch, case, capsys):
    root, source = tmp_path / "manager", tmp_path / "source"
    user = tmp_path / "operator"
    user.mkdir()
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.chdir(tmp_path)
    source.mkdir()
    docs = source / "context"
    docs.mkdir()
    (docs/"root.md").write_text("Original role.\n")
    (docs/"system.md").write_text("Original instruction.\n")
    (source/"agent-context.json").write_text(json.dumps({"schema_version":1,"name":"role","version":"1.0.0",
        "context":{"modules":[{"path":"root.md"},{"path":"system.md","class":"system"}]}}))
    assert cli.main(["profile","install",str(source)]) == 0
    home = root / "environments/homes/role/pi"
    if case["home_state"] != "unprovisioned":
        assert cli.main(["env","resolve","pi","--profile","role","--repair"]) == 0
    if case["home_state"] == "stale-old-marker":
        (docs/"root.md").write_text("New role.\n")
        assert cli.main(["profile","update","role"]) == 0
    reg = json.loads((root/"environments/profiles/role.json").read_bytes())
    lock = root / "environments/locks" / reg["lock"]
    old_pin = lock.read_bytes()
    target = root / "environments/store" / reg["entries"][0]["digest"]
    marker = home / ".agent-environment.json"
    f = target / "context" / ("system.md" if "system-prompt" in case["name"] else "root.md")
    name, plant = case["name"], case["condition"]
    if plant == "ownership":
        if "enclosing" in name or "environments-root" in name:
            f = root / "environments"
        elif "lock-file" in name:
            f = lock
        _foreign_uid(f,monkeypatch)
    elif plant == "permissions":
        f.chmod(0o666)
    elif plant in ("containment","symlink"):
        if "entry-root" in name:
            target.rename(target.parent / "other")
            target.symlink_to(target.parent / "other", target_is_directory=True)
        elif "store-root" in name:
            folder=target.parent
            folder.rename(folder.with_name("other"))
            folder.symlink_to(folder.with_name("other"),target_is_directory=True)
        elif "marker-symlink" in name:
            marker.rename(marker.with_name("other"))
            marker.symlink_to(marker.with_name("other"))
        else:
            f.unlink()
            f.symlink_to(tmp_path / "outside" if want_rule(case) == "containment" else target / "within-store")
    elif plant == "special":
        f.unlink()
        os.mkfifo(f)
    elif plant == "entry-absent":
        shutil.rmtree(target)
    elif plant == "pin-drift":
        f.write_text("Changed but not pinned.\n")
    elif plant == "marker-unreadable":
        marker.write_bytes(b"broken marker")
    capsys.readouterr()
    op = case["operation"]
    args = ["env","status" if op == "status" else "resolve","pi","--profile","role"]
    if op in ("repair","dry-run"):
        args.append("--repair")
    if op == "dry-run":
        args.append("--dry-run")
    rc = cli.main(args)
    result = capsys.readouterr()
    want = case["expected"]
    assert lock.read_bytes() == old_pin
    if op=="status":
        row, = json.loads(result.out)
        assert row["current"] == want["row_current"]
        if want["diagnostic"]:
            assert want["diagnostic"] in row["diagnostic"]
    elif want["diagnostic"]:
        assert rc != 0 and result.out == "" and want["diagnostic"] in result.err, (name, result.err)
        if want["rule_named"]:
            assert want["failing_check"] in result.err
    else:
        assert rc == 0, (name,result.err)
        if op != "dry-run":
            assert json.loads(result.out)["profile"]["lock_sha256"] == reg["lock"]
    if plant == "pin-drift":
        assert f.read_bytes() == b"Changed but not pinned.\n"
    if plant == "marker-unreadable":
        assert marker.read_bytes() == b"broken marker"


# Multiple planted members must identify the first structural failure in the locked order.
@pytest.mark.parametrize("case",[r for r in CASES if r["condition"] == "multiple-structural"],ids=lambda r:r["name"])
def test_structural_precedence(installed, case, tmp_path, monkeypatch, capsys):
    root, _, reg = installed
    paths = {}
    for i, failure in enumerate(case["structural_failures"]):
        prefix = failure["path"].split("/")[0]
        key = {"context":"role","skill":"skill-a"}.get(prefix,prefix)
        member = next(r for r in reg["entries"] if r["name"] == key)
        target = root / "environments/store" / member["digest"]
        payload = target / ("context/root.md" if key == "role" else "SKILL.md")
        paths[failure["path"]] = payload
        if failure["condition"] == "hardlink":
            os.link(payload,tmp_path / ("extra-link-" + str(i)))
        elif failure["condition"] == "ownership":
            _foreign_uid(payload,monkeypatch)
        else:
            pytest.fail("unrecognized structural condition")
    assert cli.main(["env","resolve","pi","--profile","role"]) != 0
    text = capsys.readouterr()
    assert text.out == ""
    want = case["expected"]
    assert all(word in text.err for word in (want["diagnostic"],want["failing_check"],str(paths[want["offending_path"]]))), text.err


# The legacy migration command synthesizes the selected local context with an authenticated Git
# skill. Losing its local bytes cannot be repaired by fabricating or fetching a replacement.
@pytest.mark.parametrize("case",[r for r in CASES if r["source_kind"] == "local"],ids=lambda r:r["name"])
def test_original_local_rows(tmp_path, monkeypatch, capsys, case):
    from test_agent_contacts import legacy_marker
    root, user = tmp_path / "manager", tmp_path / "operator"
    root.mkdir(mode=0o700)
    user.mkdir()
    monkeypatch.setenv("HOME",str(user))
    monkeypatch.setenv("CSK_CONFIG",str(root/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    monkeypatch.chdir(tmp_path)
    legacy_marker(root)
    def fetch(*args, **kw):
        assert kw["identity"] == "example.test/skill" and kw["commit"] == "a"*40
        return git_admission.Snapshot("sha1","a"*40,(git_admission.SnapshotFile("SKILL.md",b"# Sample skill\n"),),b"","",False)
    monkeypatch.setattr(modes,"acquire_git_commit",fetch)
    assert cli.main(["profile","migrate-global"]) == 0, capsys.readouterr().err
    if case["home_state"] != "unprovisioned":
        assert cli.main(["env","resolve","pi","--profile","default","--repair"]) == 0, capsys.readouterr().err
    reg=json.loads((root/"environments/profiles/default.json").read_bytes())
    inp=next(e for e in reg["entries"] if e["kind"]=="context")
    path=root/"environments/store"/inp["digest"]
    lock=root/"environments/locks"/reg["lock"]
    before=lock.read_bytes()
    if case["condition"]=="permissions":
        (path/"agent-context.json").chmod(0o666)
    else:
        shutil.rmtree(path)
    capsys.readouterr()
    command=["env","resolve","pi","--profile","default","--repair"]
    if case["operation"]=="dry-run":
        command.append("--dry-run")
    assert cli.main(command) != 0
    out=capsys.readouterr()
    assert case["expected"]["diagnostic"] in out.err and case["expected"]["failing_check"] in out.err and not out.out
    assert before==lock.read_bytes() and (path.exists() if case["condition"]=="permissions" else not path.exists())
