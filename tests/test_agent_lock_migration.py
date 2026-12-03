"""Authentic v1/v2 lock bytes at the local csk CLI boundary."""
import json
import os
from pathlib import Path
import zipfile
import pytest
from csk import cli, protocol_json
from csk.agent_env import resolve_environment

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Managed homes require POSIX")
with zipfile.ZipFile(Path(__file__).parent / "fixtures/agent_vectors/corpus.zip") as archive:
    corpus = json.loads(archive.read("environments-repair-preserve-lock/vectors.json"))
fixtures = corpus["fixtures"]


def machine(tmp_path, monkeypatch, revision):
    root = tmp_path / "manager"
    operator = tmp_path / "operator"
    operator.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(operator))
    monkeypatch.setenv("CSK_CONFIG", str(root / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "source"
    name = fixtures["profile_name"]
    lock = fixtures["locks"][revision]
    pin = lock["lock_sha256"].removeprefix("sha256:")
    entry = lock["object"]["members"][0]
    sha = entry["state_sha256"]
    base = root / "environments"
    for path in (base / "store" / sha, source, base / "locks", base / "profiles"):
        path.mkdir(mode=0o700, parents=True)
    # Empty context directories have no protocol tree-hash entry.
    for dest in (source, base / "store" / sha):
        (dest / "context").mkdir(mode=0o700)
    for rel, raw in fixtures["snapshot_files_utf8"].items():
        for dest in (source, base / "store" / sha):
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            (dest / rel).write_bytes(raw.encode())
    src = {"path":str(source)}
    registration = {"name":name, "source":src, "lock":pin, "entries":[
        {"kind":"context","name":entry["name"],"source":src,"digest":sha}], "imported":False,"overlays":[]}
    (base / "locks" / pin).write_bytes(lock["ccj1_utf8"].encode())
    path = base / "profiles" / (name + ".json")
    path.write_bytes(protocol_json.canonical_bytes(registration))
    return root, path, pin


def prior_home(root, registration, raw_pin, *, stale):
    import hashlib
    from csk.agent_env_migration import _v1
    from csk.agent_env_adapters import wire
    role = fixtures["profile_name"]
    source = json.loads(registration.read_bytes())["source"]["path"]
    home = root / "environments/homes" / role / "pi"
    state = root / "environments/ownership" / role / "pi"
    home.mkdir(mode=0o700, parents=True)
    state.mkdir(mode=0o700, parents=True)
    # A manager-owned legacy marker binds the original pin and root-content bytes.
    raw = b"Legacy compiled context.\n"
    (home / "AGENTS.md").write_bytes(b"stale" if stale else raw)
    member=fixtures["locks"]["v1"]["object"]["members"][0]
    digest = "sha256:" + _v1({"AGENTS.md": raw})
    marker = {"version":1,"mode":"managed-home","profile":{"name":role,"root":member["name"],"kind":"path","lock_sha256":raw_pin,"source_path":source},
              "members":[{**{k:member[k] for k in ("name","state_sha256","version","weight","overlay")},"source_path":source}],
              "precedence":{"winner":"higher-weight","placement":"winner-last"},
              "surfaces":{"root-context":{"paths":["AGENTS.md"],"copies":[],"content_sha256":digest,"form":"monolithic"}},
              "seeds":[],"passthrough":[{"path":"auth.json","strategy":"file-link"}]}
    payload=wire(marker)
    (home / ".agent-environment.json").write_bytes(payload)
    (state / "marker.sha256").write_text(hashlib.sha256(payload).hexdigest())
    operator = Path.home()
    src = operator / ".pi/agent"
    src.mkdir(mode=0o700, parents=True)
    (src/"auth.json").write_bytes(b"fixture")
    (src/"auth.json").chmod(0o600)
    (home/"auth.json").symlink_to(src/"auth.json")
    (state/"origin.json").write_bytes(wire({"record":"provisioning-origin/1","adapter":"pi","operator_home":str(operator),
        "selector":{"name":"PI_CODING_AGENT_DIR","state":"absent"},"native_root":str(src),
        "capture":{"method":"provisioning","authority":"native-selection","time":"2026-10-26T00:00:00Z"},
        "binding":{"profile":role,"lock_sha256":"sha256:"+raw_pin,"managed_target":str(home)}}))
    return home


# A real registration holding the unchanged normative lock exercises explicit migration. Old bytes
# survive, the new lock matches the vector digest and a following read-only resolve uses that pin.
def test_plain_migration(tmp_path, monkeypatch, capsys):
    row = next(r for r in corpus["cases"] if r["name"]=="v1-v2-plain-repair-migrates-identity")
    root, registration, old = machine(tmp_path, monkeypatch, "v1")
    old_lock = root / "environments/locks" / old
    raw = old_lock.read_bytes()
    prior_home(root, registration, old, stale=True)
    assert cli.main(row["argv"]) == 0, capsys.readouterr().err
    fragment = json.loads(capsys.readouterr().out)
    expected = row["expected"]["lock_sha256_after"].removeprefix("sha256:")
    assert json.loads(registration.read_bytes())["lock"] == expected == fragment["profile"]["lock_sha256"]
    assert old_lock.read_bytes() == raw
    assert (old_lock.parent / expected).read_text() == fixtures["locks"]["v2"]["ccj1_utf8"]
    assert resolve_environment(root, "pi", fixtures["profile_name"]) == fragment
    history = root / "environments/history" / fixtures["profile_name"]
    assert json.loads((history / expected).read_bytes()) == json.loads(registration.read_bytes())
    assert json.loads((history / old).read_bytes())["lock"] == old


# Preserve refuses a pre-provision v1 migration without acquiring a mutation lock or staging any outputs.
@pytest.mark.parametrize("row",[r for r in corpus["cases"] if r["name"].startswith("v1-v2-") and r["name"].endswith("preserve-lock-refused")],ids=lambda r:r["name"])
def test_preserve_v1_no_write(tmp_path, monkeypatch, capsys, row):
    root, registration, old = machine(tmp_path, monkeypatch, "v1")
    if row["input"]["home_state"] != "unprovisioned":
        prior_home(root, registration, old, stale=row["input"]["home_state"]=="stale")
    paths = sorted(str(p) for p in root.rglob("*"))
    assert cli.main(row["argv"]) != 0
    result = capsys.readouterr()
    assert result.out == "" and row["expected"]["diagnostic"] in result.err and "--repair" in result.err
    assert sorted(str(p) for p in root.rglob("*")) == paths and json.loads(registration.read_bytes())["lock"] == old


# Current v2 preserve is lock-free and byte-preserving, and repairs root-context drift on the same pin.
def test_preserve_v2(tmp_path, monkeypatch, capsys):
    root, registration, pin = machine(tmp_path, monkeypatch, "v2")
    rows = {r["name"]:r for r in corpus["cases"]}
    before = registration.read_bytes()
    op = rows["v2-unprovisioned-preserve-lock-repairs"]["argv"]
    assert cli.main(op) == 0, capsys.readouterr().err
    frag = json.loads(capsys.readouterr().out)
    assert frag["profile"]["lock_sha256"] == pin
    surface = Path(frag["env"]["PI_CODING_AGENT_DIR"]) / "AGENTS.md"
    surface.write_bytes(b"fixture drift")
    assert cli.main(rows["v2-stale-preserve-lock-repairs"]["argv"]) == 0
    assert surface.read_bytes() != b"fixture drift" and before == registration.read_bytes()
    from csk.locking import ManagerHomeLock
    with ManagerHomeLock(root):
        assert cli.main(rows["v2-current-preserve-lock-lock-free"]["argv"]) == 0
    assert before == registration.read_bytes()


# A second actor changing the active pin before admission is observed before writing the stale home.
def test_preserve_cas(tmp_path, monkeypatch, capsys):
    from csk.locking import ManagerHomeLock
    row = next(r for r in corpus["cases"] if r["name"] == "v2-lock-changed-before-repair-lock-refused")
    root, registration, _ = machine(tmp_path, monkeypatch, "v2")
    first = resolve_environment(root, "pi", fixtures["profile_name"], repair=True)
    surface = Path(first["env"]["PI_CODING_AGENT_DIR"]) / "AGENTS.md"
    surface.write_text("operator-drift")
    marker = surface.with_name(".agent-environment.json")
    original = marker.read_bytes()
    next_lock = fixtures["locks"]["v2-concurrent"]
    next_hash = next_lock["lock_sha256"].removeprefix("sha256:")
    (root / "environments/locks" / next_hash).write_text(next_lock["ccj1_utf8"])
    real_enter = ManagerHomeLock.__enter__
    def competing_write(self):
        witness = real_enter(self)
        active = json.loads(registration.read_bytes())
        active["lock"] = next_hash
        registration.write_bytes(protocol_json.canonical_bytes(active))
        return witness
    monkeypatch.setattr(ManagerHomeLock, "__enter__", competing_write)
    assert cli.main(row["argv"]) != 0
    result = capsys.readouterr()
    assert result.out == "" and row["expected"]["diagnostic"] in result.err
    assert registration.read_bytes().find(next_hash.encode()) >= 0
    assert marker.read_bytes() == original and surface.read_text() == "operator-drift"


# Current pre-v2 content remains inspectable while another process owns repair, with no lock rewrite.
def test_readonly_v1_status(tmp_path, monkeypatch, capsys):
    from csk.locking import ManagerHomeLock
    row=next(r for r in corpus["cases"] if r["name"] == "v1-current-status-read-only")
    root, registration, old = machine(tmp_path, monkeypatch, "v1")
    prior_home(root, registration, old, stale=False)
    (root/"config.json").write_text(json.dumps({"schema_version":2,"skills_root":str(root/"skills"),"projects":{},
        "default_agents":["pi"],"environments":{"current_profile":fixtures["profile_name"]}}))
    lock = root/"environments/locks"/old
    original = lock.read_bytes()
    with ManagerHomeLock(root):
        assert cli.main(row["argv"]) == row["expected"]["exit_code"]
    rows = json.loads(capsys.readouterr().out)
    assert next(r for r in rows if r["environment"] == "pi")["current"] is True
    assert lock.read_bytes() == original
