"""Pinned leaf-1 bytes and mode projections checked through the public CLI."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import zipfile

from csk import cli

DIR = Path(__file__).parent / "fixtures/agent_vectors"
PINS = json.loads((DIR / "PIN.json").read_bytes())["entries"]
FAMILY = "project-context-leaf1-v1/"


def get(archive, path):
    key = FAMILY + path
    raw = archive.read(key)
    assert hashlib.sha256(raw).hexdigest() == PINS[key]
    return raw


# Verify all thirteen grammars, exact rejection gates and positive full-member identities on original bytes.
def test_leaf_records(tmp_path, capsys):
    f = tmp_path / "record"
    failed = []
    with zipfile.ZipFile(DIR / "corpus.zip") as z:
        for case in json.loads(get(z,"manifest.json"))["cases"]:
            raw = get(z,case["file"])
            assert hashlib.sha256(raw).hexdigest() == case["bytes_sha256"]
            f.write_bytes(raw)
            rc = cli.main(["env","project-context","verify",case["record"],str(f)])
            out = capsys.readouterr()
            reason = case["expected"]
            if reason:
                expected = reason["code"] + ": " + reason["gate"]
                if rc != cli.EXIT_POLICY or expected not in out.err:
                    failed.append((case["name"], expected, rc, out.err))
            elif rc or json.loads(out.out) != {"record_sha256":case["record_sha256"],"launch_admitted":False}:
                failed.append((case["name"], "valid", rc, out.err))
    assert not failed, failed


# Static mode facts must yield exact instruction bytes and the mandatory disclosure or exact mode refusal.
def test_leaf_modes(tmp_path, capsys):
    f = tmp_path / "facts"
    with zipfile.ZipFile(DIR / "corpus.zip") as z:
        cases = json.loads(get(z,"mode-cases.json"))["cases"]
    for case in cases:
        f.write_text(json.dumps(case["facts"]))
        rc = cli.main(["env","project-context","project",str(f)])
        out = capsys.readouterr()
        expected = case["expected"]
        if expected["code"]:
            assert rc == cli.EXIT_POLICY and expected["code"] in out.err, case["name"]
        else:
            assert rc == 0 and json.loads(out.out) == expected, case["name"]


# Candidate root text cannot enter a strict projection unless its context item was admitted.
def test_strict_unselected_roots(tmp_path, capsys):
    with zipfile.ZipFile(DIR / "corpus.zip") as z:
        cases = json.loads(get(z,"mode-cases.json"))["cases"]
    base = next(c["facts"] for c in cases if c["name"]=="mode-strict-admitted")
    path = tmp_path / "facts"
    for kinds, expected in ((["skill"],base["profile_root"]),
                            (["context"],"\n".join([base["profile_root"],*base["project_roots"]]))):
        path.write_text(json.dumps({**base, "item_types":kinds}))
        assert cli.main(["env","project-context","project",str(path)]) == 0
        assert json.loads(capsys.readouterr().out)["managed_root"] == expected
