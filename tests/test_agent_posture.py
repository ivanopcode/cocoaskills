"""Product CLI verification over the pinned effective-posture/1 corpus."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import zipfile

import pytest

from csk import cli, protocol_json

FIXTURES = Path(__file__).parent / "fixtures/agent_vectors"
PINS = json.loads((FIXTURES / "PIN.json").read_bytes())["entries"]


def pinned(name):
    path = "effective-posture-v1/" + name
    with zipfile.ZipFile(FIXTURES / "corpus.zip") as archive:
        raw = archive.read(path)
    assert hashlib.sha256(raw).hexdigest() == PINS[path]
    return raw


PAIRS = json.loads(pinned("cases.json"))["pairs"]
OBSERVED = json.loads(pinned("fixtures.json"))["fixtures"]


def inputs(branch):
    record = copy.deepcopy(OBSERVED[branch["fixture"]])
    for op in branch["changes"]:
        dest = record
        for key in op["path"][:-1]:
            dest = dest[key]
        key = op["path"][-1]
        if op["op"] == "replace":
            assert key in dest
            dest[key] = op["value"]
        else:
            assert op["op"] == "remove"
            del dest[key]
    return record


# Each adjacent pair verifies the independently stated reason and that the same route accepts the control.
@pytest.mark.parametrize("pair", PAIRS, ids=lambda p:p["id"])
def test_paired_posture(pair, tmp_path, capsys):
    for direction in ("admit", "refuse"):
        source = inputs(pair[direction])
        path = tmp_path / direction
        evidence = tmp_path / "evidence.json"
        evidence.write_bytes(protocol_json.canonical_bytes(source["context"]))
        if "posture" in source:
            path.write_bytes(protocol_json.canonical_bytes(source["posture"]))
        status = cli.main(["env","posture","verify",str(path),"--evidence",str(evidence)])
        report = capsys.readouterr()
        if direction == "admit":
            assert status == 0
            assert json.loads(report.out)["launch_admitted"] is False
        else:
            expected_code = cli.EXIT_DRIFT if pair[direction]["expected"] == "posture_binding_stale" else cli.EXIT_POLICY
            assert status == expected_code and pair[direction]["expected"] in report.err


# Resolving the default control yields the normative CCJ bytes and exact digest.
def test_resolve_posture(tmp_path, capsysbinary):
    path = tmp_path / "evidence"
    path.write_text(json.dumps(OBSERVED["default-yolo"]["context"]))
    assert cli.main(["env","posture","resolve","--evidence",str(path),"--route","native"]) == 0
    raw = capsysbinary.readouterr().out
    golden = json.loads(pinned("golden.json"))
    assert raw == pinned("default-yolo.ccj")
    assert len(raw) == golden["size_bytes"]
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == golden["posture_sha256"]


# Complete transmitted bytes determine identity, including whitespace, integer syntax and duplicates.
@pytest.mark.parametrize("change", [
    lambda b: b+b"\n", lambda b: b.replace(b'"mode":',b'"mode":"yolo","mode":',1),
    lambda b: b'\xef\xbb\xbf'+b, lambda b:b.replace(b'"no_tools":false', b'"no_tools":-0',1),
    lambda b:b'['*40+b']'*40, lambda b: b+b' '*65536,
])
def test_noncanonical_posture(change, tmp_path, capsys):
    data = tmp_path / "record"
    evidence = tmp_path / "evidence"
    evidence.write_text(json.dumps(OBSERVED["default-yolo"]["context"]))
    data.write_bytes(change(pinned("default-yolo.ccj")))
    assert cli.main(["env","posture","verify",str(data),"--evidence",str(evidence)]) == cli.EXIT_POLICY
    assert "posture_invalid" in capsys.readouterr().err


# A successful synthetic authority relation cannot be used for unattended execution or cause home preparation.
def test_synthetic_never_starts(tmp_path, monkeypatch, capsys):
    target = tmp_path / "manager"
    monkeypatch.setenv("CSK_CONFIG",str(target / "config.json"))
    path = tmp_path / "posture"
    path.write_bytes(pinned("default-yolo.ccj"))
    args = ["run","codex_cli","--effective-posture",str(path)]
    for suffix, reason in (([], "posture_unqualified"), (["--no-tools"], "posture_downgrade"),
                           (["--", "changed"], "posture_suffix_changed")):
        assert cli.main(args + suffix) == (cli.EXIT_POLICY if os.name == "posix" else cli.EXIT_USAGE)
        expected = reason if os.name == "posix" else "environment_platform_unsupported"
        assert expected in capsys.readouterr().err
        assert not target.exists()
