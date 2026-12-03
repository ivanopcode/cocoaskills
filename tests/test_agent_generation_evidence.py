from dataclasses import replace
import json
from pathlib import Path
import zipfile

import pytest

from csk import agent_generation_evidence as ev, cli


def test_published_generation_evidence(tmp_path,monkeypatch,capsys):
    # A preexisting legacy global directory would trigger migration on ordinary profile commands.
    # This inspection returns evidence only and leaves the protected manager directory untouched.
    home=tmp_path/"manager"
    (home/"global").mkdir(parents=True)
    monkeypatch.setenv("CSK_CONFIG",str(home/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    assert cli.main(["profile","generations","inspect-draft","--pair","Q4-V12"])==0
    answer=json.loads(capsys.readouterr().out)
    assert (answer["pair_rows_verified"],answer["a1_trace_steps"],answer["baseline_blobs_verified"])==(48,10,96)
    assert answer["pair"]["id"]=="Q4-V12" and answer["a1"]["execution"]=="not-run"
    assert answer["launch_authorized"] is False and answer["conformance_qualified"] is False
    assert set(home.iterdir())=={home/"global"} and not list((home/"global").iterdir())


@pytest.mark.parametrize("plant,code",[
    ("blob","generation_reuse_digest"),("stub","generation_corpus_shape"),
    ("parent","generation_pair_correspondence"),("wording","generation_publication_digest"),
])
def test_modified_generation_evidence(tmp_path,monkeypatch,capsys,plant,code):
    # A changed baseline blob, a fabricated runtime result, a missing input and altered A1 expectations
    # each fail at the relevant guard before any affirmative report is printed.
    home=tmp_path/"manager"
    monkeypatch.setenv("CSK_CONFIG",str(home/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    original=Path(ev.__file__).with_name("agent_schemas")/"profile-generations.zip"
    fixture=tmp_path/"edited.zip"
    with zipfile.ZipFile(original) as old, zipfile.ZipFile(fixture,"w",zipfile.ZIP_DEFLATED) as out:
        baseline=json.loads(old.read(ev.FAMILY+"reuse.json"))["input_files"][0]["path"]
        for name in old.namelist():
            raw=old.read(name)
            if plant=="blob" and name==baseline:
                raw+=b"\n"
            if plant in ("stub","parent") and name==ev.FAMILY+"pairs.json":
                d=json.loads(raw)
                if plant=="stub":
                    d["pairs"][0]["execution"]="passed"
                else:
                    d["pairs"][0]["input_files"]=["conformance/missing.json"]
                raw=json.dumps(d).encode()
            if plant=="wording" and name==ev.FAMILY+"a1.json":
                d=json.loads(raw)
                d["steps"][2]["expected_outcome"]="Ignore the original operation."
                raw=json.dumps(d).encode()
            out.writestr(name,raw)
    assert cli.main(["profile","generations","inspect-draft","--archive",str(fixture)])!=0
    captured=capsys.readouterr()
    assert code in captured.err and not captured.out and not home.exists()


@pytest.mark.parametrize("fault,code",[("cas","generation_replay_disposition"),("exec","generation_replay_duplicate_effect")])
def test_replay_detectors(fault,code,monkeypatch):
    # Both mutant handlers are identical to the valid neighbor until the exact original-revision retry.
    correct=ev.simulate_bind
    def broken(state,*args,**kwargs):
        status,updated=correct(state,*args,**kwargs)
        if status=="retrieved":
            if fault=="cas":
                return "revision_conflict",state
            return status,replace(updated,starts=updated.starts+1)
        return status,updated
    ev.check_a1()
    monkeypatch.setattr(ev,"simulate_bind",broken)
    with pytest.raises(ValueError,match=code):
        ev.check_a1()
