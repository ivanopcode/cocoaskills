import copy
import hashlib
import json
from pathlib import Path
import zipfile

from csk import cli


def test_policy_grant_pairs_never_publish_authority(tmp_path,monkeypatch,capsys):
    # Every pinned positive/negative pair traverses public CLI; even a passing inspection leaves no native trust.
    corpus = Path(__file__).parent/"fixtures/agent_vectors"
    prefix = "workspace-trust-policy-grant-v1/"
    pins = json.loads((corpus/"PIN.json").read_bytes())["entries"]
    with zipfile.ZipFile(corpus/"corpus.zip") as archive:
        def read(name):
            data=archive.read(prefix+name)
            assert hashlib.sha256(data).hexdigest()==pins[prefix+name]
            return json.loads(data)
        seed, pairs, schema_cases=read("positive.json"),read("vectors.json"),read("schema-cases.json")
    root=tmp_path/"manager"
    monkeypatch.setenv("CSK_CONFIG",str(root/"config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG",str(tmp_path/"system.json"))
    r,f=tmp_path/"record.json",tmp_path/"facts.json"
    argv=["env","trust","policy","verify","--record",str(r),"--evidence",str(f)]
    for pair in pairs:
        for side in ("positive","negative"):
            fixture=copy.deepcopy(seed)
            for edit in pair[side]["changes"]:
                target=fixture
                for k in edit["path"][:-1]:
                    target=target[k]
                target[edit["path"][-1]]=edit["value"]
            r.write_text(json.dumps(fixture["record"]))
            f.write_text(json.dumps(fixture["facts"]))
            expected=pair[side]["expected"]
            assert cli.main(argv)==int(not expected["admitted"]), (pair["name"],side)
            result=json.loads(capsys.readouterr().out)
            assert result["evaluation"]==expected,(pair["name"],side)
            assert result["launch_authorized"] is False and not root.exists()
    f.write_text(json.dumps(seed["facts"]))
    for case in schema_cases:
        rec=copy.deepcopy(seed["record"])
        target=rec
        for k in case["path"][:-1]:
            target=target[k]
        if case["op"]=="remove":
            del target[case["path"][-1]]
        else:
            target[case["path"][-1]]=case["value"]
        r.write_text(json.dumps(rec))
        code=cli.main(argv)
        result=json.loads(capsys.readouterr().out)
        assert code==int(case["expected"] is not None) and result["evaluation"]["diagnostic"]==case["expected"],case["name"]
    assert cli.main(["env","trust","policy","enroll"])!=0
    assert "workspace_trust_policy_enrollment_stub" in capsys.readouterr().err
    assert not root.exists()
