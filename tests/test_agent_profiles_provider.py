import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from csk import agent_models, cli, config


def test_provider_choice_and_grant():
    # Only a unique custom provider can own a shorthand model. Mandatory allowlisting applies to every reference.
    decl = {"endpoint":"https://one.example.test/api","env_name":"EXAMPLE_PROVIDER_KEY","models":["alpha","nested/beta"]}
    role = agent_models.validate({"schema_version":1, "providers":{"codex_cli":{"lab":decl}}})
    group = role["providers"]["codex_cli"]
    assert agent_models.provider_selection("codex_cli","alpha",group) == ("lab","alpha")
    assert agent_models.provider_selection("codex_cli","lab/nested/beta",group) == ("lab","nested/beta")
    with pytest.raises(ValueError, match="profile_provider_model_unknown"):
        agent_models.provider_selection("codex_cli","lab/missing",group)
    with pytest.raises(ValueError, match="profile_provider_model_ambiguous"):
        agent_models.provider_selection("codex_cli","alpha",{"lab":decl,"second":decl})
    with pytest.raises(ValueError, match="profile_provider_variable_not_admitted"):
        agent_models.admit_provider_names(role,"codex_cli",{})
    agent_models.admit_provider_names(role,"codex_cli",{"passable_env_names":["EXAMPLE_PROVIDER_KEY"]})
    for bad in ("LD_PRELOAD", "PATH", "PYTHONPATH"):
        with pytest.raises(ValueError):
            agent_models.validate({"schema_version":1,"providers":{"codex_cli":{"bad":{**decl,"env_name":bad}}}})


@pytest.mark.skipif(os.name != "posix", reason="POSIX app-server probe")
def test_codex_model_list_has_no_execution_lane(tmp_path):
    # A paginated model/list result confirms a model and a missing one refuses without a thread or turn.
    exe = tmp_path / "codex"
    trace = tmp_path / "ops.jsonl"
    exe.write_text("#!" + sys.executable + """
import os,json,sys
assert sys.argv[1:] == ["app-server"]
for line in sys.stdin:
    req=json.loads(line)
    with open(os.environ["TRACE"], "a") as out:
        print(req["method"],file=out)
    if req["method"]=="initialized": continue
    if req["method"]=="initialize": result={"userAgent":"fake"}
    elif req["method"]=="model/list":
        result=({"data":[{"model":"selected"}],"nextCursor":None} if req["params"].get("cursor")=="page-two"
                 else {"data":[{"model":"other"}],"nextCursor":"page-two"})
    else: sys.exit(77)
    print(json.dumps({"id":req["id"],"result":result}),flush=True)
""")
    exe.chmod(0o700)
    env = {**os.environ, "TRACE":str(trace)}
    assert agent_models.check_catalogue("codex_cli", [str(exe), "--model", "selected"], env, {})
    with pytest.raises(ValueError, match="^environment_model_check_failed$"):
        agent_models.check_catalogue("codex_cli", [str(exe), "--model=missing"], env, {})
    assert trace.read_text().splitlines() == ["initialize","initialized","model/list","model/list"] * 2


def test_config_concurrent_first_knob_preserves_legacy(tmp_path, monkeypatch):
    # Two independent writers upgrade schema once, retain unrelated keys and preserve the exact backup bytes.
    user = tmp_path / "home"
    user.mkdir(mode=0o700)
    path = user / "config.json"
    original = json.dumps({"schema_version":1,"skills_root":str(user/"skills"),"projects":{},
                            "preferred_locale":"en"}).encode()
    path.write_bytes(original)
    monkeypatch.setenv("CSK_CONFIG", str(path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system"))
    from csk.station_control import module_argv
    procs = [
        subprocess.Popen(module_argv("csk.__main__", "env", "config", "set", k, v),
            stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for k,v in (("overlay_default_weight","43"),("overlays_allowed","false"))
    ]
    for proc in procs:
        _, err = proc.communicate(timeout=20)
        assert proc.returncode == 0, err
    raw = json.loads(path.read_bytes())
    assert raw["schema_version"]==2 and raw["preferred_locale"]=="en"
    assert raw["environments"] == {"overlay_default_weight":43, "overlays_allowed":False}
    assert (user / "config.json.schema-1.bak").read_bytes()==original
    invalid = {**json.loads(original), "nonexistent_legacy_option": True}
    path.write_text(json.dumps(invalid))
    with pytest.raises(config.ConfigError):
        config.load_config(quiet=True)
    assert json.loads(path.read_bytes())==invalid
