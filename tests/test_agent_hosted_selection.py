"""Native selection through the csk CLI, with a listener and a forbidden-lookup control."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import zipfile

import pytest

from test_agent_run import command, executable, role

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX native exec, PTY and Unix socket")


def selection_table():
    corpus = Path(__file__).parent / "fixtures/agent_vectors"
    member = "local-hosted-launches/cases.json"
    pin = json.loads((corpus / "PIN.json").read_bytes())["entries"][member]
    with zipfile.ZipFile(corpus / "corpus.zip") as archive:
        raw = archive.read(member)
    assert hashlib.sha256(raw).hexdigest() == pin
    return json.loads(raw)


# Install the observer before importing csk. The plant changes only lookup,
# so the forbidden trace must still end in the same fake native executable.
LAUNCHER = """
import os, runpy, shutil, socket, sys
source, mark, station_dir, plant, *args = sys.argv[1:]
sys.path.insert(0, source)
lookups = os.open(mark, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
def record(event):
    os.write(lookups, (event + '\\n').encode())
def receiver_path(path):
    if isinstance(path, (str, bytes, os.PathLike)):
        text = os.path.abspath(os.fsdecode(path))
        return text == station_dir or text.startswith(station_dir + os.sep)
    return False
def audit(event, values):
    if event == 'socket.connect':
        record('connect')
    elif event in ('open', 'os.listdir', 'os.scandir') and values and receiver_path(values[0]):
        record('receiver-path')
sys.addaudithook(audit)
def observe_stat(original):
    def probe(path, *args, **kwargs):
        if receiver_path(path):
            record('receiver-path')
        return original(path, *args, **kwargs)
    return probe
os.stat, os.lstat, os.access = map(observe_stat, (os.stat, os.lstat, os.access))
original_which = shutil.which
def which(name, *args, **kwargs):
    if os.path.basename(name) in ('ax', 'tb-sessiond', 'task-board', 'curator-session-manager'):
        record('receiver-command')
    return original_which(name, *args, **kwargs)
shutil.which = which
if plant == 'yes':
    os.lstat(station_dir)
    shutil.which('tb-sessiond')
    with socket.socket(socket.AF_UNIX) as client:
        client.connect('receiver.sock')
sys.argv = ['csk', *args]
runpy.run_module('csk', run_name='__main__')
"""


# The terminal launch with no host selector must exec the right native child and perform zero
# receiver lookups. csk run explicitly selects its native entry point. A named profile is not
# an upstream explicit-native switch, so the second case supplies route-equivalent evidence only.
@pytest.mark.parametrize("case_name", ["native-no-selection", "explicit-native"])
@pytest.mark.parametrize("runtime", selection_table()["runtimes"])
def test_native_selection(role, tmp_path, monkeypatch, case_name, runtime):
    import pty

    table = selection_table()
    case = next(row for row in table["cases"] if row["name"] == case_name)
    package, manager, env = role
    env = {key: env[key] for key in ("HOME", "USERPROFILE", "CSK_CONFIG", "CSK_SYSTEM_CONFIG", "PATH")}
    for key in ("TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        location = tmp_path / key.lower()
        location.mkdir()
        env[key] = str(location)
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    commands = {"claude_code": "claude", "codex_cli": "codex", "muse": "muse"}
    receipt = tmp_path / "vendor.json"
    program = (
        "import json, os, sys\nfrom pathlib import Path\n"
        "Path(os.environ['TEST_VENDOR_RECEIPT']).write_text(json.dumps("
        "[Path(sys.argv[0]).name, os.isatty(0), os.isatty(1)]))\n"
    )
    for binary in commands.values():
        executable(tmp_path, binary, program)
    env["TEST_VENDOR_RECEIPT"] = str(receipt)
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    subprocess.run(["git", "init", "-q"], cwd=project, env=env, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=qa@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "Fixture"],
                   cwd=project, env=env, check=True)
    command(env, "profile", "install", str(package))
    command(env, "env", "config", "set", "current_profile", '"dev"')
    command(env, "env", "config", "set", "isolation", json.dumps({"dev": {runtime: "isolated"}}))
    stations = manager / "stations"
    stations.mkdir(mode=0o700)
    argv = ["run", runtime]
    if case_name == "explicit-native":
        argv += ["--profile", "dev"]
    mark = tmp_path / "lookup.log"
    src = Path(__file__).resolve().parents[1] / "src"
    with socket.socket(socket.AF_UNIX) as receiver:
        receiver.bind("receiver.sock")
        receiver.listen(1)
        for plant, oracle in (("no", "expected"), ("yes", "forbidden_observation")):
            mark.write_text("")
            receipt.unlink(missing_ok=True)
            master, slave = pty.openpty()
            with contextlib.ExitStack() as stack:
                stack.callback(os.close, master)
                stack.callback(os.close, slave)
                result = subprocess.run(
                    [sys.executable, "-I", "-c", LAUNCHER, str(src), str(mark), str(stations), plant, *argv],
                    cwd=project, env=env, stdin=slave, stdout=slave, stderr=subprocess.PIPE, timeout=20,
                )
            assert result.returncode == 0, result.stderr
            assert json.loads(receipt.read_bytes()) == [commands[runtime], True, True]
            events = mark.read_text().splitlines()
            actual = {"route": "native", "receiver_lookup": bool(events), "diagnostic": None, "exit": None}
            assert actual == case[oracle]
            if plant == "yes":
                assert events == ["receiver-path", "receiver-command", "connect"]
                assert actual != case["expected"]
