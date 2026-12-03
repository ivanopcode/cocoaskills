"""Operational terminal checks for local station records, control replies and mailbox frames."""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
from functools import partial
from types import SimpleNamespace

from csk import cli


def _wire(text):
    # A machine response is a single JSON frame: even LF and bidi controls in data are encoded.
    assert text.endswith("\n") and "\n" not in text[:-1]
    value = json.loads(text)
    assert text == json.dumps(value, ensure_ascii=True) + "\n"
    return value


def station_operation(tmp_path, monkeypatch, capsys, field, value, *, action):
    marker = "data-" + value
    home = tmp_path.resolve() / "manager"
    monkeypatch.setenv("HOME", str(tmp_path / "operator"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "operator"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("CSK_CONFIG", str(home / "config.json"))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "system.json"))
    if os.name != "posix":
        if action == "mail-mcp":
            argv = ["mail-mcp", "--station", "bench"]
        elif action == "list":
            argv = ["station", "list"]
        elif action == "create":
            argv = ["station", "create", "bench", "--project", str(tmp_path),
                    "--agent", "pi", "--profile", "operator", "--model", marker]
        elif action == "deliver":
            argv = ["station", "deliver", "bench", marker]
        else:
            argv = ["station", action, "bench"]
        assert cli.main(argv) == 2
        output = capsys.readouterr()
        return "station_named_pipe_unsupported" in output.err and marker not in output.err and not home.exists()

    from csk import station
    from csk.station_store import StationError, load
    project = tmp_path.resolve() / "project"
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    create_args = ["station", "create", "bench", "--profile", "operator", "--agent", "pi",
                   "--project", str(project), "--model", marker]
    assert cli.main(create_args) == 0
    created = capsys.readouterr()
    assert not created.err and _wire(created.out) == {"id": "bench"}
    path = home / "stations" / "bench"
    assert load(path)["agent"]["model"] == marker

    if action == "create":
        # A closed selector is refused without echoing it or overwriting the existing record.
        create_args[2] = marker
        assert cli.main(create_args) == 1
        output = capsys.readouterr()
        return (not output.out and _wire(output.err) == {"ok": False, "error": "station_selector_invalid"}
                and [p.name for p in path.parent.iterdir()] == ["bench"])
    if action == "list":
        assert cli.main(["station", "list"]) == 0
        output = capsys.readouterr()
        return not output.err and _wire(output.out) == [load(path)]
    if action == "rm":
        assert cli.main(["station", "rm", marker]) == 1
        refused = capsys.readouterr()
        assert not refused.out and _wire(refused.err) == {"ok": False, "error": "station_selector_invalid"}
        assert path.is_dir() and cli.main(["station", "rm", "bench"]) == 0
        output = capsys.readouterr()
        archived = _wire(output.out)["archived"]
        return (not output.err and re.fullmatch(r"\.archived-bench-[0-9a-f]{32}", archived)
                and not path.exists() and (path.parent / archived / "record.json").is_file())
    if action == "mail-mcp":
        # Use the actual RPC read/dispatch/write loop and station generation, without a native agent.
        incoming = {"jsonrpc": "2.0", "id": marker, "method": "tools/call",
                    "params": {"name": "mail_status", "arguments": {}}}
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(json.dumps(incoming).encode() + b"\n")))
        assert cli.main(["mail-mcp", "--station", "bench"]) == 0
        output = capsys.readouterr()
        reply = _wire(output.out)
        return (not output.err and reply["id"] == marker and reply["jsonrpc"] == "2.0"
                and json.loads(reply["result"]["content"][0]["text"])["unread"] == 0)
    if action == "up":
        # Exercise the host readiness pipe. Only process creation is replaced by the local peer.
        signals = [{"ok": False, "error": marker}, {"ok": True}]
        def start_host(argv, *, pass_fds, **kwargs):
            assert kwargs["cwd"] == path and argv[-1] == str(pass_fds[0])
            os.write(pass_fds[0], json.dumps(signals.pop(0)).encode() + b"\n")
            return SimpleNamespace(pid=111, wait=lambda timeout: 0)
        monkeypatch.setattr(station.subprocess, "Popen", start_host)
        assert cli.main(["station", "up", "bench"]) == 1
        refused = capsys.readouterr()
        assert not refused.out and _wire(refused.err) == {"ok": False, "error": marker}
        assert cli.main(["station", "up", "bench"]) == 0
        output = capsys.readouterr()
        return not output.err and _wire(output.out) == {"id": "bench", "pid": 111, "started": True}
    if action == "down":
        def stop_peer(target, payload):
            assert target == path and payload == {"op": "stop"}
            raise StationError(marker)
        with monkeypatch.context() as refused_peer:
            refused_peer.setattr(station, "request", stop_peer)
            assert cli.main(["station", "down", "bench"]) == 1
        refused = capsys.readouterr()
        assert not refused.out and _wire(refused.err) == {"ok": False, "error": marker}
        assert cli.main(["station", "down", "bench"]) == 0
        output = capsys.readouterr()
        return not output.err and _wire(output.out) == {"state": "down"}

    extras = {"deliver": ["--request-id", "receipt", marker], "wake": ["--reason", marker],
              "reconcile": ["--item", "receipt", "--if-attempt", "1", "--outcome", "applied", "--evidence", marker],
              "attach": ["--once"]}
    response = {"receipt": marker}
    def peer(target, payload):
        assert target == path and payload["op"] == ("observe" if action == "attach" else action)
        if action == "deliver":
            assert payload == {"op": "deliver", "text": marker, "mode": "next_turn", "id": "receipt"}
        elif action == "wake":
            assert payload["reason"] == marker
        elif action == "reconcile":
            assert payload["evidence"] == marker and payload["id"] == "receipt" and payload["attempt"] == 1
        return response
    monkeypatch.setattr(station, "request", peer)
    assert cli.main(["station", action, "bench", *extras.get(action, [])]) == 0
    output = capsys.readouterr()
    expected = {**response, "exit_code": 0} if action == "attach" else response
    return not output.err and _wire(output.out) == expected


def agents_help(tmp_path, monkeypatch, capsys, field, value):
    # This command's result is the fixed help inventory. It cannot consume operator state as display text.
    monkeypatch.setenv("CSK_CONFIG", str(tmp_path / value / "config.json"))
    assert cli.main(["agents"]) == 0
    output = capsys.readouterr()
    return not output.err and "profile" in output.out and "env" in output.out and value not in output.out


STATION_COVERAGE = {
    **{("station", op): (partial(station_operation, action=op), (field,)) for op, field in (
        ("create", "id"), ("list", "model"), ("up", "readiness"), ("down", "refusal"),
        ("rm", "id"), ("wake", "reason"), ("status", "status"), ("pause", "reply"),
        ("resume-mail", "reply"), ("attach", "observation"), ("deliver", "text"), ("reconcile", "evidence"),
    )},
    ("mail-mcp",): (partial(station_operation, action="mail-mcp"), ("rpc-id",)),
    ("agents",): (agents_help, ("help",)),
}
