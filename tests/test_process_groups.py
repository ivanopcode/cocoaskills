"""Process group signalling shared by csk's child supervisors.

macOS answers EPERM instead of ESRCH for a process group whose members are all
zombies, for example while an exited leader is not reaped yet. The helper must
reap the caller's own leader and continue, and it must keep treating a group
it still may not signal as present. Every supervisor that signals a group its
child may be leaving must survive that answer.
"""

from __future__ import annotations

import errno
import hashlib
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from csk import agent_models, agent_opencode, agent_process_lease, live_runtime, process_groups, protocol_json, station_runtime
from process_state_support import exited_unreaped_or_gone

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX process groups required")


class _Leader:
    def __init__(self) -> None:
        self.polls = 0

    def poll(self) -> None:
        self.polls += 1


def _killpg_answers(monkeypatch: pytest.MonkeyPatch, *answers: BaseException | None) -> list[tuple[int, int]]:
    calls: list[tuple[int, int]] = []
    pending = list(answers)

    def fake_killpg(pgid: int, sig: int) -> None:
        calls.append((pgid, sig))
        answer = pending.pop(0)
        if answer is not None:
            raise answer

    monkeypatch.setattr(process_groups.os, "killpg", fake_killpg)
    return calls


def _eperm() -> PermissionError:
    return PermissionError(errno.EPERM, "Operation not permitted")


def _esrch() -> ProcessLookupError:
    return ProcessLookupError(errno.ESRCH, "No such process")


# Claim: ESRCH reports the group gone and a delivered signal reports it present;
# neither touches the leader. These are the positive controls for the EPERM cases.
@pytest.mark.parametrize(("answer", "present"), [(None, True), (_esrch(), False)])
def test_plain_answers_need_no_reap(monkeypatch: pytest.MonkeyPatch, answer: BaseException | None, present: bool) -> None:
    leader = _Leader()
    _killpg_answers(monkeypatch, answer)
    assert process_groups.signal_group(41, 0, leader) is present
    assert leader.polls == 0


# Claim: EPERM from a group whose only member is the caller's unreaped leader
# reaps the leader once and then reports the group gone.
def test_eperm_reaps_the_leader_then_reports_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _Leader()
    calls = _killpg_answers(monkeypatch, _eperm(), _esrch())
    assert process_groups.signal_group(41, signal.SIGTERM, leader) is False
    assert leader.polls == 1
    assert calls == [(41, signal.SIGTERM), (41, signal.SIGTERM)]


# Claim: a group that still answers EPERM after the leader is reaped holds a
# member csk may not signal, so it stays present and callers fail closed.
def test_persistent_eperm_counts_as_present(monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _Leader()
    _killpg_answers(monkeypatch, _eperm(), _eperm())
    assert process_groups.signal_group(41, 0, leader) is True
    assert leader.polls == 1


# Claim: without an owned leader there is nothing to reap, so EPERM counts as
# present at once and is never retried.
def test_eperm_without_leader_counts_as_present(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _killpg_answers(monkeypatch, _eperm())
    assert process_groups.signal_group(41, 0) is True
    assert calls == [(41, 0)]


# Claim: on macOS a real exited but unreaped session leader makes killpg fail
# with EPERM; the helper reaps it and reports the group gone without raising.
@pytest.mark.skipif(sys.platform != "darwin", reason="macOS zombie group semantics")
def test_real_zombie_leader_is_reaped_and_reported_gone() -> None:
    child: subprocess.Popen[Any] = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
    deadline = time.monotonic() + 10
    while not exited_unreaped_or_gone(child.pid) and time.monotonic() < deadline:
        time.sleep(0.01)
    with pytest.raises(PermissionError):
        os.killpg(child.pid, 0)
    assert process_groups.signal_group(child.pid, 0, child) is False
    assert child.returncode == 0


# Claim: the headless station runtime signals through the shared helper.
def test_station_runtime_uses_the_shared_helper() -> None:
    assert station_runtime._signal_group is process_groups.signal_group


def _first_killpg_eperm(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Answer the first group signal with EPERM, as macOS does for an exiting leader."""
    real_killpg = os.killpg
    signals: list[int] = []

    def killpg(pgid: int, sig: int) -> None:
        signals.append(sig)
        if len(signals) == 1:
            raise _eperm()
        real_killpg(pgid, sig)

    monkeypatch.setattr(os, "killpg", killpg)
    return signals


def _sleeper(**kwargs: Any) -> subprocess.Popen[bytes]:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True, **kwargs)


# Claim: a codex catalogue probe that answered the check stays a passed check
# when its exit races the cleanup signal (EPERM on macOS); the probe is still
# terminated. Before the shared helper, the EPERM surfaced as
# environment_model_check_failed.
def test_catalogue_probe_survives_eperm_while_it_exits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = tmp_path / "codex"
    exe.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys, time\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req['method'] == 'initialized':\n"
        "        continue\n"
        "    if req['method'] == 'initialize':\n"
        "        res = {'userAgent': 'fake'}\n"
        "    elif req['method'] == 'model/list':\n"
        "        res = {'data': [{'model': 'alpha'}], 'nextCursor': None}\n"
        "    else:\n"
        "        sys.exit(99)\n"
        "    print(json.dumps({'id': req['id'], 'result': res}), flush=True)\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    exe.chmod(0o700)
    signals = _first_killpg_eperm(monkeypatch)
    assert agent_models.check_catalogue("codex_cli", [str(exe), "-malpha"], dict(os.environ), {}) is True
    assert signals[:2] == [signal.SIGTERM, signal.SIGTERM]


# Claim: stopping the OpenCode server survives EPERM from its exiting process
# group, terminates the server and reports the stop confirmed.
def test_opencode_stop_survives_eperm() -> None:
    proc = _sleeper(stdout=subprocess.PIPE)
    server = object.__new__(agent_opencode.OpenCodeServer)
    server.healthy = True
    server.process = proc
    server.drain = None
    server._cleanup_callbacks = []
    server._gateway_lease = None
    with pytest.MonkeyPatch.context() as patch:
        signals = _first_killpg_eperm(patch)
        assert server.stop() is True
    assert proc.returncode is not None
    assert signals[:2] == [signal.SIGTERM, signal.SIGTERM]


# Claim: closing a live session survives EPERM from its exiting process group
# and releases the child.
def test_live_session_close_survives_eperm() -> None:
    child = _sleeper(stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    session = object.__new__(live_runtime.LiveSession)
    session.child = child
    session._cleanup_callbacks = []
    with pytest.MonkeyPatch.context() as patch:
        signals = _first_killpg_eperm(patch)
        assert session._close() is True
    assert session.child is None
    assert child.returncode is not None
    assert signals[:2] == [signal.SIGTERM, signal.SIGTERM]


def _station_lease(directory: Path) -> dict[str, Any]:
    row: dict[str, Any] = {
        "kind": "csk-process-lease/1",
        "request_id": "a" * 32,
        "lock_sha256": "b" * 64,
        "acquired_at": "2026-12-15T00:00:00Z",
        "holder": "csk-station",
        "process": {
            "pid": 424242,
            "uid": os.geteuid(),
            "boot_id": str(uuid.UUID(int=1)),
            "start_time": {"kind": "darwin-pbi-start", "sec": "1", "usec": 0},
        },
    }
    envelope = {"record": row, "sha256": hashlib.sha256(protocol_json.canonical_bytes(row)).hexdigest()}
    path = directory / "process-lease.json"
    path.write_bytes(protocol_json.canonical_bytes(envelope))
    path.chmod(0o600)
    return row


# Claim: a station lease whose leader is gone stays held while its group still
# answers, including EPERM (unreaped or foreign members), and is free once the
# group is gone. Before the shared helper, EPERM escaped the lease reader.
@pytest.mark.parametrize(("answer", "held"), [(None, True), (_esrch(), False), (_eperm(), True)])
def test_station_lease_group_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                   answer: BaseException | None, held: bool) -> None:
    root = tmp_path / "home"
    directory = root / "lease"
    directory.mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    row = _station_lease(directory)
    monkeypatch.setattr(agent_process_lease, "incarnation", lambda pid: None)
    calls = _killpg_answers(monkeypatch, answer)
    assert agent_process_lease.observed(root, directory) == (row, held)
    assert calls == [(424242, 0)]
