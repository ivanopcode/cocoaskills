"""Session group signalling in the headless station runtime.

macOS answers EPERM instead of ESRCH for a process group whose members are all
zombies, for example while an exited leader is not reaped yet. The runtime
must reap its own leader and continue, and it must keep treating a group it
still may not signal as present.
"""

from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import time
from typing import Any

import pytest

from csk import station_runtime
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

    monkeypatch.setattr(station_runtime.os, "killpg", fake_killpg)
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
    assert station_runtime._signal_group(41, 0, leader) is present
    assert leader.polls == 0


# Claim: EPERM from a group whose only member is the caller's unreaped leader
# reaps the leader once and then reports the group gone.
def test_eperm_reaps_the_leader_then_reports_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _Leader()
    calls = _killpg_answers(monkeypatch, _eperm(), _esrch())
    assert station_runtime._signal_group(41, signal.SIGTERM, leader) is False
    assert leader.polls == 1
    assert calls == [(41, signal.SIGTERM), (41, signal.SIGTERM)]


# Claim: a group that still answers EPERM after the leader is reaped holds a
# member csk may not signal, so it stays present and callers fail closed.
def test_persistent_eperm_counts_as_present(monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _Leader()
    _killpg_answers(monkeypatch, _eperm(), _eperm())
    assert station_runtime._signal_group(41, 0, leader) is True
    assert leader.polls == 1


# Claim: without an owned leader there is nothing to reap, so EPERM counts as
# present at once and is never retried.
def test_eperm_without_leader_counts_as_present(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _killpg_answers(monkeypatch, _eperm())
    assert station_runtime._signal_group(41, 0) is True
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
    assert station_runtime._signal_group(child.pid, 0, child) is False
    assert child.returncode == 0
