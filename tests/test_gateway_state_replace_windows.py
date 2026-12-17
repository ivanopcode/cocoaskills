"""Gateway state files survive a transient Windows holder of the replaced file.

``csk gateway login`` replaces ``state/gateways/<id>.epoch`` while a running
relay reads that file every poll interval. On Windows the replace fails with
``ERROR_ACCESS_DENIED`` while any reader holds the file open, so the writer
retries for a bounded time. These tests pin the retry window, the errors it
covers, the errors it must not swallow, and the real Windows collision.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import threading
import time
from typing import Callable

import pytest

from csk import gateway_keychain


def _windows_denial(winerror: int) -> PermissionError:
    exc = PermissionError(13, "Access is denied")
    exc.winerror = winerror  # type: ignore[attr-defined]  # set as Windows sets it
    return exc


def _state_file(tmp_path: Path) -> Path:
    gateways = tmp_path / "state" / "gateways"
    gateways.mkdir(parents=True)
    target = gateways / "corp.epoch"
    target.write_bytes(b"old")
    return target


def _leftover_temps(target: Path) -> list[str]:
    return sorted(p.name for p in target.parent.iterdir() if p.name.startswith(".gw-"))


def _failing_replace(
    monkeypatch: pytest.MonkeyPatch, target: Path, failures: list[BaseException]
) -> list[Path]:
    """Make ``os.replace`` onto ``target`` raise each of ``failures`` once, then really replace."""
    real_replace = os.replace
    calls: list[Path] = []

    def fake_replace(source: str | os.PathLike[str], destination: str | os.PathLike[str]) -> None:
        if Path(destination) == target:
            calls.append(Path(source))
            if failures:
                raise failures.pop(0)
        real_replace(source, destination)

    monkeypatch.setattr(os, "replace", fake_replace)
    return calls


# Claim: on Windows a replace refused with ERROR_ACCESS_DENIED or
# ERROR_SHARING_VIOLATION is retried until it succeeds, the new bytes land and
# no temporary file is left behind.
@pytest.mark.parametrize("winerror", [5, 32])
def test_windows_replace_retries_a_transient_holder(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, winerror: int
) -> None:
    target = _state_file(tmp_path)
    monkeypatch.setattr(gateway_keychain, "_IS_WINDOWS", True)
    calls = _failing_replace(monkeypatch, target, [_windows_denial(winerror), _windows_denial(winerror)])

    gateway_keychain._write_file_0600_atomic(target, b"new")

    assert len(calls) == 3
    assert target.read_bytes() == b"new"
    assert _leftover_temps(target) == []


# Claim: a denial that outlasts the retry window still fails with the original
# PermissionError, within a bounded time, without touching the old file and
# without leaving a temporary file.
def test_windows_replace_gives_up_after_the_retry_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = _state_file(tmp_path)
    monkeypatch.setattr(gateway_keychain, "_IS_WINDOWS", True)
    monkeypatch.setattr(gateway_keychain, "_WINDOWS_REPLACE_RETRY_SECONDS", 0.05)
    calls = _failing_replace(monkeypatch, target, [_windows_denial(5) for _ in range(1000)])

    started = time.monotonic()
    with pytest.raises(PermissionError) as raised:
        gateway_keychain._write_file_0600_atomic(target, b"new")
    elapsed = time.monotonic() - started

    assert getattr(raised.value, "winerror", None) == 5
    assert len(calls) > 1
    assert elapsed < 1.0
    assert target.read_bytes() == b"old"
    assert _leftover_temps(target) == []


# Claim: only the two Windows sharing denials are retried. Other permission
# errors, other OS errors and every error off Windows fail on the first
# attempt and leave the old file and no temporary file behind.
@pytest.mark.parametrize(
    ("windows", "make_error"),
    [
        pytest.param(True, lambda: PermissionError(13, "Permission denied"), id="windows-no-winerror"),
        pytest.param(True, lambda: _windows_denial(1314), id="windows-privilege-not-held"),
        pytest.param(True, lambda: FileNotFoundError(2, "No such file"), id="windows-not-found"),
        pytest.param(False, lambda: _windows_denial(5), id="posix-never-retries"),
    ],
)
def test_replace_does_not_retry_other_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    windows: bool,
    make_error: Callable[[], OSError],
) -> None:
    target = _state_file(tmp_path)
    monkeypatch.setattr(gateway_keychain, "_IS_WINDOWS", windows)
    error = make_error()
    calls = _failing_replace(monkeypatch, target, [error, _windows_denial(5)])

    with pytest.raises(type(error)) as raised:
        gateway_keychain._write_file_0600_atomic(target, b"new")

    assert raised.value is error
    assert len(calls) == 1
    assert target.read_bytes() == b"old"
    assert _leftover_temps(target) == []


# Claim (control, real Windows only): Windows itself refuses the replace while a
# reader holds the target the way the relay's epoch poll does, so the retry
# above guards a real collision. With no retry window the refusal surfaces.
@pytest.mark.skipif(sys.platform != "win32", reason="Windows sharing semantics")
def test_windows_refuses_replace_while_a_reader_holds_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = _state_file(tmp_path)
    monkeypatch.setattr(gateway_keychain, "_WINDOWS_REPLACE_RETRY_SECONDS", 0.0)
    fd = os.open(target, os.O_RDONLY)
    try:
        with pytest.raises(PermissionError) as raised:
            gateway_keychain._write_file_0600_atomic(target, b"new")
    finally:
        os.close(fd)

    assert getattr(raised.value, "winerror", None) in {5, 32}
    assert target.read_bytes() == b"old"
    assert _leftover_temps(target) == []


# Claim (real Windows only): an epoch write that collides with a reader holding
# the file waits until the reader closes it and then lands the new epoch.
@pytest.mark.skipif(sys.platform != "win32", reason="Windows sharing semantics")
def test_windows_epoch_write_waits_for_a_reader_to_close(tmp_path: Path) -> None:
    target = _state_file(tmp_path)
    fd = os.open(target, os.O_RDONLY)
    closer = threading.Timer(0.2, os.close, args=(fd,))
    closer.start()
    try:
        started = time.monotonic()
        gateway_keychain._write_file_0600_atomic(target, b"new")
        elapsed = time.monotonic() - started
    finally:
        closer.join()

    assert elapsed >= 0.15
    assert target.read_bytes() == b"new"
    assert _leftover_temps(target) == []
