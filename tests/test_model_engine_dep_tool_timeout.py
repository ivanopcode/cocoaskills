"""Shared-library inspection tools get a hang guard, not a speed limit.

csk walks an engine's shared library closure with otool on macOS and with
readelf or ldd on Linux. A tool that times out fails closed as
``local_model_executable_untrusted``, so a 10 second guard refused trusted
engines on a loaded machine (seen on the hosted macOS runner, Python 3.11).
These tests pin the guard every call receives and keep the fail-closed
timeout.
"""
from __future__ import annotations

import os
from pathlib import Path
import struct
import sys
import time
from typing import Sequence

import pytest

from csk import model_engines

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX executable custody")


def _write_exec(path: Path, body: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    os.chmod(path, 0o755)
    return path


def _macho_stub(extra: bytes) -> bytes:
    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + extra


def _elf_stub(extra: bytes) -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64 + extra


def _darwin_engine(tmp_path: Path) -> Path:
    root = tmp_path / "engine"
    _write_exec(root / "lib" / "libggml.dylib", _macho_stub(b"ggml"))
    return _write_exec(root / "bin" / "llama-server", _macho_stub(b"bin"))


def _recording_otool(exe: Path, seen: list[tuple[str, float]]) -> model_engines.DepCmdRunner:
    """Answer otool for an engine whose only bundled library is ``lib/libggml.dylib``."""
    root = exe.resolve()

    def run(argv: Sequence[str], timeout: float) -> tuple[int, str, str]:
        flag, target = argv[1], Path(argv[2]).resolve()
        seen.append((flag, timeout))
        system = "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.0.0)\n"
        if flag == "-l":
            if target == root:
                return 0, "Load command 12\n  cmd LC_RPATH\n  cmdsize 40\n  path @executable_path/../lib (offset 12)\n", ""
            return 0, "", ""
        if flag == "-D":
            return 0, f"{target}:\n@rpath/libggml.dylib\n", ""
        if flag == "-L":
            if target == root:
                return 0, f"{target}:\n\t@rpath/libggml.dylib (compatibility version 0.0.0, current version 0.0.0)\n{system}", ""
            return 0, f"{target}:\n{system}", ""
        return 1, "", f"unexpected otool invocation: {list(argv)}"

    return run


# Claim: every otool call of a macOS closure walk (-l, -D and -L, on the engine
# and on its bundled library) gets the module hang guard, and the guard is at
# least a minute.
def test_darwin_closure_tools_get_the_hang_guard(tmp_path: Path) -> None:
    exe = _darwin_engine(tmp_path)
    seen: list[tuple[str, float]] = []

    _, _, members = model_engines.compute_executable_closure_sha256(
        exe, platform_name="darwin", run_cmd=_recording_otool(exe, seen)
    )

    assert set(members) == {"lib/libggml.dylib"}
    assert {flag for flag, _ in seen} == {"-l", "-D", "-L"}
    assert {timeout for _, timeout in seen} == {model_engines._DEP_TOOL_TIMEOUT_SECONDS}
    assert model_engines._DEP_TOOL_TIMEOUT_SECONDS >= 60.0


# Claim: the Linux closure walk passes the same guard to readelf and, when
# readelf lists a library that only ldd can resolve, to ldd.
@pytest.mark.parametrize("needs_ldd", [False, True], ids=["static-readelf-only", "system-lib-through-ldd"])
def test_linux_closure_tools_get_the_hang_guard(tmp_path: Path, needs_ldd: bool) -> None:
    exe = _write_exec(tmp_path / "engine" / "bin" / "llama-server", _elf_stub(b"bin"))
    seen: list[tuple[str, float]] = []

    def run(argv: Sequence[str], timeout: float) -> tuple[int, str, str]:
        seen.append((argv[0], timeout))
        if argv[0] == "readelf":
            if needs_ldd:
                return 0, " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n", ""
            return 0, "There is no dynamic section in this file.\n", ""
        if argv[0] == "ldd":
            return 0, "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f0000000000)\n", ""
        return 1, "", f"unexpected tool: {list(argv)}"

    _, _, members = model_engines.compute_executable_closure_sha256(exe, platform_name="linux", run_cmd=run)

    assert members == {}
    assert [tool for tool, _ in seen] == (["readelf", "ldd"] if needs_ldd else ["readelf"])
    assert {timeout for _, timeout in seen} == {model_engines._DEP_TOOL_TIMEOUT_SECONDS}


# Claim: a tool that outlasts the guard still fails closed as
# local_model_executable_untrusted, and the walk waits no longer than the guard
# (plus process teardown).
def test_a_tool_that_outlasts_the_guard_still_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(model_engines, "_DEP_TOOL_TIMEOUT_SECONDS", 0.5)
    exe = _darwin_engine(tmp_path)

    def stuck_otool(_argv: Sequence[str], timeout: float) -> tuple[int, str, str]:
        return model_engines._default_dep_cmd_runner([sys.executable, "-c", "import time; time.sleep(30)"], timeout)

    started = time.monotonic()
    with pytest.raises(model_engines.ModelEngineError) as raised:
        model_engines.compute_executable_closure_sha256(exe, platform_name="darwin", run_cmd=stuck_otool)
    elapsed = time.monotonic() - started

    assert raised.value.code == "local_model_executable_untrusted"
    assert "timed out after 0.5 seconds" in str(raised.value)
    assert elapsed < 10.0
