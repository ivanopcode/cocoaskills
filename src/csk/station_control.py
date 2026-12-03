"""One private, bounded request per Unix-domain socket connection."""
from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import protocol_json
from .station_store import Record, StationError, private, require

FRAME = 256 * 1024


def module_argv(module: str, *args: str) -> list[str]:
    # Isolated mode excludes the current project's sys.path and Python environment.
    source = str(Path(__file__).resolve().parents[1])
    return [sys.executable, "-I", "-c",
            f"import runpy,sys; sys.path.insert(0,{source!r}); runpy.run_module({module!r},run_name='__main__')",
            *args]


def mail_descriptor(rec: Record, path: Path) -> Record:
    return {"command": sys.executable, "args": module_argv("csk.__main__", "mail-mcp", "--station", rec["id"])[1:],
            "env": {"CSK_CONFIG": str(path.parent.parent / "config.json")}}


def read_frame(stream: BinaryIO) -> Any:
    raw = stream.readline(FRAME + 1)
    require(raw.endswith(b"\n") and len(raw) <= FRAME, "station_control_frame_invalid")
    obj = protocol_json.loads(raw)
    require(isinstance(obj, dict), "station_control_frame_invalid")
    return obj


def exchange(addr: str, req: bytes) -> Record:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(addr)
        sock.sendall(req)
        with sock.makefile("rb") as fp:
            return dict(read_frame(fp))


def request(path: Path, payload: Record) -> Record:
    addr = path / "host.sock"
    info = addr.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "station_socket_invalid")
    token = private(path / "token").read_text(encoding="ascii")
    req = json.dumps({**payload, "token": token}, ensure_ascii=True).encode() + b"\n"
    require(len(req) <= FRAME, "station_control_frame_invalid")
    if len(os.fsencode(addr)) < 100:
        result = exchange(str(addr), req)
    else:
        # sockaddr_un path bounds apply even when the filesystem accepts the path.
        # The small helper uses the station directory as cwd without changing the caller's.
        p = subprocess.run(module_argv("csk.station_control"), cwd=path, input=req, capture_output=True,
                           timeout=7)
        if p.returncode:
            raise ConnectionRefusedError("station_unreachable")
        result = protocol_json.loads(p.stdout)
    if result.get("ok") is not True:
        raise StationError(str(result.get("error", "station_control_invalid")))
    return dict(result["result"])


if __name__ == "__main__":
    try:
        print(json.dumps(exchange("./host.sock", sys.stdin.buffer.readline(FRAME + 1))))
    except (OSError, ValueError):
        sys.exit(1)
