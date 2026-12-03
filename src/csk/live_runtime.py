"""Persistent vendor sessions supervised by the station's exclusive writer."""
from __future__ import annotations

import os
import signal
import subprocess
import threading
import uuid
from pathlib import Path
from typing import Any

from .agent_run import launch_plan
from .live_agy import Agy
from .live_protocol import ACP, Claude, Codex, Pi, Wire
from .station_control import mail_descriptor
from .station_runtime import apply_mail
from .station_store import StationError, database, require, state

PROTOCOLS = {"claude-stream-json": ("claude_code", Claude), "codex-app-server": ("codex_cli", Codex),
             "pi-rpc": ("pi", Pi), "agy-stream-json": ("antigravity", Agy)}


class LiveSession:
    def __init__(self, record: dict[str, Any], fragment: dict[str, Any], path: Path, lease_fd: int):
        self.record, self.fragment, self.path, self.lease_fd = record, fragment, path, lease_fd
        self.child: subprocess.Popen[bytes] | None = None
        self.lifecycle = threading.RLock()
        self.phase = "starting"
        self.stopping = False
        self.completed = False
        self.wire: Wire | None = None
        from .station_busy import BusyControl
        self.busy = BusyControl(path, record)
        self.protocol: Claude | Codex | Pi | ACP | Agy | None = None

    def capabilities(self) -> list[str]:
        modes = self.record.get("busy_modes", []) if isinstance(self.protocol, (Codex, Pi)) else []
        return ["deliver:next_turn", *("deliver:" + m for m in modes)]

    def _launch(self, previous: str | None) -> None:
        kind = self.record["runtime"]
        ident = self.record["agent"]["env_id"]
        protocol: Any
        if kind == "acp":
            require(ident in {"antigravity", "opencode"}, "station_acp_unsupported")
            protocol = ACP
        else:
            require(kind in PROTOCOLS and ident == PROTOCOLS[kind][0], "station_runtime_unsupported")
            protocol = PROTOCOLS[kind][1]
        args = list(protocol.args)
        session = previous
        if protocol is Claude:
            session = previous or str(uuid.uuid4())
            args += ["--resume" if previous else "--session-id", session]
        elif protocol is Agy and previous:
            args += ["--conversation", previous]
        elif protocol is Pi and previous:
            args += ["--session", previous]
        selection: dict[str, Any] | None = {} if protocol in (ACP, Codex) else None
        argv, env = launch_plan(self.path.parent.parent, self.fragment, model=self.record["agent"]["model"],
                                effort=self.record["agent"]["effort"], managed=True, permissions="native", protocol_selection=selection)
        if protocol is not ACP:
            apply_mail(self.record, self.path, argv, env)
        servers = []
        if protocol is ACP and self.record["mail"]["plugin"] != "none":
            descriptor = mail_descriptor(self.record, self.path)
            servers.append({**descriptor, "name": "csk-mail", "env": [
                {"name": k, "value": v} for k, v in descriptor["env"].items()]})
        effective_record = {**self.record, "agent": {**self.record["agent"], **(selection or {})}}
        if protocol is ACP and ident == "antigravity":
            argv, args = [argv[0], "acp", *argv[1:]], []
        with self.lifecycle:
            require(not self.stopping, "station_stopping")
            self.child = subprocess.Popen([*argv, *args], cwd=self.record["project"], env=env, stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
                                          pass_fds=(self.lease_fd,), bufsize=0)
            self.wire = Wire(self.child)
        if protocol is ACP:
            self.protocol = ACP(self.wire, effective_record, previous, servers)
        elif protocol is Claude:
            assert session
            self.protocol = Claude(self.wire, self.record, session)
        else:
            self.protocol = protocol(self.wire, effective_record, previous)
        if isinstance(self.protocol, (Codex, Pi)) and self.record.get("busy_modes"):
            self.protocol.busy = self.busy
        self.phase = "idle"

    def start(self) -> None:
        self._start_or_resume(None)

    def resume(self, session: str) -> None:
        self._start_or_resume(session)

    def _start_or_resume(self, previous: str | None) -> None:
        try:
            self._launch(previous)
        except BaseException:
            self.phase = "parked"
            self.stop()
            raise

    def status(self) -> str:
        if self.stopping or self.child is None:
            return "down"
        if self.child.poll() is not None:
            return "parked"
        if self.phase == "idle" and self.wire and self.wire.pending():
            self.phase = "parked"
        return self.phase

    def deliver(self, text: str, mode: str, session: str | None) -> str:
        require(mode == "next_turn" and self.status() == "idle", "station_readiness_unknown")
        self.phase = "busy"
        try:
            if self.completed and self.record["context_mode"] == "fresh":
                with self.lifecycle:
                    require(not self.stopping and self._close(), "station_termination_unconfirmed")
                self._launch(None)
                self.phase = "busy"
            assert self.protocol
            require(session in (None, self.protocol.session), "station_resume_unconfirmed")
            self.protocol.deliver(text)
            self.completed = True
            self.phase = "idle"
            return self.protocol.session
        except BaseException:
            self.phase = "parked"
            raise

    def _close(self) -> bool:
        child = self.child
        if child is None:
            return True
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=3)
            except ProcessLookupError:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=3)
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            for stream in (child.stdin, child.stdout):
                if stream:
                    stream.close()
            self.child = None
            return True
        return False

    def stop(self) -> bool:
        with self.lifecycle:
            self.stopping = True
            return self._close()



class AgySession(LiveSession):
    """Reserve a clean slot; start its private process when the first item arrives."""
    def start(self) -> None:
        self.phase = "available"
        self.previous: str | None = None

    def resume(self, session: str) -> None:
        self.start()
        self.previous = session

    def status(self) -> str:
        if not self.stopping and self.phase == "available" and self.child is None:
            return "idle"
        return super().status()

    def deliver(self, text: str, mode: str, session: str | None) -> str:
        if self.phase != "available":
            return super().deliver(text, mode, session)
        require(mode == "next_turn" and not self.stopping, "station_readiness_unknown")
        self.phase = "starting"
        try:
            require(self.previous is None or session in (None,self.previous), "station_resume_unconfirmed")
            self._launch(self.previous or session)
            assert isinstance(self.protocol, Agy)
            self.phase = "busy"
            self.protocol.deliver(text)
            self.completed = True
            self.phase = "idle"
            return self.protocol.session
        except BaseException:
            self.phase = "parked"
            raise


def open_runtime(record: dict[str, Any], fragment: dict[str, Any], path: Path, *, lease_fd: int) -> Any:
    if record["runtime"] == "agy-stream-json":
        return AgySession(record, fragment, path, lease_fd)
    if record["runtime"] == "opencode-server":
        from .agent_opencode import open_runtime as server
        return server(record, fragment, path, lease_fd=lease_fd)
    if record["runtime"] == "muse-msp":
        from .live_muse import MuseSession
        return MuseSession(record, fragment, path, lease_fd)
    if record["runtime"] == "muse-session-message":
        raise StationError("station_muse_idle_evidence_stub")
    return LiveSession(record, fragment, path, lease_fd)
