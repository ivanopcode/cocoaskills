"""Versioned one-process-per-operation mailbox transport for a local station."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable

from . import protocol_json
from .station_mail import FileQueue
from .station_store import Record, StationError, bounded, database, enqueue, fields, name, put, require


def executable(plugin: str) -> Path:
    path = Path(plugin.removeprefix("external:"))
    try:
        info = path.lstat()
        require(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1 and info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022
                and os.access(path, os.X_OK), "station_plugin_path_invalid")
    except OSError as exc:
        raise StationError("station_plugin_path_invalid") from exc
    return path


class ExternalMailbox(FileQueue):
    """Map a remote durable mailbox to local idempotent ingress and station-local MCP."""

    def __init__(self, path: Path, record: Record):
        super().__init__(path, record)
        self.plugin = record["mail"]["plugin"]
        self.caps: set[str] = set()

    def operation(self, op: str, payload: Record) -> Any:
        request = {"protocol": "csk-station-plugin/1", "operation": op, "station": self.record["id"],
                   "payload": {"address": self.record["mail"]["address"], **payload}}
        # A private seekable input avoids a blocked stdin while draining a broken pipe producer.
        with tempfile.TemporaryFile(dir=self.path) as data:
            data.write(protocol_json.canonical_bytes(request))
            data.seek(0)
            child = subprocess.Popen([str(executable(self.plugin))], stdin=data, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, cwd=self.path, start_new_session=True, close_fds=True)
            response = bytearray()
            deadline = time.monotonic() + (8 if op == "watch" else 5)
            try:
                assert child.stdout is not None
                with child.stdout, selectors.DefaultSelector() as select:
                    select.register(child.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        require(remaining > 0 and select.select(remaining), "station_mail_plugin_timeout")
                        block = os.read(child.stdout.fileno(), 8192)
                        if not block:
                            break
                        response.extend(block)
                        require(len(response) <= 262144, "station_plugin_response_oversize")
                require(child.wait(timeout=max(0, deadline-time.monotonic())) == 0, "station_mail_plugin_failure")
            except BaseException:
                if child.poll() is None:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                raise
        try:
            result = protocol_json.loads(response.decode("utf-8"))
        except (ValueError, UnicodeError) as exc:
            raise StationError("station_plugin_response_invalid") from exc
        fields(result, "protocol ok result")
        require(result["protocol"] == request["protocol"] and result["ok"] is True, "station_plugin_response_invalid")
        return result["result"]

    def negotiate(self) -> None:
        if self.caps:
            return
        result = self.operation("capabilities", {})
        require(isinstance(result, list) and all(type(c) is str for c in result), "station_plugin_response_invalid")
        caps = set(result)
        require({"mail:list", "mail:read", "mail:ack", "mail:send"} <= caps and
                bool({"mail:watch", "mail:count"} & caps), "station_mail_plugin_incompatible")
        self.caps = caps

    def import_items(self, stopped: threading.Event | None = None) -> None:
        rows = self.operation("list", {"limit": 50})
        require(isinstance(rows, list) and len(rows) <= 50, "station_plugin_response_invalid")
        for ref in rows:
            if stopped and stopped.is_set():
                return
            fields(ref, "id")
            remote_id = bounded(ref["id"], 1024)
            item = self.operation("read", {"id": remote_id})
            fields(item, "id sender text")
            require(item["id"] == remote_id, "station_mail_response_mismatch")
            ident = "external-" + hashlib.sha256(remote_id.encode()).hexdigest()
            with database(self.path) as db:
                enqueue(db, ident, bounded(item["text"]), "next_turn", "external", bounded(item["sender"], 255))
            if stopped and stopped.is_set():
                return
            ack = self.operation("ack", {"id": remote_id})
            require(ack == {"id": remote_id, "acked": True}, "station_mail_ack_unconfirmed")

    def watch(self, stopped: threading.Event, ring: Callable[[], None]) -> None:
        while not stopped.is_set():
            try:
                self.negotiate()
                op = "watch" if "mail:watch" in self.caps else "count"
                payload = {"timeout_seconds": 3} if op == "watch" else {}
                count = self.operation(op, payload)
                fields(count, "unread")
                require(type(count["unread"]) is int and count["unread"] >= 0, "station_plugin_response_invalid")
                if count["unread"]:
                    self.import_items(stopped)
                    ring()
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                with database(self.path) as db:
                    put(db, "last_error", str(exc) if isinstance(exc, StationError) else "station_mail_plugin_failure")
            stopped.wait(0.1 if "mail:watch" in self.caps else self.record["wake"]["poll_interval"])

    def _pull_if_native(self) -> None:
        from .station_store import exclusive
        try:
            with exclusive(self.path):
                self.negotiate()
                self.import_items()
        except StationError as exc:
            if str(exc) != "station_already_up":
                raise

    def count(self) -> Any:
        self._pull_if_native()
        return super().count()

    def list(self) -> Any:
        self._pull_if_native()
        return super().list()

    def send(self, address: str, text: str) -> Any:
        self.negotiate()
        result = self.operation("send", {"recipient": bounded(address, 255), "text": bounded(text)})
        fields(result, "id")
        return {"id": bounded(result["id"], 1024)}
