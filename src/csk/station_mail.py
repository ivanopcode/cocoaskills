"""Station mailbox operations, a2a doorbell and pull-only MCP server."""
from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from . import protocol_json
from .station_store import (Record, StationError, bounded, database, enqueue, event_id, fields,
                            load, name, private, require, station_dir)

TOOLS = {
    "mail_status": {},
    "mail_list": {},
    "mail_read": {"id": "Local mailbox item ID"},
    "mail_ack": {"id": "Local mailbox item ID"},
    "mail_send": {"address": "Destination station ID or a2a room", "text": "Message body"},
}


def a2a_args(rec: Record, *args: str) -> list[str]:
    return ["a2a", "--as", rec["mail"]["address"], *args]


def transport_env(rec: Record) -> dict[str, str]:
    return {**os.environ, "A2A_SESSION_ID": "csk-station-" + rec["id"]}


def import_frame(path: Path, frame_path: Path) -> None:
    require(private(frame_path).stat().st_size <= 16 * 1024 * 1024, "station_mail_frame_invalid")
    lines = frame_path.read_text(encoding="utf-8").split("\n")
    require(lines[0].startswith("BEGIN UNTRUSTED PEER EVENTS") and
            lines[-2:] == ["END UNTRUSTED PEER EVENTS", ""], "station_mail_frame_invalid")
    with database(path) as db:
        for line in lines[1:-2]:
            require(line.startswith("  | "), "station_mail_frame_invalid")
            event = protocol_json.loads(line[4:])
            ident = event_id(bounded(event.get("event_id"), 1024))
            sender = event.get("sender", "")
            require(isinstance(sender, str), "station_mail_frame_invalid")
            enqueue(db, ident, json.dumps(event, ensure_ascii=True), "next_turn", "a2a", sender)
    frame_path.unlink()


def pull_a2a(rec: Record, path: Path) -> None:
    import fcntl
    fd = os.open(path / "ingress.lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        for saved in sorted(path.glob("incoming-*.frame")):
            import_frame(path, saved)
        saved = path / ("incoming-" + uuid.uuid4().hex + ".frame")
        subprocess.run(a2a_args(rec, "inbox", "--limit", "50", "--out", str(saved)),
                       cwd=rec["project"], env=transport_env(rec), timeout=30, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import_frame(path, saved)
    finally:
        os.close(fd)


def watch(rec: Record, path: Path, stopped: threading.Event, ring: Callable[[], None]) -> None:
    """Keep the a2a wait in the host, and recover the last durable frame first."""
    while not stopped.is_set():
        try:
            pull_a2a(rec, path)
            ring()
            if stopped.is_set():
                return
            with subprocess.Popen(a2a_args(rec, "wait", "--timeout", "25m"), cwd=rec["project"],
                                  env=transport_env(rec), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as child:
                while child.poll() is None:
                    if stopped.wait(0.2):
                        child.terminate()
                        try:
                            child.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            child.kill()
                        return
                if child.returncode:
                    raise StationError("station_mail_wait_failed")
        except (OSError, ValueError, subprocess.SubprocessError):
            if stopped.wait(rec["wake"]["poll_interval"]):
                return


def _mail_op(path: Path, rec: Record, tool: str, args: Record, expected: os.stat_result | None = None) -> Any:
    require(tool in TOOLS, "station_mail_unknown_tool")
    fields(args, " ".join(TOOLS[tool]))
    plugin = rec["mail"]["plugin"]
    if tool == "mail_send":
        require(plugin != "none", "station_mail_disabled")
        address, text = bounded(args["address"], 255), bounded(args["text"])
        if plugin == "a2a":
            require(not address.startswith("-") and not any(c.isspace() for c in address), "station_mail_address_invalid")
            subprocess.run(a2a_args(rec, "post", address, "-"), cwd=rec["project"], env=transport_env(rec),
                           input=text.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=30)
            return {"sent": True}
        target = station_dir(path.parent.parent, name(address))
        from .station_store import mail_transport
        ident = uuid.uuid4().hex
        from .station_spool import intake_lock
        with contextlib.ExitStack() as stack:
            participants = {target, path} if expected is not None else {target}
            for station in sorted(participants):
                stack.enter_context(intake_lock(station,timeout=3,expected=expected if station==path else None))
            require(mail_transport(load(target)) == "file-queue", "station_mail_address_invalid")
            with database(target) as db:
                enqueue(db, ident, text, "next_turn", "file-queue", rec["id"])
            from .station_control import request
            try:
                request(target, {"op": "wake", "reason": "mail"})
            except (FileNotFoundError, ConnectionRefusedError):
                from .station_hooks import native_op
                try:
                    native_op(target, {"op":"wake","reason":"mail"})
                except (OSError, StationError):
                    pass
            except (OSError, StationError):
                pass  # Committed mail survives a completely inactive destination.
        return {"id": ident}
    if plugin == "a2a" and tool in ("mail_list", "mail_status"):
        # A running host owns a2a ingress. A native session pulls on demand.
        from .station_store import exclusive
        try:
            with exclusive(path):
                pull_a2a(rec, path)
        except StationError as exc:
            if str(exc) != "station_already_up":
                raise
    from .station_spool import readthrough
    guard = readthrough(path,expected) if plugin == "file-queue" else contextlib.nullcontext()
    with guard, database(path) as db:
        if tool == "mail_list":
            return [dict(row) for row in db.execute(
                "SELECT id,origin,sender FROM items WHERE acked=0 ORDER BY arrived,id LIMIT 100")]
        if tool == "mail_status":
            return {"unread": db.execute("SELECT count(*) FROM items WHERE acked=0").fetchone()[0]}
        ident = name(args["id"])
        row = db.execute("SELECT id,body,origin,sender,acked FROM items WHERE id=?", (ident,)).fetchone()
        require(row is not None, "station_mail_unknown_item")
        if tool == "mail_read":
            return dict(row)
        from .station_hooks import _active
        if _active(path):
            db.execute("UPDATE items SET state='applied' WHERE id=? AND state='queued'", (ident,))
        db.execute("UPDATE items SET acked=1 WHERE id=?", (ident,))
        return {"id": ident, "acked": True}


class FileQueue:
    def __init__(self, path: Path, record: Record):
        self.path, self.record = path, record
        self.generation: os.stat_result | None = None

    def watch(self, stopped: threading.Event, ring: Callable[[], None]) -> None:
        from .station_spool_watch import watch as watch_files
        watch_files(self.path, self.record["wake"]["poll_interval"], stopped, ring)

    def count(self) -> Any:
        return _mail_op(self.path, self.record, "mail_status", {}, self.generation)

    def list(self) -> Any:
        return _mail_op(self.path, self.record, "mail_list", {}, self.generation)

    def read(self, id: str) -> Any:
        return _mail_op(self.path, self.record, "mail_read", {"id":id}, self.generation)

    def ack(self, id: str) -> Any:
        return _mail_op(self.path, self.record, "mail_ack", {"id":id}, self.generation)

    def send(self, address: str, text: str) -> Any:
        return _mail_op(self.path, self.record, "mail_send", {"address":address,"text":text}, self.generation)


class A2A(FileQueue):
    def watch(self, stopped: threading.Event, ring: Callable[[], None]) -> None:
        watch(self.record, self.path, stopped, ring)


class NoMail(FileQueue):
    def watch(self, stopped: threading.Event, ring: Callable[[], None]) -> None:
        return None

    def count(self) -> Any:
        return {"unread":0}

    def list(self) -> Any:
        return []

    def read(self, id: str) -> Any:
        raise StationError("station_mail_disabled")

    def ack(self, id: str) -> Any:
        raise StationError("station_mail_disabled")


def mailbox(path: Path, record: Record) -> FileQueue:
    from .station_plugins import builtin
    if record["mail"]["plugin"] == "mcp":
        record = {**record, "mail": {"plugin": record["mail"]["backend"], "address": record["mail"]["address"]}}
    if record["mail"]["plugin"].startswith("external:"):
        from .station_external_mail import ExternalMailbox
        return ExternalMailbox(path, record)
    return builtin("mail", record["mail"]["plugin"])(path, record)  # type: ignore[no-any-return]


def mail_op(path: Path, rec: Record, tool: str, args: Record, expected: os.stat_result | None = None) -> Any:
    require(tool in TOOLS, "station_mail_unknown_tool")
    fields(args, " ".join(TOOLS[tool]))
    plugin = mailbox(path, rec)
    plugin.generation = expected
    if tool == "mail_status":
        return plugin.count()
    if tool == "mail_list":
        return plugin.list()
    if tool == "mail_read":
        return plugin.read(args["id"])
    if tool == "mail_ack":
        return plugin.ack(args["id"])
    return plugin.send(args["address"], args["text"])


def mcp(path: Path) -> int:
    from .station_store import mail_transport
    rec = load(path)
    if mail_transport(rec) == "file-queue":
        from .station_spool import generation, intake_lock
        with generation(path) as expected:
            with intake_lock(path,timeout=3,expected=expected):
                rec = load(path)
                require(mail_transport(rec) == "file-queue", "station_spool_generation_changed")
            return _serve(path,rec,expected)
    return _serve(path,rec,None)


def _serve(path: Path, rec: Record, expected: os.stat_result | None) -> int:
    while line := sys.stdin.buffer.readline(262145):
        require(len(line) <= 262144, "station_frame_oversize")
        ident: Any = None
        try:
            req = protocol_json.loads(line)
            require(req.get("jsonrpc") == "2.0", "station_rpc_invalid")
            if "id" not in req:
                continue
            ident = req["id"]
            method = req.get("method")
            if method == "initialize":
                result: Any = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "csk-mail", "version": "1"},
                               "capabilities": {"tools": {}}}
            elif method == "tools/list":
                result = {"tools": [
                    {"name": key, "inputSchema": {"type": "object", "additionalProperties": False,
                     "properties": {k: {"type": "string", "description": desc} for k, desc in params.items()},
                     "required": list(params)}} for key, params in TOOLS.items()]}
            elif method == "tools/call":
                params = req["params"]
                try:
                    val = mail_op(path, rec, params["name"], params.get("arguments", {}),expected)
                    result = {"content": [{"type": "text", "text": json.dumps(val)}]}
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    result = {"isError": True, "content": [{"type": "text", "text":
                              str(exc) if isinstance(exc, StationError) else "station_mail_unavailable"}]}
            elif method == "ping":
                result = {}
            else:
                raise StationError("station_rpc_method_unknown")
            reply = {"jsonrpc": "2.0", "id": ident, "result": result}
        except (ValueError, KeyError, TypeError, AttributeError):
            reply = {"jsonrpc": "2.0", "id": ident, "error": {"code": -32600, "message": "station_rpc_invalid"}}
        print(json.dumps(reply), flush=True)
    return 0
