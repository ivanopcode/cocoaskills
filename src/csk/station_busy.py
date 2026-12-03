"""Dispatch explicitly authorized controls on the existing provider writer thread."""
from __future__ import annotations

import json
import select
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .station_runtime import frame
from .station_store import Record, StationError, bounded, database, enqueue, log, name, require, state


class BusyControl:
    def __init__(self, path: Path, record: Record):
        self.path, self.record = path, record
        self.lock = threading.Lock()
        self.active: tuple[str, str] | None = None
        self.pending: Record | None = None
        self.sent = False

    def begin(self, session: str, turn: str) -> None:
        with self.lock:
            require(self.active is None, "station_turn_identity_conflict")
            self.active = session, turn

    def close(self) -> None:
        with self.lock:
            self.active = None
            self.pending = None
            self.sent = False

    def end_boundary(self) -> None:
        """Fence new control submissions once the parser observes termination."""
        with self.lock:
            self.active = None

    def submit(self, ident: str, text: str, mode: str) -> Record:
        name(ident)
        bounded(text)
        require(mode in self.record.get("busy_modes", []), "station_mode_unsupported")
        with self.lock, database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT body,mode,origin,state FROM items WHERE id=?", (ident,)).fetchone()
            if row:
                require(tuple(row[:3]) == (text, mode, "control"), "station_request_conflict")
                return {"id": ident, "state": row["state"]}
            require(state(db, "paused") != "1", "station_paused")
            if self.active is None:
                raise StationError("station_busy_target_unknown")
            require(self.pending is None, "station_busy_control_pending")
            session, turn = self.active
            enqueue(db, ident, text, mode, "control", "")
            db.execute("UPDATE items SET state='unknown' WHERE id=?", (ident,))
            log(db, "busy_reserved", json.dumps([ident,session,turn,mode]))
            item = {"id":ident, "origin":"control","sender":"","body":text,"attempt":0}
            payload = {"id":ident,"mode":mode,"text":frame(self.record,[item])}
            db.commit()
            self.pending = payload
            return {"id":ident,"state":"unknown"}

    def next(self) -> Record | None:
        with self.lock:
            if self.pending is None or self.sent or self.active is None:
                return None
            with database(self.path) as db:
                if state(db, "paused") == "1":
                    return None
            self.sent = True
            return self.pending

    def applied(self, control: Record, *, interrupt: bool = False) -> None:
        with self.lock, database(self.path) as db:
            require(self.sent and self.pending == control, "station_busy_control_unknown")
            if interrupt:
                # Keep the original requested mode for duplicate comparison. Only the
                # dispatcher with a confirmed native cancellation records this transition.
                db.execute("UPDATE items SET state='queued', arrived=? WHERE id=?", (time.time(),control["id"]))
                log(db, "interrupt_followup", control["id"])
            else:
                db.execute("UPDATE items SET state='applied' WHERE id=?", (control["id"],))
                log(db, "steer_applied", control["id"])
            db.commit()
            self.pending = None
            self.sent = False


def _read(wire: Any, deadline: float) -> Record | None:
    if b"\n" in wire.buffer or select.select([wire.output],[],[],.075)[0]:
        return dict(wire.receive(deadline))
    require(time.monotonic() < deadline, "station_observation_unknown")
    return None


def codex(wire: Any, busy: BusyControl, session: str, turn: str,
          observe: Callable[[Record], None]) -> None:
    deadline = time.monotonic() + 900
    sent = None
    waiting = None
    terminal = None
    acknowledged = False
    busy.begin(session,turn)
    try:
        while True:
            item = _read(wire, deadline)
            if item is not None:
                if "id" in item:
                    require(sent and waiting is not None and type(item["id"]) is int and item["id"] == waiting
                            and "method" not in item and item.get("error") is None, "station_busy_control_unknown")
                    assert sent is not None
                    result = item.get("result")
                    if sent["mode"] == "steer":
                        require(result == {"turnId":turn}, "station_busy_control_unknown")
                        busy.applied(sent)
                        sent = None
                    else:
                        require(result == {}, "station_busy_control_unknown")
                        acknowledged = True
                    waiting = None
                elif item.get("method") == "turn/completed":
                    p = item["params"]
                    require(p["threadId"] == session and p["turn"]["id"] == turn, "station_turn_identity_conflict")
                    require(terminal is None and p["turn"].get("error") is None, "station_completion_unconfirmed")
                    terminal = p["turn"]["status"]
                    busy.end_boundary()
                else:
                    observe(item)
            if terminal is not None:
                if sent and waiting is not None:
                    continue
                if sent and sent["mode"] == "interrupt":
                    require(acknowledged and terminal == "interrupted", "station_busy_control_unknown")
                    busy.applied(sent, interrupt=True)
                else:
                    require(terminal == "completed", "station_completion_unconfirmed")
                return
            if item is not None and wire.pending():
                continue
            if sent is None:
                sent = busy.next()
                if sent:
                    mode = sent["mode"]
                    params: Record = {"threadId": session}
                    if mode == "steer":
                        params.update(expectedTurnId=turn,input=[{"type":"text","text":sent["text"]}])
                    else:
                        params["turnId"] = turn
                    wire.sequence += 1
                    waiting = wire.sequence
                    wire.send({"id":waiting,"method":"turn/" + mode,"params":params})
    finally:
        busy.close()


def pi(protocol: Any, busy: BusyControl, active: bool) -> None:
    """Pi has no turn ID. One owned process and one prompt delimit this epoch."""
    wire = protocol.wire
    deadline = time.monotonic() + 900
    sent = None
    acknowledged = False
    observed = False
    settled = False
    queued_id = None
    try:
        if active:
            busy.begin(protocol.session, str(wire.sequence))
        while True:
            item = _read(wire, deadline)
            if item is not None:
                kind = item.get("type")
                require(kind not in {"extension_error","extension_ui_request"} and isinstance(kind,str),
                        "station_request_unhandled")
                if kind == "response":
                    require(sent is not None and queued_id is not None and item.get("id") == queued_id
                            and item.get("command") == ("steer" if sent["mode"]=="steer" else "abort")
                            and item.get("success") is True, "station_busy_control_unknown")
                    acknowledged = True
                    queued_id = None
                elif kind == "agent_start" and not active:
                    require(not settled, "station_turn_identity_conflict")
                    busy.begin(protocol.session, str(wire.sequence))
                    active = True
                elif kind == "message_end" and sent:
                    msg = item.get("message", {})
                    if sent["mode"] == "steer" and msg.get("role") == "user":
                        observed |= msg.get("content") == [{"type":"text","text":sent["text"]}]
                    if sent["mode"] == "interrupt" and msg.get("role") == "assistant":
                        observed |= msg.get("stopReason") == "aborted"
                elif kind == "agent_settled":
                    busy.end_boundary()
                    settled = True
            if sent and acknowledged and observed and sent["mode"] == "steer":
                busy.applied(sent)
                sent = None
            if settled:
                if queued_id is not None:
                    continue
                require(protocol.check_idle().get("sessionId") == protocol.session, "station_completion_unconfirmed")
                if sent:
                    require(sent["mode"] == "interrupt" and acknowledged and observed, "station_busy_control_unknown")
                    busy.applied(sent, interrupt=True)
                return
            if active and not sent and not wire.pending():
                sent = busy.next()
                if sent:
                    acknowledged = observed = False
                    wire.sequence += 1
                    queued_id = str(wire.sequence)
                    cmd = {"id":queued_id,"type":"abort"}
                    if sent["mode"] == "steer":
                        cmd.update(type="steer",message=sent["text"])
                    wire.send(cmd)
    finally:
        busy.close()
