"""Single dispatcher for a local station. Control sockets never receive runtime handles."""
from __future__ import annotations

from collections.abc import Callable
import contextlib
import hmac
import json
import os
import signal
import socket
import sqlite3
import stat
import sys
import threading
import time
import uuid
from concurrent.futures import Future
from queue import Empty, Full, Queue
from pathlib import Path
from typing import Any

from .station_control import read_frame
from .station_mail import mailbox
from .station_runtime import NoStart, StationGatewayLease, frame, make_runtime
from .station_store import (Record, StationError, bounded, check_project, database, enqueue, exclusive,
                            fields, load, log, name, private, put, require, reserve, snapshot, state, verified_project)


class Host:
    def __init__(
        self,
        path: Path,
        record: Record,
        runtime: Any,
        *,
        gateway_revoke: Callable[[], Any] | None = None,
    ):
        self.path = path
        self.record = record
        self.runtime = runtime
        self._gateway_revoke = gateway_revoke
        self.token = private(path / "token").read_text(encoding="ascii")
        self.ending = threading.Event()
        self.changed = threading.Event()
        self.scheduled_stop = False
        self.reconciliations: Queue[tuple[Record, Future[Record]]] = Queue(maxsize=1)
        self.dispatch_state = "starting"
        self.worker = threading.Thread(target=self.dispatch, name="station-dispatch")
        self.watcher: threading.Thread | None = None

    def operation(self, req: Record) -> Record:
        require(isinstance(req.get("token"), str) and hmac.compare_digest(req.pop("token"), self.token),
                "station_token_invalid")
        op = req.get("op")
        if op == "status":
            fields(req, "op")
            status_payload: Record = {
                **snapshot(self.path),
                "state": self.dispatch_state,
                "pid": os.getpid(),
                "capabilities": [c for c in self.runtime.capabilities()
                                 if c not in ("deliver:steer","deliver:interrupt") or
                                 c.removeprefix("deliver:") in self.record.get("busy_modes", [])],
            }
            gui_meta = getattr(self.runtime, "gui_metadata", None)
            if callable(gui_meta):
                status_payload["gui"] = dict(gui_meta())
            return status_payload
        if op == "reconcile":
            from .station_reconcile import inspect
            if set(req) == {"op"}:
                return inspect(self.path)
            require(not self.ending.is_set() and self.dispatch_state != "busy", "station_reconcile_idle_unconfirmed")
            with database(self.path) as db:
                require(state(db,"paused")=="1", "station_reconcile_pause_required")
            answer: Future[Record] = Future()
            try:
                self.reconciliations.put_nowait((req,answer))
            except Full as exc:
                raise StationError("station_reconcile_pending") from exc
            self.changed.set()
            try:
                return answer.result(timeout=2)
            except TimeoutError as exc:
                answer.cancel()
                raise StationError("station_reconcile_pending") from exc
        if op == "observe":
            fields(req, "op epoch after")
            require("observe:protocol" in self.runtime.capabilities(), "station_attach_unsupported")
            return dict(self.runtime.observe(req["epoch"], req["after"]))
        if op == "attach":
            fields(req, "op")
            require("attach" in self.runtime.capabilities() and callable(getattr(self.runtime, "attach", None)),
                    "station_attach_unsupported")
            argv = self.runtime.attach()
            require(type(argv) is list and argv and all(isinstance(v, str) and v for v in argv),
                    "station_attach_unsupported")
            return {"argv": argv}
        if op == "stop":
            fields(req, "op")
            self.scheduled_stop = True
            self.ending.set()
            self.changed.set()
            return {"stopping": True}
        with database(self.path) as db:
            if op in ("pause", "resume-mail"):
                fields(req, "op")
                put(db, "paused", "1" if op == "pause" else "0")
                log(db, str(op))
            elif op == "wake":
                fields(req, "op reason")
                bounded(req["reason"], 1024)
                log(db, "wake")
            elif op == "deliver":
                require(set(req) in ({"op", "text", "mode"}, {"op", "text", "mode", "id"}),
                        "station_control_frame_invalid")
                mode = req["mode"]
                ident = name(req.get("id", uuid.uuid4().hex))
                if mode in ("steer","interrupt"):
                    require(not self.ending.is_set() and "deliver:" + mode in self.runtime.capabilities()
                            and mode in self.record.get("busy_modes", []), "station_mode_unsupported")
                    return dict(self.runtime.busy.submit(ident, req["text"], mode))
                require(mode == "next_turn" and ("deliver:next_turn" in self.runtime.capabilities() or
                        "notify-human" in self.runtime.capabilities()),
                        "station_mode_unsupported")
                disposition = enqueue(db, ident, req["text"], mode, "control", "")
                result = {"id": ident, "state": disposition}
            else:
                raise StationError("station_operation_unknown")
        self.changed.set()
        return result if op == "deliver" else {"ok": True}

    def dispatch(self) -> None:
        policy = self.record["wake"]
        while not self.ending.is_set():
            self.changed.clear()
            try:
                req,answer = self.reconciliations.get_nowait()
            except Empty:
                pass
            else:
                if answer.set_running_or_notify_cancel():
                    from .station_reconcile import decide
                    try:
                        answer.set_result(decide(self.path, req, self.runtime.status))
                    except Exception as exc:
                        answer.set_exception(exc if isinstance(exc, StationError) else
                                             StationError("station_reconcile_idle_unconfirmed"))
            try:
                with database(self.path) as db:
                    uncertain = db.execute("SELECT 1 FROM items WHERE state='unknown' LIMIT 1").fetchone()
                if not self.ending.is_set() and callable(getattr(self.runtime, "notify_pending", None)):
                    self.notify_pending()
                observed = self.runtime.status()
                if uncertain or observed not in ("idle", "busy", "starting"):
                    self.dispatch_state = "parked"
                else:
                    self.dispatch_state = observed
                if self.dispatch_state == "idle":
                    with database(self.path) as db:
                        batch = reserve(db, self.record, time.time())
                        session = state(db, "session") if self.record["context_mode"] == "continue" else ""
                    if batch:
                        self.turn(batch, session or None)
                        continue
            except Exception as exc:
                self.dispatch_state = "parked"
                with database(self.path) as db:
                    put(db, "last_error", str(exc) if isinstance(exc, StationError) else "station_observation_unknown")
            self.changed.wait(min(policy["poll_interval"], max(0.1, policy["debounce"])))

    def notify_pending(self) -> None:
        with database(self.path) as db:
            n, newest = db.execute("SELECT count(*),max(rowid) FROM items WHERE state='queued'").fetchone()
            if not n or state(db, "paused") == "1" or state(db, "notified") == str(newest):
                return
        self.runtime.notify_pending(n)
        with database(self.path) as db:
            put(db, "notified", str(newest))

    def turn(self, batch: list[Record], session: str | None) -> None:
        self.dispatch_state = "busy"
        try:
            verified_project(self.path, self.record)
            sid = self.runtime.deliver(frame(self.record, batch), "next_turn", session)
            name(sid)
            require(session is None or sid == session, "station_session_unknown")
            with database(self.path) as db:
                db.executemany("UPDATE items SET state='applied' WHERE id=?", [(r["id"],) for r in batch])
                if sid:
                    put(db, "session", sid)
                put(db, "last_error", "")
                log(db, "applied", json.dumps([r["id"] for r in batch]))
        except NoStart:
            with database(self.path) as db:
                # The three delayed attempts reproduce the bench policy only when no input reached a process.
                if max(r["attempt"] for r in batch) < 3:
                    delay = (60, 180, 600)[max(r["attempt"] for r in batch)]
                    db.executemany("UPDATE items SET state='queued',arrived=? WHERE id=?",
                                   [(time.time() + delay, r["id"]) for r in batch])
                put(db, "last_error", "station_runtime_start_failed")
        except Exception:
            self.dispatch_state = "parked"
            with database(self.path) as db:
                put(db, "last_error", "station_turn_unconfirmed")
                log(db, "unknown", json.dumps([r["id"] for r in batch]))

    def serve(self, ready: Any) -> None:
        server = socket.socket(socket.AF_UNIX)
        sock = self.path / "host.sock"
        if os.path.lexists(sock):
            info = sock.lstat()
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "station_socket_invalid")
            sock.unlink()
        server.bind("./host.sock")
        sock.chmod(0o600)
        server.listen(8)
        server.settimeout(0.25)
        def stop_signal(*_: Any) -> None:
            self.scheduled_stop = True
            self.ending.set()
            self.changed.set()
        signal.signal(signal.SIGTERM, stop_signal)
        signal.signal(signal.SIGINT, stop_signal)
        self.worker.start()
        from .station_store import mail_transport
        transport = mail_transport(self.record)
        if transport in ("a2a","file-queue") or transport.startswith("external:"):
            self.watcher = threading.Thread(target=mailbox(self.path,self.record).watch,
                args=(self.ending, self.changed.set), name="station-mail")
            self.watcher.start()
        ready.write(b'{"ok":true}\n')
        ready.close()
        try:
            while True:
                if self.scheduled_stop:
                    self.scheduled_stop = False
                    try:
                        terminated = self.runtime.stop() is True
                    except Exception:
                        terminated = False
                    self.worker.join(timeout=3)
                    if self.watcher:
                        self.watcher.join(timeout=35)
                    if terminated and not self.worker.is_alive() and not (self.watcher and self.watcher.is_alive()):
                        break
                    revoke_fn = getattr(self.runtime, "_revoke_gateway_fail_closed", None)
                    if callable(revoke_fn):
                        with contextlib.suppress(Exception):
                            revoke_fn()
                    if (
                        self._gateway_revoke is not None
                        and getattr(self.runtime, "_gateway_revoke_cb", None) is not self._gateway_revoke
                    ):
                        with contextlib.suppress(Exception):
                            self._gateway_revoke()
                    self.dispatch_state = "parked"
                    with database(self.path) as db:
                        put(db, "last_error", "station_termination_unconfirmed")
                try:
                    client, _ = server.accept()
                except TimeoutError:
                    continue
                with client:
                    client.settimeout(1.5)
                    try:
                        with client.makefile("rb") as stream:
                            response = self.operation(read_frame(stream))
                        reply = {"ok": True, "result": response}
                    except (ValueError, OSError, TypeError, KeyError, sqlite3.Error) as exc:
                        reply = {"ok": False, "error": str(exc) if isinstance(exc, StationError) else
                                 "station_control_frame_invalid"}
                    try:
                        client.sendall(json.dumps(reply).encode() + b"\n")
                    except OSError:
                        pass
        finally:
            server.close()
            sock.unlink(missing_ok=True)


def serve(path: Path, ready: Any) -> None:
    from . import agent_config, agent_run, config
    from .agent_env import home_lease, managed_home, resolve_environment
    from .locking import ManagerHomeLock
    from .station_runtime import (
        _resolve_station_profile_and_slot,
        _station_requires_tier2_sandbox,
        resolve_station_project_id,
    )
    rec = load(path)
    home = path.parent.parent
    env_id = rec["agent"]["env_id"]
    cfg_file = config.config_path()
    machine_cfg = config.load_config(
        cfg_file if cfg_file.parent == home else home / "config.json",
        quiet=True,
    )
    station_project_id = resolve_station_project_id(home, rec, machine_cfg=machine_cfg)
    resolved_prof, slot_tag = _resolve_station_profile_and_slot(
        rec,
        machine_cfg=machine_cfg,
        project_id=station_project_id,
        env_id=env_id,
    )
    profile = resolved_prof or rec["profile"]
    root_profile = agent_config.root_profile_name(profile) if isinstance(profile, str) else None
    prepare_tier2 = _station_requires_tier2_sandbox(
        machine_cfg,
        root_profile=root_profile,
        project_id=station_project_id,
    )
    if prepare_tier2 and (rec.get("kind") == "gui" or rec.get("runtime") != "headless-resume"):
        raise StationError("containment_unavailable")
    with exclusive(path):
        verified_project(path, rec)
        with contextlib.ExitStack() as lease_stack:
            with ManagerHomeLock(home) as manager_lock:
                fresh_home = not os.path.lexists(managed_home(home, env_id, profile, slot_tag=slot_tag))
                resolve_environment(
                    home,
                    env_id,
                    profile,
                    repair=True,
                    locked=manager_lock,
                    slot_tag=slot_tag,
                    tier2_sandbox=prepare_tier2,
                )
                fd = lease_stack.enter_context(
                    home_lease(
                        home,
                        env_id,
                        profile,
                        slot_tag=slot_tag,
                        tier2_sandbox=prepare_tier2,
                        locked=manager_lock,
                    )
                )
                fragment = resolve_environment(
                    home,
                    env_id,
                    profile,
                    repair=False,
                    locked=manager_lock,
                    slot_tag=slot_tag,
                    tier2_sandbox=prepare_tier2,
                )
            pin = fragment["profile"]["lock_sha256"]
            with database(path) as db:
                if state(db, "session") and rec["context_mode"] == "continue":
                    require(state(db, "pin") == pin, "station_resume_profile_changed")
                put(db, "pin", pin)
                last_active = state(db, "active")
                if last_active and rec["runtime"] != "headless-resume":
                    raise StationError("station_previous_runtime_unconfirmed")
            gw_lease = StationGatewayLease.acquire(home, rec, holder_pid=os.getpid())
            try:
                runner = (
                    make_runtime(
                        rec,
                        fragment,
                        path,
                        fd,
                        gateway_session=gw_lease.session,
                        expected_chain_digest=gw_lease.chain_digest_sha256,
                    )
                    if gw_lease is not None
                    else make_runtime(rec, fragment, path, fd)
                )
                gw_revoke = (
                    (lambda: gw_lease.client.revoke(gw_lease.session.session_id))
                    if gw_lease is not None
                    else None
                )
                if gw_revoke is not None and callable(getattr(runner, "attach_gateway_revoke", None)):
                    runner.attach_gateway_revoke(gw_revoke)
                if rec["kind"] == "gui":
                    runner.fresh_home = fresh_home
                from .agent_process_lease import station_reservation
                persistent = rec["kind"] != "gui" and rec["runtime"] != "headless-resume"
                reserved = False
                started = False
                try:
                    if persistent:
                        station_reservation(home, fragment, rec["id"], reserve=True, slot_tag=slot_tag)
                        reserved = True
                    with database(path) as db:
                        put(db, "active", str(os.getpid()))
                        previous = state(db,"session") if rec["kind"] == "cli" and rec["context_mode"] == "continue" else ""
                    started = True
                    if previous:
                        runner.resume(name(previous))
                    else:
                        runner.start()
                    Host(path, rec, runner, gateway_revoke=gw_revoke).serve(ready)
                except Exception:
                    try:
                        ended = not started or runner.stop() is True
                    except Exception:
                        ended = False
                    if ended and reserved:
                        station_reservation(home, fragment, rec["id"], reserve=False, slot_tag=slot_tag)
                    with database(path) as db:
                        if ended:
                            put(db, "active", "")
                        else:
                            put(db, "last_error", "station_termination_unconfirmed")
                        log(db, "start_aborted", "terminated" if ended else "unknown")
                    raise
                if persistent:
                    station_reservation(home, fragment, rec["id"], reserve=False, slot_tag=slot_tag)
                with database(path) as db:
                    put(db, "active", "")
                    log(db, "stopped")
            finally:
                if gw_lease is not None:
                    gw_lease.release()


def main() -> int:
    os.umask(0o077)
    path = Path.cwd()
    with os.fdopen(int(sys.argv[1]), "wb", buffering=0) as ready:
        try:
            serve(path, ready)
        except Exception as exc:
            if not ready.closed:
                exc_code = getattr(exc, "code", None)
                if isinstance(exc_code, str) and exc_code and exc_code.isascii() and exc_code.replace("_", "").isalnum():
                    error = exc_code
                elif isinstance(exc, ValueError) and str(exc).isascii() and str(exc).replace("_", "").isalnum():
                    error = str(exc)
                else:
                    error = "station_start_failed"
                try:
                    ready.write(json.dumps({"ok": False, "error": error}).encode() + b"\n")
                except BrokenPipeError:
                    pass
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
