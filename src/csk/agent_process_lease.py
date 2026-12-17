"""Keep direct exec custody observable even when a vendor closes inherited fds."""
from __future__ import annotations

import datetime
import os
import re
import hashlib
from pathlib import Path
import subprocess
import sys
import threading
import uuid
from typing import Any

from . import protocol_json
from .locking import ManagerHomeLock

_DARWIN_CACHE_LOCK = threading.Lock()
_DARWIN_OBSERVER_CACHE: tuple[type[Any], Any] | None = None


def _get_darwin_observer(observer_cls: type[Any]) -> Any:
    """Return a per-process cached DarwinObserver so kern.bootsessionuuid is queried once."""
    global _DARWIN_OBSERVER_CACHE
    with _DARWIN_CACHE_LOCK:
        if _DARWIN_OBSERVER_CACHE is not None and _DARWIN_OBSERVER_CACHE[0] is observer_cls:
            return _DARWIN_OBSERVER_CACHE[1]
        observer = observer_cls(Path("/"))
        _DARWIN_OBSERVER_CACHE = (observer_cls, observer)
        return observer


def _clear_darwin_observer_cache() -> None:
    global _DARWIN_OBSERVER_CACHE
    with _DARWIN_CACHE_LOCK:
        _DARWIN_OBSERVER_CACHE = None


def incarnation(pid: int) -> dict[str, Any] | None:
    if type(pid) is not int or not 0 < pid <= 2147483647:
        raise ValueError("environment_lease_unreadable")
    if sys.platform == "darwin":
        from .station_gui_observer import DarwinObserver
        try:
            result = _get_darwin_observer(DarwinObserver).identity(pid)
        except (ValueError, OSError) as exc:
            raise ValueError("environment_lease_release_unconfirmed") from exc
        if result is None:
            return None
        pid, uid, boot, sec, usec, _ = result
        return {"pid": pid, "uid": uid, "boot_id": boot, "start_time": {
            "kind": "darwin-pbi-start", "sec": str(sec), "usec": usec}}
    if sys.platform == "linux":
        proc = Path("/proc") / str(pid)
        try:
            # comm can contain spaces and parentheses. Everything after the final ')' starts with field 3.
            raw = (proc / "stat").read_bytes()
            if b")" not in raw:
                raise ValueError("environment_lease_release_unconfirmed")
            tail = raw.rpartition(b")")[2].split()
            if not tail:
                raise ValueError("environment_lease_release_unconfirmed")
            if tail[0] in (b"Z", b"X", b"x"):
                return None
            status = (proc / "status").read_text()
            uid = int(next(line for line in status.splitlines() if line.startswith("Uid:")).split()[1])
            ticks = str(int(tail[19]))
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            return {"pid": pid, "uid": uid, "boot_id": str(uuid.UUID(boot)), "start_time": {
                "kind": "linux-stat-starttime", "ticks": ticks, "hz": os.sysconf("SC_CLK_TCK")}}
        except FileNotFoundError:
            if not proc.exists():
                return None
            raise ValueError("environment_lease_release_unconfirmed") from None
        except (IndexError, OSError, ValueError, StopIteration) as exc:
            raise ValueError("environment_lease_release_unconfirmed") from exc
    raise ValueError("environment_platform_unsupported")


def observed(root: Path, directory: Path) -> tuple[dict[str, Any] | None, bool]:
    from .agent_env import _directory, _bytes
    _directory(root, directory)
    raw = _bytes(directory / "process-lease.json")
    if raw is None:
        return None, False
    try:
        envelope = protocol_json.loads(raw)
        if not isinstance(envelope, dict) or set(envelope) != {"record", "sha256"}:
            raise ValueError("environment_lease_unreadable")
        row = envelope["record"]
        if hashlib.sha256(protocol_json.canonical_bytes(row)).hexdigest() != envelope["sha256"]:
            raise ValueError("environment_lease_unreadable")
        if set(row) != {"kind", "request_id", "lock_sha256", "acquired_at", "holder", "process"} or row["kind"] != "csk-process-lease/1":
            raise ValueError("environment_lease_unreadable")
        # Corruption may never be interpreted as a different (and therefore dead) PID incarnation.
        process = row["process"]
        if (not isinstance(process, dict) or set(process) != {"pid", "uid", "boot_id", "start_time"}
                or type(process["uid"]) is not int or not 0 <= process["uid"] <= 4294967294
                or str(uuid.UUID(process["boot_id"])) != process["boot_id"]
                or row["holder"] not in {"csk-run", "csk-station"}
                or not re.fullmatch(r"[a-f0-9]{32}", row["request_id"])
                or not re.fullmatch(r"[a-f0-9]{64}", row["lock_sha256"])):
            raise ValueError("environment_lease_unreadable")
        start = process["start_time"]
        if start.get("kind") == "linux-stat-starttime":
            valid = (set(start) == {"kind", "ticks", "hz"} and isinstance(start["ticks"], str)
                     and re.fullmatch(r"0|[1-9][0-9]{0,19}", start["ticks"]) and type(start["hz"]) is int and 0 < start["hz"] <= 100000)
        else:
            valid = (set(start) == {"kind", "sec", "usec"} and start["kind"] == "darwin-pbi-start"
                     and isinstance(start["sec"], str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", start["sec"])
                     and type(start["usec"]) is int and 0 <= start["usec"] < 1000000)
        if not valid:
            raise ValueError("environment_lease_unreadable")
        observed_process = incarnation(process["pid"])
    except (TypeError, KeyError, protocol_json.ProtocolJSONError) as exc:
        raise ValueError("environment_lease_unreadable") from exc
    if observed_process == row["process"]:
        return row, True
    if row["holder"] == "csk-station":
        # A station group that only answers EPERM (macOS: its members are unreaped
        # zombies, or run as another user) still counts as holding the lease.
        from .process_groups import signal_group
        if signal_group(row["process"]["pid"], 0):
            return row, True
    return row, False


def check_free(root: Path, directory: Path) -> None:
    from .agent_env_adapters import file_metadata
    if file_metadata(directory / "station-reservation") is not None:
        raise ValueError("environment_home_leased")
    _, active = observed(root, directory)
    if active:
        raise ValueError("environment_home_leased")


def station_reservation(
    root: Path,
    fragment: dict[str, Any],
    station: str,
    *,
    reserve: bool,
    slot_tag: str | None = None,
) -> None:
    from .agent_env import _state, _bytes, _publish
    directory = _state(root, fragment["profile"]["name"], fragment["environment"], slot_tag=slot_tag)
    target = directory / "station-reservation"
    with ManagerHomeLock(root) as lock:
        if reserve:
            check_free(root, directory)
        else:
            expected = _bytes(target)
            if expected is None:
                return
            if expected != station.encode():
                raise ValueError("environment_lease_holder_mismatch")
        _publish(root, lock, {target: station.encode() if reserve else None})


def bind_process(
    root: Path,
    fragment: dict[str, Any],
    pid: int,
    holder: str,
    *,
    station: str = "",
    slot_tag: str | None = None,
) -> None:
    from .agent_env import _state, _publish, _bytes, Payload
    from .agent_env_adapters import wire
    directory = _state(root, fragment["profile"]["name"], fragment["environment"], slot_tag=slot_tag)
    with ManagerHomeLock(root) as lock:
        guard = directory / "station-reservation"
        if station:
            if _bytes(guard) != station.encode():
                raise ValueError("environment_lease_holder_mismatch")
        else:
            check_free(root, directory)
        process = incarnation(pid)
        if not process:
            raise ValueError("environment_lease_release_unconfirmed")
        row = {"kind": "csk-process-lease/1", "holder": holder, "request_id": uuid.uuid4().hex,
               "process": process, "lock_sha256": fragment["profile"]["lock_sha256"],
               "acquired_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        envelope = {"record": row, "sha256": hashlib.sha256(protocol_json.canonical_bytes(row)).hexdigest()}
        changes: dict[Path, Payload] = {directory / "process-lease.json": wire(envelope)}
        if station:
            changes[guard] = None
        _publish(root, lock, changes)


# On macOS a child that is inside exit can no longer be identified through libproc,
# yet it is not a zombie yet, so Popen.poll() still reports it running. bind_process
# then refuses with environment_lease_release_unconfirmed for a child that is only
# finishing. A child that exits within this bound is treated as a fast exit; one
# that keeps running is still refused.
EXIT_IN_PROGRESS_GRACE_SECONDS = 5.0


def exited_after_unconfirmed_release(child: subprocess.Popen[Any]) -> bool:
    """Report whether ``child`` exits within the grace after an unconfirmed release.

    Callers use this only after ``bind_process`` refused with
    ``environment_lease_release_unconfirmed``. The child is waited for through its
    own ``Popen``, so ``child.returncode`` holds its exit status when this returns
    True. A child still running at the deadline is left to the caller to stop.
    """
    try:
        child.wait(timeout=EXIT_IN_PROGRESS_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        return False
    return True


def status(root: Path, profile: str, env_id: str) -> dict[str, Any]:
    """Read protected holder observations without taking a lifetime lock."""
    from .agent_env import _state, _bytes
    directory = _state(root, profile, env_id)
    row, blocked = observed(root, directory)
    reservation = _bytes(directory / "station-reservation")
    gui = _bytes(directory / "gui-holder")
    report: dict[str, Any] = {"station_reservation": reservation is not None, "gui_reservation": gui is not None}
    if row:
        report["process"] = {"holder": row["holder"], "pid": row["process"]["pid"], "blocking": blocked,
                             "lock_sha256": row["lock_sha256"]}
    if gui is not None:
        data = protocol_json.loads(gui)
        if not isinstance(data, dict) or data.get("kind") != "gui-host":
            raise ValueError("environment_lease_unreadable")
        report["gui"] = {k: data[k] for k in ("phase", "pid") if k in data}
    return report
