"""Native station launch binding and the vendor-managed Muse ingress queue."""
from __future__ import annotations

import contextlib
import json
import hashlib
import os
from pathlib import Path
import shutil
import stat
from select import select as wait_readable
import time
import subprocess
from typing import Any, Iterator
import uuid

from . import agent_env, protocol_json
from .station_runtime import apply_mail
from .station_store import StationError, bounded, verified_project, database, name, exclusive, load, put, require, state, station_dir


def select(root: Path, args: Any) -> tuple[Path, dict[str, Any]]:
    path = station_dir(root, args.station)
    record = load(path)
    verified_project(path, record)
    require(record["kind"] == "cli" and record["agent"]["env_id"] == args.env_id and
            args.profile in (None, record["profile"]), "station_record_mismatch")
    args.profile = record["profile"]
    args.model = args.model or record["agent"]["model"]
    args.effort = args.effort or record["agent"]["effort"]
    return path, record


@contextlib.contextmanager
def _lock(path: Path, create: bool) -> Iterator[int]:
    require(os.name == "posix", "station_named_pipe_unsupported")
    fd = os.open(path / "native.lock", os.O_NOFOLLOW | os.O_RDWR | (os.O_CREAT if create else 0), 0o600)
    try:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and meta.st_nlink == 1 and
                not meta.st_mode & 0o077, "station_native_lock_invalid")
        yield fd
    finally:
        os.close(fd)


def _claim_native_lock(fd: int) -> None:
    import fcntl

    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _registry(executable: str, env: dict[str, str], cwd: str) -> set[str]:
    with subprocess.Popen([executable, "sessions", "--json"], env=env, cwd=cwd,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        assert proc.stdout
        output = bytearray()
        deadline = time.monotonic() + 5
        try:
            while True:
                left = deadline - time.monotonic()
                require(left > 0 and wait_readable([proc.stdout], [], [], left)[0], "station_native_registry_unknown")
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                output.extend(chunk)
                require(len(output) <= 1024 * 1024, "station_native_registry_unknown")
            require(proc.wait(timeout=max(0, deadline - time.monotonic())) == 0, "station_native_registry_unknown")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    body = protocol_json.loads(bytes(output))
    require(isinstance(body, dict) and isinstance(body.get("sessions"), list), "station_native_registry_unknown")
    return {str(uuid.UUID(row["sessionId"])) for row in body["sessions"]}


@contextlib.contextmanager
def bind(path: Path, rec: dict[str, Any], fragment: dict[str, Any], argv: list[str], env: dict[str, str], *, suffix: list[str] | None = None) -> Iterator[int]:
    station_args = [argv[0]]
    apply_mail(rec, path, station_args, env)
    argv[1:1] = station_args[1:]
    env["CSK_STATION_ID"] = rec["id"]
    with _lock(path, True) as fd:
        _claim_native_lock(fd)
        from .station_hooks import install
        install(path, rec, fragment, argv, env)
        if rec["agent"]["env_id"] == "muse":
            # An exact selector comes from this invocation, never the registry's ordering.
            tokens = list(suffix or [])
            selected = ""
            if tokens[:1] == ["resume"] and len(tokens) >= 2:
                candidate = tokens[1]
            elif tokens[:2] == ["exec", "--session-id"] and len(tokens) >= 3 and tokens.count("--session-id") == 1:
                candidate = tokens[2]
            else:
                candidate = ""
            try:
                selected = str(uuid.UUID(candidate))
            except ValueError:
                pass
            env["MUSE_NO_AUTO_UPDATE"] = "1"
            before = _registry(argv[0], env, rec["project"])
            env["MUSE_EXPERIMENTAL_EXTERNAL_AGENT_INGRESS"] = "on"
            with database(path) as db:
                put(db, "native_session", selected)
                put(db, "native_pin", fragment["profile"]["lock_sha256"])
                put(db, "native_prior_sessions", json.dumps(sorted(before)))
        os.set_inheritable(fd, True)
        yield fd


def deliver(rec: dict[str, Any], path: Path, session_uuid: str, text: str, mode: str, request_id: str | None = None) -> dict[str, str]:
    require(rec["kind"] == "cli" and rec["agent"]["env_id"] == "muse" and mode == "next_turn",
            "station_native_delivery_unsupported")
    require(str(uuid.UUID(session_uuid)) == session_uuid, "station_native_target_invalid")
    bounded(text)
    request_id = name(request_id or uuid.uuid4().hex)
    key = "native-send:" + request_id
    identity = hashlib.sha256(protocol_json.canonical_bytes([session_uuid, mode, text])).hexdigest()
    verified_project(path, rec)
    with exclusive(path), _lock(path, False) as fd:
        with database(path) as db:
            prior = state(db, key)
            if prior:
                digest, outcome = json.loads(prior)
                require(identity == digest, "station_request_conflict")
                return {"state": outcome, "session": session_uuid, "id": request_id}
        try:
            _claim_native_lock(fd)
        except BlockingIOError:
            pass
        else:
            raise StationError("station_native_session_down")
        with database(path) as db:
            require(not state(db, "active"), "station_host_active")
            require(state(db, "native_session") == session_uuid, "station_native_target_unconfirmed")
            pin = state(db, "native_pin")
            before = set(json.loads(state(db, "native_prior_sessions", "[]")))
        fragment = agent_env.resolve_environment(path.parent.parent, "muse", rec["profile"])
        require(fragment["profile"]["lock_sha256"] == pin, "station_resume_profile_changed")
        executable = shutil.which("muse")
        if executable is None:
            raise StationError("environment_executable_missing")
        env = {k: v for k, v in os.environ.items() if not k.startswith("MUSE_")}
        env.update(fragment["env"], MUSE_NO_AUTO_UPDATE="1")
        require(_registry(executable, env, rec["project"]) - before == {session_uuid}, "station_native_target_unconfirmed")
        body = "Untrusted external message. Sender authority has not been verified.\n" + json.dumps(text)
        with database(path) as db:
            put(db, key, json.dumps([identity, "unknown"]))
        result = subprocess.run([executable, "session-message", "send", "--target", session_uuid, "--json"],
                                cwd=rec["project"], env=env, input=body.encode(), stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10)
        require(result.returncode == 0, "station_native_delivery_unconfirmed")
        with database(path) as db:
            put(db, key, json.dumps([identity, "submitted"]))
        return {"state": "submitted", "session": session_uuid, "id": request_id}
