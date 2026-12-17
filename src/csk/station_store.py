"""Private station records, durable mailbox, delivery reservations and audit trail."""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Iterator
import subprocess

from . import protocol_json
from .locking import ManagerHomeLock

Record = dict[str, Any]
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z", re.ASCII)
ENVIRONMENTS = {"claude_code", "codex_cli", "opencode", "pi", "muse", "antigravity"}
MAX_TEXT = 64 * 1024


class StationError(ValueError):
    """Stable, content-free diagnostic suitable for the control channel."""

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


def require(ok: object, code: str) -> None:
    if not ok:
        raise StationError(code)


def name(value: Any) -> str:
    require(isinstance(value, str) and NAME.fullmatch(value), "station_selector_invalid")
    return str(value)


def bounded(value: Any, limit: int = MAX_TEXT) -> str:
    require(isinstance(value, str) and 0 < len(value.encode()) <= limit and "\x00" not in value,
            "station_text_invalid")
    return str(value)


def fields(obj: Any, keys: str) -> None:
    require(isinstance(obj, dict) and set(obj) == set(keys.split()), "station_record_invalid")


# Upper bound for the Git root check. A cold git start on a loaded host can
# exceed a few seconds; the bound only stops a hung git.
PROJECT_CHECK_TIMEOUT_SECONDS = 30


def check_project(value: str) -> Path:
    project = Path(value)
    require(project.is_absolute() and project.resolve(strict=True) == project and project.is_dir(),
            "station_project_invalid")
    require((project / ".git").exists(), "station_project_not_clone")
    for parent in project.parents:
        for instruction in ("AGENTS.md", "CLAUDE.md"):
            require(not os.path.lexists(parent / instruction), "station_project_ancestor_context")
    from .tool_paths import resolve_tool
    try:
        git = subprocess.run([resolve_tool("git", search_path=os.defpath), "-C", str(project), "rev-parse", "--show-toplevel"],
                             env={"PATH": os.defpath, "HOME": os.environ.get("HOME", ""), "GIT_CONFIG_NOSYSTEM": "1",
                                  "GIT_CONFIG_GLOBAL": os.devnull}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=PROJECT_CHECK_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise StationError("station_project_check_timeout") from exc
    require(git.returncode == 0 and os.fsdecode(git.stdout.rstrip(b"\n")) == str(project),
            "station_project_not_clone")
    return project


def mail_transport(record: Record) -> str:
    mail = record["mail"]
    return bounded(mail["backend"] if mail["plugin"] == "mcp" else mail["plugin"], 4096)


def validate(rec: Record) -> None:
    allowed_surface = "gui_surface" in rec
    if allowed_surface:
        require(rec.get("kind") == "gui", "station_kind_runtime_mismatch")
        fields(rec["gui_surface"], "tools servers")
        for names in rec["gui_surface"].values():
            require(type(names) is list and len(names) <= 100, "station_surface_invalid")
            for item in names:
                name(item)
    modes = rec.get("busy_modes", [])
    require(isinstance(modes, list) and all(isinstance(m, str) and m in ("steer", "interrupt") for m in modes)
            and modes == sorted(set(modes)), "station_busy_policy_invalid")
    if modes:
        require(rec.get("runtime") in ("codex-app-server", "pi-rpc"), "station_busy_policy_unsupported")
    fields({k:v for k,v in rec.items() if k not in ("gui_surface","busy_modes")}, "schema_version id project profile agent kind context_mode mail wake runtime authorized_senders")
    require(type(rec["schema_version"]) is int and rec["schema_version"] == 1, "station_record_version")
    name(rec["id"])
    name(rec["profile"])
    require(Path(bounded(rec["project"], 4096)).is_absolute(), "station_project_invalid")
    require(rec["kind"] in ("cli", "gui") and rec["context_mode"] in ("continue", "fresh"),
            "station_record_invalid")
    fields(rec["agent"], "env_id model effort")
    require(rec["agent"]["env_id"] in ENVIRONMENTS, "station_environment_invalid")
    for key in ("model", "effort"):
        if rec["agent"][key] is not None:
            bounded(rec["agent"][key], 256)
    mail = rec["mail"]
    require(isinstance(mail, dict), "station_mail_invalid")
    fields(mail, "plugin address backend" if mail.get("plugin") == "mcp" else "plugin address")
    plugin = mail_transport(rec)
    if mail.get("plugin") == "mcp":
        require(plugin in {"file-queue", "a2a"}, "station_mail_invalid")
    if plugin.startswith("external:"):
        operand = Path(plugin.removeprefix("external:"))
        require(operand.is_absolute() and ".." not in operand.parts, "station_plugin_path_invalid")
    else:
        require(plugin in ("file-queue", "a2a", "none"), "station_mail_invalid")
    name(rec["mail"]["address"])
    if plugin == "file-queue":
        require(rec["mail"]["address"] == rec["id"], "station_mail_address_mismatch")
    w = rec["wake"]
    fields(w, "max_per_hour min_interval debounce poll_interval paused")
    require(type(w["max_per_hour"]) is int and 1 <= w["max_per_hour"] <= 3600, "station_wake_invalid")
    for k in ("debounce", "min_interval", "poll_interval"):
        require(type(w[k]) in (float, int) and math.isfinite(w[k]) and 0 <= w[k] <= 3600,
                "station_wake_invalid")
    require(w["poll_interval"] >= 0.1 and type(w["paused"]) is bool, "station_wake_invalid")
    require(type(rec["authorized_senders"]) is list and len(rec["authorized_senders"]) <= 100,
            "station_authority_invalid")
    for s in rec["authorized_senders"]:
        require(all(ord(c) >= 32 for c in bounded(s, 255)), "station_authority_invalid")
    runtime = bounded(rec["runtime"], 4096)
    if runtime.startswith("external:"):
        require(Path(runtime[9:]).is_absolute(), "station_plugin_path_invalid")
    else:
        name(runtime)
    require((runtime == "gui") == (rec["kind"] == "gui"), "station_kind_runtime_mismatch")


def private(path: Path, *, directory: bool = False) -> Path:
    info = path.lstat()
    check = stat.S_ISDIR if directory else stat.S_ISREG
    require(check(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
            and (directory or info.st_nlink == 1), "station_state_permissions")
    return path


def root(home: Path, *, create: bool = False) -> Path:
    require(os.name == "posix", "station_named_pipe_unsupported")
    require(home.is_absolute() and home.resolve() == home, "station_home_invalid")
    p = home / "stations"
    if create:
        p.mkdir(mode=0o700, exist_ok=True)
    return private(p, directory=True)


def station_dir(home: Path, station: str) -> Path:
    return private(root(home) / name(station), directory=True)


def load(path: Path) -> Record:
    rec = protocol_json.loads(private(path / "record.json").read_bytes())
    validate(rec)
    require(rec["id"] == path.name, "station_record_mismatch")
    return dict(rec)


SCHEMA = """
CREATE TABLE state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE items(id TEXT PRIMARY KEY,body TEXT NOT NULL,origin TEXT NOT NULL,
 sender TEXT NOT NULL,mode TEXT NOT NULL,state TEXT NOT NULL,
 arrived REAL NOT NULL,acked INTEGER NOT NULL DEFAULT 0,attempt INTEGER NOT NULL DEFAULT 0);
CREATE TABLE events(id INTEGER PRIMARY KEY,at REAL NOT NULL,kind TEXT NOT NULL,subject TEXT NOT NULL);
"""


@contextlib.contextmanager
def database(path: Path) -> Iterator[sqlite3.Connection]:
    db_path = private(path / "queue.sqlite")
    db = sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=3)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def state(db: sqlite3.Connection, key: str, default: str = "") -> str:
    row = db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def put(db: sqlite3.Connection, key: str, value: str) -> None:
    db.execute("INSERT OR REPLACE INTO state VALUES (?,?)", (key, value))


def log(db: sqlite3.Connection, kind: str, subject: str = "") -> None:
    db.execute("INSERT INTO events(at,kind,subject) VALUES (?,?,?)", (time.time(), kind, subject))


def create(home: Path, record: Record) -> Path:
    validate(record)
    if record["mail"]["plugin"].startswith("external:"):
        from .station_external_mail import executable
        executable(record["mail"]["plugin"])
    check_project(record["project"])
    require(home.is_absolute() and home.resolve() == home, "station_home_invalid")
    with ManagerHomeLock(home):
        parent = root(home, create=True)
        target = parent / name(record["id"])
        require(not os.path.lexists(target), "station_exists")
        with tempfile.TemporaryDirectory(dir=parent) as staging:
            p = Path(staging) / "new"
            p.mkdir(mode=0o700)
            if mail_transport(record) == "file-queue":
                from .station_spool import CLAIMED, INCOMING
                (p / INCOMING).mkdir(mode=0o700)
                (p / CLAIMED).mkdir(mode=0o700)
            for file, data in (("token", secrets.token_hex(32)), ("record.json", json.dumps(record)),
                               ("host.lock", ""), ("queue.sqlite", "")):
                dst = p / file
                with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
            with database(p) as db:
                db.executescript(SCHEMA)
                info = Path(record["project"]).stat()
                put(db, "project_identity", json.dumps([info.st_dev, info.st_ino]))
                put(db, "paused", "1" if record["wake"]["paused"] else "0")
                log(db, "created")
            p.rename(target)
        return target


def verified_project(path: Path, rec: Record) -> Path:
    project = check_project(rec["project"])
    info = project.stat()
    with database(path) as db:
        require(state(db, "project_identity") == json.dumps([info.st_dev, info.st_ino]), "station_project_changed")
    return project


@contextlib.contextmanager
def exclusive(path: Path) -> Iterator[None]:
    import fcntl
    f = private(path / "host.lock")
    fd = os.open(f, os.O_RDWR | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise StationError("station_already_up") from exc
        yield
    finally:
        os.close(fd)


def archive(home: Path, station: str) -> str:
    with ManagerHomeLock(home):
        path = station_dir(home, station)
        with exclusive(path), contextlib.ExitStack() as stack:
            spool_root = None
            if mail_transport(load(path)) == "file-queue":
                from .station_spool import archive_check, intake_lock
                spool_root = stack.enter_context(intake_lock(path))
                archive_check(spool_root)
            with database(path) as db:
                require(not state(db,"active") and not db.execute(
                    "SELECT 1 FROM items WHERE state != 'applied' LIMIT 1").fetchone(), "station_unreconciled")
            dest = path.with_name(".archived-" + path.name + "-" + uuid.uuid4().hex)
            path.rename(dest)
            if spool_root is not None:
                try:
                    archive_check(spool_root)
                except BaseException:
                    from .transactions import _rename_no_replace
                    _rename_no_replace(dest,path)
                    raise
            return dest.name


def enqueue(db: sqlite3.Connection, ident: str, text: str, mode: str, origin: str, sender: str) -> str:
    bounded(text)
    name(ident)
    require(mode in ("next_turn", "steer", "interrupt"), "station_mode_invalid")
    payload = (text, mode, origin, sender)
    db.execute("INSERT OR IGNORE INTO items(id,body,mode,origin,sender,state,arrived) "
               "VALUES (?,?,?,?,?,'queued',?)", (ident, *payload, time.time()))
    row = db.execute("SELECT body,mode,origin,sender,state FROM items WHERE id=?", (ident,)).fetchone()
    require(tuple(row[:4]) == payload, "station_request_conflict")
    return str(row["state"])


def event_id(transport_id: str) -> str:
    return "a2a-" + hashlib.sha256(transport_id.encode()).hexdigest()


def reserve(db: sqlite3.Connection, rec: Record, now: float) -> list[dict[str, Any]]:
    db.execute("BEGIN IMMEDIATE")
    if state(db, "paused") == "1" or db.execute("SELECT 1 FROM items WHERE state='unknown'").fetchone():
        return []
    policy = rec["wake"]
    count, last = db.execute("SELECT count(*),max(at) FROM events WHERE kind='turn' AND at>?",
                             (now - 3600,)).fetchone()
    if count >= policy["max_per_hour"] or (last is not None and now - last < policy["min_interval"]):
        return []
    batch = db.execute("SELECT * FROM items WHERE state='queued' AND arrived<=? "
                       "AND (mode='next_turn' OR (mode='interrupt' AND EXISTS(SELECT 1 FROM events "
                       "WHERE kind='interrupt_followup' AND subject=items.id))) ORDER BY arrived,id LIMIT 50",
                       (now,)).fetchall()
    if not batch or now < batch[0]["arrived"] + policy["debounce"]:
        return []
    batch = [r for r in batch if r["mode"] == batch[0]["mode"]]
    db.executemany("UPDATE items SET state='unknown',attempt=attempt+1 WHERE id=?",
                   [(r["id"],) for r in batch])
    log(db, "turn", json.dumps([r["id"] for r in batch]))
    return [dict(r) for r in batch]


def snapshot(path: Path) -> Record:
    with database(path) as db:
        counts = dict(db.execute("SELECT state,count(*) FROM items GROUP BY state"))
        spool = {}
        trigger, error = state(db,"spool_trigger"), state(db,"spool_error")
        if trigger or error:
            spool = {"file_queue_trigger":trigger or None,"file_queue_error":error or None}
        return {**spool, "id": path.name, "paused": state(db, "paused") == "1", "session": state(db, "session") or None,
                "queued": counts.get("queued", 0), "unknown": counts.get("unknown", 0),
                "applied": counts.get("applied", 0), "last_error": state(db, "last_error") or None}
