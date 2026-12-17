"""Exact local workspace consent records, independent from native trust seeds."""
from __future__ import annotations

import argparse
import contextlib
from collections.abc import Iterator
import stat
import datetime
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import config, protocol_json
from .agent_config import validate_wire
from .agent_env import _bytes, _directory, _platform, _publish
from .agent_env_adapters import file_metadata, wire
from .locking import LockError, ManagerHomeLock


@contextlib.contextmanager
def checked_directory(path: Path) -> Iterator[int]:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("workspace_trust_path_invalid")
    fd = os.open("/", os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            info = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("workspace_trust_symlink")
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("workspace_trust_path_kind")
            child = os.open(part, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            if not os.path.samestat(info, os.fstat(fd)):
                raise ValueError("workspace_trust_repository_unverifiable")
        yield fd
    except FileNotFoundError as exc:
        raise ValueError("workspace_trust_path_missing") from exc
    except OSError as exc:
        raise ValueError("workspace_trust_repository_unverifiable") from exc
    finally:
        os.close(fd)


def _repository(fd: int, path: Path) -> dict[str, Any] | None:
    env = {"PATH": os.defpath, "HOME": "/", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1", "LC_ALL": "C"}

    def git(*args: str) -> str:
        # macOS /dev/fd entries cannot serve as a child cwd. fchdir
        # binds the helper to the checked directory on both POSIX targets.
        setup = "import os,sys;os.fchdir(int(sys.argv[1]));os.execv('/usr/bin/git',sys.argv[2:])"
        proc = subprocess.run([sys.executable, "-I", "-S", "-c", setup, str(fd), "git", "-c", "core.hooksPath=/dev/null", *args],
                              pass_fds=(fd,), env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        if proc.returncode:
            raise ValueError("workspace_trust_repository_unverifiable")
        return proc.stdout.decode().strip()
    for parent in (path, *path.parents):
        try:
            candidate = (parent / ".git").lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError("workspace_trust_repository_unverifiable") from exc
        if stat.S_ISLNK(candidate.st_mode) or not (stat.S_ISREG(candidate.st_mode) or stat.S_ISDIR(candidate.st_mode)):
            raise ValueError("workspace_trust_repository_unverifiable")
        break
    else:
        return None
    root, roots = git("rev-parse", "--show-toplevel"), git("rev-list", "--max-parents=0", "HEAD").splitlines()
    if git("rev-parse", "--is-shallow-repository") != "false" or len(roots) != 1 or not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", roots[0]):
        raise ValueError("workspace_trust_repository_unverifiable")
    remotes = git("remote").splitlines()
    if len(remotes) > 1 and "origin" not in remotes:
        raise ValueError("workspace_trust_repository_unverifiable")
    remote = git("config", "--local", "--get", "remote." + ("origin" if "origin" in remotes else remotes[0]) + ".url") if remotes else None
    if remote:
        url = urlsplit(remote)
        if url.password or url.query or url.fragment or url.username and url.username != "git":
            raise ValueError("workspace_trust_repository_unverifiable")
        if not re.fullmatch(r"[A-Za-z0-9/_.:@+-]+", remote) or "@" in remote and "git@" not in remote:
            raise ValueError("workspace_trust_repository_unverifiable")
    return {"root": root, "primary_remote": remote, "root_commit": roots[0]}


def _read(root: Path, *, locked: bool = False, read_only: bool = False) -> tuple[Path, list[dict[str, Any]]]:
    from .transactions import TransactionEngine, TransactionError
    try:
        TransactionEngine(root).check_recovery_for_plan()
    except TransactionError as exc:
        raise ValueError("workspace_trust_ledger_unreadable: recovery required") from exc
    location = root / "environments" / "trust" / "grants.json"
    try:
        _directory(root, location.parent)
        if not locked and not read_only:
            # An absent authority cannot confer a grant. Actual published
            # data (including a binding without grants) requires a consistent
            # view of the ledger, private binding index and profile registration.
            if file_metadata(location) is None and file_metadata(location.with_name("bindings.json")) is None:
                return location, []
            with ManagerHomeLock(root, timeout=5):
                return _read(root, locked=True)
        if read_only and file_metadata(location) is None and file_metadata(location.with_name("bindings.json")) is None:
            return location, []
        from .agent_env_bind import verify_references
        raw = _bytes(location)
        if raw is None:
            verify_references(root, [])
            return location, []
        ledger = protocol_json.loads(raw)
        if set(ledger) != {"version", "grants"} or ledger["version"] != 1 or not isinstance(ledger["grants"], list):
            raise ValueError
        for r in ledger["grants"]:
            validate_wire("workspace-trust-record-v1", r)
            from .agent_env_validation import _trust_document
            _trust_document(r)
            if r["record"] != "workspace-trust-record-v1" or r["state"]["status"] not in ("active", "lapsed", "revoked"):
                raise ValueError
        verify_references(root, ledger["grants"])
        return location, ledger["grants"]
    except LockError:
        raise
    except (ValueError, OSError, KeyError, TypeError, config.ConfigError, protocol_json.ProtocolJSONError) as exc:
        raise ValueError("workspace_trust_ledger_unreadable") from exc


def trust_action(root: Path, args: argparse.Namespace) -> Any:
    import pwd
    env = args.env_id
    from .agent_env_adapters import ADAPTERS
    if env not in ADAPTERS:
        raise ValueError("workspace_trust_environment_unsupported")
    _platform(env)
    if args.trust_operation == "list":
        return [r for r in _read(root, read_only=True)[1] if r["environment"] == env]
    path = Path(args.path)
    if (not path.is_absolute() or path in (Path("/"), Path.home()) or
            any(c in args.path for c in "*?[]\n\r") or any(p in {"..", "..."} for p in path.parts) or str(path) != args.path):
        raise ValueError("workspace_trust_path_invalid")
    now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    with ManagerHomeLock(root) as lock:
        location, rows = _read(root, locked=True)
        matches = [r for r in rows if r["environment"] == env and r["path"] == str(path) and r["state"]["status"] == "active"]
        if args.trust_operation == "remove":
            # Revocation uses the recorded spelling. Missing former directories
            # are allowed; existing symlink aliases cannot change grant identity.
            for parent in reversed((path, *path.parents)):
                if parent.is_symlink():
                    raise ValueError("workspace_trust_path_invalid")
                if not os.path.lexists(parent):
                    break
            if not matches:
                return {"revoked":0}
            for row in matches:
                row["state_history"].append(row["state"])
                row["state"] = {"status": "revoked", "time": now, "reason": "Operator revoked the grant."}
        else:
            if not args.reason.strip() or len(args.reason) > 1024 or any(ord(ch) < 32 for ch in args.reason):
                raise ValueError("workspace_trust_path_invalid")
            try:
                with checked_directory(path) as fd:
                    repository = _repository(fd, path)
                    if not os.path.samestat(os.fstat(fd), path.stat(follow_symlinks=False)):
                        raise ValueError("workspace_trust_repository_unverifiable")
            except FileNotFoundError as exc:
                raise ValueError("workspace_trust_path_missing") from exc
            except (OSError, subprocess.SubprocessError) as exc:
                raise ValueError("workspace_trust_repository_unverifiable") from exc
            event = getattr(args, "event", "explicit-grant")
            for row in matches:
                if row.get("repository") == repository and row["event"] != event:
                    continue
                if row.get("repository") == repository:
                    return row
                row["state_history"].append(row["state"])
                row["state"] = {"status": "lapsed", "time": now, "reason": "Repository identity changed."}
            new = {"record": "workspace-trust-record-v1", "grant_id": uuid.uuid4().hex,
                   "environment": env, "path": str(path), "event": getattr(args, "event", "explicit-grant"), "time": now,
                   "operator": {"uid": str(os.getuid()), "name": pwd.getpwuid(os.getuid()).pw_name}, "reason": args.reason,
                   "state_history": [], "state": {"status": "active", "time": now, "reason": args.reason}}
            if repository:
                new["repository"] = repository
            validate_wire("workspace-trust-record-v1", new)
            from .agent_env_validation import _trust_document
            _trust_document(new)
            rows.append(new)
        _publish(root, lock, {location: wire({"version": 1, "grants": rows})})
        return rows[-1] if args.trust_operation == "add" else {"revoked": len(matches)}


def record_launch(root: Path, env_id: str, cwd: Path) -> None:
    """Record consent for this exact selected workspace after the launch plan passes."""
    args = argparse.Namespace(env_id=env_id, path=str(cwd), trust_operation="add",
                              event="implicit-launch", reason="Operator selected this workspace for launch.")
    trust_action(root, args)


def check_grants(root: Path, env_id: str, cwd: Path, *, lock: ManagerHomeLock | None = None,
                 record_lapse: bool = True, read_only: bool | None = None) -> None:
    """A wrong or unreadable repository identity cannot reuse a previous grant."""
    import contextlib
    if lock is not None:
        from .locking import LockOrderError, canonical_manager_home_identity

        lock.assert_held()
        if lock.home_identity != canonical_manager_home_identity(root):
            raise LockOrderError("lock_home_mismatch")
    effective_read_only = (not record_lapse and lock is None) if read_only is None else read_only
    path, records = _read(root, locked=lock is not None, read_only=effective_read_only)
    active = [r for r in records if r["environment"] == env_id and r["path"] == str(cwd)
              and r["state"]["status"] == "active"]
    if not active:
        return
    def observed() -> dict[str, Any] | None:
        try:
            with checked_directory(cwd) as fd:
                repo = _repository(fd, cwd)
                if not os.path.samestat(os.fstat(fd), cwd.stat(follow_symlinks=False)):
                    raise ValueError("workspace_trust_repository_unverifiable")
                return repo
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("workspace_trust_repository_unverifiable") from exc
    repo = observed()
    if all(r.get("repository") == repo for r in active):
        return
    if not record_lapse:
        raise ValueError("workspace_trust_repository_changed")
    # Transition only after re-reading both the machine ledger and the repository
    # under the mutation lock. This records a lapse; it never mints new consent.
    with (contextlib.nullcontext(lock) if lock is not None else ManagerHomeLock(root)) as held:
        path, records = _read(root, locked=True)
        repo = observed()
        changed = False
        for r in records:
            if (r["environment"] == env_id and r["path"] == str(cwd)
                    and r["state"]["status"] == "active" and r.get("repository") != repo):
                r["state_history"].append(r["state"])
                r["state"] = {"status":"lapsed", "time":datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00","Z"),
                              "reason":"Repository identity changed."}
                changed = True
        if changed:
            _publish(root, held, {path: wire({"version":1,"grants":records})})
    raise ValueError("workspace_trust_repository_changed")
