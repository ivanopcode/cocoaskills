"""Digest approvals for the two project shell fragments, stored in the manager home."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import sys
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from . import config, protocol_json, transactions
from .locking import LockError, ManagerHomeLock, canonical_project_identity
from .terminal import shell_word

STATE_FILE = "hook-approvals.json"
REVISION = "A-warning"
FILES = ("env.sh", "env.ps1")
Approver = Literal["manager", "operator"]


class HookPolicyError(ValueError):
    """Policy refusal for unsafe shell fragments or untrusted/corrupt approval state."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class Record:
    path: str
    sha256: str
    approved_by: Approver
    approved_at: str


@dataclass(frozen=True)
class Inspection:
    path: Path
    data: bytes
    diagnostic: str | None
    record: Record | None


def canonical_file(path: Path) -> Path:
    name = path.name.casefold()
    if name not in FILES or path.parent.name.casefold() != ".agents":
        raise ValueError("expected a project .agents/env.sh or .agents/env.ps1")
    canonical = Path(canonical_project_identity(path.parent.parent)) / ".agents" / name
    if path.name != name or path.parent.name != ".agents":
        # A differently spelled suffix is valid only when this file system
        # resolves it to the actual named fragment, including on mixed-case volumes.
        try:
            same = path.samefile(canonical)
        except (FileNotFoundError, NotADirectoryError):
            same = False
        if not same:
            raise ValueError("expected a project .agents/env.sh or .agents/env.ps1")
    return canonical


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0))


def _linked_home_error(home: Path) -> HookPolicyError:
    return HookPolicyError(
        "hook_approval_unsafe",
        f"unsafe shell-hook approval directory: {home}. "
        "Set CSK_CONFIG to the config path in the verified physical manager home.",
    )


def _state_path(home: Path, project_env: Path | None = None) -> Path:
    if project_env is not None and home.resolve().is_relative_to(project_env.parent.parent):
        raise HookPolicyError("hook_approval_unsafe", "shell-hook approvals must be stored outside the project")
    try:
        info = home.lstat()
    except FileNotFoundError:
        return home / STATE_FILE
    if _linked(info):
        raise _linked_home_error(home)
    if not stat.S_ISDIR(info.st_mode):
        raise HookPolicyError("hook_approval_unsafe", f"unsafe shell-hook approval directory: {home}")
    if os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise HookPolicyError(
            "hook_approval_unsafe",
            f"shell-hook approval directory permits untrusted mutation: {home}. "
            "It must be owned by you and not writable by group or others; for example run "
            f"chmod go-w {shell_word(os.fspath(home))}",
        )
    return home / STATE_FILE


def approval_store_problem(home: Path) -> str | None:
    """Why approvals cannot be recorded below this manager home, or None.

    A linked, foreign-owned or group/world-writable home never supplies trust,
    so recording into it would be pointless. Installation then leaves the
    approval state untouched instead of failing (manager profile 8.5, revision A).
    """
    try:
        _state_path(home)
        if os.name == "nt" and os.path.lexists(home):
            _windows_record(home, read=False)
    except ValueError as exc:
        return str(exc)
    return None


def _windows_record(home: Path, *, read: bool) -> bytes | None:
    from .builds import cache_windows as native

    try:
        with native._open_manager_home(home.absolute()) as parent:
            if not read:
                return None
            with native._open_raw_handle(
                home.absolute() / STATE_FILE,
                desired_access=native._GENERIC_READ | native._READ_CONTROL | native._FILE_READ_ATTRIBUTES,
                missing=FileNotFoundError(STATE_FILE),
            ) as handle:
                native._require_direct_child(parent, handle, STATE_FILE)
                native._require_singly_linked_file(handle, STATE_FILE)
                native._ensure_no_named_streams(handle, STATE_FILE)
                native._validate_manager_home_security(handle, required_access=native._READ_CONTROL, label=STATE_FILE)
                data = native._read_bounded_handle(handle, protocol_json.MAX_INPUT_BYTES, STATE_FILE)
                current = native._revalidate_handle(handle, None, STATE_FILE)
                native._require_direct_child(parent, current, STATE_FILE)
                native._validate_manager_home_security(current, required_access=native._READ_CONTROL, label=STATE_FILE)
                return data
    except (native._MissingState, native._UntrustedState, native._CorruptState) as exc:
        raise HookPolicyError("hook_approval_unsafe", f"cannot establish trusted shell-hook approval state: {exc}") from exc


def _read_posix(path: Path, *, protected: bool) -> bytes:
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise HookPolicyError("hook_approval_unsafe", f"unsafe shell-hook directory: {path.parent}") from exc
        raise
    try:
        if protected:
            parent = os.fstat(directory)
            if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
                raise HookPolicyError("hook_approval_unsafe", f"unsafe shell-hook approval directory: {path.parent}")
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR):
                raise HookPolicyError("hook_approval_unsafe", f"unsafe shell-hook input: {path}") from exc
            raise
        try:
            pre_info = os.fstat(fd)
            if not stat.S_ISREG(pre_info.st_mode):
                raise HookPolicyError("hook_approval_unsafe", f"shell-hook input must be a regular file: {path}")
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise HookPolicyError("hook_approval_unsafe", f"shell-hook input must be a regular file: {path}")
            if protected and (info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o022):
                raise HookPolicyError("hook_approval_unsafe", f"unsafe shell-hook approval file: {path}")
            if info.st_size > protocol_json.MAX_INPUT_BYTES:
                raise HookPolicyError("hook_approval_unsafe", f"shell-hook input exceeds size limit: {path}")
            data = protocol_json._read_bounded(stream, info.st_size)
            after = os.fstat(stream.fileno())
            if (len(data) != info.st_size or after.st_ctime_ns != info.st_ctime_ns
                    or not os.path.samestat(info, os.stat(path.name, dir_fd=directory, follow_symlinks=False))):
                raise ValueError(f"shell-hook input changed during read: {path}")
    finally:
        os.close(directory)
    return data


def _stored_root(root: Path) -> Path:
    # Older records preserved the caller's casing. Only a provably link-free
    # path may gain a different spelling: a newly planted symlink must never
    # transfer an existing grant to the directory it now points at.
    try:
        for ancestor in (root, *root.parents):
            if _linked(ancestor.lstat()):
                return root
    except (FileNotFoundError, NotADirectoryError):
        return root
    return Path(canonical_project_identity(root))


def _windows_alias_has_ledger(home: Path, physical: Path) -> bool:
    from .builds import cache_windows as native
    from .sources import _selection_fs_windows as fs

    # Compare native file IDs throughout: older Python releases expose a
    # different Windows identity format in os.stat. Hold the original alias
    # target while checking the protected physical directory and the final alias.
    try:
        with ExitStack() as stack:
            selected = fs.open_path(os.fspath(home), directory=True, nofollow=False)
            stack.callback(fs.close_handle, selected)
            expected = fs.identity_from_handle(selected)
            protected = stack.enter_context(native._open_manager_home(physical))
            if fs.identity_from_handle(protected.value) != expected:
                raise ValueError(f"shell-hook approval directory changed during status: {home}")
            try:
                child = fs.open_relative(
                    protected.value, STATE_FILE, directory=None, nofollow=True,
                    case_sensitive=fs.directory_case_sensitive(protected.value), allow_reparse=True,
                )
            except FileNotFoundError:
                present = False
            else:
                stack.callback(fs.close_handle, child)
                present = True
            current = fs.open_path(os.fspath(home), directory=True, nofollow=False)
            stack.callback(fs.close_handle, current)
            if fs.identity_from_handle(current) != expected:
                raise ValueError(f"shell-hook approval directory changed during status: {home}")
            return present
    except (native._MissingState, native._UntrustedState, native._CorruptState) as exc:
        raise ValueError(f"cannot establish trusted shell-hook approval directory: {physical}") from exc


def _ledger_present_in_alias_target(home: Path, physical: Path, target: os.stat_result) -> bool:
    if sys.platform == "win32":
        return _windows_alias_has_ledger(home, physical)
    directory_fd = os.open(physical, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory_fd)
        if not os.path.samestat(target, info) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError(f"unsafe shell-hook approval directory: {physical}")
        try:
            os.stat(STATE_FILE, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True
    finally:
        os.close(directory_fd)


def status_records(home: Path) -> dict[str, Record]:
    """A stable home alias may prove there is no ledger; it cannot supply a grant."""
    try:
        alias = home.lstat()
    except FileNotFoundError:
        return records(home)
    if not _linked(alias):
        return records(home)
    try:
        physical = home.resolve(strict=True)
        target = physical.lstat()
        present = _ledger_present_in_alias_target(home, physical, target)
        if not os.path.samestat(alias, home.lstat()) or not os.path.samestat(target, home.stat()):
            raise ValueError(f"shell-hook approval directory changed during status: {home}")
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"cannot verify shell-hook approval directory: {home}") from exc
    if present:
        raise _linked_home_error(home)
    return {}


def records(home: Path) -> dict[str, Record]:
    path = _state_path(home)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    if _linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise HookPolicyError("hook_approval_unsafe", f"unsafe shell-hook approval file: {path}")
    if os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise HookPolicyError("hook_approval_unsafe", f"shell-hook approval file permits untrusted mutation: {path}")
    if os.name == "nt":
        data = _windows_record(home, read=True)
        assert data is not None
    else:
        data = _read_posix(path, protected=True)
    try:
        raw = protocol_json.loads(data)
    except protocol_json.ProtocolJSONError as exc:
        raise HookPolicyError("hook_registry_invalid", f"invalid shell-hook approval state: {path}") from exc
    if not isinstance(raw, dict) or set(raw) != {"approvals"} or not isinstance(raw["approvals"], list):
        raise HookPolicyError("hook_registry_invalid", f"invalid shell-hook approval state: {path}")
    result: dict[str, Record] = {}
    physical_roots: dict[str, Path] = {}
    for item in raw["approvals"]:
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "approved_by", "approved_at"}:
            raise HookPolicyError("hook_registry_invalid", f"invalid shell-hook approval record: {path}")
        name, digest, by, at = item["path"], item["sha256"], item["approved_by"], item["approved_at"]
        if (not isinstance(name, str) or not Path(name).is_absolute()
                or Path(name).name not in FILES or Path(name).parent.name != ".agents"
                or os.path.normpath(name) != name
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or by not in ("manager", "operator") or not isinstance(at, str)
                or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", at)):
            raise HookPolicyError("hook_registry_invalid", f"invalid shell-hook approval record: {path}")
        try:
            datetime.fromisoformat(at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HookPolicyError("hook_registry_invalid", f"invalid shell-hook approval record: {path}") from exc
        recorded = Path(name)
        root = recorded.parent.parent
        key = str(root)
        if key not in physical_roots:
            physical_roots[key] = _stored_root(root)
        canonical = str(physical_roots[key] / ".agents" / recorded.name)
        if canonical in result:
            raise HookPolicyError("hook_registry_invalid", f"ambiguous shell-hook approvals for {canonical}")
        result[canonical] = Record(canonical, digest, by, at)
    return result


def payload(items: dict[str, Record]) -> dict[str, list[dict[str, str]]]:
    return {"approvals": [asdict(items[key]) for key in sorted(items)]}


def set_record(items: dict[str, Record], path: Path, data: bytes, by: Approver) -> Record:
    name = str(canonical_file(path))
    digest = hashlib.sha256(data).hexdigest()
    existing = items.get(name)
    if existing and existing.sha256 == digest and existing.approved_by == by:
        return existing
    record = Record(name, digest, by, datetime.now(timezone.utc).isoformat(timespec="seconds"))
    items[name] = record
    return record


def _candidate_bytes(path: Path) -> bytes:
    info = path.parent.lstat()
    if _linked(info) or not stat.S_ISDIR(info.st_mode):
        raise HookPolicyError("hook_approval_unsafe", f"unsafe project shell fragment directory: {path.parent}")
    if os.name != "nt":
        return _read_posix(path, protected=False)
    from .builds import cache_windows as native
    try:
        with native._open_raw_handle(path.parent, desired_access=native._FILE_READ_ATTRIBUTES,
                                     missing=FileNotFoundError(path.parent)) as parent:
            with native._open_raw_handle(path, desired_access=native._GENERIC_READ,
                                         missing=FileNotFoundError(path)) as child:
                native._require_direct_child(parent, child, path.name)
                if child.standard.directory:
                    raise HookPolicyError("hook_approval_unsafe", f"shell-hook input must be a regular file: {path}")
                return native._read_bounded_handle(child, protocol_json.MAX_INPUT_BYTES, "project shell fragment")
    except (native._UntrustedState, native._CorruptState) as exc:
        raise HookPolicyError("hook_approval_unsafe", f"cannot establish readable shell fragment: {exc}") from exc


def inspect_file(home: Path, path: Path) -> Inspection:
    path = canonical_file(path)
    _state_path(home, path)
    return _inspect_bytes(path, _candidate_bytes(path), records(home).get(str(path)))


def _inspect_bytes(path: Path, data: bytes, existing: Record | None) -> Inspection:
    diagnostic = None
    if existing is None:
        diagnostic = "shell_hook_env_unapproved"
    elif existing.sha256 != hashlib.sha256(data).hexdigest():
        diagnostic = "shell_hook_env_changed"
    return Inspection(path, data, diagnostic, existing)


def mutate(home: Path, path: Path, *, revoke: bool) -> Record | None:
    path = canonical_file(path)
    state = _state_path(home, path)
    if revoke and str(path) not in records(home):
        return None
    # Read before acquiring a creating lock: missing/unreadable candidates leave a fresh home untouched.
    captured = None if revoke else _candidate_bytes(path)
    with ManagerHomeLock(home) as lock:
        transactions.TransactionEngine(home).require_recovered(lock)
        if os.name == "nt":
            _windows_record(home, read=False)
        items = records(home)
        if revoke:
            previous = items.pop(str(path), None)
            if previous is None:
                return None
        else:
            assert captured is not None
            if _candidate_bytes(path) != captured:
                raise ValueError(f"project shell fragment changed during approval: {path}")
            previous = set_record(items, path, captured, "operator")
        config._write_json_atomic(state, payload(items), label="Shell-hook approvals")
        return previous


def stage_manager_records(home: Path, project: Path, staged_project: Path, destination: Path) -> None:
    if os.name == "nt":
        _windows_record(home, read=False)
    items = records(home)
    for name in FILES:
        path = canonical_file(project / ".agents" / name)
        _state_path(home, path)
        set_record(items, path, _candidate_bytes(staged_project / ".agents" / name), "manager")
    destination.write_text(json.dumps(payload(items), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    destination.chmod(0o600)


def status_files(
    home: Path,
    project: Path,
    approvals: dict[str, Record],
    unavailable: str | None = None,
) -> tuple[dict[str, str], ...]:
    """Report each project fragment as the hook would treat it.

    ``unavailable`` explains why the approval state could not be trusted; every
    present fragment is then unapproved, which is a warning row (section 8.6).
    """
    # A registered project can disappear or acquire a nondirectory ancestor.
    # Its project status already reports that condition. An obstruction inside
    # a live project or an access failure is a different diagnostic.
    try:
        directory = project.stat()
    except OSError:
        return ()
    if not stat.S_ISDIR(directory.st_mode):
        return ()
    rows = []
    for name in FILES:
        selected = project / ".agents" / name
        try:
            path = canonical_file(selected)
        except (OSError, ValueError, RuntimeError, LockError) as exc:
            # Without the project identity no record can apply. Report a file
            # the hook would still select (it follows links, like [ -f ]).
            if os.path.isfile(selected):
                rows.append({"path": str(selected), "state": "shell_hook_env_unapproved",
                             "reason": f"cannot inspect: {exc}"})
            continue
        problem = unavailable
        try:
            _state_path(home, path)
        except (OSError, ValueError, RuntimeError) as exc:
            problem = str(exc)
        # Approval state that is unsafe, or stored inside this project, never
        # contributes a record, not even to call a missing file changed.
        approved = None if problem is not None else approvals.get(str(path))
        try:
            data = _candidate_bytes(path)
        except FileNotFoundError:
            if approved is not None:
                rows.append({"path": approved.path, "state": "shell_hook_env_changed", "approved_by": approved.approved_by})
            continue
        except (OSError, ValueError) as exc:
            # A linked, special or unreadable fragment cannot be trusted. It is
            # a warning row while unrecorded, and non-current when recorded.
            if approved is None and not os.path.isfile(path):
                continue
            row = {"path": str(path), "state": "shell_hook_env_changed" if approved else "shell_hook_env_unapproved"}
            if approved is not None:
                row["approved_by"] = approved.approved_by
            row["reason"] = f"cannot inspect: {exc}"
            rows.append(row)
            continue
        seen = _inspect_bytes(path, data, approved)
        row = {"path": str(seen.path), "state": seen.diagnostic or "approved"}
        if seen.record is not None:
            row["approved_by"] = seen.record.approved_by
        if problem is not None:
            row["reason"] = problem
        rows.append(row)
    return tuple(rows)
