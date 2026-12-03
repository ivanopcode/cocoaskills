from __future__ import annotations

import errno
import hashlib
import os
import stat
import tempfile
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from . import git_ops, locking, protocol_json, transactions
from .tool_paths import resolve_tool


class GitignoreError(Exception):
    code = "gitignore_required"


class ExcludeError(GitignoreError):
    code = "git_exclude_invalid"


_held = threading.local()


@contextmanager
def exclude_file_lock(path: Path) -> Iterator[None]:
    """Serialize shared exclude updates, including replay after process death."""
    lock_path = path.parent.parent / "csk-exclude.lock"
    held = getattr(_held, "paths", None)
    if held is None:
        held = _held.paths = set()
    if lock_path in held:
        yield
        return
    # No PID/owner record is written: a crash even during lock acquisition
    # cannot leave a partial record that would strand the next OS-lock holder.
    # Acquire after the home lock (or alone for init/schema 1); never unlink.
    fd: int | None = None
    acquired = False
    try:
        try:
            flags = os.O_CREAT | os.O_RDWR
            for flag in ("O_CLOEXEC", "O_NOFOLLOW", "O_BINARY", "O_NONBLOCK"):
                flags |= getattr(os, flag, 0)
            fd = os.open(lock_path, flags, 0o600)
            if not locking._path_matches_fd(lock_path, fd):
                raise ExcludeError("Git exclude lock must be a stable regular file")
            deadline = time.monotonic() + locking._timeout_from_env()
            while not (acquired := locking._try_file_lock(fd)):
                if time.monotonic() >= deadline:
                    raise ExcludeError("Timed out waiting for the Git exclude lock")
                time.sleep(0.05)
            if not locking._path_matches_fd(lock_path, fd):
                raise ExcludeError("Git exclude lock identity changed while acquiring")
        except OSError as exc:
            raise ExcludeError(f"Cannot lock Git info/exclude: {exc}") from exc
        held.add(lock_path)
        try:
            yield
        finally:
            held.remove(lock_path)
    finally:
        if fd is not None:
            try:
                if acquired:
                    locking._unlock_file(fd)
            finally:
                os.close(fd)


@contextmanager
def exclude_lock(project_root: Path, mode: str) -> Iterator[None]:
    if mode == "exclude":
        with exclude_file_lock(ignore_path(project_root, mode)):
            yield
    else:
        yield


def project_key(project_root: Path) -> str:
    discovery = git_ops.run_git(
        [resolve_tool("git"), "-C", str(project_root), "rev-parse", "--show-toplevel", "--absolute-git-dir"],
        text=True, encoding="utf-8", capture_output=True,
    )
    if discovery.returncode:
        raise ExcludeError("Cannot resolve Git worktree")
    roots = discovery.stdout.removesuffix("\n").split("\n")
    if len(roots) != 2:
        raise ExcludeError("Cannot resolve Git worktree identity")
    relative = _project_relative(project_root, Path(roots[0]))
    common = ignore_path(project_root, "exclude").parent.parent
    metadata = _project_relative(Path(roots[1]), common)
    identity = metadata.as_posix() + "\0" + relative.as_posix()
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _block_range(data: bytes, key: str) -> tuple[int, int] | None:
    start_marker = f"# CocoaSkill project {key}".encode()
    end_marker = f"# End CocoaSkill project {key}".encode()
    lines = data.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n") == start_marker]
    ends = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n") == end_marker]
    if not starts and not ends:
        return None
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ExcludeError("Git info/exclude has an incomplete or duplicate project block")
    start, end = starts[0], ends[0]
    if any(line.startswith((b"# CocoaSkill", b"# End CocoaSkill")) for line in lines[start + 1:end]):
        raise ExcludeError("Git info/exclude has nested project blocks")
    return sum(map(len, lines[:start])), sum(map(len, lines[:end + 1]))


def project_block(data: bytes, key: str) -> bytes | None:
    span = _block_range(data, key)
    return None if span is None else data[span[0]:span[1]]


def replace_project_block(data: bytes, key: str, block: bytes | None) -> bytes:
    """Replace only this project's slice; all other bytes remain opaque."""
    if block is not None and project_block(block, key) != block:
        raise ExcludeError("Invalid staged Git exclude project block")
    span = _block_range(data, key)
    if span is not None:
        return data[:span[0]] + (block or b"") + data[span[1]:]
    if block is None:
        return data
    # Prepending avoids inventing a separator byte that survives block removal.
    if data and not data.endswith(b"\n"):
        return block + data
    return data + block


def write_exclude(path: Path, data: bytes, *, expected: bytes | None = None) -> None:
    """Atomically publish under the common lock, preserving target mode."""
    original = _exclude_bytes(path)
    if expected is not None and original != expected:
        raise ExcludeError("Git info/exclude changed during planning")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        previous = path.lstat()
    except FileNotFoundError:
        previous = None
    except OSError as exc:
        raise ExcludeError(f"Cannot inspect Git info/exclude at {path}: {exc}") from exc
    if previous is not None and (
        not stat.S_ISREG(previous.st_mode)
        or getattr(previous, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ExcludeError("Git info/exclude must be a regular file without links")
    revision = transactions.FileRevision.from_stat(previous) if previous is not None else None
    if revision is None and original:
        raise ExcludeError("Git info/exclude changed during planning")
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".csk-exclude-", delete=False) as stream:
            temporary_path = Path(stream.name)
            stream.write(data)
            stream.flush()
            if previous is not None:
                transactions.preserve_replacement_owner(stream.fileno(), previous.st_uid, previous.st_gid)
            temporary_path.chmod(stat.S_IMODE(previous.st_mode) if previous is not None else 0o644)
            os.fsync(stream.fileno())
        if revision is None:
            _publish_new_file(temporary_path, path)
        else:
            if _exclude_bytes(path) != original or not revision.still_at(path):
                raise ExcludeError("Git info/exclude changed during planning")
            os.replace(temporary_path, path)
    except OSError as exc:
        raise ExcludeError(f"Cannot publish Git info/exclude at {path}: {exc}") from exc
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    try:
        transactions._sync_directory(path.parent)
    except OSError as exc:
        raise ExcludeError(f"Published Git info/exclude at {path}, but directory sync failed: {exc}") from exc


class _GitignoreState(NamedTuple):
    data: bytes
    revision: transactions.FileRevision


def _gitignore_state(path: Path) -> _GitignoreState | None:
    try:
        try:
            before = path.lstat()
        except FileNotFoundError:
            protocol_json.require_missing_file_parent(path)
            return None
        if stat.S_ISLNK(before.st_mode):
            raise GitignoreError("Cannot repair a linked .gitignore")
        if not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise GitignoreError(f"Cannot read {path}: expected a regular file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        fd = protocol_json._open_regular(str(path), flags, follow_symlinks=False)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode):
                raise GitignoreError(f"Cannot read {path}: entry changed during inspection")
            content = stream.read()
        return _GitignoreState(content, transactions.FileRevision.from_stat(opened))
    except OSError as exc:
        raise GitignoreError(f"Cannot read {path}: {exc}") from exc


def _gitignore_text(state: _GitignoreState | None, path: Path) -> str:
    try:
        return state.data.decode("utf-8") if state is not None else ""
    except UnicodeError as exc:
        raise GitignoreError(f"Cannot read {path}: invalid UTF-8") from exc


def legacy_block(project_root: Path) -> bool:
    state = _gitignore_state(project_root / ".gitignore")
    return state is not None and b"# CocoaSkill" in state.data.splitlines()


def effective_mode(project_root: Path, declared: str | None) -> str:
    """Keep the 0.21.x legacy override until explicit migration removes it."""
    return declared or ("gitignore" if legacy_block(project_root) else "exclude")


def _project_relative(project_root: Path, worktree: Path) -> Path:
    """Find the worktree prefix by identity, including case/Unicode aliases."""
    current = Path(locking.canonical_project_identity(project_root))
    parts: list[str] = []
    try:
        while not current.samefile(worktree):
            if current.parent == current:
                raise GitignoreError("Project is outside the Git worktree")
            parts.append(current.name)
            current = current.parent
    except OSError as exc:
        raise GitignoreError("Cannot locate project in the Git worktree") from exc
    return Path(*reversed(parts))


def ignore_path(project_root: Path, mode: str) -> Path:
    if mode == "gitignore":
        return project_root / ".gitignore"
    result = git_ops.run_git(
        [resolve_tool("git"), "-C", str(project_root), "rev-parse", "--git-common-dir"],
        text=True, encoding="utf-8", capture_output=True,
    )
    if result.returncode:
        raise ExcludeError("Cannot resolve Git common directory; a git repository is required")
    common = Path(result.stdout.removesuffix("\n"))
    if not common.is_absolute():
        common = project_root / common
    return common.resolve() / "info/exclude"


def _exclude_bytes(path: Path, *, writable: bool = True) -> bytes:
    parent = path.parent
    while not parent.exists() and not parent.is_symlink():
        parent = parent.parent
    try:
        parent_mode = parent.lstat().st_mode
        if not stat.S_ISDIR(parent_mode) or (writable and (not parent_mode & 0o222 or not os.access(parent, os.W_OK))):
            access = "writable " if writable else ""
            raise ExcludeError(f"Git info/exclude parent must be a {access}directory, never a symlink")
    except OSError as exc:
        raise ExcludeError("Cannot access Git info/exclude parent") from exc
    try:
        info = path.lstat()
    except FileNotFoundError:
        return b""
    except OSError as exc:
        raise ExcludeError("Cannot read Git info/exclude") from exc
    if not stat.S_ISREG(info.st_mode) or (writable and (not info.st_mode & 0o222 or not os.access(path, os.W_OK))):
        access = "writable " if writable else ""
        raise ExcludeError(f"Git info/exclude must be a {access}regular file, never a symlink")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ExcludeError("Cannot read Git info/exclude") from exc


def _plan_exclude(project_root: Path, entries: list[str]) -> bytes | None:
    path = ignore_path(project_root, "exclude")
    existing = _exclude_bytes(path)
    discovery = git_ops.run_git(
        [resolve_tool("git"), "-C", str(project_root), "rev-parse", "--show-toplevel"],
        text=True, encoding="utf-8", capture_output=True,
    )
    if discovery.returncode:
        raise ExcludeError("Cannot resolve Git worktree")
    relative = _project_relative(project_root, Path(discovery.stdout.removesuffix("\n")))
    prefix = "" if relative == Path(".") else relative.as_posix() + "/"
    # info/exclude is rooted at the worktree, including for nested projects.
    patterns = {
        ("/" + "".join("\\" + char if char in "\\*?[]!# " else char
                       for char in prefix + entry.lstrip("/"))).encode("utf-8")
        for entry in entries
    }
    key = project_key(project_root)
    block = (f"# CocoaSkill project {key}\n".encode()
             + b"\n".join(sorted(patterns)) + b"\n"
             + f"# End CocoaSkill project {key}\n".encode()) if patterns else None
    desired = replace_project_block(existing, key, block)
    return desired if desired != existing else None


def missing_entries(project_root: Path, entries: list[str]) -> list[str]:
    missing: list[str] = []
    for entry in entries:
        probe = (
            entry.rstrip("/").lstrip("/") + "/.csk-probe"
            if entry.endswith("/") else entry.lstrip("/")
        )
        proc = git_ops.run_git(
            [resolve_tool("git"), "-C", str(project_root), "check-ignore", "-q", probe],
            text=True, encoding="utf-8",
            capture_output=True,
        )
        if proc.returncode != 0:
            missing.append(entry)
    return missing


def ensure_ignored(project_root: Path, entries: list[str], *, fix: bool | None = None, mode: str = "gitignore") -> None:
    if mode == "exclude":
        # An omitted choice retains automatic exclude management; explicit False means observation only.
        if fix is False:
            _exclude_bytes(ignore_path(project_root, mode), writable=False)
            missing = missing_entries(project_root, entries)
            if missing:
                raise ExcludeError("Generated paths are not ignored by Git: " + ", ".join(missing))
            return
        with exclude_lock(project_root, mode):
            path = ignore_path(project_root, mode)
            original = _exclude_bytes(path)
            proposed = plan_ignored(project_root, entries, fix=True, mode=mode)
            with tempfile.TemporaryDirectory(prefix=".csk-ignore-") as temporary:
                verify_planned_ignored(project_root, entries, proposed, Path(temporary), mode=mode)
            if proposed is not None:
                write_exclude(path, proposed, expected=original)
        return
    missing = missing_entries(project_root, entries)
    if not missing:
        return
    if fix:
        append_entries(project_root / ".gitignore", missing)
        missing = missing_entries(project_root, entries)
        if not missing:
            return
    raise GitignoreError(
        "Generated CocoaSkill paths are not ignored by git. Missing entries: "
        + ", ".join(missing)
    )


# Hard links are missing on exFAT, FAT, SMB and some FUSE file systems.
_LINK_UNSUPPORTED = frozenset({errno.ENOTSUP, errno.EOPNOTSUPP, errno.EPERM, errno.ENOSYS})


def _publish_new_file(staged: Path, path: Path) -> None:
    """Publish a complete staged file at a path that must not exist yet.

    A hard link publishes atomically without replacing a concurrent file.
    Without hard links, create the destination exclusively instead, so a file
    that appeared meanwhile still refuses (FileExistsError) and is kept.
    """
    try:
        os.link(staged, path)
        return
    except OSError as exc:
        if exc.errno not in _LINK_UNSUPPORTED:
            raise
    info = staged.stat()
    data = staged.read_bytes()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for name in ("O_NOFOLLOW", "O_BINARY", "O_CLOEXEC"):
        flags |= getattr(os, name, 0)
    fd = os.open(path, flags, stat.S_IMODE(info.st_mode))
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        if hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IMODE(info.st_mode))
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        # Exclusive creation made this file ours; never leave it partial.
        path.unlink(missing_ok=True)
        raise
    os.close(fd)


def append_entries(path: Path, entries: list[str]) -> None:
    state = _gitignore_state(path)
    existing = _gitignore_text(state, path)
    lines = set(line.strip() for line in existing.splitlines())
    to_add = [entry for entry in entries if entry not in lines]
    if not to_add:
        return
    prefix = "" if existing.endswith("\n") or not existing else "\n"
    header = "" if "# CocoaSkill" in lines else "# CocoaSkill\n"
    block = prefix + header + "\n".join(to_add) + "\n"
    temporary: Path | None = None
    try:
        # New project files use the caller's creation mask. Edits are staged
        # privately before restoring the existing file's mode.
        stage = (
            path.with_name(f".csk-gitignore-{uuid.uuid4().hex}").open("xb")
            if state is None
            else tempfile.NamedTemporaryFile(dir=path.parent, prefix=".csk-gitignore-", delete=False)
        )
        with stage as stream:
            temporary = Path(stream.name)
            stream.write((existing + block).encode("utf-8"))
            stream.flush()
            if state is not None:
                transactions.preserve_replacement_owner(stream.fileno(), state.revision.uid, state.revision.gid)
                temporary.chmod(stat.S_IMODE(state.revision.mode))
            os.fsync(stream.fileno())
        if _gitignore_state(path) != state or (state is not None and not state.revision.still_at(path)):
            raise GitignoreError(f"Cannot repair {path}: file changed during planning")
        if state is None:
            _publish_new_file(temporary, path)
        else:
            os.replace(temporary, path)
    except OSError as exc:
        raise GitignoreError(f"Cannot repair {path}: {exc}") from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

    try:
        transactions._sync_directory(path.parent)
    except OSError as exc:
        raise GitignoreError(f"Published {path}, but directory sync failed: {exc}") from exc


def is_tracked(project_root: Path, relpath: str) -> bool:
    proc = git_ops.run_git(
        [
            resolve_tool("git"),
            "-C",
            str(project_root),
            "ls-files",
            "--error-unmatch",
            "--",
            relpath,
        ],
        capture_output=True,
    )
    if proc.returncode not in (0, 1):
        raise GitignoreError("Cannot determine whether the native config is tracked")
    return proc.returncode == 0


def plan_ignored(project_root: Path, entries: list[str], *, fix: bool, mode: str = "gitignore") -> bytes | None:
    """Use the ignore gate without writing; the caller transacts a repair."""
    if mode == "exclude":
        return _plan_exclude(project_root, entries)
    missing = missing_entries(project_root, entries)
    if not missing:
        return None
    if not fix:
        raise GitignoreError(
            "Generated CocoaSkill paths are not ignored by git. Missing entries: "
            + ", ".join(missing)
        )
    path = project_root / ".gitignore"
    existing = _gitignore_text(_gitignore_state(path), path)
    lines = {line.strip() for line in existing.splitlines()}
    # Effective missing entries may already occur before a later negation.
    # Append them last so the proposed root policy actually repairs that case.
    to_add = missing
    prefix = "" if existing.endswith("\n") or not existing else "\n"
    header = "" if "# CocoaSkill" in lines else "# CocoaSkill\n"
    return (existing + prefix + header + "\n".join(to_add) + "\n").encode(
        "utf-8"
    )


def verify_planned_ignored(
    project_root: Path, entries: list[str], proposed: bytes | None, staging_root: Path,
    *, mode: str = "gitignore", project_ignore: bytes | None = None,
) -> None:
    """Ask Git to evaluate a private copy of the proposed ignore hierarchy.

    Reuse live metadata read-only for gitignore; exclude uses private metadata
    containing the proposed info/exclude. Never change the live index/worktree.
    Include ancestor and nested ignore files:
    a child negation can defeat an exact root rule and must refuse publication.
    """
    if not entries:
        return
    executable = resolve_tool("git")
    discovery = git_ops.run_git(
        [executable, "-C", str(project_root), "rev-parse", "--show-toplevel", "--absolute-git-dir"],
        text=True, encoding="utf-8", capture_output=True,
    )
    roots = discovery.stdout.removesuffix("\n").split("\n")
    if discovery.returncode or len(roots) != 2:
        raise GitignoreError("Cannot evaluate the proposed MCP ignore policy")
    worktree, metadata = map(Path, roots)
    metadata_args: list[str] = []
    if mode == "exclude":
        live_exclude = ignore_path(project_root, mode)
        current = _exclude_bytes(live_exclude)
        for entry in entries:
            if is_tracked(project_root, entry.lstrip("/").rstrip("/")):
                raise GitignoreError(f"Owned path is already tracked: {entry}")
        # Evaluate a private metadata directory rather than touching live info/exclude.
        # Includes retain the original config paths (and relative include semantics).
        private = staging_root / "ignore-metadata"
        for directory in ("objects", "refs", "info"):
            (private / directory).mkdir(parents=True, exist_ok=True)
        (private / "HEAD").write_text("ref: refs/heads/ignore-probe\n", encoding="utf-8")
        (private / "info/exclude").write_bytes(current if proposed is None else proposed)
        common = live_exclude.parent.parent
        metadata_args = ["-c", "include.path=" + str(common / "config")]
        worktree_config = metadata / "config.worktree"
        worktree_enabled = git_ops.run_git(
            [executable, "-C", str(project_root), "config", "--bool", "--get", "extensions.worktreeConfig"],
            text=True, encoding="utf-8", capture_output=True,
        )
        if worktree_enabled.returncode not in (0, 1):
            raise GitignoreError("Cannot resolve Git worktree configuration")
        if worktree_config.exists() and worktree_enabled.stdout.strip() == "true":
            metadata_args += ["-c", "include.path=" + str(worktree_config)]
        ignore_case = git_ops.run_git(
            [executable, "-C", str(project_root), "config", "--bool", "--get", "core.ignoreCase"],
            text=True, encoding="utf-8", capture_output=True,
        )
        if ignore_case.returncode not in (0, 1):
            raise GitignoreError("Cannot resolve Git ignore matching configuration")
        # Conditional gitdir includes must keep their live matching semantics.
        metadata_args += ["-c", "core.ignoreCase=" + (ignore_case.stdout.strip() or "false")]
        metadata = private
    # Git resolves a relative excludesFile from the live worktree root, not
    # from the config file or the invocation's subdirectory. Freeze that source
    # before changing worktrees. --path also applies Git's own ~/ expansion.
    excludes = git_ops.run_git(
        [executable, "-C", str(worktree), "config", "--path", "--get", "core.excludesFile"],
        text=True, encoding="utf-8", capture_output=True,
    )
    if excludes.returncode not in (0, 1):
        raise GitignoreError("Cannot resolve the live Git excludes source")
    config_args: list[str] = []
    if excludes.returncode == 0:
        value = excludes.stdout.removesuffix("\n")
        if value:
            source_path = Path(value)
            if not source_path.is_absolute():
                source_path = worktree / source_path
            value = str(source_path)
        config_args = ["-c", "core.excludesFile=" + value]
    else:
        # Git also permits relative XDG/HOME values for its implicit global
        # excludes source. Freeze those against the same live root too.
        xdg = os.environ.get("XDG_CONFIG_HOME")
        home = os.environ.get("HOME")
        default = Path(xdg) / "git/ignore" if xdg else (
            Path(home) / ".config/git/ignore" if home else None
        )
        if default is not None and not default.is_absolute():
            config_args = ["-c", "core.excludesFile=" + str(worktree / default)]
    # info/exclude remains in the reused metadata. Absolute implicit global
    # excludes and config includes retain their environment and source paths.
    try:
        project_rel = _project_relative(project_root, worktree)
        staged = staging_root / "ignore-worktree"
        staged.mkdir(exist_ok=True)
        probes = [project_rel / (
            entry.rstrip("/").lstrip("/") + "/.csk-probe"
            if entry.endswith("/") else entry.lstrip("/")
        ) for entry in entries]
        directories = {Path(".")}
        for probe in probes:
            directories.update(probe.parents)
        for rel in sorted(directories, key=lambda p: len(p.parts)):
            destination = staged / rel
            destination.mkdir(parents=True, exist_ok=True)
            source = worktree / rel / ".gitignore"
            target = destination / ".gitignore"
            if rel == project_rel and project_ignore is not None:
                target.write_bytes(project_ignore)
            elif mode == "gitignore" and rel == project_rel and proposed is not None:
                target.write_bytes(proposed)
            elif source.is_symlink():
                raise GitignoreError("Cannot evaluate a linked ignore policy")
            elif source.exists():
                target.write_bytes(source.read_bytes())
            elif target.exists():
                target.unlink()
        for entry, probe in zip(entries, probes):
            result = git_ops.run_git(
                [executable, *metadata_args, *config_args, "--git-dir=" + str(metadata), "--work-tree=" + str(staged),
                 "-C", str(staged), "check-ignore", "--no-index", "-q", "--", probe.as_posix()],
                text=True, encoding="utf-8", capture_output=True,
            )
            if result.returncode:
                raise GitignoreError(
                    f"Proposed MCP ignore policy does not effectively ignore {entry}; "
                    "repair conflicting ignore rules before retrying"
                )
    except (OSError, ValueError) as exc:
        raise GitignoreError("Cannot evaluate the proposed MCP ignore policy") from exc
