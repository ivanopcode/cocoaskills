"""Select the operator's Go executable or publish a verified official distribution."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path
from typing import IO, BinaryIO
from urllib.parse import urlsplit

from .. import locking, protocol_json
from ..terminal import terminal_text
from . import toolchain

VERSION = "1.27.4"
# The published archive SHA-256 values are listed at https://go.dev/dl/#go1.27.4.
DIGESTS = {
    "darwin-amd64": "2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43",
    "darwin-arm64": "91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4",
    "linux-amd64": "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840",
    "linux-arm64": "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92",
}
RECEIPT = ".csk-tool-receipt.json"
MAX_ARCHIVE = 256 << 20
MAX_EXPANDED = 2 << 30
MAX_ENTRIES = 100_000
# The overall ceiling admits the ~70 MB archive at about 160 kbit/s; a link that
# delivers nothing for STALL_TIMEOUT seconds fails sooner, as a stall.
DOWNLOAD_TIMEOUT = 3600
STALL_TIMEOUT = 30
HOST_ROOTS = (
    Path("/opt/homebrew/opt/go/libexec"),
    Path("/usr/local/go"),
    Path("/usr/lib/go"),
    Path("/usr/local/opt/go/libexec"),
)
# A fixed root's ownership walk ends after this directory. Production walks every
# ancestor up to the filesystem root; tests end the walk at a scratch directory they own.
_OWNERSHIP_WALK_TOP = Path("/")


@dataclass(frozen=True)
class Pin:
    platform: str
    sha256: str

    @property
    def url(self) -> str:
        system, arch = self.platform.split("-")
        return f"https://go.dev/dl/go{VERSION}.{system}-{arch}.tar.gz"


def _native_pin() -> Pin | None:
    arch = {
        "amd64": "amd64",
        "x86_64": "amd64",
        "arm64": "arm64",
        "aarch64": "arm64",
    }.get(platform.machine().lower())
    key = f"{sys.platform}-{arch}"
    digest = DIGESTS.get(key)
    return Pin(key, digest) if digest else None


class _OfficialRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        expected = urlsplit(req.full_url).path.rsplit("/", 1)[-1]
        if newurl != f"https://dl.google.com/go/{expected}":
            raise ValueError("unexpected toolchain download redirect")
        return urllib.request.Request(newurl)


class DownloadTimeout(OSError):
    """The pinned archive stalled or did not finish in time; nothing was published."""


_TIMEOUT_REMEDY = "retry on a faster connection, or select Go with CSK_GO or GOROOT"


def _stalled() -> DownloadTimeout:
    return DownloadTimeout(
        f"toolchain download stalled: no data received for {STALL_TIMEOUT} s; {_TIMEOUT_REMEDY}"
    )


def _download(pin: Pin, output: BinaryIO) -> None:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _OfficialRedirect()
    )
    deadline = time.monotonic() + DOWNLOAD_TIMEOUT
    size = 0
    try:
        # The socket timeout bounds every connect and receive; read1 performs at most
        # one receive, so a peer that sends nothing for STALL_TIMEOUT seconds fails here.
        with opener.open(pin.url, timeout=STALL_TIMEOUT) as response:
            length = response.headers.get("Content-Length")
            for chunk in iter(lambda: response.read1(64 << 10), b""):
                size += len(chunk)
                if size > MAX_ARCHIVE:
                    raise ValueError(
                        f"toolchain archive exceeds the size limit of {MAX_ARCHIVE} bytes"
                    )
                if time.monotonic() > deadline:
                    raise DownloadTimeout(
                        f"toolchain download did not finish within {DOWNLOAD_TIMEOUT} s; "
                        f"{_TIMEOUT_REMEDY}"
                    )
                output.write(chunk)
    except TimeoutError as exc:
        raise _stalled() from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise _stalled() from exc
        raise
    if length is not None and size != int(length):
        raise ValueError("incomplete toolchain download")


def _regular(path: Path, *, mode: int | None = None) -> os.stat_result:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"toolchain file is not a private regular file: {path}")
    if mode is not None and (
        info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode
    ):
        raise ValueError(f"toolchain file is not sealed: {path}")
    return info


def _digest_file(path: Path) -> str:
    before = _regular(path)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        if not os.path.samestat(before, os.fstat(descriptor)):
            raise ValueError("toolchain file changed")
        result = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(descriptor)
    if not os.path.samestat(after, path.lstat()) or (
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("toolchain file changed")
    return result


def _extract(archive: BinaryIO, platform_dir: Path) -> None:
    members: set[str] = set()
    expanded = 0
    with tarfile.open(fileobj=archive, mode="r:gz") as tar:
        for member in tar:
            name = member.name
            parts = name.split("/")
            if (
                parts[0] != "go"
                or any(x in ("", ".", "..") for x in parts)
                or "\\" in name
            ):
                raise ValueError(f"invalid Go archive member: {name!r}")
            if (
                name in members
                or len(members) >= MAX_ENTRIES
                or member.issparse()
                or member.type
                not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
            ):
                raise ValueError(
                    f"unsupported or duplicate Go archive member: {name!r}"
                )
            members.add(name)
            expanded += member.size
            if member.size < 0 or expanded > MAX_EXPANDED:
                raise ValueError("Go archive exceeds extraction limit")
            target = platform_dir.joinpath(*parts)
            # mkdir(parents=True) gives implicit ancestors the ambient umask.
            # Make every stored directory private, even if the tar omits its header.
            directory = platform_dir
            for component in parts if member.isdir() else parts[:-1]:
                directory /= component
                directory.mkdir(mode=0o700, exist_ok=True)
            if member.isdir():
                continue
            payload = tar.extractfile(member)
            if payload is None:
                raise ValueError("Go archive regular file has no payload")
            with payload, target.open("xb") as handle:
                shutil.copyfileobj(payload, handle, 1 << 20)
            if target.stat().st_size != member.size:
                raise ValueError("incomplete Go archive member")
            target.chmod(0o500 if member.mode & 0o111 else 0o400)


def _dir(path: Path, *, private: bool = False) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)):
        raise ValueError(f"toolchain path is not a real directory: {path}")
    if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError(f"toolchain store must be owned and private: {path}")


class StoreUnusable(ValueError):
    """An existing Go store path failed validation; the message names it and the repair."""


_STOP_CSK = "Stop every csk process that uses this manager home"


def _store_parent(home: Path, *, create: bool) -> Path | None:
    # Home may be rooted at a system alias, but every manager-owned component is literal.
    path = home
    try:
        _dir(home)
        info = home.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise StoreUnusable(
                f"Go provisioning needs an owned manager home without shared write access: {home}. "
                f"Make {home} a directory owned by you without group or other write access "
                f"(for example chmod go-w {home}), then rerun the csk command"
            )
    except FileNotFoundError:
        if not create:
            return None
        raise
    except ValueError as exc:
        if isinstance(exc, StoreUnusable):
            raise
        raise StoreUnusable(
            f"the manager home {home} cannot hold the Go store ({exc}); make it a real directory"
        ) from exc
    for part in ("tools", "store", "go", VERSION):
        path /= part
        if create:
            path.mkdir(mode=0o700, exist_ok=True)
        try:
            _dir(path, private=True)
        except FileNotFoundError:
            if create:
                raise
            return None
        except (OSError, ValueError) as exc:
            raise StoreUnusable(
                f"the Go store directory {path} is unusable ({exc}). {_STOP_CSK}, make {path} "
                f"a real directory owned by you with mode 0700 (for example chmod 700 {path}), "
                "then rerun the csk command"
            ) from exc
    return path


def _receipt(pin: Pin, launcher_digest: str) -> dict[str, str]:
    return {
        "schema": "csk-go-toolchain/1",
        "version": VERSION,
        "platform": pin.platform,
        "archive_url": pin.url,
        "archive_sha256": pin.sha256,
        "launcher_sha256": launcher_digest,
    }


def _existing(home: Path, pin: Pin) -> Path | None:
    parent = _store_parent(home, create=False)
    if parent is None:
        return None
    entry = parent / pin.platform
    try:
        entry.lstat()
    except FileNotFoundError:
        return None
    try:
        _dir(entry, private=True)
        goroot = entry / "go"
        _dir(goroot, private=True)
        _dir(goroot / "bin", private=True)
        launcher = goroot / "bin" / "go"
        _regular(launcher, mode=0o500)
        receipt_path = entry / RECEIPT
        _regular(receipt_path, mode=0o400)
        raw = protocol_json.read_bytes(
            receipt_path, maximum=16 << 10, follow_symlinks=False
        )
        if protocol_json.loads(raw) != _receipt(pin, _digest_file(launcher)):
            raise ValueError(
                "sealed Go receipt or launcher disagrees with its official release pin"
            )
        if not os.access(launcher, os.X_OK):
            raise ValueError("sealed Go launcher is not executable")
    except (OSError, ValueError) as exc:
        # csk publishes an entry by renaming a complete verified stage, so a failing
        # entry was changed from outside. Keep it for inspection and name the repair.
        raise StoreUnusable(
            f"the sealed Go store entry {entry} is damaged ({exc}). {_STOP_CSK}, move "
            f"{entry} out of {parent}, then rerun the csk command; csk then downloads and "
            "verifies a fresh copy unless CSK_NO_AUTO_TOOLCHAIN disables downloads"
        ) from exc
    return launcher


def _physical_home(home: Path) -> Path:
    # A stable operator-configured link to the home is supported by the lock.
    # An absent home is eligible for first use, while a dangling home link is not.
    if home.is_symlink() and not home.is_dir():
        raise ValueError("the linked Go provisioning home is unavailable")
    return Path(locking.canonical_manager_home_identity(home))


def _publish(
    home: Path, configured_home: Path, pin: Pin, guard: locking.ManagerHomeLock
) -> Path:
    guard.assert_held()
    if Path(guard.home_identity) != home or _physical_home(configured_home) != home:
        raise ValueError("Go provisioning home changed before publication")
    winner = _existing(home, pin)
    if winner is not None:
        return winner
    parent = _store_parent(home, create=True)
    assert parent is not None
    with tempfile.TemporaryDirectory(prefix=".csk-go-", dir=parent) as temporary:
        work = Path(temporary)
        staged = work / "entry"
        staged.mkdir(mode=0o700)
        with (work / "archive").open("w+b") as archive:
            _download(pin, archive)
            archive.seek(0)
            if hashlib.file_digest(archive, "sha256").hexdigest() != pin.sha256:
                raise toolchain.ToolchainError(
                    "toolchain_provisioning_digest_mismatch", pin.platform
                )
            archive.seek(0)
            _extract(archive, staged)
        launcher = staged / "go" / "bin" / "go"
        if not os.access(launcher, os.X_OK):
            raise ValueError("official Go archive lacks its executable launcher")
        (staged / "go").chmod(0o700)
        (staged / RECEIPT).write_text(
            json.dumps(_receipt(pin, _digest_file(launcher))) + "\n", encoding="utf-8"
        )
        (staged / RECEIPT).chmod(0o400)
        guard.assert_held()
        if _physical_home(configured_home) != home:
            raise ValueError("Go provisioning home changed during publication")
        staged.rename(parent / pin.platform)
    selected = _existing(home, pin)
    assert selected is not None
    return selected


def _trusted_owners() -> frozenset[int]:
    return frozenset({0, os.geteuid()})


def _walk_to_top(path: Path) -> list[Path]:
    walk = [path]
    while path != _OWNERSHIP_WALK_TOP and path.parent != path:
        path = path.parent
        walk.append(path)
    return walk


def _root_equivalent_groups() -> frozenset[int]:
    """Groups whose write access only administrators hold.

    gid 0 (root or wheel) on every POSIX host; on macOS also gid 80 (admin),
    whose members are administrators, as in a standard Homebrew prefix.
    """
    return frozenset({0, 80}) if sys.platform == "darwin" else frozenset({0})


def _shared_write(path: Path) -> str | None:
    """Return why an account other than root, an administrator or the current user could change ``path``."""
    info = path.lstat()
    if info.st_uid not in _trusted_owners():
        return f"{path} is owned by uid {info.st_uid}, not by root or the current user"
    if stat.S_ISLNK(info.st_mode):
        # Only the containing directory, checked separately, can replace a link.
        return None
    if info.st_mode & stat.S_IWOTH:
        return f"{path} is writable by other users"
    if info.st_mode & stat.S_IWGRP and info.st_gid not in _root_equivalent_groups():
        return f"{path} is writable by its group (gid {info.st_gid})"
    return None


def _unprotected_host_root(candidate: Path, root: Path, launcher: Path) -> str | None:
    """Check the launcher, its bin directory, the physical root and both ancestor chains."""
    checked: set[Path] = set()
    for path in (launcher, launcher.parent, *_walk_to_top(root), *_walk_to_top(candidate)):
        if path in checked:
            continue
        checked.add(path)
        reason = _shared_write(path)
        if reason is not None:
            return reason
    return None


def _trusted_host_go() -> Path | None:
    """Read release evidence at fixed roots; the closed driver subsequently checks the binary."""
    for candidate in HOST_ROOTS:
        try:
            root = candidate.resolve(strict=True)
            launcher = root / "bin" / "go"
            if launcher.resolve(strict=True) != launcher:
                continue
            if not stat.S_ISREG(launcher.stat().st_mode) or not os.access(launcher, os.X_OK):
                continue
            evidence = protocol_json.read_bytes(
                root / "VERSION", maximum=toolchain.MAX_VERSION_OUTPUT, follow_symlinks=False,
            )
        except (OSError, RuntimeError):
            continue
        version = re.fullmatch(
            rb"go(1\.[0-9]+)\.(0|[1-9][0-9]*)(?:\r?\ntime [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?(?:\r?\n)?",
            evidence,
        )
        if version is None:
            continue
        floor = toolchain.MINIMUM_GO_RELEASES.get(version[1].decode("ascii"))
        if floor is None:
            continue
        try:
            patch = int(version[2])
        except ValueError:
            # The interpreter can impose a lower digit limit than the metadata byte budget.
            continue
        if patch < int(floor.rsplit(".", 1)[1]):
            continue
        try:
            unprotected = _unprotected_host_root(candidate, root, launcher)
        except OSError as exc:
            unprotected = f"its ownership cannot be inspected ({exc})"
        if unprotected is not None:
            toolchain.note_go_selection(
                f"go-v1 go_root_skipped: skipping the fixed Go root {terminal_text(candidate)} "
                f"because {terminal_text(unprotected)}; set CSK_GO or GOROOT to select a Go "
                "installation explicitly"
            )
            continue
        return launcher
    return None


NO_AUTO_TOOLCHAIN = "CSK_NO_AUTO_TOOLCHAIN"
_DOWNLOADS_OFF = ("1", "true", "yes", "on")
_DOWNLOADS_ON = ("", "0", "false", "no", "off")


def downloads_disabled() -> bool:
    """Read the download opt-out; an unrecognized value refuses instead of guessing."""
    raw = os.environ.get(NO_AUTO_TOOLCHAIN)
    if raw is None:
        return False
    value = raw.strip().lower()
    if value in _DOWNLOADS_OFF:
        return True
    if value in _DOWNLOADS_ON:
        return False
    shown = raw if len(raw) <= 40 else raw[:40] + "..."
    raise toolchain.ToolchainError(
        "invalid_toolchain_opt_out",
        f"{NO_AUTO_TOOLCHAIN}={terminal_text(repr(shown))} is not recognized; set "
        f"{', '.join(_DOWNLOADS_OFF)} to disable Go downloads, or leave it unset or empty or "
        f"set {', '.join(_DOWNLOADS_ON[1:])} to allow them (case-insensitive)",
    )


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _explicit_store_copy(home: Path, go: Path) -> bool:
    """Return whether an explicit selection is csk's own verified store launcher.

    CIP-0040 step 1 uses an explicit selector directly. The closed driver forbids
    the manager home for operator selections, so the verified sealed launcher is
    admitted as the store copy, and any other path inside the home is refused
    with the remedy instead of the driver's generic boundary refusal.
    """
    try:
        target = go.resolve(strict=True)
        boundary = home.resolve(strict=True)
    except (OSError, RuntimeError):
        # The closed driver still enforces the lexical and physical home boundary.
        return False
    lexical = Path(os.path.abspath(go))
    if not (_inside(target, boundary) or _inside(lexical, Path(os.path.abspath(home)))):
        return False
    pin = _native_pin()
    try:
        sealed = None if pin is None else _existing(_physical_home(home), pin)
        if sealed is not None and sealed.resolve(strict=True) == target:
            return True
        reason = "it is not the verified Go store launcher"
    except (OSError, RuntimeError, ValueError) as exc:
        reason = f"the Go store does not verify: {exc}"
    raise toolchain.ToolchainError(
        "untrusted_go_executable",
        f"CSK_GO or GOROOT selects {go} inside the csk manager home {home}, but {reason}. "
        "Unset CSK_GO and GOROOT so csk selects its verified store copy itself, or select "
        "a Go installation outside the manager home",
    )


def select(home: Path, *, allow_download: bool) -> tuple[Path, bool]:
    """Return a selected launcher and whether it came from the verified manager store."""
    opted_out = downloads_disabled()
    explicit, goroot = os.environ.get("CSK_GO"), os.environ.get("GOROOT")
    if explicit or goroot:
        name = "go.exe" if os.name == "nt" else "go"
        go = Path(explicit) if explicit else Path(goroot or "") / "bin" / name
        if not go.is_absolute() or (goroot and not Path(goroot).is_absolute()):
            raise toolchain.ToolchainError(
                "untrusted_go_executable", "the explicit Go path must be absolute"
            )
        try:
            if goroot and go.resolve() != (Path(goroot) / "bin" / name).resolve():
                raise toolchain.ToolchainError(
                    "toolchain_executable_mismatch", "CSK_GO and GOROOT disagree"
                )
            if not go.is_file() or not os.access(go, os.X_OK):
                raise toolchain.ToolchainError(
                    "go_toolchain_missing",
                    "the explicitly selected Go executable is unavailable",
                )
        except (OSError, RuntimeError) as exc:
            if isinstance(exc, toolchain.ToolchainError):
                raise
            raise toolchain.ToolchainError(
                "untrusted_go_executable", "cannot inspect the explicit Go selection"
            ) from exc
        return go, _explicit_store_copy(home, go)
    pin = _native_pin()
    if pin is None:
        raise toolchain.ToolchainError(
            "go_toolchain_missing", "set CSK_GO or GOROOT on this platform"
        )
    try:
        physical = _physical_home(home)
        # Step 2 of the selection order admits only a verified sealed entry. An
        # entry that fails verification is not one, so step 3 still applies; it is
        # never deleted or replaced, so step 4 cannot publish over it.
        unusable: StoreUnusable | None = None
        try:
            existing = _existing(physical, pin)
        except StoreUnusable as exc:
            existing, unusable = None, exc
        if existing is not None:
            if _physical_home(home) != physical:
                raise ValueError("Go provisioning home changed during lookup")
            return existing, True
        host_go = _trusted_host_go()
        if host_go is not None:
            if unusable is not None:
                toolchain.note_go_selection(
                    f"go-v1 go_store_unusable: {terminal_text(unusable)}. Using the fixed Go "
                    f"root {terminal_text(host_go.parent.parent)} instead"
                )
            return host_go, False
        if unusable is not None:
            raise unusable
        if not allow_download or opted_out:
            raise toolchain.ToolchainError(
                "go_toolchain_missing", "no sealed or compatible trusted host Go toolchain is available"
            )
        held = locking.held_manager_home_lock(home)
        if held is not None:
            return _publish(physical, home, pin, held), True
        # A second first use may wait for the bounded download and extraction.
        # Respect an operator-configured timeout, including a non-blocking one.
        wait = None if os.environ.get("CSK_LOCK_TIMEOUT") else DOWNLOAD_TIMEOUT + 120
        with locking.ManagerHomeLock(home, timeout=wait) as guard:
            return _publish(physical, home, pin, guard), True
    except DownloadTimeout as exc:
        raise toolchain.ToolchainError("toolchain_download_timeout", str(exc)) from exc
    except (
        OSError,
        ValueError,
        tarfile.TarError,
        EOFError,
        http.client.HTTPException,
        locking.LockError,
    ) as exc:
        raise toolchain.ToolchainError(
            "toolchain_provisioning_failed", str(exc)
        ) from exc


def configure(
    config: toolchain.ToolchainConfig,
    home: Path,
    *,
    allow_download: bool,
    expected: Path | None = None,
) -> toolchain.ToolchainConfig:
    selected, managed = select(home, allow_download=allow_download)
    if expected is not None:
        try:
            same_path = selected.resolve(strict=True) == expected.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise toolchain.ToolchainError(
                "toolchain_executable_mismatch", "planned Go selection is unavailable"
            ) from exc
        if not same_path:
            raise toolchain.ToolchainError(
                "toolchain_executable_mismatch", "planned Go selection changed"
            )
    forbidden = config.forbidden_roots if managed else (home, *config.forbidden_roots)
    root = os.environ.get("GOROOT")
    if root:
        goroot = Path(root)
    elif managed or not os.environ.get("CSK_GO"):
        goroot = selected.parent.parent
    else:
        goroot = None
    return replace(
        config,
        go_executable=selected,
        goroot=goroot,
        forbidden_roots=forbidden,
        provisioning_home=home,
    )
