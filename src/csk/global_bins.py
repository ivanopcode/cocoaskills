from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import protocol_json, shims
from .identifiers import is_valid_identifier

MANAGED_FILE = ".csk-managed.json"
SCHEMA_VERSION = 1
USER_BIN_ENV = "CSK_GLOBAL_USER_BIN"


@dataclass(frozen=True)
class UserBinSelection:
    path: Path | None
    warning: str | None = None


@dataclass(frozen=True)
class UserBinTarget:
    target_class: str
    identifier: str
    live_path: Path
    kind: Literal["bytes", "entry"]
    desired_kind: Literal["forwarder", "ledger", "remove"]
    command_name: str | None = None
    expected_entries: tuple[str, ...] = ()


def plan_user_bin_targets(
    csk_home: Path,
    expected_commands: set[str],
    *,
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
    home: Path | None = None,
) -> tuple[tuple[UserBinTarget, ...], list[str]]:
    env = env or dict(os.environ)
    home = home or Path.home()
    platform_name = platform_name or (
        "windows" if os.name == "nt" else "unix"
    )
    selection = select_user_bin_with_warning(
        csk_home,
        env=env,
        home=home,
    )
    target = selection.path
    if target is None:
        if selection.warning:
            return (), [selection.warning]
        if not expected_commands:
            return (), []
        return (), [
            (
                "global: command shims were installed in "
                "~/.cocoaskills/global/bin, but no safe PATH-visible user "
                "bin was found; add that directory to PATH, set "
                f"{USER_BIN_ENV} to a writable PATH directory, or use "
                "csk shell-init"
            )
        ]

    shims.require_real_managed_dir(
        target,
        label="User bin directory",
        allow_missing=True,
    )
    managed = _read_managed(target)
    next_managed: set[str] = set()
    messages: list[str] = [selection.warning] if selection.warning else []
    targets: list[UserBinTarget] = []
    canonical_bin = shims.global_bin_dir(csk_home)
    root_key = hashlib.sha256(
        str(target.absolute()).encode("utf-8")
    ).hexdigest()

    for command_name in sorted(managed - expected_commands):
        published = shims.shim_path(
            target,
            command_name,
            platform_name=platform_name,
        )
        if not published.exists() and not published.is_symlink():
            continue
        targets.append(
            UserBinTarget(
                target_class="40-user-bin",
                identifier=f"{root_key}/entry/{command_name}",
                live_path=published,
                kind="entry",
                desired_kind="remove",
                command_name=command_name,
            )
        )

    for command_name in sorted(expected_commands):
        canonical = shims.shim_path(
            canonical_bin,
            command_name,
            platform_name=platform_name,
        )
        published = shims.shim_path(
            target,
            command_name,
            platform_name=platform_name,
        )
        if _is_unmanaged_conflict(
            published,
            command_name,
            managed,
            canonical,
        ):
            messages.append(
                f"global: command {command_name!r} not published to "
                f"{target}; target exists and is not managed by csk: "
                f"{published}"
            )
            continue
        targets.append(
            UserBinTarget(
                target_class="40-user-bin",
                identifier=f"{root_key}/entry/{command_name}",
                live_path=published,
                kind="entry",
                desired_kind="forwarder",
                command_name=command_name,
            )
        )
        next_managed.add(command_name)

    targets.append(
        UserBinTarget(
            target_class="40-user-bin",
            identifier=f"{root_key}/ledger",
            live_path=target / MANAGED_FILE,
            kind="bytes",
            desired_kind="ledger",
            expected_entries=tuple(sorted(next_managed)),
        )
    )
    if next_managed:
        messages.append(f"global: command shims published to {target}")
    return tuple(targets), messages


def stage_user_bin_targets(
    stage_root: Path,
    targets: tuple[UserBinTarget, ...],
    *,
    csk_home: Path,
    platform_name: str | None = None,
) -> dict[tuple[str, str], Path | None]:
    platform_name = platform_name or (
        "windows" if os.name == "nt" else "unix"
    )
    canonical_bin = shims.global_bin_dir(csk_home)
    desired: dict[tuple[str, str], Path | None] = {}
    for index, target in enumerate(targets):
        key = (target.target_class, target.identifier)
        if target.desired_kind == "remove":
            desired[key] = None
            continue
        staged_root = stage_root / f"{index:04d}"
        staged_root.mkdir(parents=True, exist_ok=True)
        if target.desired_kind == "ledger":
            staged = staged_root / MANAGED_FILE
            staged.write_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "entries": list(target.expected_entries),
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
            desired[key] = staged
            continue
        if target.command_name is None:
            raise ValueError(
                f"user-bin target has no command name: {target.identifier}"
            )
        canonical = shims.shim_path(
            canonical_bin,
            target.command_name,
            platform_name=platform_name,
        )
        if platform_name == "unix":
            staged = shims.shim_path(
                staged_root,
                target.command_name,
                platform_name=platform_name,
            )
            staged.symlink_to(
                os.path.relpath(canonical, target.live_path.parent)
            )
            desired[key] = staged
        else:
            desired[key] = shims.write_bin_shim(
                staged_root,
                target.command_name,
                canonical,
                platform_name=platform_name,
            )
    return desired


def refresh_user_bin_shims(
    csk_home: Path,
    expected_commands: set[str],
    *,
    platform_name: str | None = None,
    env: dict[str, str] | None = None,
    home: Path | None = None,
) -> list[str]:
    env = env or dict(os.environ)
    home = home or Path.home()
    platform_name = platform_name or ("windows" if os.name == "nt" else "unix")
    selection = select_user_bin_with_warning(csk_home, env=env, home=home)
    target = selection.path
    if target is None:
        if selection.warning:
            return [selection.warning]
        if expected_commands:
            return [
                (
                    "global: command shims were installed in ~/.cocoaskills/global/bin, "
                    "but no safe PATH-visible user bin was found; add that directory to PATH, "
                    f"set {USER_BIN_ENV} to a writable PATH directory, or use csk shell-init"
                )
            ]
        return []

    shims.require_real_managed_dir(
        target,
        label="User bin directory",
        allow_missing=True,
    )
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        if expected_commands:
            return [
                (
                    "global: command shims were installed in "
                    "~/.cocoaskills/global/bin, "
                    f"but {target} could not be created: {exc}; add "
                    "~/.cocoaskills/global/bin to PATH, "
                    f"set {USER_BIN_ENV} to a writable PATH directory, "
                    "or use csk shell-init"
                )
            ]
        return []
    managed = _read_managed(target)
    next_managed: set[str] = set()
    messages: list[str] = [selection.warning] if selection.warning else []
    canonical_bin = shims.global_bin_dir(csk_home)

    for command_name in managed - expected_commands:
        _remove_managed_command(target, command_name, platform_name=platform_name)

    for command_name in sorted(expected_commands):
        canonical = shims.shim_path(canonical_bin, command_name, platform_name=platform_name)
        published = shims.shim_path(target, command_name, platform_name=platform_name)
        if _is_unmanaged_conflict(published, command_name, managed, canonical):
            messages.append(
                f"global: command {command_name!r} not published to {target}; "
                f"target exists and is not managed by csk: {published}"
            )
            continue
        shims.write_bin_shim(target, command_name, canonical, platform_name=platform_name)
        next_managed.add(command_name)

    _write_managed(target, next_managed)
    if next_managed:
        messages.append(f"global: command shims published to {target}")
    return messages


def select_user_bin(
    csk_home: Path,
    *,
    env: dict[str, str] | None = None,
    home: Path | None = None,
) -> Path | None:
    return select_user_bin_with_warning(csk_home, env=env, home=home).path


def select_user_bin_with_warning(
    csk_home: Path,
    *,
    env: dict[str, str] | None = None,
    home: Path | None = None,
) -> UserBinSelection:
    env = env or dict(os.environ)
    home = home or Path.home()
    path_dirs = _path_dirs(env.get("PATH", ""))
    explicit = env.get(USER_BIN_ENV)
    if explicit:
        explicit_path = Path(explicit).expanduser()
        if _is_link_entry(explicit_path):
            return UserBinSelection(
                None,
                "global: command shims were installed in ~/.cocoaskills/global/bin, "
                f"but {USER_BIN_ENV} is a symbolic link and is not followed: "
                f"{explicit_path}; choose a real writable directory or use csk shell-init",
            )
        if _is_disallowed_bin(explicit_path, csk_home=csk_home):
            return UserBinSelection(
                None,
                "global: command shims were installed in ~/.cocoaskills/global/bin, "
                f"but {USER_BIN_ENV} points to a protected tool-manager or CocoaSkills directory: "
                f"{explicit_path}; choose a normal user bin or use csk shell-init",
            )
        if not _is_writable_or_creatable(explicit_path):
            return UserBinSelection(
                None,
                "global: command shims were installed in ~/.cocoaskills/global/bin, "
                f"but {USER_BIN_ENV} is not writable: {explicit_path}; choose a writable PATH directory "
                "or use csk shell-init",
            )
        return UserBinSelection(explicit_path)

    preferred = [
        (home / ".local" / "bin", (".local", "bin")),
        (home / "bin", ("bin",)),
    ]
    warning: str | None = None
    for candidate, rel_parts in preferred:
        if _path_contains(path_dirs, candidate):
            reason = _preferred_bin_obstruction(home, rel_parts)
            if reason is None:
                return UserBinSelection(candidate, warning)
            message = (
                f"global: {candidate} was skipped because {reason}; "
                f"set {USER_BIN_ENV} to a real writable directory, add "
                "~/.cocoaskills/global/bin to PATH, or run csk shell-init"
            )
            warning = f"{warning}\n{message}" if warning else message

    csk_executable = shutil.which("csk", path=env.get("PATH"))
    if csk_executable:
        csk_bin = Path(csk_executable).expanduser().parent
        if _is_safe_home_bin(csk_bin, home=home, csk_home=csk_home):
            return UserBinSelection(csk_bin, warning)

    for candidate in path_dirs:
        if _is_safe_home_bin(candidate, home=home, csk_home=csk_home):
            return UserBinSelection(candidate, warning)
    return UserBinSelection(None, warning)


def _path_dirs(path_env: str) -> list[Path]:
    result: list[Path] = []
    for raw in path_env.split(os.pathsep):
        if raw:
            result.append(Path(raw).expanduser())
    return result


def _path_contains(paths: list[Path], candidate: Path) -> bool:
    candidate_resolved = _resolve_for_compare(candidate)
    return any(_resolve_for_compare(path) == candidate_resolved for path in paths)


def _resolve_for_compare(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path.absolute()


def _is_link_entry(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return bool(stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _has_link_under(base: Path, rel_parts: tuple[str, ...]) -> bool:
    current = base
    for part in rel_parts:
        current = current / part
        if _is_link_entry(current):
            return True
    return False


def _preferred_bin_obstruction(base: Path, rel_parts: tuple[str, ...]) -> str | None:
    current = base
    for part in rel_parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if _is_writable_or_creatable(current):
                return None
            return f"{current} cannot be created"
        except OSError as exc:
            return f"{current} could not be inspected ({exc.strerror or exc})"
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return f"{current} is a symbolic link or reparse point"
        if not stat.S_ISDIR(info.st_mode):
            return f"{current} is not a directory"
    if not os.access(current, os.W_OK | os.X_OK):
        return f"{current} is not writable or searchable"
    return None


def _is_safe_home_bin(path: Path, *, home: Path, csk_home: Path) -> bool:
    if not path.is_relative_to(home) or _has_link_under(home, path.relative_to(home).parts):
        return False
    try:
        info = path.lstat()
    except OSError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        return False
    if _is_disallowed_bin(path, csk_home=csk_home):
        return False
    try:
        path.resolve().relative_to(home.resolve())
    except ValueError:
        return False
    return os.access(path, os.W_OK | os.X_OK)


def _is_writable_or_creatable(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        parent = path.parent
        while not parent.exists() and parent != parent.parent:
            parent = parent.parent
        return parent.exists() and os.access(parent, os.W_OK)
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return False
    return stat.S_ISDIR(info.st_mode) and os.access(path, os.W_OK)


def _is_disallowed_bin(path: Path, *, csk_home: Path) -> bool:
    resolved = _resolve_for_compare(path)
    canonical_global_bin = _resolve_for_compare(csk_home / "global" / "bin")
    if resolved == canonical_global_bin:
        return True
    parts = set(resolved.parts)
    if ".agents" in parts or ".cocoaskills" in parts:
        return True
    if ".venv" in parts or "venv" in parts or "venvs" in parts:
        return True
    if "mise" in parts and ("installs" in parts or "shims" in parts):
        return True
    return path.name == "shims" and bool(
        {".asdf", ".pyenv", ".rbenv"} & parts
    )


def _remove_managed_command(bin_dir: Path, command_name: str, *, platform_name: str) -> None:
    if not shims.require_real_managed_dir(
        bin_dir,
        label="User bin directory",
        allow_missing=True,
    ):
        return
    path = shims.shim_path(bin_dir, command_name, platform_name=platform_name)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        path.unlink()


def _read_managed(bin_dir: Path) -> set[str]:
    path = bin_dir / MANAGED_FILE
    try:
        info = path.lstat()
    except OSError:
        return set()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return set()
    try:
        data = protocol_json.loads(protocol_json.read_bytes(path))
    except (OSError, protocol_json.ProtocolJSONError):
        return set()
    if (
        not isinstance(data, dict)
        or set(data) != {"schema_version", "entries"}
        or data.get("schema_version") != SCHEMA_VERSION
    ):
        return set()
    entries = data["entries"]
    if (
        not isinstance(entries, list)
        or any(not isinstance(entry, str) or not is_valid_identifier(entry) for entry in entries)
        or len(entries) != len(set(entries))
    ):
        return set()
    return set(entries)


def _write_managed(bin_dir: Path, entries: set[str]) -> None:
    shims.require_real_managed_dir(
        bin_dir,
        label="User bin directory",
        allow_missing=False,
    )
    path = bin_dir / MANAGED_FILE
    if _is_link_entry(path):
        raise shims.ShimError(
            f"User bin ledger {path} is a link; newly introduced links are never followed"
        )
    data = {"schema_version": SCHEMA_VERSION, "entries": sorted(entries)}
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _is_unmanaged_conflict(target: Path, command_name: str, managed: set[str], canonical: Path) -> bool:
    if not target.exists() and not target.is_symlink():
        return False
    if command_name in managed:
        return False
    if target.is_symlink():
        try:
            return target.resolve() != canonical.resolve()
        except OSError:
            return True
    return True
