"""Construct the POSIX PATH once from a verified profile root and the caller's base."""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

from .agent_profiles_store import ProfileError
from .identifiers import is_valid_identifier

DEFAULT_PATH = ("/usr/bin","/bin","/usr/sbin","/sbin")


def _profile_namespace(home: Path, path: Path) -> bool:
    try:
        parts = path.relative_to(home / "environments").parts
    except ValueError:
        return False
    return len(parts) >= 2 and is_valid_identifier(parts[0]) and parts[1] == "commands"


def assemble(home: Path, selected: Path | None, inherited: str, *, managed: bool) -> tuple[str,str]:
    base: list[str] = []
    spellings: set[str] = set()
    identities: set[tuple[int,int]] = set()
    diagnostics: list[dict[str,str]] = []
    if selected:
        info = selected.stat()
        identities.add((info.st_dev, info.st_ino))
        spellings.add(str(selected))
    def scan(entries: list[str]) -> None:
        for item in entries:
            path = Path(item)
            reason = ""
            if not item:
                reason = "empty"
            elif not path.is_absolute():
                reason = "relative"
            elif any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in item):
                reason = "control-characters"
            elif any(p in (".","..") for p in item.split("/")):
                reason = "non-canonical"
            elif _profile_namespace(home,path):
                reason = "profile-root-exclusion"
            else:
                try:
                    resolved = path.resolve(strict=True)
                    info = path.stat()
                    identity = (info.st_dev,info.st_ino)
                    if _profile_namespace(home,resolved):
                        reason = "profile-root-exclusion"
                    elif not stat.S_ISDIR(info.st_mode) or not os.access(path, os.R_OK|os.X_OK):
                        reason = "unreadable"
                    elif info.st_mode & 0o002:
                        reason = "world-writable"
                    elif str(path) in spellings:
                        reason = "duplicate"
                    elif identity in identities:
                        reason = "alias"
                    else:
                        spellings.add(str(path))
                        identities.add(identity)
                        base.append(str(path))
                except (OSError,RuntimeError):
                    reason = "unreadable"
            if reason:
                action = "refuse" if managed and reason in ("unreadable","world-writable") else "drop"
                diagnostics.append({"entry":item,"predicate":reason,"action":action})
    scan(inherited.split(os.pathsep))
    if not base and not any(r["action"]=="refuse" for r in diagnostics):
        scan(list(DEFAULT_PATH))
    if diagnostics:
        print("profile_command_path_admission "+json.dumps(diagnostics,ensure_ascii=True),file=sys.stderr)
    if any(r["action"]=="refuse" for r in diagnostics):
        raise ProfileError("launch_path_unsafe")
    effective = ([str(selected)] if selected else [])+base
    if not effective:
        raise ProfileError("launch_path_unavailable")
    return os.pathsep.join(base),os.pathsep.join(effective)
