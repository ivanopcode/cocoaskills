"""Render root and skills surfaces from the verified closure, in protocol order."""
from __future__ import annotations

import itertools
import sys
import unicodedata
from pathlib import Path
from typing import Any

from .agent_env_adapters import ADAPTERS, file_metadata, wire
from .identifiers import is_valid_identifier, is_valid_portable_path
from . import protocol_json

SKILLS_ONLY = {"gemini": (".gemini", "skills"), "cursor": (".cursor", "rules"), "windsurf": (".agents", "skills")}


def skills(data: dict[str, Any], dest: str) -> dict[str, bytes]:
    output: dict[str, bytes] = {}
    for name, directory in data["skills"].items():
        if not is_valid_identifier(name) or Path(directory).is_symlink():
            raise ValueError("environment_store_untrusted")
        from .agent_profiles_store import scan
        files, _ = scan(Path(directory))
        for relative, content in files.items():
            key = (Path(dest) / name / relative).as_posix()
            if not is_valid_portable_path(key):
                raise ValueError("environment_store_untrusted")
            output[key] = content
    return output


def root_files(data: dict[str, Any], env_id: str, home: Path, knobs: dict[str, Any], earlier: dict[str, Any],
               *, native: bool = False) -> tuple[str, dict[str, bytes]]:
    root = data["root_context"]
    form = knobs.get("forms", {}).get(env_id, "monolithic")
    path = ADAPTERS[env_id].root
    if form == "monolithic" or root is None:
        return form, {path: root} if root is not None else {}
    if env_id not in {"opencode", "claude_code"}:
        raise ValueError("environment_form_unsupported")
    old = earlier.get("surfaces", {}).get("root-context", {}).get("paths", [])
    fallback = env_id == "opencode" and (
        (file_metadata(home / "opencode.json") is not None and "opencode.json" not in old)
        or data.get("providers", {}).get(env_id))
    if env_id == "claude_code" and native:
        # The vendor owns the native approval database. A manager cannot
        # certify native include approval without touching that database.
        fallback = True
    if fallback:
        print("environment_form_unavailable", file=sys.stderr)
        return "monolithic", {path: root}
    header, separator, _ = root.partition(b"-->\n")
    if not separator:
        raise ValueError("environment_store_untrusted")
    parts = [header + separator]
    files: dict[str, bytes] = {}
    for (name, version), group in itertools.groupby(data["root_modules"], key=lambda m: (m[0], m[1])):
        if env_id == "claude_code":
            parts.append(f"---\n\n## Context: {name} {version}\n".encode())
        for _, _, module, content in group:
            relative = f".agent-context/modules/{name}/{module}"
            if not is_valid_portable_path(relative) or relative in files:
                raise ValueError("environment_path_collision")
            files[relative] = content
            if env_id == "claude_code":
                parts.append(("@" + relative + "\n").encode())
    if env_id == "opencode":
        files["opencode.json"] = wire({"instructions": list(files)})
    files[path] = b"\n".join(parts)
    return "referenced", files


def no_collisions(entries: dict[str, bytes]) -> None:
    names: dict[str, str] = {}
    for rel in entries:
        for p in (Path(rel), *Path(rel).parents):
            key = unicodedata.normalize("NFD", p.as_posix()).casefold()
            if names.setdefault(key, p.as_posix()) != p.as_posix():
                raise ValueError("environment_path_collision")
