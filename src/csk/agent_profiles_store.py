"""Snapshot capture, validation and pure rendering for environment profiles."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import protocol_json
from .identifiers import is_valid_identifier, is_valid_portable_path


class ProfileError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code + (" " + detail if detail else ""))
        self.code = code


def ident(name: Any, code: str = "profile_name_invalid") -> str:
    if not isinstance(name, str) or not is_valid_identifier(name):
        raise ProfileError(code)
    return name


def fields(data: Any, required: set[str], optional: set[str], code: str) -> dict[str, Any]:
    if not isinstance(data, dict) or not required <= data.keys() or data.keys() - required - optional:
        raise ProfileError(code)
    return data


def protected(path: Path, directory: bool) -> None:
    if os.name != "posix":
        raise ProfileError("environment_platform_unsupported")
    info = path.lstat()
    reason = None
    if info.st_uid != os.geteuid():
        reason = "ownership"
    elif not stat.S_ISLNK(info.st_mode) and info.st_mode & 0o022:
        reason = "permissions"
    elif stat.S_ISLNK(info.st_mode):
        reason = "link_safety"
    elif not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        reason = "regular_types"
    elif not directory and info.st_nlink != 1:
        reason = "single_link"
    if reason:
        raise ProfileError("environment_store_untrusted", f"{reason}: {path}")


def checked_dir(path: Path, *, create: bool = False) -> Path:
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    protected(path, True)
    return path


def record(path: Path) -> Any:
    protected(path, False)
    try:
        return protocol_json.loads_canonical(protocol_json.read_bytes(path, follow_symlinks=False))
    except (OSError, ValueError, protocol_json.ProtocolJSONError) as exc:
        raise ProfileError("environment_store_untrusted") from exc


def save(path: Path, value: Any) -> None:
    data = protocol_json.canonical_bytes(value)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        tmp = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def digest(files: dict[str, bytes]) -> str:
    value = hashlib.sha256(b"curator-content-v2\0")
    for path, content in sorted(files.items()):
        raw = path.encode("utf-8")
        value.update(b"F" + len(raw).to_bytes(8, "big") + raw)
        value.update(len(content).to_bytes(8, "big"))
        value.update(content)
    return value.hexdigest()


def scan(root: Path, *, source: bool = False, metadata: bool = False) -> tuple[dict[str, bytes], set[str]]:
    """Capture through stable descriptors; never follow a swapped link or open a FIFO."""
    if os.name != "posix":
        raise ProfileError("environment_platform_unsupported")
    error = "profile_source_invalid" if source and not metadata else "environment_store_untrusted"
    files: dict[str, bytes] = {}
    dirs: set[str] = set()
    total = 0

    def inspect(info: os.stat_result) -> None:
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ProfileError("environment_store_untrusted")

    def descend(directory: int, prefix: str) -> None:
        nonlocal total
        inspect(os.fstat(directory))
        folded: set[str] = set()
        for name in os.listdir(directory):
            if name == ".git" and not prefix and source:
                continue
            rel = prefix + name
            key = unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())
            if name.casefold() == ".git" or not is_valid_portable_path(rel) or key in folded:
                raise ProfileError(error)
            folded.add(key)
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise ProfileError(error)
            inspect(info)
            if stat.S_ISDIR(info.st_mode):
                dirs.add(rel)
                sub = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=directory)
                try:
                    descend(sub, rel + "/")
                finally:
                    os.close(sub)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                if metadata:
                    continue
                with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory), "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if not os.path.samestat(info, opened) or opened.st_nlink != 1:
                        raise ProfileError(error)
                    if opened.st_size > 64 * 1024**2 or total + opened.st_size > 256 * 1024**2:
                        raise ProfileError("profile_snapshot_size_exceeded")
                    data = protocol_json._read_bounded(stream, opened.st_size)
                    if len(data) != opened.st_size:
                        raise ProfileError(error)
                    files[rel] = data
                    total += len(data)
            else:
                raise ProfileError(error)

    try:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise ProfileError("profile_source_path_missing" if source and not metadata else error) from exc
    except PermissionError as exc:
        raise ProfileError("profile_source_path_unreadable" if source and not metadata else error) from exc
    except OSError as exc:
        raise ProfileError(error) from exc
    try:
        descend(fd, "")
    except OSError as exc:
        raise ProfileError(error) from exc
    finally:
        os.close(fd)
    return files, dirs


def write_tree(target: Path, files: dict[str, bytes], dirs: set[str]) -> None:
    for directory in sorted(dirs):
        (target / directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    for rel, data in files.items():
        path = target / rel
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)


def weight(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= 2147483647:
        raise ProfileError("context_manifest_invalid")
    return value


VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?")


def parse_manifest(files: dict[str, bytes], dirs: set[str]) -> dict[str, Any]:
    error = "context_manifest_invalid"
    try:
        data = protocol_json.loads_canonical(files["agent-context.json"])
    except (KeyError, ValueError, protocol_json.ProtocolJSONError) as exc:
        raise ProfileError(error) from exc
    fields(data, {"name", "version", "schema_version"}, {"context", "weight", "weights", "requires", "codex_settings"}, error)
    # Directory syntax is distinct from a prohibited schema-1 skill field.
    declarations = data.get("requires")
    if isinstance(declarations,dict):
        for group, rows in declarations.items():
            if not isinstance(rows,dict) or (group=="skills" and data["schema_version"] == 1):
                continue
            for row in rows.values():
                if isinstance(row,dict) and "directory" in row:
                    if not isinstance(row["directory"],str) or not is_valid_portable_path(row["directory"]):
                        raise ProfileError("profile_source_invalid")
    from .agent_config import validate_wire
    from .config import ConfigError
    try:
        validate_wire("agent-context-v2" if data.get("schema_version") == 2 else "agent-context-v1", data)
    except ConfigError as exc:
        raise ProfileError(error) from exc
    if type(data["schema_version"]) is not int or data["schema_version"] not in (1, 2):
        raise ProfileError(error)
    if "codex_settings" in data and (data["schema_version"] != 2 or data["codex_settings"] != {}):
        raise ProfileError(error)
    ident(data["name"], error)
    if not isinstance(data["version"], str) or not VERSION.fullmatch(data["version"]):
        raise ProfileError(error)
    weight(data.get("weight", 0))
    weights = data.get("weights", {})
    if not isinstance(weights, dict):
        raise ProfileError(error)
    for key, value in weights.items():
        ident(key, error)
        weight(value)
    requires = fields(data.get("requires", {}), set(), {"contexts", "skills", "mcp"}, error)
    if any(not isinstance(reqs, dict) for reqs in requires.values()):
        raise ProfileError(error)
    if "context" in data:
        context = fields(data["context"], {"modules"}, set(), error)
        if "context" not in dirs or not isinstance(context["modules"], list):
            raise ProfileError(error)
        seen: set[str] = set()
        for module in context["modules"]:
            fields(module, {"path"}, {"class", "environments"}, error)
            path = module["path"]
            if not isinstance(path, str) or not is_valid_portable_path(path) or path in seen or module.get("class", "root") not in ("root", "system"):
                raise ProfileError(error)
            seen.add(path)
            if "environments" in module:
                names = module["environments"]
                if not isinstance(names, list) or not names or any(not ident(item, error) for item in names) or len(set(names)) != len(names):
                    raise ProfileError(error)
            if "context/" + path not in files:
                raise ProfileError("profile_module_missing")
            raw = files["context/" + path]
            try:
                raw.decode("utf-8")
            except UnicodeError as exc:
                raise ProfileError("profile_module_bytes_invalid") from exc
            if b"\r" in raw or not raw.endswith(b"\n") or raw.endswith(b"\n\n"):
                raise ProfileError("profile_module_bytes_invalid")
    return dict(data)


@dataclass
class Package:
    manifest: dict[str, Any]
    files: dict[str, bytes]
    dirs: set[str]
    source: dict[str, Any]
    member: dict[str, Any]
    signer: str | None = None
    executables: tuple[str, ...] | None = None


def render(packages: list[Package], lock: dict[str, Any], pin: str, env_id: str, policy: dict[str, Any]) -> tuple[bytes | None, bytes | None, list[Package]]:
    contexts = [p for p in packages if p.member["kind"] == "context"]
    precedence = lock["precedence"]
    descending = (precedence["winner"] == "higher-weight") != (precedence["placement"] == "winner-last")
    ordered = sorted(contexts, key=lambda p: p.member["weight"], reverse=descending)
    root = next(p for p in ordered if p.member["name"] == lock["root"])
    def label(p: Package) -> str:
        m = p.member
        identity = "commit " + m["commit"] if "commit" in m else "state sha256:" + m["state_sha256"]
        return f"{m['name']} {m['version']} {identity}"
    header = ["<!--", "curator-root-context-v2", "root: " + label(root)]
    chapters: list[bytes] = []
    systems: list[bytes] = []
    direct = {lock["root"], *(p.member["name"] for p in contexts if p.member["overlay"])}
    waived = {row["package"] for row in policy.get("system_module_waivers", [])}
    for p in ordered:
        m = p.member
        header.append(f"member: {label(p)} weight {m['weight']}" + (" overlay" if m["overlay"] else ""))
        roots = []
        for mod in p.manifest.get("context", {}).get("modules", []):
            if env_id not in mod.get("environments", [env_id]):
                continue
            data = p.files["context/" + mod["path"]]
            if mod.get("class", "root") == "root":
                roots.append(data)
            elif m["name"] in direct | waived or direct.intersection(m["required_by"]):
                systems.append(data)
            elif policy.get("transitive_system_modules") == "error":
                raise ProfileError("context_system_module_transitive")
        if roots:
            chapters.append(f"---\n\n## Context: {m['name']} {m['version']}\n".encode())
            chapters.extend(roots)
    header.extend([f"precedence: winner={precedence['winner']} placement={precedence['placement']}", "lock: " + pin,
        "generated: Curator Protocol environments revision 1 (https://github.com/relux-works/curator-spec)",
        "notice: generated file; direct edits are unsupported and are detected as drift; update the source profile repository or its composed profiles instead", "-->", ""])
    context = b"\n".join(["\n".join(header).encode(), *chapters]) if "context" in root.manifest else None
    return context, b"\n".join(systems) or None, ordered
