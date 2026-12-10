"""Bind a locally selected profile source and exact, per-environment consent in one transaction."""
from __future__ import annotations

import contextlib
import datetime
import os
import sys
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from . import protocol_json
from .agent_env import _bytes, _directory
from .agent_env_adapters import ADAPTERS, wire
from .agent_env_trust import _read, _repository, checked_directory
from .identifiers import is_valid_identifier


class BindingEdits(dict[Path,bytes]):
    def __init__(self, entries: dict[Path,bytes], profile: str, recheck: Callable[[],None]):
        super().__init__(entries)
        self.profile = profile
        self.recheck = recheck


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00","Z")


def _bindings(root: Path) -> tuple[Path, dict[str, Any]]:
    path = root / "environments/trust/bindings.json"
    try:
        _directory(root, path.parent)
        raw = _bytes(path)
        if raw is None:
            return path, {}
        obj = protocol_json.loads(raw)
        if set(obj) != {"version","bindings"} or obj["version"] != 1 or not isinstance(obj["bindings"],dict):
            raise ValueError
        for ident, entry in obj["bindings"].items():
            if (not is_valid_identifier(ident) or set(entry) != {"profile","root","source","environments","trigger","installed"}
                    or not is_valid_identifier(entry["profile"]) or type(entry["installed"]) is not bool
                    or not isinstance(entry["environments"],list) or not entry["environments"]
                    or any(e not in ADAPTERS for e in entry["environments"])
                    or not all(isinstance(entry[k],str) and Path(entry[k]).is_absolute() for k in ("root","source"))
                    or entry["trigger"] not in ("profile-add","context-extract")):
                raise ValueError
        return path, obj["bindings"]
    except (TypeError, ValueError, KeyError, OSError, protocol_json.ProtocolJSONError) as exc:
        raise ValueError("workspace_trust_ledger_unreadable") from exc


def _check_local_path(path: Path) -> None:
    if (not path.is_absolute() or path == Path(path.anchor) or path == Path.home() or ".." in path.parts or
            any(ch in str(path) for ch in "*?[]\n\r") or any(p in ("...","..") for p in path.parts)):
        raise ValueError("workspace_trust_path_invalid")


@contextlib.contextmanager
def binding(root: Path, source: str, profile: str | None, envs: list[str], binding_id: str | None) -> Iterator[dict[Path,bytes]]:
    import pwd
    if not envs:
        if binding_id:
            raise ValueError("workspace_trust_environment_unsupported")
        yield {}
        return
    if any(env not in ADAPTERS for env in envs) or len(set(envs)) != len(envs):
        raise ValueError("workspace_trust_environment_unsupported")
    envs = sorted(envs)
    src = Path(source)
    _check_local_path(src)
    if str(src) != source:
        raise ValueError("workspace_trust_path_invalid")
    if binding_id and not is_valid_identifier(binding_id):
        raise ValueError("workspace_trust_binding_invalid")
    with contextlib.ExitStack() as stack:
        try:
            srcfd = stack.enter_context(checked_directory(src))
        except FileNotFoundError as exc:
            raise ValueError("workspace_trust_path_missing") from exc
        except OSError as exc:
            raise ValueError("workspace_trust_path_invalid") from exc
        repo = _repository(srcfd,src)
        if repo is None:
            raise ValueError("workspace_trust_repository_required")
        repo_root = Path(repo["root"])
        _check_local_path(repo_root)
        if not src.is_relative_to(repo_root):
            raise ValueError("workspace_trust_repository_unverifiable")
        rootfd = stack.enter_context(checked_directory(repo_root))
        if _repository(rootfd,repo_root) != repo:
            raise ValueError("workspace_trust_repository_unverifiable")
        if profile is None:
            fd = os.open("agent-context.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=srcfd)
            with os.fdopen(fd,"rb") as f:
                import stat
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("profile_source_invalid")
                content = protocol_json._read_bounded(f, 1048576)
            if len(content) > 1048576:
                raise ValueError("profile_source_invalid")
            profile = protocol_json.loads(content).get("name")
        if not isinstance(profile,str) or not is_valid_identifier(profile):
            raise ValueError("profile_name_invalid")
        key, bindings = _bindings(root)
        ledger, grants = _read(root, locked=True)
        expected = {"profile":profile,"root":str(repo_root),"source":source,"environments":envs,
                    "trigger":"profile-add","installed":True}
        ident = binding_id or next((k for k,v in bindings.items() if v == expected), None) or uuid.uuid4().hex
        def recheck() -> None:
            with checked_directory(src) as last_src, checked_directory(repo_root) as last_root:
                if (not os.path.samestat(os.fstat(srcfd),os.fstat(last_src)) or
                        not os.path.samestat(os.fstat(rootfd),os.fstat(last_root)) or
                        _repository(last_src,src) != repo or _repository(last_root,repo_root) != repo):
                    raise ValueError("workspace_trust_repository_unverifiable")
        if ident in bindings:
            if bindings[ident] != expected:
                raise ValueError("workspace_trust_binding_conflict")
            prior = [r for r in grants if r.get("binding",{}).get("binding_id") == ident]
            if {r["environment"] for r in prior} != set(envs) or any(r.get("repository") != repo for r in prior):
                raise ValueError("workspace_trust_repository_changed")
            yield BindingEdits({}, profile, recheck)
            return
        instant = _now()
        from .agent_config import validate_wire
        from .agent_env_validation import _trust_document
        for env in envs:
            reference = {"binding_id":ident,"profile":profile,"source_path":source,"trigger":"profile-add"}
            grant = {"record":"workspace-trust-record-v1","grant_id":uuid.uuid4().hex,
                "environment":env, "path":str(repo_root),"repository":repo,"event":"implicit-bind",
                "operator":{"uid":str(os.getuid()),"name":pwd.getpwuid(os.getuid()).pw_name},"time":instant,
                "reason":"Operator installed a local repository source.","binding":reference,
                "state":{"status":"active","time":instant,"reason":"Bound local profile."},"state_history":[]}
            validate_wire("workspace-trust-record-v1", grant)
            _trust_document(grant)
            grants.append(grant)
        bindings[ident] = expected
        if not all(os.path.samestat(os.fstat(fd),p.lstat()) for fd,p in ((srcfd,src),(rootfd,repo_root))):
            raise ValueError("workspace_trust_repository_unverifiable")
        yield BindingEdits({key:wire({"version":1,"bindings":bindings}), ledger:wire({"version":1,"grants":grants})}, profile, recheck)
        from .terminal import terminal_text
        print(terminal_text(f"workspace bound: {ident} {repo_root} ({', '.join(envs)})"),file=sys.stderr)


def retire(root: Path, *, profile: str | None = None, binding_id: str | None = None) -> dict[Path,bytes]:
    key, bindings = _bindings(root)
    if binding_id is not None and not is_valid_identifier(binding_id):
        raise ValueError("workspace_trust_binding_invalid")
    path, rows = _read(root, locked=True)
    selected = {k for k,v in bindings.items() if v["installed"] and
                (v["profile"] == profile if profile is not None else k == binding_id)}
    if not selected:
        return {}
    now = _now()
    for k in selected:
        bindings[k]["installed"] = False
    for row in rows:
        if row.get("binding",{}).get("binding_id") in selected and row["state"]["status"] == "active":
            row["state_history"].append(row["state"])
            row["state"] = {"status":"revoked","time":now,"reason":"The owning binding was removed."}
    return {key:wire({"version":1,"bindings":bindings}), path:wire({"version":1,"grants":rows})}


def verify_references(root: Path, grants: list[dict[str, Any]]) -> None:
    """Called under the manager lock on one committed binding/registration generation."""
    from .agent_profiles import _registration
    _, bindings = _bindings(root)
    refs: dict[str,set[str]] = {}
    seen: set[str] = set()
    for grant in grants:
        gid = grant["grant_id"]
        if gid in seen:
            raise ValueError("workspace_trust_ledger_unreadable")
        seen.add(gid)
        if grant["event"] != "implicit-bind":
            continue
        reference = grant["binding"]
        ident, env = reference["binding_id"], grant["environment"]
        entry = bindings.get(ident)
        if (entry is None or reference["profile"] != entry["profile"] or reference["trigger"] != entry["trigger"]
                or grant["path"] != entry["root"] or reference["source_path"] != entry["source"]
                or env not in entry["environments"] or env in refs.setdefault(ident,set())
                or grant["state"]["status"] == "active" and not entry["installed"]):
            raise ValueError("workspace_trust_ledger_unreadable")
        refs[ident].add(env)
    for ident, entry in bindings.items():
        if refs.get(ident, set()) != set(entry["environments"]):
            raise ValueError("workspace_trust_ledger_unreadable")
        if entry["installed"]:
            regs = root / "environments/profiles"
            _directory(root,regs)
            try:
                registration = _registration(regs, entry["profile"])
            except (ValueError, OSError) as exc:
                raise ValueError("workspace_trust_ledger_unreadable") from exc
            if registration["source"] != {"path":entry["source"]}:
                raise ValueError("workspace_trust_ledger_unreadable")
