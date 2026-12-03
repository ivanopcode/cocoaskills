"""Captured native credential-store origins, bound to protected home generations."""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

from . import protocol_json
from .agent_env_adapters import native_path, check_native_path, wire, write_wire_json
from .agent_env_validation import _validator, _semantic

SELECTORS = {"claude_code": "CLAUDE_CONFIG_DIR", "codex_cli": "CODEX_HOME", "pi": "PI_CODING_AGENT_DIR",
             "opencode": "XDG_CONFIG_HOME", "muse": "XDG_CONFIG_HOME"}


def origin(root: Path, home: Path, env_id: str, data: dict[str, Any], previous: dict[str, Any]) -> tuple[Path, dict[Path, bytes]]:
    from .agent_env import _state, _directory, _bytes
    if env_id not in SELECTORS:
        source = native_path(env_id)
        check_native_path(env_id, source)
        return source, {}
    state = _state(root, data["name"], env_id)
    path = state / "origin.json"
    binding = {"profile": data["name"], "lock_sha256": data["pin"], "managed_target": str(home)}
    schema = "provisioning-origin-v1/provisioning-origin-v1.schema.json"
    try:
        _directory(root, state)
        raw = _bytes(path)
        if raw is None and previous:
            raise ValueError("environment_provisioning_origin_required")
        if raw is not None:
            obj = protocol_json.loads(raw)
            if not _validator(schema).is_valid(obj):
                raise ValueError("environment_provisioning_origin_invalid")
            _semantic(schema, obj)
            bound = obj["binding"]
            if (not previous or obj["adapter"] != env_id or bound["profile"] != data["name"] or
                    bound["managed_target"] != str(home) or bound["lock_sha256"] != "sha256:" + previous["profile"]["lock_sha256"]):
                raise ValueError("environment_provisioning_origin_invalid")
            source = Path(obj["native_root"])
            obj["binding"] = binding
        else:
            key = SELECTORS[env_id]
            value = os.environ.get(key)
            selector = {"name": key, "state": "absent" if value is None else ("present-value" if value else "present-empty")}
            if value is not None:
                selector["value"] = value
            if value:
                base = Path(value)
                if not base.is_absolute() or str(base) != value or ".." in base.parts:
                    raise ValueError("environment_provisioning_origin_invalid")
                source = base / env_id if env_id in ("muse", "opencode") else base
            else:
                source = native_path(env_id)
            obj = {"record": "provisioning-origin/1", "adapter": env_id, "operator_home": str(Path.home()),
                   "selector": selector, "native_root": str(source), "binding": binding,
                   "capture": {"method": "provisioning", "authority": "native-selection",
                               "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}}
        _authority_paths(obj,root,home)
        if source.resolve().is_relative_to(root.resolve()) or root.resolve().is_relative_to(source.resolve()):
            raise ValueError("environment_provisioning_origin_invalid")
        check_native_path(env_id, source)
        serialized = wire(obj)
        return source, {} if serialized == raw else {path: serialized}
    except ValueError as exc:
        if str(exc) == "environment_provisioning_origin_required":
            raise
        raise ValueError("environment_provisioning_origin_invalid") from exc
    except (KeyError, TypeError, OSError, RuntimeError) as exc:
        raise ValueError("environment_provisioning_origin_invalid") from exc


def _authority_paths(doc: dict[str, Any], root: Path, managed: Path) -> None:
    from .agent_env_adapters import file_metadata
    import stat
    import unicodedata
    for text in (doc["operator_home"], doc["native_root"], doc["binding"]["managed_target"]):
        path = Path(text)
        if (not path.is_absolute() or str(path) != text or ".." in path.parts or
                any(unicodedata.category(ch) == "Cc" for ch in text)):
            raise ValueError("environment_provisioning_origin_invalid")
        for node in reversed((path, *path.parents)):
            info = file_metadata(node)
            if info is None:
                break
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise ValueError("environment_provisioning_origin_invalid")
    selector = doc["selector"]
    if selector["name"] != SELECTORS[doc["adapter"]]:
        raise ValueError("environment_provisioning_origin_invalid")
    if selector.get("value"):
        value = selector["value"]
        if (not Path(value).is_absolute() or str(Path(value)) != value or ".." in Path(value).parts
                or any(unicodedata.category(ch) == "Cc" for ch in value)):
            raise ValueError("environment_provisioning_origin_invalid")
    native = Path(doc["native_root"])
    boundary = root.resolve(strict=True)
    if native.is_relative_to(boundary) or boundary.is_relative_to(native) or native == managed:
        raise ValueError("environment_provisioning_origin_invalid")
    # A missing tail under a spelling that folds to the manager is ambiguous.
    # Existing, distinct directories on case-sensitive volumes retain their own authority.
    if not native.is_dir() and Path(str(native).casefold()).is_relative_to(Path(str(boundary).casefold())):
        raise ValueError("environment_provisioning_origin_invalid")
    for parent in (native,*native.parents):
        if file_metadata(parent) and parent.samefile(boundary):
            raise ValueError("environment_provisioning_origin_invalid")


def _check_credentials(root: Path, env_id: str, name: str, home: Path, native: Path,
                       marker: dict[str, Any]) -> None:
    import stat
    from .agent_env import _directory, _settings
    from .agent_env_adapters import credential_policy, file_metadata
    effective, source, _ = credential_policy(env_id,name,_settings(root),native)
    witness = [effective]
    previous = marker.get("passthrough")
    if marker["version"] == 1:
        witness = [{k:v for k,v in effective.items() if k in {"strategy","path"}}]
    else:
        # The recorded provenance/release is descriptive. The effective source,
        # backend, mode and strategy must still agree with this operator action.
        previous = [{k:v for k,v in r.items() if k not in {"backend_version","provenance"}} for r in previous or []]
        witness = [{k:v for k,v in effective.items() if k not in {"backend_version","provenance"}}]
    if previous != witness or marker.get("credential_source", {"mode":"per-home"}) != {"mode":"per-home"}:
        raise ValueError("environment_credential_conflict")
    relative = effective.get("path")
    if relative is None:
        return
    local = home / relative
    _directory(root, local.parent)
    meta = file_metadata(local)
    if source is not None:
        source_info = file_metadata(source)
        if meta is None and source_info is None and env_id not in {"muse","antigravity"}:
            return
        if (meta is None or not stat.S_ISLNK(meta.st_mode) or os.readlink(local) != str(source) or
                source_info is None or not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1 or
                source_info.st_uid != os.geteuid() or source_info.st_mode & 0o077):
            raise ValueError("environment_credential_conflict")
    elif meta is not None and (effective["backend"] != "file" or not stat.S_ISREG(meta.st_mode) or
                               meta.st_nlink != 1 or meta.st_uid != os.geteuid() or meta.st_mode & 0o077):
        raise ValueError("environment_credential_conflict")


def origin_action(args: Any) -> int:
    from . import config
    from .agent_env import managed_home, _ownership, _validate_paths, _profile, _state, _bytes, _publish, _lease_fd
    from .locking import ManagerHomeLock
    if args.env_id not in SELECTORS or os.name != "posix":
        raise ValueError("environment_provisioning_origin_invalid")
    root = config.config_path().parent
    from .transactions import TransactionEngine
    def evaluate() -> tuple[Path,dict[str,Any]] | None:
        TransactionEngine(root).check_recovery_for_plan()
        data = _profile(root,args.profile,args.env_id)
        name = data["name"]
        home = managed_home(root,args.env_id,name)
        state = _state(root,name,args.env_id)
        previous, _ = _ownership(root,home,state,False)
        if not previous or previous["profile"]["name"] != name or "sha256:" + previous["profile"]["lock_sha256"] != data["pin"]:
            raise ValueError("environment_provisioning_origin_invalid")
        _validate_paths(previous,args.env_id)
        path = state / "origin.json"
        try:
            raw = _bytes(path)
        except (ValueError, OSError) as exc:
            raise ValueError("environment_provisioning_origin_invalid") from exc
        if args.origin_op == "inspect":
            if raw is None:
                raise ValueError("environment_provisioning_origin_required")
            native, _ = origin(root,home,args.env_id,data,previous)
            _check_credentials(root,args.env_id,name,home,native,previous)
            write_wire_json(wire(protocol_json.loads(raw)))
            return None
        if args.managed_target != str(home) or args.lock_sha256 != data["pin"]:
            raise ValueError("environment_provisioning_origin_invalid")
        sel = {"name":SELECTORS[args.env_id], "state":args.selector_state}
        if args.selector_value is not None:
            sel["value"] = args.selector_value
        proposed = {"record":"provisioning-origin/1","adapter":args.env_id,"operator_home":args.operator_home,
            "selector":sel,"native_root":args.native_root,"binding":{"profile":name,"managed_target":str(home),
                "lock_sha256":data["pin"]},"capture":{"method":"adoption","authority":"explicit-operator-input",
                "time":datetime.now(timezone.utc).isoformat().replace("+00:00","Z")}}
        schema = "provisioning-origin-v1/provisioning-origin-v1.schema.json"
        if not _validator(schema).is_valid(proposed):
            raise ValueError("environment_provisioning_origin_invalid")
        _semantic(schema,proposed)
        _authority_paths(proposed,root,home)
        if raw is not None:
            origin(root,home,args.env_id,data,previous)
            recorded = protocol_json.loads(raw)
            if any(recorded[k] != proposed[k] for k in proposed if k != "capture"):
                raise ValueError("environment_provisioning_origin_invalid")
        _check_credentials(root,args.env_id,name,home,Path(args.native_root),previous)
        if raw is None:
            # No trust is derived from the ambient caller. Preserve the complete
            # admitted input across lock acquisition except for capture time.
            return path, proposed
        return None
    first = evaluate()
    if first is None:
        return 0
    with ManagerHomeLock(root) as held:
        checked = evaluate()
        if checked is None:
            return 0
        path, payload = checked
        if path != first[0] or any(payload[key] != first[1][key] for key in payload if key != "capture"):
            raise ValueError("environment_provisioning_origin_invalid")
        with _lease_fd(root,args.env_id,args.profile,create=False):
            _publish(root,held,{path:wire(payload)})
    return 0


def register_origin(commands: Any) -> None:
    cmd = commands.add_parser("origin",help="Inspect or explicitly adopt a local credential-store origin")
    ops = cmd.add_subparsers(dest="origin_op",required=True)
    for name in ("inspect","adopt"):
        p=ops.add_parser(name)
        p.add_argument("env_id",choices=sorted(SELECTORS))
        p.add_argument("--profile",required=True)
        if name=="adopt":
            for option in ("operator-home","native-root","managed-target","lock-sha256"):
                p.add_argument("--"+option,required=True)
            p.add_argument("--selector-state",choices=["absent","present-empty","present-value"],required=True)
            p.add_argument("--selector-value")
    cmd.set_defaults(agent_handler=origin_action)
