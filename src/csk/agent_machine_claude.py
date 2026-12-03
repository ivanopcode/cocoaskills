"""Machine-owned Claude child environment contribution (proposal CIP-0029)."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from . import config, protocol_json

KEY = "BASH_MAX_OUTPUT_LENGTH"


def declaration(value: Any) -> dict[str,str]:
    if not isinstance(value, dict):
        raise config.ConfigError("claude_env_invalid: extensions.claude_env")
    if set(value) - {KEY}:
        raise config.ConfigError("claude_env_name_not_allowed: extensions.claude_env")
    if KEY not in value:
        return {}
    raw = value[KEY]
    if type(raw) is not str or not re.fullmatch(r"(?:-?0|-?[1-9][0-9]*)", raw):
        raise config.ConfigError("claude_env_value_not_integer: extensions.claude_env")
    if raw == "0" or raw.startswith("-"):
        raise config.ConfigError("claude_env_value_nonpositive: extensions.claude_env")
    if len(raw) > 5 or (len(raw) == 5 and raw > "65536"):
        raise config.ConfigError("claude_env_value_over_bound: extensions.claude_env")
    return {KEY:raw}


def validate_projection(value: Any) -> dict[str,str]:
    if (not isinstance(value, dict) or set(value) != {"runtime","env"} or
            value["runtime"] not in ("claude_code","codex_cli","opencode","pi","muse")):
        raise config.ConfigError("claude_env_invalid: extensions.claude_env")
    selected = declaration(value["env"])
    if selected and value["runtime"] != "claude_code":
        raise config.ConfigError("claude_env_runtime_ineligible: extensions.claude_env")
    return selected


def apply(root: Path, env_id: str, child_env: dict[str,str]) -> None:
    path = config.config_path()
    machine = config.load_config(path if path.parent == root else root / "config.json", quiet=True)
    if set(machine.extensions) - {"claude_env"}:
        raise config.ConfigError("machine_extension_runtime_unsupported")
    if env_id == "claude_code":
        child_env.update(declaration(machine.extensions.get("claude_env", {})))


def action(args: argparse.Namespace) -> int:
    try:
        return _action(args)
    except config.MalformedConfig:
        raise config.ConfigError(f"malformed JSON in config {config.config_path()}") from None


def _action(args: argparse.Namespace) -> int:
    if args.claude_env_action == "status":
        machine = config.load_config(quiet=True)
        group = declaration(machine.extensions.get("claude_env", {}))
        state = ("configured" if args.env_id == "claude_code" else "runtime-ineligible") if group else "absent"
        print(json.dumps({"source":"machine", "environment":args.env_id, "state":state}))
        return 0
    try:
        raw = protocol_json.loads(protocol_json.read_bytes(args.file, follow_symlinks=False))
    except (ValueError, protocol_json.ProtocolJSONError) as exc:
        raise config.ConfigError("claude_env_invalid: extensions.claude_env") from exc
    if args.claude_env_action == "inspect":
        (validate_projection if args.projection else declaration)(raw)
        return 0
    group = declaration(raw)
    from .locking import ManagerHomeLock
    from .agent_env import _publish
    path = config.config_path()
    with ManagerHomeLock(path.parent) as lock:
        config.load_config(path, quiet=True)
        if path.is_symlink():
            raise config.ConfigError("config_path_unsafe")
        try:
            old = protocol_json.read_bytes(path, follow_symlinks=False)
        except FileNotFoundError:
            old = None
        doc: dict[str,Any] = protocol_json.loads(old) if old else {"schema_version":1,"skills_root":str(path.parent / "skills"),"projects":{}}
        edits = {}
        previous = doc["schema_version"]
        doc["schema_version"] = 9
        doc.setdefault("extensions", {})["claude_env"] = group
        config.parse_config(doc, path)
        if old is not None and previous != 9:
            backup = path.with_name(path.name + ".schema-" + str(previous) + ".bak")
            if backup.exists():
                if protocol_json.read_bytes(backup, follow_symlinks=False) != old:
                    raise config.ConfigError("config_backup_conflict")
            else:
                edits[backup] = old
        data = protocol_json.canonical_bytes(doc) + b"\n"
        if data != old:
            edits[path] = data
        _publish(path.parent, lock, edits)
    return 0


def register(actions: Any) -> None:
    cmd = actions.add_parser("claude-env", help="Inspect or select Claude's machine-owned output budget")
    sub = cmd.add_subparsers(dest="claude_env_action", required=True)
    status = sub.add_parser("status")
    status.add_argument("env_id", nargs="?", default="claude_code")
    for op in ("set","inspect"):
        p = sub.add_parser(op)
        p.add_argument("file", type=Path)
        if op == "inspect":
            p.add_argument("--projection", action="store_true")
    cmd.set_defaults(agent_handler=action)
