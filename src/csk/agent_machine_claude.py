"""Machine-owned Claude child environment contribution (proposal CIP-0029)."""
from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import json
import os
import re
import tempfile
import uuid
from pathlib import Path
from typing import Any

from . import config, protocol_json
from .locking import ManagerHomeLock, provision_new_manager_home
from .transactions import MutableTarget, TransactionEngine, TransactionPlan, digest_target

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


def apply(
    root: Path,
    env_id: str,
    child_env: dict[str, str],
    *,
    precedence_keys: frozenset[str] = frozenset(),
) -> None:
    path = config.config_path()
    machine = config.load_config(path if path.parent == root else root / "config.json", quiet=True)
    if set(machine.extensions) - {"claude_env"}:
        raise config.ConfigError("machine_extension_runtime_unsupported")
    if env_id == "claude_code":
        legacy = declaration(machine.extensions.get("claude_env", {}))
        skip_upper = frozenset(k.upper() for k in precedence_keys)
        for key, value in legacy.items():
            if key.upper() not in skip_upper:
                child_env[key] = value


@contextmanager
def _settings_directory(root: Path) -> Iterator[None]:
    provision_new_manager_home(root)
    if os.name == "nt":
        from .builds import cache_windows as native
        try:
            # Keep the qualified directory in place while the lock and journal use its path.
            with native._open_manager_home(root, share_delete=False):
                yield
        except (native._MissingState, native._UntrustedState, native._CorruptState) as exc:
            raise config.ConfigError("config_path_unsafe") from exc
    else:
        from .agent_env import _directory
        _directory(root, root)
        yield


def _publish_settings(path: Path, lock: ManagerHomeLock, edits: dict[Path, bytes]) -> None:
    if not edits:
        return
    root = path.parent
    engine = TransactionEngine(root)
    engine.require_recovered(lock)
    with tempfile.TemporaryDirectory(prefix=".config-stage-", dir=root) as temporary:
        targets = []
        for index, (live, data) in enumerate(edits.items()):
            stage = Path(temporary) / str(index)
            stage.write_bytes(data)
            stage.chmod(0o600)
            targets.append(MutableTarget(
                "machine-config", live.name, live, stage,
                expected_preimage_digest=digest_target(live, kind="entry"), kind="entry",
            ))
        plan = TransactionPlan("machine-config-" + uuid.uuid4().hex, str(root), tuple(targets))
        engine.prepare(lock, plan)
        engine.commit(lock, plan.transaction_id)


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
    path = Path(os.path.abspath(config.config_path()))
    with _settings_directory(path.parent), ManagerHomeLock(path.parent) as lock:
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
        target_schema = max(previous, 9) if type(previous) is int else 9
        doc["schema_version"] = target_schema
        doc.setdefault("extensions", {})["claude_env"] = group
        config.parse_config(doc, path)
        if old is not None and previous != target_schema:
            backup = path.with_name(path.name + ".schema-" + str(previous) + ".bak")
            try:
                existing_backup = protocol_json.read_bytes(backup, follow_symlinks=False)
            except FileNotFoundError:
                edits[backup] = old
            else:
                if existing_backup != old:
                    raise config.ConfigError("config_backup_conflict")
        data = protocol_json.canonical_bytes(doc) + b"\n"
        if data != old:
            edits[path] = data
        _publish_settings(path, lock, edits)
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
