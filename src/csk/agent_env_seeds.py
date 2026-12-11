"""One-time native config seeds; never read a vendor credential file."""
from __future__ import annotations

import datetime
import hashlib
import json
import math
import re
import tomllib
from pathlib import Path
from typing import Any

from . import protocol_json
from .agent_env_adapters import file_metadata, wire


_TOML_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")
_ENV_VAR_NAME_RE = re.compile(r"[A-Z_][A-Z0-9_]*")
_ENV_VAR_REF_RE = re.compile(
    r"(?:\$\{[A-Z_][A-Z0-9_]*\}|\$[A-Z_][A-Z0-9_]*|\{env:[A-Z_][A-Z0-9_]*\})"
)


def _toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.fullmatch(key):
        return key
    return json.dumps(key, ensure_ascii=False)


def _toml(value: Any) -> str:
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "-inf" if value < 0 else "inf"
        return repr(value)
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml(v) for v in value) + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        return "{ " + ", ".join(_toml_key(k) + " = " + _toml(v) for k, v in sorted(value.items())) + " }"
    raise ValueError("environment_seed_unreadable")


def _emit_toml_table(lines: list[str], prefix: tuple[str, ...], table: dict[str, Any]) -> None:
    scalars: list[tuple[str, Any]] = []
    subtables: list[tuple[str, dict[str, Any]]] = []
    for key, child in sorted(table.items()):
        if not isinstance(key, str):
            raise ValueError("environment_seed_unreadable")
        if isinstance(child, dict):
            subtables.append((key, child))
        else:
            scalars.append((key, child))
    if prefix and (scalars or not subtables):
        if lines:
            lines.append("")
        header = ".".join(_toml_key(part) for part in prefix)
        lines.append(f"[{header}]")
    for key, child in scalars:
        lines.append(f"{_toml_key(key)} = {_toml(child)}")
    for key, child in subtables:
        _emit_toml_table(lines, (*prefix, key), child)


def dumps_toml(data: dict[str, Any]) -> str:
    """Serialize a TOML 1.0 document with standard ``[table]`` / ``[table.subtable]`` headers."""
    lines: list[str] = []
    _emit_toml_table(lines, (), data)
    return ("\n".join(lines) + "\n") if lines else ""


def _no_literal_credentials(value: Any) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            compact = re.sub(r"[^a-z0-9]", "", key.lower())
            if compact == "envhttpheaders":
                if not isinstance(child, dict) or not all(
                    isinstance(hk, str)
                    and hk
                    and isinstance(hv, str)
                    and _ENV_VAR_NAME_RE.fullmatch(hv) is not None
                    for hk, hv in child.items()
                ):
                    raise ValueError("environment_seed_credential_unsupported")
                continue
            if compact in {"httpheaders", "headers", "authorization", "bearertoken", "experimentalbearertoken"} and child:
                raise ValueError("environment_seed_credential_unsupported")
            if (compact.endswith(("apikey", "accesstoken", "refreshtoken", "password", "clientsecret", "authorization"))
                    and isinstance(child, str) and _ENV_VAR_REF_RE.fullmatch(child) is None):
                raise ValueError("environment_seed_credential_unsupported")
            _no_literal_credentials(child)
    elif isinstance(value, list):
        for child in value:
            _no_literal_credentials(child)


def codex_seed(path: Path) -> tuple[bytes | None, list[str]]:
    if file_metadata(path) is None:
        return None, []
    try:
        raw = protocol_json.read_bytes(path, follow_symlinks=False)
        data = tomllib.loads(raw.decode())
    except (OSError, ValueError) as exc:
        raise ValueError("environment_seed_unreadable") from exc
    native_servers = data.get("mcp_servers", {})
    if not isinstance(native_servers, dict) or not all(isinstance(k,str) and k for k in native_servers):
        raise ValueError("environment_seed_unreadable")
    names = sorted(native_servers)
    altered = "mcp_servers" in data or "projects" in data
    data.pop("mcp_servers", None)
    data.pop("projects", None)
    _no_literal_credentials(data)
    if altered:
        raw = dumps_toml(data).encode("utf-8")
        tomllib.loads(raw.decode("utf-8"))
    return raw, names


def plan_seeds(root: Path, home: Path, state: Path, env_id: str, previous: dict[str, Any], marker: dict[str, Any],
               data: dict[str, Any], source: Path) -> dict[Path, bytes]:
    from .agent_env import _bytes, _directory
    from .agent_env_adapters import check_native_path
    check_native_path(env_id, source)
    seeds: dict[str, bytes] = {}
    changes: dict[Path, bytes] = {}
    if previous:
        for key in ("seeds", "seeded_projects", "codex_seed_record", "version", "codex_settings", "credential_source"):
            if key in previous and (key != "version" or previous[key] >= 3):
                marker[key] = previous[key]
    elif env_id == "claude_code":
        seeds[".claude.json"] = wire({"hasCompletedOnboarding": True, "projects": {}})
        marker["seeded_projects"] = []
    elif env_id == "codex_cli":
        value, names = codex_seed(source / "config.toml")
        if value is not None:
            seeds["config.toml"] = value
        marker.update(version=7, codex_settings={}, credential_source={"mode": "per-home"},
                      codex_seed_record={"revision": "C", "native_mcp_servers": names})
    elif env_id == "pi":
        for name in ("settings.json", "models.json"):
            src = source / name
            if file_metadata(src) is not None:
                raw = protocol_json.read_bytes(src, follow_symlinks=False)
                _no_literal_credentials(protocol_json.loads(raw))
                seeds[name] = raw
    elif env_id == "muse":
        seeds.update(data.get("muse_seeds", {}))
    providers = data.get("providers", {})
    provider_state = state / "provider-pin"
    old_digest = _bytes(provider_state)
    if providers.get(env_id) or old_digest:
        digest = hashlib.sha256(wire(providers.get(env_id, {}))).hexdigest().encode()
        if previous:
            try:
                receipt = protocol_json.loads(old_digest or b"")
            except protocol_json.ProtocolJSONError as exc:
                raise ValueError("environment_provider_config_conflict") from exc
            native_name = {"opencode": "opencode.json", "codex_cli": "config.toml", "pi": "models.json"}.get(env_id)
            if (not native_name or not isinstance(receipt, dict) or set(receipt) != {"policy", "native_sha256"}
                    or receipt["policy"] != digest.decode()):
                raise ValueError("environment_provider_config_conflict")
            _directory(root, (home / native_name).parent)
            contents = _bytes(home / native_name)
            if contents is None or hashlib.sha256(contents).hexdigest() != receipt["native_sha256"]:
                raise ValueError("environment_provider_config_conflict")
        else:
            from .agent_models import provider_files
            generated = provider_files(data, env_id, seeds)
            native_name = {"opencode": "opencode.json", "codex_cli": "config.toml", "pi": "models.json"}[env_id]
            if set(generated) != {native_name}:
                raise ValueError("environment_provider_config_conflict")
            seeds.update(generated)
            changes[provider_state] = wire({"policy": digest.decode(),
                                          "native_sha256": hashlib.sha256(generated[native_name]).hexdigest()})
    if env_id == "claude_code":
        form = marker["surfaces"].get("root-context", {}).get("form")
        cwd = str(Path.cwd())
        scoped = marker.get("seeded_projects", [])
        if not previous or (form == "referenced" and cwd not in scoped):
            config_path = home / ".claude.json"
            existing = _bytes(config_path) if previous else None
            doc: dict[str,Any] = protocol_json.loads(existing) if existing else {"hasCompletedOnboarding": True, "projects": {}}
            # A running vendor may have extended its file with sensitive
            # members. Never stage or back up those bytes in a transaction.
            if set(doc) - {"hasCompletedOnboarding", "projects"} or not isinstance(doc.get("projects"), dict):
                raise ValueError("environment_seed_unreadable")
            for props in doc["projects"].values():
                if not isinstance(props, dict) or any(k not in {"hasTrustDialogAccepted", "hasClaudeMdExternalIncludesApproved"}
                                                     or type(v) is not bool for k, v in props.items()):
                    raise ValueError("environment_seed_unreadable")
            props = doc["projects"].setdefault(cwd, {})
            props["hasTrustDialogAccepted"] = True
            if form == "referenced":
                props["hasClaudeMdExternalIncludesApproved"] = True
            marker["seeded_projects"] = sorted(set(scoped) | {cwd})
            if previous:
                changes[config_path] = wire(doc)
            else:
                seeds[".claude.json"] = wire(doc)
    if not previous:
        marker["seeds"] = sorted(seeds)
        for rel, raw in seeds.items():
            path = home / rel
            _directory(root, path.parent)
            if file_metadata(path) is not None:
                raise ValueError("environment_surface_unmanaged_conflict")
            changes[path] = raw
    return changes


def seed_status(marker: dict[str, Any]) -> dict[str, Any]:
    record = marker.get("codex_seed_record")
    if "codex_seed_record" in marker and (not isinstance(record, dict) or
            set(record) != {"revision","native_mcp_servers"} or record["revision"] not in ("A","B","C") or
            not isinstance(record["native_mcp_servers"],list) or
            not all(isinstance(n,str) and n for n in record["native_mcp_servers"])):
        raise ValueError("environment_marker_unreadable")
    revision = record["revision"] if record is not None else None
    names = record["native_mcp_servers"] if record is not None else []
    warning: str | None = None
    if record is None or (revision == "A" and names):
        warning = "mcp_seed_unstripped"
    elif names and revision in {"B","C"}:
        warning = "mcp_native_servers_not_inherited"
    return {"shipped_revision":"C", "recorded_revision":revision, "native_mcp_servers":names,
            "diagnostic":warning, "reprovision_recommended": warning == "mcp_seed_unstripped"}


def report_seed(info: dict[str, Any]) -> None:
    from .terminal import terminal_text
    import sys
    warning = info["diagnostic"]
    if not warning:
        return
    names = ", ".join(info["native_mcp_servers"])
    hint = " (re-provision to exclude inherited servers)" if info["reprovision_recommended"] else ""
    print(terminal_text(warning + (": " + names if names else "") + hint), file=sys.stderr)
    if info["recorded_revision"] == "A":
        print(terminal_text("mcp_native_servers_ungoverned: " + names), file=sys.stderr)
