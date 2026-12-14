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
_LEGACY_GUARDRAIL_PROVIDER_ID_RE = re.compile(
    r"^(?:csk[_-]gateway|"
    r"(?:[a-z0-9_-]+[_-])?guardrails?(?:[_-][a-z0-9_-]+)?|"
    r"(?:legacy|foreign|managed|corp)[_-](?:gateway|guardrail|proxy)(?:[_-][a-z0-9_-]+)?)$"
)
_LEGACY_GUARDRAIL_NAME_MARKERS = ("guardrail", "managedgateway")
_LEGACY_GUARDRAIL_HEADER_PREFIXES = ("x-csk-cap", "x-guardrail-", "x-llm-guardrail-")
_PI_ACTIVE_MODE_RECEIPT_KEYS = frozenset(
    {
        "mode",
        "policy",
        "native_sha256",
        "baseline_exists",
        "baseline_sha256",
        "baseline_backup",
        "baseline_receipt",
    }
)


def _toml_escape_string(value: str) -> str:
    # JSON escapes U+0000..U+001F, '"' and '\\'; TOML 1.0 basic strings also
    # forbid unescaped U+007F (DEL), so escape it as \u007f.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.fullmatch(key):
        return key
    return _toml_escape_string(key)


def _toml(value: Any) -> str:
    if isinstance(value, str):
        return _toml_escape_string(value)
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


def _is_legacy_guardrail_provider_table(provider_id: str, entry: Any) -> bool:
    """Return whether a Codex ``model_providers.<id>`` table is a recognized legacy guardrail block."""
    if not isinstance(provider_id, str) or not isinstance(entry, dict):
        return False
    base_url = entry.get("base_url")
    has_base_url = isinstance(base_url, str) and bool(base_url.strip())
    if _LEGACY_GUARDRAIL_PROVIDER_ID_RE.fullmatch(provider_id.lower()) is not None:
        if has_base_url or any(
            key in entry for key in ("wire_api", "name", "http_headers", "env_http_headers", "requires_openai_auth")
        ):
            return True
    name = entry.get("name")
    if has_base_url and isinstance(name, str):
        normalized_name = re.sub(r"[^a-z0-9]", "", name.lower())
        if any(marker in normalized_name for marker in _LEGACY_GUARDRAIL_NAME_MARKERS):
            return True
    headers = entry.get("http_headers")
    if has_base_url and isinstance(headers, dict) and headers:
        if all(
            isinstance(hk, str) and hk.lower().startswith(_LEGACY_GUARDRAIL_HEADER_PREFIXES)
            for hk in headers
        ):
            return True
    return False


def _strip_legacy_guardrail_blocks(data: dict[str, Any]) -> bool:
    """Structurally strip recognized legacy foreign guardrail blocks from parsed Codex TOML."""
    providers = data.get("model_providers")
    if not isinstance(providers, dict):
        return False
    stripped_ids: set[str] = set()
    for provider_id, entry in list(providers.items()):
        if _is_legacy_guardrail_provider_table(provider_id, entry):
            providers.pop(provider_id, None)
            stripped_ids.add(provider_id)
    if not stripped_ids:
        return False
    if not providers:
        data.pop("model_providers", None)
    selected_provider = data.get("model_provider")
    if isinstance(selected_provider, str) and selected_provider in stripped_ids:
        data.pop("model_provider", None)
    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for profile_entry in profiles.values():
            if isinstance(profile_entry, dict):
                prof_provider = profile_entry.get("model_provider")
                if isinstance(prof_provider, str) and prof_provider in stripped_ids:
                    profile_entry.pop("model_provider", None)
    return True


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
    if _strip_legacy_guardrail_blocks(data):
        altered = True
    _no_literal_credentials(data)
    if altered:
        raw = dumps_toml(data).encode("utf-8")
        tomllib.loads(raw.decode("utf-8"))
    return raw, names


def _is_valid_direct_receipt(receipt: Any) -> bool:
    if not isinstance(receipt, dict):
        return False
    keys = set(receipt.keys())
    if keys == {"policy", "native_sha256"}:
        return isinstance(receipt["policy"], str) and isinstance(receipt["native_sha256"], str)
    if keys == {"mode", "policy", "native_sha256"} and receipt.get("mode") == "direct":
        return isinstance(receipt["policy"], str) and isinstance(receipt["native_sha256"], str)
    return False


def _plan_pi_crash_reconciliation(
    *,
    root: Path,
    home: Path,
    state: Path,
    provider_state: Path,
    receipt: dict[str, Any],
    expected_policy: str,
    has_profile_providers: bool,
    changes: dict[Path, bytes | None],
) -> None:
    """Plan transactional crash-reconciliation from stale ``pi`` gateway/local state back to ``direct``."""
    from .agent_env import _bytes, _directory

    if set(receipt.keys()) != _PI_ACTIVE_MODE_RECEIPT_KEYS:
        raise ValueError("environment_provider_config_conflict")
    baseline_exists = receipt["baseline_exists"]
    active_sha = receipt["native_sha256"]
    baseline_sha = receipt["baseline_sha256"]
    baseline_backup = receipt["baseline_backup"]
    baseline_receipt = receipt["baseline_receipt"]

    if type(baseline_exists) is not bool or not isinstance(active_sha, str) or not active_sha:
        raise ValueError("environment_provider_config_conflict")

    models_path = home / "models.json"
    _directory(root, models_path.parent)
    current_bytes = _bytes(models_path)
    if current_bytes is not None:
        current_sha = hashlib.sha256(current_bytes).hexdigest()
        allowed_shas = {active_sha}
        if isinstance(baseline_sha, str):
            allowed_shas.add(baseline_sha)
        if current_sha not in allowed_shas:
            raise ValueError("environment_provider_config_conflict")

    if baseline_exists:
        if (
            not isinstance(baseline_sha, str)
            or not baseline_sha
            or not isinstance(baseline_backup, str)
            or not baseline_backup
            or "/" in baseline_backup
            or "\\" in baseline_backup
            or baseline_backup in {".", ".."}
        ):
            raise ValueError("environment_provider_config_conflict")
        backup_path = state / baseline_backup
        baseline_bytes = _bytes(backup_path)
        if baseline_bytes is None or hashlib.sha256(baseline_bytes).hexdigest() != baseline_sha:
            raise ValueError("environment_provider_config_conflict")
        if current_bytes != baseline_bytes:
            changes[models_path] = baseline_bytes
        changes[backup_path] = None
    else:
        if baseline_sha is not None or baseline_backup is not None:
            raise ValueError("environment_provider_config_conflict")
        if current_bytes is not None:
            changes[models_path] = None

    if baseline_receipt is not None:
        if (
            not baseline_exists
            or not _is_valid_direct_receipt(baseline_receipt)
            or baseline_receipt["policy"] != expected_policy
            or baseline_receipt["native_sha256"] != baseline_sha
        ):
            raise ValueError("environment_provider_config_conflict")
        changes[provider_state] = wire(baseline_receipt)
    else:
        if has_profile_providers:
            raise ValueError("environment_provider_config_conflict")
        changes[provider_state] = None


def _plan_codex_gui_crash_reconciliation(
    *,
    root: Path,
    home: Path,
    state: Path,
    changes: dict[Path, bytes | None],
) -> tuple[bool, bytes | None]:
    """Plan transactional crash-reconciliation for a stale Codex Desktop gateway ``config.toml`` pin.

    Returns ``(reconciled, effective_config_bytes)`` without mutating disk directly.
    """
    from .agent_env import _bytes, _directory

    receipt_path = state / "codex-gui-provider-pin.json"
    backup_path = state / "codex-config.toml.direct-baseline"
    raw_receipt = _bytes(receipt_path)
    if raw_receipt is None:
        return False, None
    try:
        receipt = protocol_json.loads(raw_receipt)
    except protocol_json.ProtocolJSONError as exc:
        raise ValueError("environment_provider_config_conflict") from exc
    if not isinstance(receipt, dict) or receipt.get("kind") != "codex-gui-provider-pin/1":
        raise ValueError("environment_provider_config_conflict")
    baseline_exists = receipt.get("baseline_exists")
    active_sha = receipt.get("active_sha256")
    baseline_sha = receipt.get("baseline_sha256")
    if type(baseline_exists) is not bool or not isinstance(active_sha, str) or not active_sha:
        raise ValueError("environment_provider_config_conflict")

    config_path = home / "config.toml"
    _directory(root, config_path.parent)
    current_bytes = _bytes(config_path)
    if current_bytes is not None:
        current_sha = hashlib.sha256(current_bytes).hexdigest()
        allowed_shas = {active_sha}
        if isinstance(baseline_sha, str) and baseline_sha:
            allowed_shas.add(baseline_sha)
        if current_sha not in allowed_shas:
            raise ValueError("environment_provider_config_conflict")

    changes[receipt_path] = None
    if baseline_exists:
        if not isinstance(baseline_sha, str) or not baseline_sha:
            raise ValueError("environment_provider_config_conflict")
        baseline_bytes = _bytes(backup_path)
        if baseline_bytes is None or hashlib.sha256(baseline_bytes).hexdigest() != baseline_sha:
            raise ValueError("environment_provider_config_conflict")
        if current_bytes != baseline_bytes:
            changes[config_path] = baseline_bytes
        changes[backup_path] = None
        return True, baseline_bytes

    if current_bytes is not None:
        changes[config_path] = None
    if _bytes(backup_path) is not None:
        changes[backup_path] = None
    return True, None


def plan_seeds(root: Path, home: Path, state: Path, env_id: str, previous: dict[str, Any], marker: dict[str, Any],
               data: dict[str, Any], source: Path) -> dict[Path, bytes | None]:
    from .agent_env import _bytes, _directory
    from .agent_env_adapters import check_native_path
    check_native_path(env_id, source)
    seeds: dict[str, bytes] = {}
    changes: dict[Path, bytes | None] = {}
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
    codex_gui_reconciled = False
    codex_gui_restored_bytes: bytes | None = None
    if previous and env_id == "codex_cli":
        codex_gui_reconciled, codex_gui_restored_bytes = _plan_codex_gui_crash_reconciliation(
            root=root,
            home=home,
            state=state,
            changes=changes,
        )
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
            if not native_name or not isinstance(receipt, dict):
                raise ValueError("environment_provider_config_conflict")
            if env_id == "pi" and "mode" in receipt:
                mode = receipt.get("mode")
                if mode == "direct":
                    if (
                        not _is_valid_direct_receipt(receipt)
                        or receipt["policy"] != digest.decode()
                    ):
                        raise ValueError("environment_provider_config_conflict")
                    _directory(root, (home / native_name).parent)
                    contents = _bytes(home / native_name)
                    if contents is None or hashlib.sha256(contents).hexdigest() != receipt["native_sha256"]:
                        raise ValueError("environment_provider_config_conflict")
                elif mode in {"gateway", "local"}:
                    _plan_pi_crash_reconciliation(
                        root=root,
                        home=home,
                        state=state,
                        provider_state=provider_state,
                        receipt=receipt,
                        expected_policy=digest.decode(),
                        has_profile_providers=bool(providers.get(env_id)),
                        changes=changes,
                    )
                else:
                    raise ValueError("environment_provider_config_conflict")
            else:
                if (set(receipt) != {"policy", "native_sha256"}
                        or receipt["policy"] != digest.decode()):
                    raise ValueError("environment_provider_config_conflict")
                _directory(root, (home / native_name).parent)
                contents = (
                    codex_gui_restored_bytes
                    if env_id == "codex_cli" and codex_gui_reconciled
                    else _bytes(home / native_name)
                )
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
