"""Manager-owned home layouts and launch channels."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import hashlib
import json
import os
import stat
import sys
import tomllib

from . import protocol_json
from .identifiers import is_valid_identifier
from .terminal import TerminalWriter


@dataclass(frozen=True)
class Adapter:
    executable: str
    root: str
    skills: str | None
    variable: str | None
    version: str
    effort_flag: str
    yolo_flag: str | None
    model_flag: str = "--model"


ADAPTERS = {
    "claude_code": Adapter("claude", "CLAUDE.md", "skills", "CLAUDE_CONFIG_DIR", "2.1.261", "--effort", "--dangerously-skip-permissions"),
    "codex_cli": Adapter("codex", "AGENTS.md", "skills", "CODEX_HOME", "0.153.2", "-c", "--dangerously-bypass-approvals-and-sandbox"),
    "opencode": Adapter("opencode", "AGENTS.md", None, "XDG_CONFIG_HOME", "docs", "--variant", None),
    "pi": Adapter("pi", "AGENTS.md", "skills", "PI_CODING_AGENT_DIR", "0.84.2", "--thinking", None),
    "muse": Adapter("muse", "config/muse/AGENTS.md", "data/muse/skills", None, "1.4.8", "--reasoning-effort", "--yolo"),
    "antigravity": Adapter("agy", "config/AGENTS.md", "config/skills", None, "1.5.16", "--effort", "--dangerously-skip-permissions"),
}
HARNESS_ALIASES: dict[str, str] = {
    "claude": "claude_code",
    "claude-code": "claude_code",
    "claude_code": "claude_code",
    "codex": "codex_cli",
    "codex-cli": "codex_cli",
    "codex_cli": "codex_cli",
    "antigravity": "antigravity",
    "agy": "antigravity",
    "opencode": "opencode",
    "pi": "pi",
    "muse": "muse",
}
HARNESS_SHORT_NAMES: dict[str, str] = {
    "claude_code": "claude",
    "codex_cli": "codex",
    "antigravity": "antigravity",
    "opencode": "opencode",
    "pi": "pi",
    "muse": "muse",
}


def resolve_harness_id(name: str) -> str:
    """Resolve a short or canonical harness name to its internal adapter key."""
    resolved = HARNESS_ALIASES.get(name)
    if resolved is None:
        raise ValueError("environment_unsupported")
    return resolved
PROMPT_CHANNELS = {
    "claude_code": [
        {"kind": "flag", "semantics": "append", "flag": "--append-system-prompt-file", "argument": "path"},
        {"kind": "flag", "semantics": "replace", "flag": "--system-prompt-file", "argument": "path"},
    ],
    "codex_cli": [{"kind": "config-key", "semantics": "replace", "key": "model_instructions_file"}],
    "pi": [
        {"kind": "flag", "semantics": "append", "flag": "--append-system-prompt", "argument": "path"},
        {"kind": "file", "semantics": "append", "filename": "APPEND_SYSTEM.md"},
        {"kind": "file", "semantics": "replace", "filename": "SYSTEM.md"},
    ],
}


def home_env(env_id: str, home: Path) -> dict[str, str]:
    if env_id == "muse":
        result = {"XDG_" + k.upper() + "_HOME": str(home / k) for k in ("config", "data", "state", "cache")}
        result["TBH_CREDENTIAL_BACKEND"] = "file"
        return result
    if env_id == "antigravity":
        return {"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "true"}
    variable = ADAPTERS[env_id].variable
    assert variable is not None
    return {variable: str(home.parent if env_id == "opencode" else home)}


def tree_hash(files: dict[str, bytes]) -> str:
    h = hashlib.sha256(b"curator-content-v2\0")
    for name, value in sorted(files.items()):
        path = name.encode()
        h.update(b"F" + len(path).to_bytes(8, "big") + path + len(value).to_bytes(8, "big"))
        h.update(value)
    return "sha256:" + h.hexdigest()


def wire(value: object) -> bytes:
    return protocol_json.canonical_bytes(value) + b"\n"


def write_wire_json(raw: bytes) -> None:
    """Preserve protocol bytes on pipes and keep terminal controls inside JSON escapes."""
    stream = sys.stdout
    if stream.isatty():
        document = json.dumps(json.loads(raw), ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        stream.write(document + ("\n" if raw.endswith(b"\n") else ""))
        return
    binary = getattr(stream, "buffer", None)
    if binary is not None:
        binary.write(raw)
    else:
        # Embedders can supply a text-only stream instead of a file descriptor.
        target = stream.stream if isinstance(stream, TerminalWriter) else stream
        target.write(raw.decode("utf-8"))


def mcp_file(env_id: str, servers: dict[str, Any]) -> tuple[str, bytes, dict[str, Any]]:
    native: dict[str, dict[str, Any]] = {}
    lines: list[str] = []
    for name, spec in sorted(servers.items()):
        if not is_valid_identifier(name):
            raise ValueError("context_mcp_invalid")
        table = json.dumps(name) if "." in name else name
        transport = spec.get("transport", spec.get("type", "stdio"))
        if transport == "stdio":
            command, args = spec["command"], spec.get("args", [])
            if env_id == "opencode":
                native[name] = {"command": [command, *args], "type": "local"}
            elif env_id == "antigravity":
                native[name] = {"args": args, "command": command}
            else:
                native[name] = {"args": args, "command": command, "type": "stdio"}
            lines.extend([f"[mcp_servers.{table}]", f"command = {json.dumps(command, ensure_ascii=False)}",
                          "args = [" + ", ".join(json.dumps(a, ensure_ascii=False) for a in args) + "]"])
        elif transport == "http":
            url = spec["url"]
            native[name] = {"url": url, "type": "remote" if env_id == "opencode" else "http"}
            lines.extend([f"[mcp_servers.{table}]", f"url = {json.dumps(url, ensure_ascii=False)}"])
        else:
            raise ValueError("context_mcp_invalid")
    if env_id == "claude_code":
        return ".agent-context/mcp/claude_code.json", wire({"mcpServers": native}), {
            "kind": "flag", "flag": "--mcp-config", "argument": "path", "with": ["--strict-mcp-config"]}
    if env_id == "codex_cli":
        return "csk-mcp.config.toml", ("\n".join(lines) + "\n").encode(), {
            "kind": "flag", "flag": "-p", "argument": "name", "name": "csk-mcp"}
    if env_id == "opencode":
        return ".agent-context/mcp/opencode.json", wire({"mcp": native}), {"kind": "variable", "variable": "OPENCODE_CONFIG"}
    if env_id == "antigravity":
        return "config/mcp_config.json", wire({"mcpServers": native}), {"kind": "file", "filename": "config/mcp_config.json"}
    raise ValueError("environment_mcp_unsupported")


def native_path(env_id: str) -> Path:
    native = Path.home()
    return {
        "claude_code": native / ".claude", "codex_cli": native / ".codex",
        "pi": native / ".pi" / "agent", "muse": Path(os.environ.get("XDG_CONFIG_HOME") or native / ".config") / "muse",
        "antigravity": native / ".gemini", "opencode": Path(os.environ.get("XDG_CONFIG_HOME") or native / ".config") / "opencode",
    }[env_id]


def check_native_path(env_id: str, source: Path | None = None) -> None:
    source = source or native_path(env_id)
    if not source.is_absolute() or ".." in source.parts:
        raise ValueError("environment_seed_unreadable")
    # The OS may route the user's home through a mount. Only the home itself
    # and components below it may serve as a native provider root.
    anchor = Path.home() if source.is_relative_to(Path.home()) else Path(source.anchor)
    current = anchor
    for part in ("", *source.relative_to(anchor).parts):
        current /= part
        info = file_metadata(current)
        if info is None:
            return
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("environment_seed_unreadable")


def file_metadata(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def credential_policy(env_id: str, name: str, knobs: dict[str, Any], source: Path | None = None) -> tuple[dict[str, Any], Path | None, dict[str, Any] | None]:
    from . import agent_config

    mac_claude = env_id == "claude_code" and sys.platform == "darwin"
    iso_prof = agent_config.lookup_profile_map(knobs.get("isolation"), name)
    store_prof = agent_config.lookup_profile_map(knobs.get("credential_store"), name)
    source_prof = agent_config.lookup_profile_map(knobs.get("credential_source"), name)
    iso = (iso_prof if isinstance(iso_prof, dict) else {}).get(env_id, "isolated" if mac_claude else "shared")
    selection = (store_prof if isinstance(store_prof, dict) else {}).get(env_id, "native")
    selected_source = (source_prof if isinstance(source_prof, dict) else {}).get(env_id, "per-home")
    if selected_source != "per-home":
        if selection != "native":
            raise ValueError("environment_credential_store_unsupported")
        raise ValueError("credential_injection_unavailable")
    if selection == "keychain" and sys.platform != "darwin":
        raise ValueError("environment_credential_store_unsupported")
    if iso not in {"shared", "isolated"} or selection not in {"native", "file", "keychain"}:
        raise ValueError("environment_credential_unsupported")
    strategy, backend, rel = "file-link", "file", "auth.json"
    store = None
    source = source or native_path(env_id)
    check_native_path(env_id, source)
    if mac_claude:
        if iso == "shared":
            raise ValueError("environment_shared_unsupported")
        strategy, backend = "per-home-keychain", "keychain"
    elif env_id == "claude_code":
        rel = ".credentials.json"
    elif env_id == "opencode":
        if iso == "isolated":
            raise ValueError("environment_isolated_unsupported")
        strategy, backend = "ambient", "ambient"
    elif env_id == "codex_cli":
        configured = "file"
        config = source / "config.toml"
        config_info = file_metadata(config)
        if config_info is not None:
            if not stat.S_ISREG(config_info.st_mode) or config_info.st_nlink != 1:
                raise ValueError("environment_seed_unreadable")
            try:
                configured = tomllib.loads(protocol_json.read_bytes(config, follow_symlinks=False).decode()).get(
                    "cli_auth_credentials_store", "file")
            except (OSError, ValueError) as exc:
                raise ValueError("environment_seed_unreadable") from exc
        if configured not in ("file", "keyring", "auto"):
            raise ValueError("environment_credential_unsupported")
        if selection != "native":
            wanted = "keyring" if selection == "keychain" else "file"
            if iso == "shared" and configured != wanted:
                raise ValueError("environment_credential_conflict")
            configured = wanted
            store = {"selection": selection, "config_overrides": {"cli_auth_credentials_store": configured}}
        if configured not in ("file", "keyring", "auto"):
            raise ValueError("environment_credential_unsupported")
        if configured != "file" and iso == "isolated":
            raise ValueError("environment_isolated_unsupported")
        if configured == "keyring":
            backend, strategy = "keychain", "keyring-preferred"
    elif env_id == "muse":
        rel, store = "config/muse/auth.json", {"selection": "file"}
    elif env_id == "antigravity":
        rel, store = "antigravity-cli/antigravity-oauth-token", {"selection": "file"}
    if selection != "native" and (env_id not in {"codex_cli", "muse", "antigravity"} or
                                   env_id != "codex_cli" and selection == "keychain"):
        raise ValueError("environment_credential_store_unsupported")
    record = dict(isolation=iso, strategy=strategy, backend=backend, backend_version=ADAPTERS[env_id].version,
                  source_role="native" if iso == "shared" else "managed", provenance="provisioned")
    if strategy not in {"per-home-keychain", "ambient"}:
        record["path"] = rel
    link = None
    if iso == "shared" and backend == "file":
        link = source / ("auth.json" if env_id == "muse" else rel)
    return record, link, store


def login_readiness(home: Path, record: dict[str, Any], link: Path | None, store: dict[str, Any] | None) -> dict[str, Any]:
    backend = record["backend"]
    local = record["isolation"] == "isolated"
    detail = dict(source="per-home" if local else "native", store=(store or {}).get("selection", "native"),
                  backend=backend, session="caller", reason="unqualified-backend")
    login = "unknown"
    if backend == "ambient":
        detail.update(source="ambient", backend="unknown", reason="ambient")
    elif backend == "file":
        try:
            meta = file_metadata(link or home / record["path"])
            if meta is None:
                login, detail["reason"] = "absent", "candidate-absent"
            elif not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                detail["reason"] = "untrusted-home"
            elif meta.st_size == 0:
                detail["reason"] = "empty-file"
            else:
                login, detail["reason"] = "present", "candidate-present"
        except OSError:
            detail["reason"] = "metadata-unavailable"
    return {"login": login, "login_detail": detail}


def codex_overrides(fragment: dict[str, Any]) -> dict[str,str]:
    """Validate transport agreement before turning the selected store into one argv override."""
    revision = fragment["fragment"]
    store = fragment.get("credential_store", {})
    settings = fragment.get("codex_settings", {})
    if revision in {f"launch-env-fragment-v{i}" for i in (1,2,3,4)}:
        if settings:
            raise ValueError("codex_settings_delivery_conflict")
        return dict(store.get("config_overrides", {}))
    if "config_overrides" in store:
        raise ValueError("codex_settings_delivery_conflict")
    if fragment["environment"] != "codex_cli":
        if settings:
            raise ValueError("codex_settings_delivery_conflict")
        return {}
    choice = store.get("selection", "native")
    expected = {"file":{"cli_auth_credentials_store":"file"}, "keychain":{"cli_auth_credentials_store":"keyring"}, "native":{}}
    if choice not in expected or settings != expected[choice]:
        raise ValueError("codex_settings_delivery_conflict")
    return dict(settings)
