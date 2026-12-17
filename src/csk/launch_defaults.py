"""Canonical operator launch-defaults store (schema v2) for ~/.cocoaskills/launch-defaults.json."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Literal
import unicodedata

from . import exit_codes, identifiers, locking, protocol_json, transactions
from .agent_env_adapters import ADAPTERS, HARNESS_ALIASES

SCHEMA_VERSION = 2
LAUNCH_DEFAULTS_FILENAME = "launch-defaults.json"

# Exact 6-harness scope (never includes gemini).
CANONICAL_HARNESS_IDS: frozenset[str] = frozenset(ADAPTERS.keys())

PermissionValue = Literal["prompt", "bypass"]
RuntimePermissionMode = Literal["native", "yolo"]

_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_MODEL_TOKEN_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./:@+\-]*")

DESTRUCTIVE_BYPASS_ENV_VARS: frozenset[str] = frozenset(
    {
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
    }
)

MANAGED_PROXY_ENV_VARS: frozenset[str] = frozenset(
    {
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "SOCKS_PROXY",
        "socks_proxy",
        "NO_PROXY",
        "no_proxy",
    }
)

# Explicitly permitted safe launch environment variables (non-secret, non-routing,
# never CLAUDE_*, loader, CA, proxy, or credential variables).
SAFE_LAUNCH_ENV_NAMES: frozenset[str] = frozenset(
    {
        "BASH_MAX_OUTPUT_LENGTH",
        "BASH_DEFAULT_TIMEOUT_MS",
        "BASH_MAX_TIMEOUT_MS",
        "MAX_THINKING_TOKENS",
        "MAX_MCP_OUTPUT_TOKENS",
        "MCP_TIMEOUT",
        "MCP_TOOL_TIMEOUT",
        "DISABLE_TELEMETRY",
        "DISABLE_ERROR_REPORTING",
        "DISABLE_AUTOUPDATER",
        "DISABLE_COST_WARNINGS",
        "DISABLE_NON_ESSENTIAL_MODEL_CALLS",
        "NO_COLOR",
        "FORCE_COLOR",
        "COLORTERM",
        "TERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "TOKENIZERS_PARALLELISM",
        "TOKENIZER_THREADS",
    }
)

_RESERVED_ENV_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "PYTHON",
    "NODE_",
    "NPM_",
    "YARN_",
    "PNPM_",
    "PIP_",
    "UV_",
    "CARGO_",
    "RUSTUP_",
    "RUBY",
    "PERL",
    "JAVA_",
    "_JAVA_",
    "CSK_",
    "GIT_",
    "XDG_",
    "SSL_",
    "TLS_",
    "OPENSSL_",
    "DENO_",
    "BUN_",
    "CGO_",
    "CURL_",
    "REQUESTS_",
    "SSH_",
    "GPG_",
    "BASH_FUNC_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_",
    "CLAUDE_",
    "CODEX_",
    "OPENCODE_",
    "PI_",
    "MUSE_",
    "AGY_",
    "TBH_",
    "LLAMA_",
    "OLLAMA_",
    "OPENROUTER_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "GH_",
    "GITHUB_",
    "GITLAB_",
)

_RESERVED_ENV_NAMES: frozenset[str] = frozenset(
    {
        "HOME",
        "PATH",
        "PWD",
        "SHELL",
        "ENV",
        "BASH_ENV",
        "BASH_LOADABLES_PATH",
        "ZDOTDIR",
        "FPATH",
        "CDPATH",
        "IFS",
        "PROMPT_COMMAND",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "MANPAGER",
        "LESSOPEN",
        "LESSCLOSE",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "SHINIT",
        "FCEDIT",
        "MAIL",
        "MAILPATH",
        "COMSPEC",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "COMMONPROGRAMFILES",
        "HOMEDRIVE",
        "HOMEPATH",
        "PSMODULEPATH",
        "TMP",
        "TEMP",
        "TMPDIR",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "LOCPATH",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "NLSPATH",
        "TZDIR",
        "CLASSPATH",
        "__PYVENV_LAUNCHER__",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
        "JDK_JAVA_OPTIONS",
        "GODEBUG",
        "CGO_CFLAGS",
        "CC",
        "CXX",
        "MAKEFLAGS",
        "SUDO_ASKPASS",
        "KUBECONFIG",
        "DOCKER_HOST",
        "NETRC",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "BUN_TLS_REJECT_UNAUTHORIZED",
        "OPENROUTER_BASE_URL",
        "OLLAMA_HOST",
        "BASE_URL",
        "ENDPOINT",
        "PROXY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "SOCKS_PROXY",
        "SOCKS5_PROXY",
        "GOENV",
        "GOPATH",
        "GOROOT",
        "GOCACHE",
        "GOMODCACHE",
        "GOPROXY",
        "GONOPROXY",
        "GOSUMDB",
        "GOFLAGS",
        "GOBIN",
        "GOTOOLCHAIN",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "PI_CODING_AGENT_DIR",
        "OPENCODE_CONFIG",
        "OPENCODE_CONFIG_DIR",
        "OPENCODE_CONFIG_CONTENT",
        "TBH_CREDENTIAL_BACKEND",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
        "CA_BUNDLE",
        "AWS_CA_BUNDLE",
        "GIT_SSL_CAPATH",
        "PIP_CERT",
        "CARGO_HTTP_CAINFO",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "KEY",
    }
)

_RESERVED_ENV_SUFFIXES: tuple[str, ...] = (
    "_KEY",
    "_KEYS",
    "_BASE_URL",
    "_ENDPOINT",
    "_PROXY",
    "_CA_BUNDLE",
    "_CA_CERT",
    "_CA_CERTS",
    "_CERT_FILE",
    "_CERT_DIR",
)

_RESERVED_SECRET_SUBSTRINGS: tuple[str, ...] = (
    "APIKEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PRIVATEKEY",
    "CREDENTIAL",
)

_RESERVED_SECRET_TOKENS: frozenset[str] = frozenset(
    {
        "TOKEN",
        "TOKENS",
        "SECRET",
        "SECRETS",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "PASSPHRASE",
        "APIKEY",
        "CREDENTIAL",
        "CREDENTIALS",
        "AUTH",
        "BEARER",
        "COOKIE",
        "COOKIES",
        "JWT",
        "OAUTH",
        "PRIVATE",
    }
)

# Closed allowlist of benign non-privilege native CLI tail flags permitted in launch-defaults.json `args[]`.
ALLOWLISTED_NATIVE_TAIL: dict[str, frozenset[str]] = {
    "claude_code": frozenset(
        {
            "--verbose",
            "--debug",
            "--output-format",
            "--input-format",
            "--max-turns",
            "--max-budget-usd",
            "--fallback-model",
            "--continue",
            "--resume",
            "--ide",
            "--no-ide",
            "--print",
            "--effort",
            "--model",
            "--no-color",
            "--color",
            "--theme",
            "--quiet",
        }
    ),
    "codex_cli": frozenset(
        {
            "--model",
            "-m",
            "--search",
            "--color",
            "--no-color",
            "--verbose",
            "--quiet",
            "--json",
        }
    ),
    "opencode": frozenset(
        {
            "--model",
            "-m",
            "--variant",
            "--continue",
            "--session",
            "--verbose",
            "--quiet",
            "--no-color",
            "--color",
            "--print-logs",
            "--log-level",
        }
    ),
    "pi": frozenset(
        {
            "--model",
            "-m",
            "--thinking",
            "--verbose",
            "--quiet",
            "--no-color",
            "--color",
            "--theme",
            "--continue",
            "--resume",
            "--no-session",
        }
    ),
    "muse": frozenset(
        {
            "--model",
            "-m",
            "--reasoning-effort",
            "--effort",
            "--verbose",
            "--quiet",
            "--no-color",
            "--color",
            "--theme",
        }
    ),
    "antigravity": frozenset(
        {
            "--model",
            "-m",
            "--effort",
            "--verbose",
            "--quiet",
            "--no-color",
            "--color",
            "--theme",
        }
    ),
}

_VALUE_TAKING_TAIL_FLAGS: frozenset[str] = frozenset(
    {
        "--output-format",
        "--input-format",
        "--max-turns",
        "--max-budget-usd",
        "--fallback-model",
        "--resume",
        "--session",
        "--effort",
        "--model",
        "-m",
        "--color",
        "--theme",
        "--variant",
        "--log-level",
        "--thinking",
        "--reasoning-effort",
    }
)

_ALWAYS_FORBIDDEN_NATIVE_FLAGS: frozenset[str] = frozenset(
    {
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--dangerously-bypass-approvals-and-sandbox",
        "--yolo",
        "--full-auto",
        "--auto",
        "--permission-mode",
        "--approval-mode",
        "--ask-for-approval",
        "--sandbox",
        "--approve",
        "-a",
        "-s",
        "-y",
        "--settings",
        "--setting-sources",
        "--mcp-config",
        "--strict-mcp-config",
        "--system-prompt",
        "--system-prompt-file",
        "--append-system-prompt",
        "--append-system-prompt-file",
        "--bg",
        "--background",
        "--profile",
        "-p",
        "-c",
        "--config",
        "--gemini-dir",
        "--gemini_dir",
        "--remote-agent",
        "--remote-control",
    }
)

_ENTRY_FIELDS: frozenset[str] = frozenset(
    {"model", "effort", "permissions", "allow_destructive_bypass", "env", "args"}
)
_V1_ENTRY_FIELDS: frozenset[str] = frozenset({"model", "effort", "permissions"})


class LaunchDefaultsError(ValueError):
    """Typed error raised on invalid, unsafe, or policy-forbidden launch defaults."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        message = f"{code}: {detail}" if detail else code
        super().__init__(message)


@dataclass(frozen=True)
class LaunchDefaultsEntry:
    model: str | None = None
    effort: str | None = None
    permissions: PermissionValue | None = None
    allow_destructive_bypass: bool | None = None
    env: dict[str, str] = field(default_factory=dict)
    args: tuple[str, ...] = ()

    @property
    def runtime_permissions(self) -> RuntimePermissionMode | None:
        return permission_to_runtime_mode(self.permissions)

    def is_empty(self) -> bool:
        return (
            self.model is None
            and self.effort is None
            and self.permissions is None
            and self.allow_destructive_bypass is None
            and not self.env
            and not self.args
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.model is not None:
            out["model"] = self.model
        if self.effort is not None:
            out["effort"] = self.effort
        if self.permissions is not None:
            out["permissions"] = self.permissions
        if self.allow_destructive_bypass is not None:
            out["allow_destructive_bypass"] = self.allow_destructive_bypass
        if self.env:
            out["env"] = dict(sorted(self.env.items()))
        if self.args:
            out["args"] = list(self.args)
        return out


@dataclass(frozen=True)
class LaunchDefaultsStore:
    schema_version: int = SCHEMA_VERSION
    defaults: dict[str, LaunchDefaultsEntry] = field(default_factory=dict)
    profiles: dict[str, dict[str, LaunchDefaultsEntry]] = field(default_factory=dict)
    projects: dict[str, dict[str, LaunchDefaultsEntry]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "defaults": {
                harness: entry.to_dict()
                for harness, entry in sorted(self.defaults.items())
                if not entry.is_empty()
            },
        }
        profiles_out = {
            prof: {
                harness: entry.to_dict()
                for harness, entry in sorted(entries.items())
                if not entry.is_empty()
            }
            for prof, entries in sorted(self.profiles.items())
        }
        profiles_out = {prof: entries for prof, entries in profiles_out.items() if entries}
        if profiles_out:
            doc["profiles"] = profiles_out
        projects_out = {
            proj: {
                harness: entry.to_dict()
                for harness, entry in sorted(entries.items())
                if not entry.is_empty()
            }
            for proj, entries in sorted(self.projects.items())
        }
        projects_out = {proj: entries for proj, entries in projects_out.items() if entries}
        if projects_out:
            doc["projects"] = projects_out
        return doc


@dataclass(frozen=True)
class ResolvedLaunchDefaults:
    model: str | None = None
    effort: str | None = None
    permissions: PermissionValue | None = None
    allow_destructive_bypass: bool = False
    env: dict[str, str] = field(default_factory=dict)
    args: tuple[str, ...] = ()
    applied: bool = True

    @property
    def runtime_permissions(self) -> RuntimePermissionMode | None:
        return permission_to_runtime_mode(self.permissions)


def launch_defaults_path(csk_home: Path) -> Path:
    return csk_home / LAUNCH_DEFAULTS_FILENAME


def normalize_harness_id(name: str) -> str:
    """Normalize a short CLI alias or canonical adapter ID to the canonical 6-harness ID."""
    if not isinstance(name, str):
        raise LaunchDefaultsError("environment_unsupported", "harness name must be a string")
    resolved = HARNESS_ALIASES.get(name)
    if resolved is None or resolved not in CANONICAL_HARNESS_IDS:
        raise LaunchDefaultsError("environment_unsupported", f"unsupported harness {name!r}")
    return resolved


def normalize_permission_value(value: Any) -> PermissionValue:
    """Normalize CLI/v1 permission spelling ('native'/'yolo') or v2 spelling ('prompt'/'bypass')."""
    if not isinstance(value, str):
        raise LaunchDefaultsError("defaults_config_invalid", "permissions must be 'native'/'prompt' or 'yolo'/'bypass'")
    mapping: dict[str, PermissionValue] = {
        "native": "prompt",
        "prompt": "prompt",
        "yolo": "bypass",
        "bypass": "bypass",
    }
    normalized = mapping.get(value)
    if normalized is None:
        raise LaunchDefaultsError(
            "defaults_config_invalid",
            "permissions must be one of native, prompt, yolo, bypass",
        )
    return normalized


def permission_to_runtime_mode(value: str | None) -> RuntimePermissionMode | None:
    """Map canonical v2 ('prompt'/'bypass') or v1 ('native'/'yolo') permissions to runtime mode."""
    if value is None:
        return None
    if value in {"prompt", "native"}:
        return "native"
    if value in {"bypass", "yolo"}:
        return "yolo"
    raise LaunchDefaultsError("defaults_config_invalid", f"invalid permissions value {value!r}")


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in {"Cc", "Cs", "Cf", "Zl", "Zp"}
        for ch in value
    )


def is_reserved_env_name(name: str) -> bool:
    """Return True if ``name`` is reserved/forbidden for operator launch defaults."""
    upper = name.upper()
    # Generic CLAUDE_*, loader, CA, proxy, route, harness, and CSK_* prefixes are NEVER safe.
    if (
        upper.startswith(_RESERVED_ENV_PREFIXES)
        or upper.endswith(_RESERVED_ENV_SUFFIXES)
        or upper in _RESERVED_ENV_NAMES
    ):
        return True
    if upper in SAFE_LAUNCH_ENV_NAMES:
        return False
    scrubbed = upper.replace("TOKENIZERS", "").replace("TOKENIZER", "")
    if any(sub in scrubbed for sub in _RESERVED_SECRET_SUBSTRINGS):
        return True
    tokens = {tok for tok in upper.split("_") if tok}
    if tokens & _RESERVED_SECRET_TOKENS:
        return True
    return False


def validate_launch_env_entry(name: Any, value: Any) -> tuple[str, str]:
    """Validate a single operator launch-defaults env entry (name, value)."""
    if not isinstance(name, str) or _ENV_NAME_RE.fullmatch(name) is None:
        raise LaunchDefaultsError("defaults_config_invalid", "invalid environment variable name")
    if not isinstance(value, str) or len(value) > 4096 or _has_control_chars(value):
        raise LaunchDefaultsError("defaults_config_invalid", f"invalid value for environment variable {name!r}")
    if is_reserved_env_name(name):
        raise LaunchDefaultsError(
            "env_reserved_name",
            f"environment variable {name!r} is reserved and cannot be configured in launch defaults",
        )
    return name, value


def validate_launch_env(mapping: Any) -> dict[str, str]:
    """Validate an operator env mapping, rejecting reserved names and case-insensitive duplicates."""
    if not isinstance(mapping, Mapping):
        raise LaunchDefaultsError("defaults_config_invalid", "launch defaults 'env' must be an object")
    validated: dict[str, str] = {}
    seen_upper: set[str] = set()
    for raw_name, raw_val in mapping.items():
        name, val = validate_launch_env_entry(raw_name, raw_val)
        upper = name.upper()
        if upper in seen_upper:
            raise LaunchDefaultsError("defaults_config_invalid", f"duplicate environment variable {name!r}")
        seen_upper.add(upper)
        validated[name] = val
    return validated


def validate_launch_args(harness_id: str, args: Any) -> tuple[str, ...]:
    """Validate ``args[]`` against allowlisted_native_tail and native_args guards."""
    canonical = normalize_harness_id(harness_id)
    if not isinstance(args, Sequence) or isinstance(args, (str, bytes)):
        raise LaunchDefaultsError("defaults_config_invalid", "launch defaults 'args' must be a JSON array of strings")
    allowlist = ALLOWLISTED_NATIVE_TAIL[canonical]
    cleaned: list[str] = []
    idx = 0
    raw_list = list(args)
    while idx < len(raw_list):
        token = raw_list[idx]
        if not isinstance(token, str) or not token or len(token) > 4096 or _has_control_chars(token):
            raise LaunchDefaultsError("defaults_config_invalid", "launch defaults 'args' entries must be non-empty strings")
        flag, has_eq, val = token.partition("=")
        if flag in _ALWAYS_FORBIDDEN_NATIVE_FLAGS:
            raise LaunchDefaultsError(
                "native_args_forbidden",
                f"flag {flag!r} is forbidden in launch defaults for {canonical}",
            )
        if not has_eq and token in {"respawn", "remote-control"}:
            raise LaunchDefaultsError(
                "native_args_forbidden",
                f"argument {token!r} is forbidden in launch defaults for {canonical}",
            )
        if flag not in allowlist:
            raise LaunchDefaultsError(
                "native_args_forbidden",
                f"argument {flag!r} is not in the allowlisted native tail for {canonical}",
            )
        if has_eq:
            if flag not in _VALUE_TAKING_TAIL_FLAGS or not val:
                raise LaunchDefaultsError(
                    "native_args_forbidden",
                    f"unexpected value assignment on flag {flag!r} for {canonical}",
                )
            cleaned.append(token)
            idx += 1
        elif flag in _VALUE_TAKING_TAIL_FLAGS:
            if idx + 1 >= len(raw_list):
                raise LaunchDefaultsError(
                    "defaults_config_invalid",
                    f"flag {flag!r} requires a value",
                )
            nxt = raw_list[idx + 1]
            if not isinstance(nxt, str) or not nxt or len(nxt) > 4096 or _has_control_chars(nxt) or nxt.startswith("-"):
                raise LaunchDefaultsError(
                    "defaults_config_invalid",
                    f"invalid value for flag {flag!r}",
                )
            cleaned.extend([token, nxt])
            idx += 2
        else:
            cleaned.append(token)
            idx += 1
    return tuple(cleaned)


def _validate_model_or_effort(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 256 or _MODEL_TOKEN_RE.fullmatch(value) is None:
        raise LaunchDefaultsError("defaults_config_invalid", f"invalid {field_name!r} value")
    return value


def _parse_entry(harness_id: str, raw: Any, *, schema_version: int) -> LaunchDefaultsEntry:
    if harness_id not in CANONICAL_HARNESS_IDS:
        raise LaunchDefaultsError("defaults_config_invalid", f"non-canonical or unknown harness {harness_id!r}")
    if not isinstance(raw, dict):
        raise LaunchDefaultsError("defaults_config_invalid", f"entry for {harness_id!r} must be an object")
    allowed_fields = _V1_ENTRY_FIELDS if schema_version == 1 else _ENTRY_FIELDS
    if set(raw) - allowed_fields:
        raise LaunchDefaultsError("defaults_config_invalid", f"unsupported field in launch defaults for {harness_id!r}")
    if schema_version == 1 and not raw:
        raise LaunchDefaultsError("defaults_config_invalid", f"empty entry for {harness_id!r}")
    model = _validate_model_or_effort(raw["model"], "model") if raw.get("model") is not None else None
    effort = _validate_model_or_effort(raw["effort"], "effort") if raw.get("effort") is not None else None
    permissions = normalize_permission_value(raw["permissions"]) if "permissions" in raw else None
    allow_destructive: bool | None = None
    if "allow_destructive_bypass" in raw:
        raw_adb = raw["allow_destructive_bypass"]
        if not isinstance(raw_adb, bool):
            raise LaunchDefaultsError(
                "defaults_config_invalid",
                "allow_destructive_bypass must be an explicit boolean",
            )
        allow_destructive = raw_adb
    env = validate_launch_env(raw["env"]) if "env" in raw else {}
    args = validate_launch_args(harness_id, raw["args"]) if "args" in raw else ()
    return LaunchDefaultsEntry(
        model=model,
        effort=effort,
        permissions=permissions,
        allow_destructive_bypass=allow_destructive,
        env=env,
        args=args,
    )


def _parse_scoped_map(
    raw: Any,
    section_name: str,
    *,
    schema_version: int,
) -> dict[str, dict[str, LaunchDefaultsEntry]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise LaunchDefaultsError("defaults_config_invalid", f"'{section_name}' must be an object")
    parsed: dict[str, dict[str, LaunchDefaultsEntry]] = {}
    seen_folded: dict[str, str] = {}
    for scope_key, harness_map in raw.items():
        if not isinstance(scope_key, str) or not identifiers.is_valid_identifier(scope_key):
            raise LaunchDefaultsError(
                "defaults_config_invalid",
                f"invalid scope identifier {scope_key!r} in '{section_name}'",
            )
        if section_name == "profiles":
            folded = scope_key.casefold()
            prev = seen_folded.get(folded)
            if prev is not None and prev != scope_key:
                raise LaunchDefaultsError(
                    "defaults_config_invalid",
                    f"case-colliding profile scopes {prev!r} and {scope_key!r} in '{section_name}'",
                )
            seen_folded[folded] = scope_key
        if not isinstance(harness_map, dict):
            raise LaunchDefaultsError(
                "defaults_config_invalid",
                f"'{section_name}.{scope_key}' must be an object",
            )
        entries: dict[str, LaunchDefaultsEntry] = {}
        for harness_id, entry_raw in harness_map.items():
            if not isinstance(harness_id, str):
                raise LaunchDefaultsError("defaults_config_invalid", "harness key must be a string")
            entries[harness_id] = _parse_entry(harness_id, entry_raw, schema_version=schema_version)
        if entries:
            parsed[scope_key] = entries
    return parsed


def _check_store_path_safe(csk_home: Path, path: Path) -> None:
    if csk_home.is_symlink() or path.is_symlink():
        raise LaunchDefaultsError("config_path_unsafe", "launch-defaults.json path must not be a symlink")


def load_launch_defaults(csk_home: Path) -> LaunchDefaultsStore:
    """Load and validate ~/.cocoaskills/launch-defaults.json (supports v1 legacy read + v2 canonical)."""
    path = launch_defaults_path(csk_home)
    _check_store_path_safe(csk_home, path)
    try:
        raw_bytes = protocol_json.read_bytes(path, follow_symlinks=False)
    except FileNotFoundError:
        return LaunchDefaultsStore()
    except OSError as exc:
        raise LaunchDefaultsError("defaults_config_invalid", f"cannot read launch defaults: {exc}") from exc
    try:
        data = protocol_json.loads(raw_bytes)
    except protocol_json.ProtocolJSONError as exc:
        raise LaunchDefaultsError("defaults_config_invalid", "malformed JSON in launch-defaults.json") from exc
    if not isinstance(data, dict):
        raise LaunchDefaultsError("defaults_config_invalid", "launch-defaults.json must be a JSON object")
    sv = data.get("schema_version")
    if isinstance(sv, bool) or not isinstance(sv, int):
        raise LaunchDefaultsError("defaults_config_invalid", "schema_version must be an integer")
    if sv > SCHEMA_VERSION:
        raise LaunchDefaultsError(
            "defaults_config_invalid",
            f"unsupported launch-defaults.json schema_version {sv}; this file requires a newer csk",
        )
    if sv not in (1, 2):
        raise LaunchDefaultsError("defaults_config_invalid", f"unsupported launch-defaults.json schema_version {sv}")
    if sv == 1:
        if set(data.keys()) != {"schema_version", "defaults"} or not isinstance(data["defaults"], dict):
            raise LaunchDefaultsError("defaults_config_invalid", "invalid schema v1 launch-defaults.json")
        defaults_v1: dict[str, LaunchDefaultsEntry] = {}
        for harness_id, entry_raw in data["defaults"].items():
            if not isinstance(harness_id, str):
                raise LaunchDefaultsError("defaults_config_invalid", "harness key must be a string")
            defaults_v1[harness_id] = _parse_entry(harness_id, entry_raw, schema_version=1)
        return LaunchDefaultsStore(schema_version=1, defaults=defaults_v1)

    allowed_top = {"schema_version", "defaults", "profiles", "projects"}
    if set(data.keys()) - allowed_top:
        raise LaunchDefaultsError("defaults_config_invalid", "unsupported top-level key in launch-defaults.json")
    raw_defaults = data.get("defaults", {})
    if not isinstance(raw_defaults, dict):
        raise LaunchDefaultsError("defaults_config_invalid", "'defaults' must be an object")
    defaults_v2: dict[str, LaunchDefaultsEntry] = {}
    for harness_id, entry_raw in raw_defaults.items():
        if not isinstance(harness_id, str):
            raise LaunchDefaultsError("defaults_config_invalid", "harness key must be a string")
        defaults_v2[harness_id] = _parse_entry(harness_id, entry_raw, schema_version=2)
    profiles = _parse_scoped_map(data.get("profiles"), "profiles", schema_version=2)
    projects = _parse_scoped_map(data.get("projects"), "projects", schema_version=2)
    return LaunchDefaultsStore(
        schema_version=SCHEMA_VERSION,
        defaults=defaults_v2,
        profiles=profiles,
        projects=projects,
    )


def save_launch_defaults(csk_home: Path, store: LaunchDefaultsStore) -> Path:
    """Atomically write canonical schema v2 launch-defaults.json (0600, temp+fsync+rename)."""
    path = launch_defaults_path(csk_home)
    _check_store_path_safe(csk_home, path)
    locking.provision_new_manager_home(csk_home)
    document = store.to_dict()
    payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".launch-defaults-", suffix=".tmp", dir=csk_home)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
    transactions._sync_directory(csk_home)
    return path


def is_interactive_operator_launch(
    *,
    owner: str = "operator",
    launch_class: str = "interactive",
    non_interactive: bool = False,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
) -> bool:
    """Return True strictly when owner=='operator' AND interactive TTY (all 3 streams) AND not CI/headless/--non-interactive."""
    if owner != "operator" or launch_class != "interactive" or non_interactive:
        return False
    if exit_codes.is_headless_env(env):
        return False
    in_s = sys.stdin if stdin is None else stdin
    out_s = sys.stdout if stdout is None else stdout
    err_s = sys.stderr if stderr is None else stderr
    for stream in (in_s, out_s, err_s):
        if stream is None:
            return False
        isatty = getattr(stream, "isatty", None)
        if not (callable(isatty) and bool(isatty())):
            return False
    return True


def _merge_entries(layers: Sequence[LaunchDefaultsEntry | None]) -> ResolvedLaunchDefaults:
    model: str | None = None
    effort: str | None = None
    permissions: PermissionValue | None = None
    allow_destructive = False
    merged_env: dict[str, str] = {}
    merged_args: list[str] = []
    for layer in layers:
        if layer is None:
            continue
        if layer.model is not None:
            model = layer.model
        if layer.effort is not None:
            effort = layer.effort
        if layer.permissions is not None:
            permissions = layer.permissions
        if layer.allow_destructive_bypass is not None:
            allow_destructive = layer.allow_destructive_bypass
        if layer.env:
            merged_env.update(layer.env)
        if layer.args:
            merged_args.extend(layer.args)
    return ResolvedLaunchDefaults(
        model=model,
        effort=effort,
        permissions=permissions,
        allow_destructive_bypass=allow_destructive,
        env=merged_env,
        args=tuple(merged_args),
        applied=True,
    )


def _lookup_profile_bucket(
    profiles: Mapping[str, dict[str, LaunchDefaultsEntry]],
    profile: str | None,
) -> dict[str, LaunchDefaultsEntry]:
    if not profile:
        return {}
    root = profile.split("@", 1)[0]
    if root in profiles:
        return profiles[root]
    folded = root.casefold()
    for key, val in profiles.items():
        if key.casefold() == folded:
            return val
    return {}


def resolve_launch_defaults(
    csk_home: Path,
    harness_id: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
    owner: str = "operator",
    launch_class: str = "interactive",
    use_defaults: bool = True,
    check_tty: bool = False,
    non_interactive: bool = False,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
) -> ResolvedLaunchDefaults:
    """Resolve merged launch defaults in order: defaults < profiles.<p> < projects.<id>.

    Strictly skipped (returns ``ResolvedLaunchDefaults(applied=False)``) unless
    ``use_defaults`` is True AND ``owner == "operator"`` AND ``launch_class == "interactive"``
    (and, when ``check_tty=True``, all 3 stdio streams are TTYs with no CI/headless env or
    ``--non-interactive`` flag).
    """
    canonical = normalize_harness_id(harness_id)
    if not use_defaults or owner != "operator" or launch_class != "interactive" or non_interactive:
        return ResolvedLaunchDefaults(applied=False)
    if check_tty and not is_interactive_operator_launch(
        owner=owner,
        launch_class=launch_class,
        non_interactive=non_interactive,
        env=env,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
    ):
        return ResolvedLaunchDefaults(applied=False)
    store = load_launch_defaults(csk_home)
    default_layer = store.defaults.get(canonical)
    profile_layer = _lookup_profile_bucket(store.profiles, profile).get(canonical) if profile else None
    project_layer = store.projects.get(project_id, {}).get(canonical) if project_id else None
    return _merge_entries((default_layer, profile_layer, project_layer))


def enforce_launch_defaults_policy(
    resolved: ResolvedLaunchDefaults,
    *,
    permissions_locked_native: bool = False,
    permission_floor: str | None = None,
    allow_destructive_bypass_locked_false: bool = False,
) -> ResolvedLaunchDefaults:
    """Verify resolved launch defaults do not widen System Policy floors."""
    if not resolved.applied:
        return resolved
    eff_floor = "native" if permissions_locked_native else permission_floor
    if eff_floor in {"native", "sandboxed_bypass"} and resolved.permissions == "bypass":
        raise LaunchDefaultsError(
            "policy_widening_forbidden",
            f"launch defaults request bypass/yolo permissions while system policy enforces {eff_floor!r}",
        )
    if (allow_destructive_bypass_locked_false or eff_floor in {"native", "sandboxed_bypass"}) and resolved.allow_destructive_bypass:
        raise LaunchDefaultsError(
            "policy_widening_forbidden",
            "launch defaults request allow_destructive_bypass while forbidden by system policy",
        )
    return resolved


def _mutate_entry(
    store: LaunchDefaultsStore,
    canonical_harness: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
    updater: Any,
) -> LaunchDefaultsStore:
    if profile is not None and project_id is not None:
        raise LaunchDefaultsError("defaults_config_invalid", "cannot target both profile and project")
    defaults = dict(store.defaults)
    profiles = {k: dict(v) for k, v in store.profiles.items()}
    projects = {k: dict(v) for k, v in store.projects.items()}
    if profile is not None:
        if not identifiers.is_valid_identifier(profile):
            raise LaunchDefaultsError("defaults_config_invalid", f"invalid profile identifier {profile!r}")
        folded = profile.casefold()
        existing_key = next((k for k in profiles if k.casefold() == folded), profile)
        bucket = profiles.setdefault(existing_key, {})
        current = bucket.get(canonical_harness, LaunchDefaultsEntry())
        updated = updater(current)
        if updated.is_empty():
            bucket.pop(canonical_harness, None)
            if not bucket:
                profiles.pop(existing_key, None)
        else:
            bucket[canonical_harness] = updated
    elif project_id is not None:
        if not identifiers.is_valid_identifier(project_id):
            raise LaunchDefaultsError("defaults_config_invalid", f"invalid project identifier {project_id!r}")
        bucket = projects.setdefault(project_id, {})
        current = bucket.get(canonical_harness, LaunchDefaultsEntry())
        updated = updater(current)
        if updated.is_empty():
            bucket.pop(canonical_harness, None)
            if not bucket:
                projects.pop(project_id, None)
        else:
            bucket[canonical_harness] = updated
    else:
        current = defaults.get(canonical_harness, LaunchDefaultsEntry())
        updated = updater(current)
        if updated.is_empty():
            defaults.pop(canonical_harness, None)
        else:
            defaults[canonical_harness] = updated
    return LaunchDefaultsStore(
        schema_version=SCHEMA_VERSION,
        defaults=defaults,
        profiles=profiles,
        projects=projects,
    )


def set_default_env(
    csk_home: Path,
    harness_id: str,
    env_key: str,
    env_value: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> tuple[str, str]:
    canonical = normalize_harness_id(harness_id)
    key, val = validate_launch_env_entry(env_key, env_value)
    store = load_launch_defaults(csk_home)

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        new_env = dict(entry.env)
        # Replace any case-colliding existing key cleanly.
        for existing in list(new_env):
            if existing.upper() == key.upper() and existing != key:
                del new_env[existing]
        new_env[key] = val
        return LaunchDefaultsEntry(
            model=entry.model,
            effort=entry.effort,
            permissions=entry.permissions,
            allow_destructive_bypass=entry.allow_destructive_bypass,
            env=new_env,
            args=entry.args,
        )

    save_launch_defaults(csk_home, _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update))
    return key, val


def unset_default_env(
    csk_home: Path,
    harness_id: str,
    env_key: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> bool:
    canonical = normalize_harness_id(harness_id)
    store = load_launch_defaults(csk_home)
    removed = False

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        nonlocal removed
        target_upper = env_key.upper()
        matched_keys = [k for k in entry.env if k.upper() == target_upper]
        if not matched_keys:
            return entry
        removed = True
        matched_set = set(matched_keys)
        new_env = {k: v for k, v in entry.env.items() if k not in matched_set}
        return LaunchDefaultsEntry(
            model=entry.model,
            effort=entry.effort,
            permissions=entry.permissions,
            allow_destructive_bypass=entry.allow_destructive_bypass,
            env=new_env,
            args=entry.args,
        )

    updated = _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update)
    if removed:
        save_launch_defaults(csk_home, updated)
    return removed


def set_default_args(
    csk_home: Path,
    harness_id: str,
    args: Sequence[str],
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> tuple[str, ...]:
    canonical = normalize_harness_id(harness_id)
    validated = validate_launch_args(canonical, args)
    store = load_launch_defaults(csk_home)

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        return LaunchDefaultsEntry(
            model=entry.model,
            effort=entry.effort,
            permissions=entry.permissions,
            allow_destructive_bypass=entry.allow_destructive_bypass,
            env=dict(entry.env),
            args=validated,
        )

    save_launch_defaults(csk_home, _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update))
    return validated


def unset_default_args(
    csk_home: Path,
    harness_id: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> bool:
    return unset_default_field(csk_home, harness_id, "args", profile=profile, project_id=project_id)


def set_default_permissions(
    csk_home: Path,
    harness_id: str,
    permissions: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> PermissionValue:
    canonical = normalize_harness_id(harness_id)
    normalized = normalize_permission_value(permissions)
    store = load_launch_defaults(csk_home)

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        return LaunchDefaultsEntry(
            model=entry.model,
            effort=entry.effort,
            permissions=normalized,
            allow_destructive_bypass=entry.allow_destructive_bypass,
            env=dict(entry.env),
            args=entry.args,
        )

    save_launch_defaults(csk_home, _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update))
    return normalized


def set_allow_destructive_bypass(
    csk_home: Path,
    harness_id: str,
    allowed: Any,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> bool:
    canonical = normalize_harness_id(harness_id)
    if not isinstance(allowed, bool):
        raise LaunchDefaultsError("defaults_config_invalid", "allow_destructive_bypass must be an explicit boolean")
    store = load_launch_defaults(csk_home)

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        return LaunchDefaultsEntry(
            model=entry.model,
            effort=entry.effort,
            permissions=entry.permissions,
            allow_destructive_bypass=allowed,
            env=dict(entry.env),
            args=entry.args,
        )

    save_launch_defaults(csk_home, _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update))
    return allowed


def set_default_model(
    csk_home: Path,
    harness_id: str,
    model: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> str:
    canonical = normalize_harness_id(harness_id)
    validated = _validate_model_or_effort(model, "model")
    store = load_launch_defaults(csk_home)

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        return LaunchDefaultsEntry(
            model=validated,
            effort=entry.effort,
            permissions=entry.permissions,
            allow_destructive_bypass=entry.allow_destructive_bypass,
            env=dict(entry.env),
            args=entry.args,
        )

    save_launch_defaults(csk_home, _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update))
    return validated


def set_default_effort(
    csk_home: Path,
    harness_id: str,
    effort: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> str:
    canonical = normalize_harness_id(harness_id)
    validated = _validate_model_or_effort(effort, "effort")
    store = load_launch_defaults(csk_home)

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        return LaunchDefaultsEntry(
            model=entry.model,
            effort=validated,
            permissions=entry.permissions,
            allow_destructive_bypass=entry.allow_destructive_bypass,
            env=dict(entry.env),
            args=entry.args,
        )

    save_launch_defaults(csk_home, _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update))
    return validated


def unset_default_field(
    csk_home: Path,
    harness_id: str,
    field_name: str,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> bool:
    if field_name not in _ENTRY_FIELDS:
        raise LaunchDefaultsError("defaults_config_invalid", f"unknown launch defaults field {field_name!r}")
    canonical = normalize_harness_id(harness_id)
    store = load_launch_defaults(csk_home)
    removed = False

    def _update(entry: LaunchDefaultsEntry) -> LaunchDefaultsEntry:
        nonlocal removed
        current_val = getattr(entry, field_name)
        if current_val is None or current_val == {} or current_val == ():
            return entry
        removed = True
        kwargs: dict[str, Any] = {
            "model": entry.model,
            "effort": entry.effort,
            "permissions": entry.permissions,
            "allow_destructive_bypass": entry.allow_destructive_bypass,
            "env": dict(entry.env),
            "args": entry.args,
        }
        kwargs[field_name] = {} if field_name == "env" else (() if field_name == "args" else None)
        return LaunchDefaultsEntry(**kwargs)

    updated = _mutate_entry(store, canonical, profile=profile, project_id=project_id, updater=_update)
    if removed:
        save_launch_defaults(csk_home, updated)
    return removed
