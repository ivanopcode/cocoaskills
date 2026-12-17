"""Apply an in-process environment fragment and enter the selected runtime."""
from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping, Sequence
import contextlib
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
from typing import Any, Literal, cast
import unicodedata
import urllib.parse
import uuid

from . import (
    agent_config,
    agent_env,
    agent_models,
    config,
    gateway_auth,
    gateway_chain,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_pool,
    gateway_proxy,
    gateway_sidecar,
    launch_defaults,
    local_models,
    model_backend,
    profile_slots,
    protocol_json,
    sandbox_runtime,
)
from .agent_config import validate_wire
from .agent_env_adapters import (
    ADAPTERS,
    HARNESS_ALIASES,
    HARNESS_SHORT_NAMES,
    PROMPT_CHANNELS,
    codex_overrides,
    home_env,
    mcp_file,
    resolve_harness_id,
)
from .agent_profiles import load_profile
from .agent_profiles_store import ProfileError
from .exit_codes import is_non_interactive
from .identifiers import is_valid_identifier
from .locking import ManagerHomeLock
from .terminal import terminal_text

_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_FORBIDDEN_ENV_PREFIXES = (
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
    "AWS_",
    "AZURE_",
    "GCP_",
    "GH_",
    "GITHUB_",
    "GITLAB_",
)
_FORBIDDEN_ENV_NAMES = frozenset(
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
        "TBH_CREDENTIAL_BACKEND",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    }
)
# CA trust-store names that must never be injected or admitted; kept aligned with launch_defaults.
_CA_TRUST_ENV_SUFFIXES: tuple[str, ...] = (
    "_CA_BUNDLE",
    "_CA_CERT",
    "_CA_CERTS",
    "_CERT_FILE",
    "_CERT_DIR",
)
_CA_TRUST_ENV_NAMES: frozenset[str] = frozenset(
    {
        "CA_BUNDLE",
        "AWS_CA_BUNDLE",
        "GIT_SSL_CAPATH",
        "PIP_CERT",
        "CARGO_HTTP_CAINFO",
    }
)
# Host session-bus / runtime-dir handles are never operator-injectable either.
_FORBIDDEN_ENV_NAMES = _FORBIDDEN_ENV_NAMES | _CA_TRUST_ENV_NAMES | {"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"}
_FORBIDDEN_ENV_SUFFIXES: tuple[str, ...] = (
    "_KEY",
    "_KEYS",
    "_BASE_URL",
    "_ENDPOINT",
    "_PROXY",
    *_CA_TRUST_ENV_SUFFIXES,
)
_FORBIDDEN_SECRET_SUBSTRINGS = (
    "APIKEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PRIVATEKEY",
    "CREDENTIAL",
)
_FORBIDDEN_SECRET_TOKENS = frozenset(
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


def _is_forbidden_env_name(name: str, *, protected_upper: frozenset[str] = frozenset()) -> bool:
    upper = name.upper()
    if (
        upper.startswith(_FORBIDDEN_ENV_PREFIXES)
        or upper.endswith(_FORBIDDEN_ENV_SUFFIXES)
        or upper in _FORBIDDEN_ENV_NAMES
        or upper in protected_upper
    ):
        return True
    scrubbed = upper.replace("TOKENIZERS", "").replace("TOKENIZER", "")
    if any(sub in scrubbed for sub in _FORBIDDEN_SECRET_SUBSTRINGS):
        return True
    tokens = {tok for tok in upper.split("_") if tok}
    if tokens & _FORBIDDEN_SECRET_TOKENS:
        return True
    if upper == "KEY":
        return True
    return False


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in {"Cc", "Cs", "Cf", "Zl", "Zp"}
        for ch in value
    )


ENV_RESERVED_NAME = "env_reserved_name"

PROXY_ENV_VARS: frozenset[str] = frozenset(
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
_PROXY_ENV_VARS_UPPER: frozenset[str] = frozenset(
    {*(k.upper() for k in PROXY_ENV_VARS), "SOCKS5_PROXY", "PROXY"}
)
_LOADER_ENV_PREFIXES: tuple[str, ...] = ("LD_", "DYLD_")
_LOADER_ENV_NAMES: frozenset[str] = frozenset({"GLIBC_TUNABLES", "GCONV_PATH"})
_AMBIENT_ESCALATION_ENV_VARS: frozenset[str] = frozenset(
    {
        "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS",
        "CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS",
        "CLAUDE_CODE_ALLOW_DANGEROUSLY_SKIP_PERMISSIONS",
        "CLAUDE_DANGEROUSLY_SKIP_PERMISSIONS",
    }
)
_GATEWAY_SCRUB_PREFIXES: tuple[str, ...] = (
    "ANTHROPIC_",
    "OPENAI_",
    "OPENCODE_",
    "LLAMA_ARG_",
    "DYLD_",
    "LD_",
    "CSK_",
    "SSL_",
    "TLS_",
    "OPENSSL_",
    "GEMINI_",
    "OPENROUTER_",
    "CLAUDE_CODE_USE_",
    "CLAUDE_CODE_SKIP_",
)
_GATEWAY_CA_AND_ROUTE_NAMES: frozenset[str] = frozenset(
    {
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "NODE_USE_ENV_PROXY",
        "CODEX_CA_CERTIFICATE",
        "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
        "BUN_TLS_REJECT_UNAUTHORIZED",
        "DENO_CERT",
        "DENO_TLS_CA_STORE",
        "OPENSSL_CONF",
        "GIT_SSL_CAINFO",
        "GIT_SSL_NO_VERIFY",
        "LLAMA_API_KEY",
        "OLLAMA_HOST",
        "GOOGLE_API_KEY",
        "GOOGLE_GEMINI_BASE_URL",
        "CODEX_API_KEY",
        "MUSE_API_KEY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
        "CLAUDE_CODE_GZIP_REQUEST_BODIES",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "BASE_URL",
        "ENDPOINT",
        *_CA_TRUST_ENV_NAMES,
    }
)
_GATEWAY_ROUTE_SUFFIXES: tuple[str, ...] = (
    "_BASE_URL",
    "_ENDPOINT",
    "_PROXY",
    *_CA_TRUST_ENV_SUFFIXES,
)
_GATEWAY_AMBIENT_ALLOWLIST_EXACT: frozenset[str] = frozenset(
    {
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "COLORTERM",
        "TERM_PROGRAM",
        "TERM_PROGRAM_VERSION",
        "TERM_SESSION_ID",
        "LANG",
        "LANGUAGE",
        "TZ",
        "TMPDIR",
        "TMP",
        "TEMP",
        "PATH",
        "PWD",
        "OLDPWD",
        "SHLVL",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "SSH_TTY",
        "COLUMNS",
        "LINES",
        "NO_COLOR",
        "FORCE_COLOR",
        "COLORFGBG",
        "WT_SESSION",
        "COMSPEC",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "PROGRAMDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
        "BASH_MAX_OUTPUT_LENGTH",
    }
)
_GATEWAY_AMBIENT_ALLOWLIST_PREFIXES: tuple[str, ...] = (
    "LC_",
    "ITERM_",
)
_CSK_GATEWAY_PLACEHOLDER_ENV_RE = re.compile(r"^CSK_GATEWAY_PLACEHOLDER_[A-Z0-9_]{1,64}$")
_CORE_SYNTHESIZED_LAUNCH_ENV_EXACT: frozenset[str] = frozenset(
    {
        "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_CUSTOM_HEADERS",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_GZIP_REQUEST_BODIES",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "ANTHROPIC_MODEL",
        "ANTHROPIC_DEFAULT_HAIKU_MODEL",
        "ANTHROPIC_DEFAULT_SONNET_MODEL",
        "ANTHROPIC_DEFAULT_OPUS_MODEL",
        "ANTHROPIC_SMALL_FAST_MODEL",
        "CLAUDE_CODE_SUBAGENT_MODEL",
        "CSK_GATEWAY_CAP",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "CODEX_CA_CERTIFICATE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_USE_ENV_PROXY",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "OPENCODE_CONFIG_CONTENT",
        *PROXY_ENV_VARS,
    }
)
_QUALIFIED_DESTRUCTIVE_BYPASS_VERSIONS: Mapping[str, frozenset[str]] = {
    "claude_code": frozenset({"2.1.261", "2.1.345"}),
}
_QUALIFIED_SANDBOX_DESTRUCTIVE_BYPASS_VERSIONS: Mapping[str, frozenset[str]] = {
    "claude_code": frozenset({"2.1.261", "2.1.345"}),
    "codex_cli": frozenset({"0.153.2"}),
}
DESTRUCTIVE_BYPASS_ENV = model_backend.CLAUDE_DESTRUCTIVE_BYPASS_ENV
_CLAUDE_VERSION_PROBE_TIMEOUT = 5.0
_CLAUDE_VERSION_PROBE_MAX_BYTES = 4096
_CLAUDE_VERSION_RE = re.compile(r"(\d{1,4}\.\d{1,4}\.\d{1,6})(?:\s+\(Claude Code\))?")
_CODEX_VERSION_RE = re.compile(r"(?:codex(?:-cli)?\s+)?(\d{1,4}\.\d{1,4}\.\d{1,6})(?:[\s+-].*)?")


class SandboxPolicyError(ValueError):
    """Typed refusal for Tier 2 OS sandbox unavailability or policy violations (exit 3)."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        reason_code: str | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.reason_code = reason_code or code
        super().__init__(f"{code}: {detail}" if detail else code)


def _translate_sandbox_runtime_error(exc: sandbox_runtime.SandboxRuntimeError) -> SandboxPolicyError:
    return SandboxPolicyError(exc.code, exc.detail, reason_code=exc.reason_code)
_CLAUDE_VERSION_PROBE_ENV_NAMES: tuple[str, ...] = (
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "TMPDIR",
    "TMP",
    "TEMP",
)


def _claude_version_probe_env(path_env: str | None) -> dict[str, str]:
    """Return a minimal scrubbed environment for the ``claude --version`` probe."""
    env = {name: os.environ[name] for name in _CLAUDE_VERSION_PROBE_ENV_NAMES if os.environ.get(name)}
    env["PATH"] = path_env if path_env else os.defpath
    env["LANG"] = "C"
    env["NO_COLOR"] = "1"
    return env


def probe_claude_version(
    executable: str,
    *,
    path_env: str | None = None,
    timeout: float = _CLAUDE_VERSION_PROBE_TIMEOUT,
) -> str | None:
    """Run ``<claude> --version`` without a shell under a scrubbed env and a bounded timeout.

    Returns the raw (bounded) stdout text, or ``None`` when the binary is missing,
    fails, times out, or prints nothing.
    """
    try:
        proc = subprocess.run(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_claude_version_probe_env(path_env),
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    text = proc.stdout[:_CLAUDE_VERSION_PROBE_MAX_BYTES].decode("utf-8", errors="replace").strip()
    return text or None


def parse_claude_version(raw: str | None) -> str | None:
    """Strictly parse ``claude --version`` output (``X.Y.Z`` optionally followed by ``(Claude Code)``)."""
    if not isinstance(raw, str):
        return None
    lines = raw.strip().splitlines()
    if not lines:
        return None
    match = _CLAUDE_VERSION_RE.fullmatch(lines[0].strip())
    return match.group(1) if match else None


def probe_codex_version(
    executable: str,
    *,
    path_env: str | None = None,
    timeout: float = _CLAUDE_VERSION_PROBE_TIMEOUT,
) -> str | None:
    """Run ``<codex> --version`` without a shell under a scrubbed env and bounded timeout."""
    try:
        proc = subprocess.run(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_claude_version_probe_env(path_env),
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    text = proc.stdout[:_CLAUDE_VERSION_PROBE_MAX_BYTES].decode("utf-8", errors="replace").strip()
    return text or None


def parse_codex_version(raw: str | None) -> str | None:
    """Strictly parse ``codex --version`` output (e.g. ``codex-cli 0.153.2`` or ``0.153.2``)."""
    if not isinstance(raw, str):
        return None
    lines = raw.strip().splitlines()
    if not lines:
        return None
    match = _CODEX_VERSION_RE.fullmatch(lines[0].strip())
    return match.group(1) if match else None


def _is_escalation_env_name(name: str) -> bool:
    upper = name.upper()
    return upper in _AMBIENT_ESCALATION_ENV_VARS or "DANGEROUSLY_SKIP_PERMISSIONS" in upper


def _is_managed_route_or_proxy_env(name: str) -> bool:
    upper = name.upper()
    return (
        upper in _PROXY_ENV_VARS_UPPER
        or upper in _GATEWAY_CA_AND_ROUTE_NAMES
        or upper in _HARNESS_SELECTOR_ENV_VARS
        or upper in _LOADER_ENV_NAMES
        or _is_escalation_env_name(name)
        or upper.startswith(_GATEWAY_SCRUB_PREFIXES)
        or upper.endswith(_GATEWAY_ROUTE_SUFFIXES)
    )


def _validate_core_launch_env(
    core_launch_env: Mapping[str, str],
    *,
    brokered_placeholder: bool = False,
) -> dict[str, str]:
    validated: dict[str, str] = {}
    for key, value in core_launch_env.items():
        is_placeholder_key = (
            key == model_backend.CSK_GATEWAY_PLACEHOLDER_KEY_ENV
            or _CSK_GATEWAY_PLACEHOLDER_ENV_RE.fullmatch(key) is not None
        )
        if is_placeholder_key:
            if not brokered_placeholder:
                raise ValueError("network_route_conflict")
        elif key not in _CORE_SYNTHESIZED_LAUNCH_ENV_EXACT:
            raise ValueError("network_route_conflict")
        if not isinstance(value, str) or _has_control_chars(value):
            raise ValueError("network_route_conflict")
        if key == "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST" and value != "1":
            raise ValueError("network_route_conflict")
        validated[key] = value
    return validated


def is_interactive_operator_tty(
    *,
    owner: str = "operator",
    launch_class: str | None = None,
    non_interactive: bool = False,
    managed: bool = False,
    station: bool = False,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
) -> bool:
    """Return True iff ``owner == 'operator'`` AND ``launch_class == 'interactive'`` on a full TTY.

    Excludes ``--non-interactive`` (even inside a TTY), non-TTY stdin/stdout/stderr,
    CI/headless environment variables, headless launches, and station/managed runs.
    """
    if owner != "operator" or managed or station or non_interactive:
        return False
    if launch_class is not None and launch_class != "interactive":
        return False
    from .exit_codes import is_headless_env

    if is_headless_env(env):
        return False
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    for stream in (in_stream, out_stream, err_stream):
        if stream is None:
            return False
        isatty = getattr(stream, "isatty", None)
        if not (callable(isatty) and bool(isatty())):
            return False
    return True


def _is_legacy_v1_interactive(
    *,
    owner: str = "operator",
    launch_class: str | None = None,
    non_interactive: bool = False,
    managed: bool = False,
    station: bool = False,
    env: Mapping[str, str] | None = None,
) -> bool:
    if owner != "operator" or managed or station or non_interactive:
        return False
    if launch_class is not None and launch_class != "interactive":
        return False
    from .exit_codes import is_headless_env

    if is_headless_env(env):
        return False
    in_tty = getattr(sys.stdin, "isatty", None)
    out_tty = getattr(sys.stdout, "isatty", None)
    return bool(callable(in_tty) and in_tty() and callable(out_tty) and out_tty())


def _is_destructive_bypass_build_qualified(ident: str, harness_version: str | None = None) -> bool:
    """Return whether an observed harness version is qualified for destructive bypass.

    An unknown version (``None``) is never qualified: the static adapter version is not
    evidence of the binary that will actually run.
    """
    qualified = _QUALIFIED_DESTRUCTIVE_BYPASS_VERSIONS.get(ident)
    if not qualified or harness_version is None:
        return False
    return harness_version in qualified


def _is_sandbox_destructive_bypass_build_qualified(ident: str, harness_version: str | None = None) -> bool:
    """Return whether an observed harness version is qualified for in-sandbox destructive bypass."""
    qualified = _QUALIFIED_SANDBOX_DESTRUCTIVE_BYPASS_VERSIONS.get(ident)
    if not qualified or harness_version is None:
        return False
    return harness_version in qualified


def _validate_extra_env_mapping(
    extra_env: Mapping[str, str],
    *,
    protected_keys: set[str] | frozenset[str] = frozenset(),
    active_gateway: bool = False,
) -> dict[str, str]:
    protected_upper = frozenset(k.upper() for k in protected_keys)
    validated: dict[str, str] = {}
    seen_upper: set[str] = set()
    for name, value in extra_env.items():
        if _ENV_NAME_RE.fullmatch(name) is None or _has_control_chars(value):
            raise ValueError("environment_env_invalid")
        upper = name.upper()
        if upper in seen_upper:
            raise ValueError("environment_env_duplicate")
        if _is_forbidden_env_name(name, protected_upper=protected_upper) or (
            active_gateway and _is_managed_route_or_proxy_env(name)
        ):
            raise ValueError(ENV_RESERVED_NAME if active_gateway else "environment_env_forbidden")
        seen_upper.add(upper)
        validated[name] = value
    return validated


def parse_extra_env(
    entries: list[str],
    *,
    protected_keys: set[str] | frozenset[str] = frozenset(),
    active_gateway: bool = False,
) -> dict[str, str]:
    """Parse repeatable ``--env NAME=VALUE`` assignments without echoing values."""
    protected_upper = frozenset(k.upper() for k in protected_keys)
    parsed: dict[str, str] = {}
    seen_upper: set[str] = set()
    for entry in entries:
        if "=" not in entry:
            raise ValueError("environment_env_invalid")
        name, _, value = entry.partition("=")
        if _ENV_NAME_RE.fullmatch(name) is None or _has_control_chars(value):
            raise ValueError("environment_env_invalid")
        upper = name.upper()
        if upper in seen_upper:
            raise ValueError("environment_env_duplicate")
        if _is_forbidden_env_name(name, protected_upper=protected_upper) or (
            active_gateway and _is_managed_route_or_proxy_env(name)
        ):
            raise ValueError(ENV_RESERVED_NAME if active_gateway else "environment_env_forbidden")
        seen_upper.add(upper)
        parsed[name] = value
    return parsed


def _looks_like_path(value: str) -> bool:
    return (
        value in {".", "..", "~"}
        or value.startswith(("./", "../", "~/"))
        or "/" in value
        or "\\" in value
        or Path(value).is_absolute()
    )


def _match_registered_project_alias(cfg: config.GlobalConfig, resolved_dir: Path) -> str | None:
    """Match a resolved physical directory against registered project aliases."""
    from . import project_resolver

    matched = project_resolver.match_registered_project(cfg, resolved_dir)
    return matched.alias if matched is not None else None


def _resolve_launch_target(target: str | None, cwd_arg: str | None) -> tuple[Path | None, str | None]:
    if target is not None and cwd_arg is not None:
        raise ValueError("usage: positional target cannot be combined with --cwd")
    from . import project_resolver

    if cwd_arg is not None:
        cfg = config.load_config(quiet=True)
        resolved, matched = project_resolver.resolve_project_binding(cfg, Path(cwd_arg))
        return resolved, (matched.alias if matched is not None else None)
    if target is None:
        try:
            cfg = config.load_config(quiet=True)
            matched = project_resolver.match_registered_project(cfg, None)
            return None, (matched.alias if matched is not None else None)
        except (OSError, RuntimeError, config.ConfigError):
            return None, None
    cfg = config.load_config(quiet=True)
    resolved, matched = project_resolver.resolve_project_binding(cfg, target)
    return resolved, (matched.alias if matched is not None else None)


def _resolve_launch_cwd(target: str | None, cwd_arg: str | None) -> Path | None:
    resolved, _ = _resolve_launch_target(target, cwd_arg)
    return resolved


def _defaults(root: Path, env_id: str) -> dict[str, Any]:
    store = launch_defaults.load_launch_defaults(root)
    entry = store.defaults.get(env_id)
    if entry is None:
        return {}
    result: dict[str, Any] = {}
    if entry.model is not None:
        result["model"] = entry.model
    if entry.effort is not None:
        result["effort"] = entry.effort
    if entry.runtime_permissions is not None:
        result["permissions"] = entry.runtime_permissions
    if entry.allow_destructive_bypass is not None:
        result["allow_destructive_bypass"] = entry.allow_destructive_bypass
    if entry.env:
        result["env"] = dict(entry.env)
    if entry.args:
        result["args"] = list(entry.args)
    return result


def _resolve_active_gateway(
    machine_cfg: config.GlobalConfig,
    project_id: str | None = None,
    *,
    profile_gateway: str | None = None,
) -> bool:
    """Return whether effective machine/profile/project config selects an active managed gateway."""
    network = getattr(machine_cfg, "network", None)
    route: Any = None
    gateway: Any = None
    sys_route_floor: Any = None
    if isinstance(network, Mapping):
        route = network.get("route")
        gateway = network.get("gateway")
        sys_route_floor = network.get("system_route_floor")
    elif network is not None:
        route = getattr(network, "route", None)
        gateway = getattr(network, "gateway", None)
        sys_route_floor = getattr(network, "system_route_floor", None)
    locks = agent_config.system_locks()
    network_locked = (
        "network.route" in locks
        or "network.gateway" in locks
        or sys_route_floor in {"gateway", "proxy"}
    )
    if project_id and not network_locked:
        proj = machine_cfg.projects.get(project_id)
        if proj is not None:
            proj_gw = getattr(proj, "gateway", None)
            if isinstance(proj_gw, str) and proj_gw:
                if proj_gw == "direct":
                    return False
                if proj_gw != "inherit":
                    return True
    if profile_gateway and not network_locked:
        if profile_gateway == "direct":
            return False
        if profile_gateway != "inherit":
            return True
    has_gateway = isinstance(gateway, str) and bool(gateway) and gateway != "direct"
    if route in {"gateway", "proxy"}:
        return True
    if route == "direct":
        return False
    return has_gateway


def _is_destructive_bypass_locked_false(machine_cfg: config.GlobalConfig) -> bool:
    """Return whether System Policy locks permissions.allow_destructive_bypass to false."""
    return agent_config.is_destructive_bypass_locked_false(machine_cfg)


def _is_permissions_locked_native(fragment: dict[str, Any], machine_cfg: config.GlobalConfig, profile: str) -> bool:
    return bool(fragment.get("permissions", {}).get("locked")) or agent_config.is_profile_permissions_locked_native(
        profile, machine_cfg
    )


def _managed_file(home: Path, name: str) -> str:
    path = Path(name)
    if not path.is_absolute() or not path.is_relative_to(home) or path.resolve(strict=True) != path or not path.is_file():
        raise ValueError("environment_launch_surface_invalid")
    return str(path)


def _channels(fragment: dict[str, Any], home: Path, argv: list[str], env: dict[str, str], *, prompt: bool, mcp: bool) -> None:
    ident = fragment["environment"]
    if prompt and "system_prompt" in fragment:
        section = fragment["system_prompt"]
        if section["channels"] != PROMPT_CHANNELS.get(ident):
            raise ValueError("environment_launch_channel_invalid")
        path = _managed_file(home, section["path"])
        first = section["channels"][0]
        if first["kind"] == "config-key":
            argv.extend(["-c", first["key"] + "=" + json.dumps(path)])
        else:
            argv.extend([first["flag"], path])
    if mcp and "mcp" in fragment:
        section = fragment["mcp"]
        relative, _, descriptor = mcp_file(ident, {})
        path = _managed_file(home, section["path"])
        if section["channels"] != [descriptor] or Path(path) != home / relative:
            raise ValueError("environment_launch_channel_invalid")
        if any(not env.get(name) for name in section["env_names"]):
            raise ValueError("environment_required_variable_missing")
        if descriptor["kind"] == "flag":
            argv.extend([descriptor["flag"], descriptor.get("name", path), *descriptor.get("with", [])])
        elif descriptor["kind"] == "variable":
            env[descriptor["variable"]] = path


_PERMISSION_BYPASS_FLAGS = frozenset(
    {
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-bypass-hook-trust",
        "--approve-for-me",
        "--ignore-rules",
        "--no-sandbox",
        "--yolo",
        "--full-auto",
        "--auto",
        "--disable-approval",
        "--disable-sandbox",
        "--trust-workspace",
    }
)
_PERMISSION_BYPASS_VALUE_FLAGS = frozenset(
    {
        "--permission-mode",
        "--approval-mode",
        "--ask-for-approval",
        "-a",
        "--sandbox",
        "-s",
    }
)
_PERMISSION_BYPASS_SHORT_VALUE_FLAGS = ("-a", "-s")
_PERMISSION_BYPASS_VALUES = frozenset(
    {
        "bypasspermissions",
        "dontask",
        "acceptedits",
        "accept-edits",
        "accept_edits",
        "auto",
        "auto_edit",
        "auto-edit",
        "yolo",
        "never",
        "danger-full-access",
    }
)
_SANDBOX_DISABLE_VALUES = frozenset({"false", "f", "0", "off", "none", "disabled", "no"})


def _decode_codex_value_lower(raw_val: str) -> str:
    stripped = raw_val.strip()
    if not stripped:
        raise ValueError("environment_native_config_forbidden")
    try:
        parsed = tomllib.loads(f"v = {stripped}")
    except tomllib.TOMLDecodeError as exc:
        if "\n" not in stripped and "\r" not in stripped and model_backend._CODEX_BARE_VALUE_RE.fullmatch(stripped):
            return stripped.lower()
        raise ValueError("environment_native_config_forbidden") from exc
    if set(parsed.keys()) != {"v"}:
        raise ValueError("environment_native_config_forbidden")
    val = parsed.get("v")
    if not isinstance(val, str):
        raise ValueError("environment_native_config_forbidden")
    lowered = val.strip().lower()
    if ("\n" in val or "\r" in val) and lowered not in {"never", "danger-full-access"}:
        raise ValueError("environment_native_config_forbidden")
    return lowered


def _native_requests_permission_bypass(
    ident: str | None,
    native_options: list[str],
    assignments: Sequence[str] | None = None,
) -> bool:
    bypass_flags = set(_PERMISSION_BYPASS_FLAGS)
    if ident and ident in ADAPTERS:
        yolo_flag = ADAPTERS[ident].yolo_flag
        if yolo_flag:
            bypass_flags.add(yolo_flag)
    if ident in {"antigravity", "muse"}:
        bypass_flags.add("-y")
    if ident == "codex_cli":
        bypass_flags.add("--trust")
    if ident == "pi":
        bypass_flags.update({"--approve", "-a"})
    harness_val_flags = model_backend._HARNESS_VALUE_FLAGS.get(ident, frozenset())
    short_value_flags_for_ident = frozenset(
        f for f in harness_val_flags if len(f) == 2 and f.startswith("-") and not f.startswith("--")
    )
    non_bypass_short_value_flags = short_value_flags_for_ident - {"-a", "-s"}
    skip_non_bypass_value_flags: frozenset[str] = frozenset()
    if ident in {"antigravity", "muse"}:
        excluded_from_skip = _PERMISSION_BYPASS_VALUE_FLAGS | (
            {"--mode"} if ident == "antigravity" else frozenset()
        )
        skip_non_bypass_value_flags = harness_val_flags - excluded_from_skip
    idx = 0
    while idx < len(native_options):
        token = native_options[idx]
        flag, has_eq, val = token.partition("=")
        next_is_val = (
            idx + 1 < len(native_options)
            and bool(native_options[idx + 1])
            and not native_options[idx + 1].startswith("-")
        )
        if ident == "pi":
            if model_backend._pi_token_is_approve_flag(token):
                return True
            if not has_eq and token in model_backend._PI_VALUE_FLAGS and next_is_val:
                idx += 2
                continue
        if ident in {"antigravity", "muse"}:
            if not has_eq and token in skip_non_bypass_value_flags and next_is_val:
                idx += 2
                continue
            if (
                flag.startswith("-")
                and not flag.startswith("--")
                and len(flag) > 2
                and flag[:2] not in short_value_flags_for_ident
                and "y" in flag[1:]
            ):
                return True
        if flag in bypass_flags:
            return True
        if flag in _PERMISSION_BYPASS_VALUE_FLAGS or (ident == "antigravity" and flag == "--mode"):
            arg_val = val if has_eq else (native_options[idx + 1] if idx + 1 < len(native_options) else "")
            cleaned_arg = arg_val.strip().strip("\"'").lower()
            if cleaned_arg in _PERMISSION_BYPASS_VALUES:
                return True
            if flag in {"--sandbox", "-s"} and cleaned_arg in _SANDBOX_DISABLE_VALUES:
                return True
        if (
            flag.startswith("-")
            and not flag.startswith("--")
            and len(flag) > 2
        ):
            if not has_eq and flag.startswith(_PERMISSION_BYPASS_SHORT_VALUE_FLAGS):
                attached = flag[2:].strip().strip("\"'").lower()
                if attached in _PERMISSION_BYPASS_VALUES or (
                    flag.startswith("-s") and attached in _SANDBOX_DISABLE_VALUES
                ):
                    return True
            if (
                flag[:2] not in non_bypass_short_value_flags
                and flag[-1] in {"a", "s"}
                and not (ident == "pi" and flag[-1] == "a")
            ):
                arg_val = val if has_eq else (native_options[idx + 1] if idx + 1 < len(native_options) else "")
                cleaned_short_arg = arg_val.strip().strip("\"'").lower()
                if cleaned_short_arg in _PERMISSION_BYPASS_VALUES or (
                    flag[-1] == "s" and cleaned_short_arg in _SANDBOX_DISABLE_VALUES
                ):
                    return True
            if not has_eq and ident != "pi":
                short_body = flag[1:]
                for pos, ch in enumerate(short_body[:-1]):
                    if f"-{ch}" in non_bypass_short_value_flags:
                        break
                    if ch in {"a", "s"}:
                        attached_rest = short_body[pos + 1 :].strip().strip("\"'").lower()
                        if attached_rest in _PERMISSION_BYPASS_VALUES or (
                            ch == "s" and attached_rest in _SANDBOX_DISABLE_VALUES
                        ):
                            return True
                        break
        idx += 1
    if ident == "codex_cli":
        effective_assignments = (
            _extract_codex_assignments(native_options) if assignments is None else assignments
        )
        for setting in effective_assignments:
            parts = _assignment_key_parts(setting, strict=False, allow_escapes=True)
            if not parts:
                continue
            head = parts[0]
            if head in {"approval_policy", "sandbox_mode"}:
                if len(parts) > 1:
                    return True
                raw_val = _split_codex_assignment(setting)[2]
                cleaned_val = _decode_codex_value_lower(raw_val)
                if (head == "approval_policy" and cleaned_val == "never") or (
                    head == "sandbox_mode" and cleaned_val == "danger-full-access"
                ):
                    return True
                if "\n" in raw_val or "\r" in raw_val:
                    raise ValueError("environment_native_config_forbidden")
    return False


_HARNESS_SELECTOR_ENV_VARS = frozenset(
    {
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "PI_CODING_AGENT_DIR",
        "OPENCODE_CONFIG",
        "OPENCODE_CONFIG_DIR",
        "OPENCODE_CONFIG_CONTENT",
        "TBH_CREDENTIAL_BACKEND",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    }
)
_AMBIENT_AUTH_ENV_VARS: dict[str, frozenset[str]] = {
    "claude_code": frozenset(
        {
            "CLAUDE_CODE_OAUTH_TOKEN",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
        }
    ),
    "codex_cli": frozenset(
        {
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "CODEX_API_KEY",
            "OPENAI_ORG_ID",
            "OPENAI_PROJECT_ID",
        }
    ),
    "muse": frozenset(
        {
            "MUSE_API_KEY",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_BASE_URL",
            "GEMINI_API_KEY",
            "GEMINI_API_BASE",
        }
    ),
    "antigravity": frozenset(
        {
            "GEMINI_API_KEY",
            "GEMINI_API_BASE",
            "GOOGLE_API_KEY",
            "GOOGLE_GEMINI_BASE_URL",
        }
    ),
    "pi": model_backend.PI_AMBIENT_AUTH_ENV_VARS,
    "opencode": frozenset(
        {
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_BASE_URL",
            "GEMINI_API_KEY",
            "GEMINI_API_BASE",
            "OPENROUTER_API_KEY",
            "OPENROUTER_BASE_URL",
        }
    ),
}
_CODEX_ALWAYS_BLOCKED_CONFIG_KEYS = frozenset({"mcp_servers", "projects", "features"})
_CODEX_RESTRICTED_CONFIG_KEYS = frozenset({"sandbox_workspace_write", "shell_environment_policy"})
_CODEX_ENDPOINT_OVERRIDE_KEYS = frozenset(
    {
        "model_providers",
        "openai_base_url",
        "openai_api_base",
        "chatgpt_base_url",
        "oss_provider",
    }
)


def _scrub_child_env(
    raw_env: Mapping[str, str],
    ident: str,
    *,
    isolation: str,
    has_providers: bool,
    admitted: frozenset[str],
    active_gateway: bool = False,
    core_launch_env: Mapping[str, str] | None = None,
    provider_env_names: frozenset[str] = frozenset(),
    brokered_placeholder: bool = False,
    tier2_sandbox: bool = False,
) -> dict[str, str]:
    """Scrub denylist/proxy/route/CA/escalation variables BEFORE admitting profile vars.

    Under an active gateway, refuses ``network_route_conflict`` if any admitted variable
    requests a managed route/proxy/CA/loader variable, strips all 12 proxy vars and
    provider/llama/loader prefixes, enforces a strict ambient allowlist, and permits
    ONLY validated narrow Core-synthesized launch-env exceptions.
    """
    if active_gateway:
        for admitted_key in admitted:
            if _is_managed_route_or_proxy_env(admitted_key):
                raise ValueError("network_route_conflict")
    scrub_auth = isolation == "isolated" or has_providers or active_gateway
    ambient_for_ident = _AMBIENT_AUTH_ENV_VARS.get(ident, frozenset())
    ambient_for_ident_upper = frozenset(k.upper() for k in ambient_for_ident)
    cleaned: dict[str, str] = {}
    for key, value in raw_env.items():
        upper = key.upper()
        # Check denylist / harness selectors / loader / CSK_* / ambient escalation BEFORE admitted.
        if (
            key in _HARNESS_SELECTOR_ENV_VARS
            or upper in _HARNESS_SELECTOR_ENV_VARS
            or upper.startswith("CSK_")
            or upper.startswith(_LOADER_ENV_PREFIXES)
            or upper in _LOADER_ENV_NAMES
            or _is_escalation_env_name(key)
        ):
            continue
        if tier2_sandbox and upper.startswith("GIT_"):
            continue
        if active_gateway:
            if _is_managed_route_or_proxy_env(key) or upper in ambient_for_ident_upper:
                continue
            if (
                key in _GATEWAY_AMBIENT_ALLOWLIST_EXACT
                or upper.startswith(_GATEWAY_AMBIENT_ALLOWLIST_PREFIXES)
                or (not brokered_placeholder and key in provider_env_names and key in admitted)
                or (key in admitted and not _is_forbidden_env_name(key))
            ):
                cleaned[key] = value
            continue
        if tier2_sandbox:
            if not brokered_placeholder and key in provider_env_names and key in admitted:
                cleaned[key] = value
                continue
            if upper in ambient_for_ident_upper:
                continue
            if (
                key in _GATEWAY_AMBIENT_ALLOWLIST_EXACT
                or upper.startswith(_GATEWAY_AMBIENT_ALLOWLIST_PREFIXES)
                or (key in admitted and not _is_forbidden_env_name(key))
            ):
                cleaned[key] = value
            continue
        if scrub_auth and (key in ambient_for_ident or upper in ambient_for_ident_upper):
            continue
        if key in admitted:
            cleaned[key] = value
            continue
        cleaned[key] = value
    if active_gateway and core_launch_env:
        cleaned.update(
            _validate_core_launch_env(
                core_launch_env,
                brokered_placeholder=brokered_placeholder,
            )
        )
    return cleaned


def _split_codex_assignment(setting: str) -> tuple[str, bool, str]:
    """Split a Codex ``-c`` ``key=value`` assignment at the first unquoted ``=``."""
    quote: str | None = None
    i = 0
    while i < len(setting):
        ch = setting[i]
        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < len(setting):
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in {'"', "'"}:
            quote = ch
        elif ch == "=":
            return setting[:i], True, setting[i + 1 :]
        i += 1
    return setting, False, ""


def _assignment_key_parts(
    setting: str,
    *,
    strict: bool = False,
    allow_escapes: bool = False,
) -> tuple[str, ...]:
    """Parse a Codex ``-c`` dotted/quoted key path via strict TOML grammar."""
    raw_key, has_eq, _ = _split_codex_assignment(setting)
    if not has_eq:
        if strict:
            raise ValueError("environment_native_config_forbidden")
        return ()
    stripped = raw_key.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        if strict:
            raise ValueError("environment_native_config_forbidden")
        return ()
    if not allow_escapes and "\\" in stripped:
        if strict:
            raise ValueError("environment_native_config_forbidden")
        return ()
    try:
        parsed = tomllib.loads(f"{stripped} = 0")
    except tomllib.TOMLDecodeError as exc:
        if strict:
            raise ValueError("environment_native_config_forbidden") from exc
        return ()
    parts: list[str] = []
    node: Any = parsed
    while isinstance(node, dict):
        if len(node) != 1:
            if strict:
                raise ValueError("environment_native_config_forbidden")
            return ()
        key, node = next(iter(node.items()))
        part = str(key).strip().lower()
        if not part:
            if strict:
                raise ValueError("environment_native_config_forbidden")
            return ()
        parts.append(part)
    if node != 0 or not parts:
        if strict:
            raise ValueError("environment_native_config_forbidden")
        return ()
    return tuple(parts)


def _extract_codex_assignments(native_options: list[str]) -> list[str]:
    assignments: list[str] = []
    skip_value_flags = model_backend._CODEX_VALUE_FLAGS - {"-c", "--config"}
    i = 0
    while i < len(native_options):
        token = native_options[i]
        if token in {"-c", "--config"}:
            if i + 1 < len(native_options):
                assignments.append(native_options[i + 1])
                i += 2
            else:
                assignments.append("")
                i += 1
        elif token.startswith("--config="):
            assignments.append(token.partition("=")[2])
            i += 1
        elif len(token) > 2 and token.startswith("-c") and not token.startswith("--"):
            assignments.append(token[2:].lstrip("="))
            i += 1
        elif token in skip_value_flags:
            i += 2
        else:
            i += 1
    return assignments


def _codex_has_profile_flag(native_options: list[str]) -> bool:
    skip_value_flags = model_backend._CODEX_VALUE_FLAGS - {"-p", "--profile"}
    i = 0
    while i < len(native_options):
        token = native_options[i]
        if (
            token in {"-p", "--profile"}
            or token.startswith("--profile=")
            or (len(token) > 2 and token.startswith("-p") and not token.startswith("--"))
        ):
            return True
        if token in skip_value_flags:
            i += 2
            continue
        i += 1
    return False


def _parse_native_model(native_options: list[str], *, env_id: str | None = None) -> tuple[bool, str | None]:
    found = False
    value: str | None = None
    canonical = model_backend._canonical_env_id_or_none(env_id)
    skip_value_flags = (
        model_backend._HARNESS_VALUE_FLAGS.get(canonical, model_backend._DEFAULT_HARNESS_VALUE_FLAGS)
        - {"--model", "-m"}
    )
    optional_value_flags = model_backend._HARNESS_OPTIONAL_VALUE_FLAGS.get(canonical, frozenset())
    i = 0
    while i < len(native_options):
        token = native_options[i]
        if token in {"--model", "-m"}:
            found = True
            if i + 1 < len(native_options):
                value = native_options[i + 1]
                i += 2
            else:
                i += 1
        elif token.startswith(("--model=", "-m=")):
            found = True
            value = token.split("=", 1)[1]
            i += 1
        elif len(token) > 2 and token.startswith("-m") and not token.startswith("--"):
            found = True
            value = token[2:]
            i += 1
        elif (
            canonical == "opencode"
            and (clustered := model_backend._opencode_clustered_model_parts(token)) is not None
        ):
            found = True
            _, has_eq, eq_val = clustered
            if has_eq:
                value = eq_val
                i += 1
            elif i + 1 < len(native_options):
                value = native_options[i + 1]
                i += 2
            else:
                i += 1
        elif token in skip_value_flags:
            if token in optional_value_flags and i + 1 < len(native_options) and native_options[i + 1].startswith("-"):
                i += 1
            else:
                i += 2
        elif canonical == "opencode" and model_backend._opencode_is_clustered_non_model_value_flag(token):
            i += 2
        else:
            i += 1
    return found, value


def _rewrite_native_model(
    native: list[str],
    old_val: str,
    new_val: str,
    *,
    env_id: str = "codex_cli",
) -> None:
    options, _ = model_backend.split_harness_options(env_id, native)
    limit = len(options)
    canonical = model_backend._canonical_env_id_or_none(env_id)
    skip_value_flags = (
        model_backend._HARNESS_VALUE_FLAGS.get(canonical, model_backend._DEFAULT_HARNESS_VALUE_FLAGS)
        - {"--model", "-m"}
    )
    optional_value_flags = model_backend._HARNESS_OPTIONAL_VALUE_FLAGS.get(canonical, frozenset())
    i = 0
    while i < limit:
        token = native[i]
        if token in {"--model", "-m"} and i + 1 < limit:
            if native[i + 1] == old_val:
                native[i + 1] = new_val
            i += 2
        elif token.startswith(("--model=", "-m=")):
            flag, _, val = token.partition("=")
            if val == old_val:
                native[i] = f"{flag}={new_val}"
            i += 1
        elif len(token) > 2 and token.startswith("-m") and not token.startswith("--"):
            if token[2:] == old_val:
                native[i] = f"-m{new_val}"
            i += 1
        elif (
            canonical == "opencode"
            and (clustered := model_backend._opencode_clustered_model_parts(token)) is not None
        ):
            head, has_eq, eq_val = clustered
            if has_eq:
                if eq_val == old_val:
                    native[i] = f"{head}={new_val}"
                i += 1
            elif i + 1 < limit:
                if native[i + 1] == old_val:
                    native[i + 1] = new_val
                i += 2
            else:
                i += 1
        elif token in skip_value_flags:
            if token in optional_value_flags and i + 1 < limit and native[i + 1].startswith("-"):
                i += 1
            else:
                i += 2
        elif canonical == "opencode" and model_backend._opencode_is_clustered_non_model_value_flag(token):
            i += 2
        else:
            i += 1


def _check_native_overrides(
    ident: str,
    fragment: dict[str, Any],
    native_options: list[str],
    assignments: list[str],
    *,
    system_prompt: bool,
    has_providers: bool,
    hardened: bool,
    active_gateway: bool = False,
    locked_perms: bool | None = None,
    allowed_pi_providers: frozenset[str] | None = None,
) -> None:
    effective_locked = bool(fragment.get("permissions", {}).get("locked"))
    if locked_perms is not None:
        effective_locked = effective_locked or locked_perms
    managed_prompt = system_prompt and "system_prompt" in fragment
    if ident == "codex_cli":
        if _codex_has_profile_flag(native_options):
            raise ValueError(
                "environment_permissions_locked" if effective_locked else "environment_native_flag_forbidden"
            )
        if model_backend._codex_first_subcommand(native_options) in model_backend._CODEX_FORBIDDEN_SUBCOMMANDS:
            raise ValueError("environment_native_flag_forbidden")
        idx = 0
        while idx < len(native_options):
            tok = native_options[idx]
            flag, has_eq, _ = tok.partition("=")
            if flag in {"--oss", "--local-provider", "--enable", "--disable"}:
                raise ValueError("environment_native_flag_forbidden")
            if (active_gateway or has_providers or hardened or effective_locked) and flag in {
                "--remote",
                "--remote-auth-token-env",
                "--cloud",
                "--env",
                "--ignore-user-config",
                "--ignore-rules",
            }:
                raise ValueError("environment_native_flag_forbidden")
            if active_gateway and flag in model_backend._CODEX_MANAGED_FORBIDDEN_FLAGS:
                raise ValueError("environment_native_flag_forbidden")
            if not has_eq and tok in model_backend._CODEX_VALUE_FLAGS:
                idx += 2
                continue
            idx += 1
        for setting in assignments:
            parts = _assignment_key_parts(setting, strict=True, allow_escapes=False)
            head = parts[0]
            if head in _CODEX_ALWAYS_BLOCKED_CONFIG_KEYS:
                raise ValueError("environment_native_config_forbidden")
            if head in _CODEX_RESTRICTED_CONFIG_KEYS and (active_gateway or hardened or effective_locked):
                raise ValueError("environment_native_config_forbidden")
            if head == "profiles":
                raise ValueError(
                    "environment_permissions_locked" if effective_locked else "environment_native_config_forbidden"
                )
            if head == "model_instructions_file" and managed_prompt:
                raise ValueError("environment_launch_channel_conflict")
            if head in {"approval_policy", "sandbox_mode"}:
                if len(parts) > 1:
                    raise ValueError("environment_native_config_forbidden")
                raw_val = _split_codex_assignment(setting)[2]
                _decode_codex_value_lower(raw_val)
                if "\n" in raw_val or "\r" in raw_val:
                    raise ValueError("environment_native_config_forbidden")
            if head in _CODEX_ENDPOINT_OVERRIDE_KEYS or (
                head.startswith("model_provider") and head != "model_provider"
            ):
                raise ValueError("environment_provider_override_forbidden")
            if head == "model_provider" and (active_gateway or has_providers or hardened or effective_locked):
                raise ValueError("environment_provider_override_forbidden")
    elif ident == "claude_code":
        if model_backend._claude_first_subcommand(native_options) in model_backend._CLAUDE_FORBIDDEN_SUBCOMMANDS:
            raise ValueError("environment_native_flag_forbidden")
        for token in native_options:
            flag = token.partition("=")[0]
            if flag in {"--settings", "--setting-sources", "--remote-control"}:
                raise ValueError("environment_native_flag_forbidden")
            if managed_prompt and flag in {"--system-prompt", "--system-prompt-file"}:
                raise ValueError("environment_launch_channel_conflict")
    elif ident == "opencode":
        restricted_opencode = active_gateway or has_providers or hardened or effective_locked
        if (
            restricted_opencode
            and model_backend._opencode_first_subcommand(native_options)
            in model_backend._OPENCODE_FORBIDDEN_MANAGED_SUBCOMMANDS
        ):
            raise ValueError("environment_native_flag_forbidden")
        idx = 0
        while idx < len(native_options):
            token = native_options[idx]
            flag, has_eq, _ = token.partition("=")
            if flag == "--auto":
                raise ValueError(
                    "environment_permissions_locked" if effective_locked else "environment_native_flag_forbidden"
                )
            if restricted_opencode and flag == "--attach":
                raise ValueError("environment_native_flag_forbidden")
            if not has_eq and (
                token in model_backend._OPENCODE_VALUE_FLAGS
                or model_backend._opencode_is_clustered_model_flag(token)
                or model_backend._opencode_is_clustered_non_model_value_flag(token)
            ):
                idx += 2
                continue
            idx += 1
    elif ident == "pi":
        idx = 0
        while idx < len(native_options):
            token = native_options[idx]
            flag, has_eq, val = token.partition("=")
            if model_backend._pi_token_is_approve_flag(token):
                raise ValueError(
                    "environment_permissions_locked" if effective_locked else "environment_native_flag_forbidden"
                )
            if managed_prompt and flag in {"--system-prompt", "--append-system-prompt"}:
                raise ValueError("environment_launch_channel_conflict")
            if active_gateway:
                if flag == "--api-key":
                    raise ValueError("environment_native_flag_forbidden")
                if flag == "--provider":
                    prov_val = val if has_eq else (native_options[idx + 1] if idx + 1 < len(native_options) else "")
                    if not prov_val or prov_val not in (allowed_pi_providers or frozenset()):
                        raise ValueError("environment_provider_override_forbidden")
            if (
                not has_eq
                and token in model_backend._PI_VALUE_FLAGS
                and idx + 1 < len(native_options)
                and not native_options[idx + 1].startswith("-")
            ):
                idx += 2
                continue
            idx += 1
    elif ident == "antigravity":
        for token in native_options:
            flag = token.partition("=")[0]
            if flag in {"--remote-agent", "--remote-control", "--settings"}:
                raise ValueError("environment_native_flag_forbidden")
        if "remote-control" in _antigravity_positionals(native_options):
            raise ValueError("environment_native_flag_forbidden")
    elif ident == "muse":
        muse_managed_prompt = managed_prompt or bool(fragment.get("root_context"))
        for token in native_options:
            flag = token.partition("=")[0]
            if model_backend._muse_token_is_config_flag(token) or flag in {
                "--permission-profile",
                "--base-url",
                "--sandbox-network",
                "--mcp-config",
                "--disable-approval",
                "--disable-sandbox",
                "--trust-workspace",
            }:
                raise ValueError("environment_native_flag_forbidden")
            if muse_managed_prompt and flag in {
                "--system-prompt",
                "--system-prompt-file",
                "--append-system-prompt",
                "--append-system-prompt-file",
            }:
                raise ValueError("environment_launch_channel_conflict")


def _antigravity_positionals(options: Sequence[str]) -> list[str]:
    """Return pre-``--`` positional arguments from antigravity CLI options, skipping flags and values."""
    return model_backend._antigravity_positionals(options)


def _validate_launch_fragment(revision: str, fragment: dict[str, Any]) -> None:
    """Validate launch-env fragment against its pinned schema while supporting ``sandboxed_bypass``."""
    perms = fragment.get("permissions")
    if isinstance(perms, dict) and perms.get("mode") == "sandboxed_bypass":
        wire_copy = dict(fragment)
        wire_copy["permissions"] = {
            **perms,
            "mode": "yolo",
        }
        validate_wire(revision, wire_copy)
        return
    validate_wire(revision, fragment)


def _mode(
    fragment: dict[str, Any],
    explicit: str | None,
    default: str | None,
    native: list[str],
    *,
    default_overrides_profile: bool = False,
    locked_perms: bool | None = None,
    permission_floor: str | None = None,
    profile_config_mode: str | None = None,
) -> str:
    policy = fragment.get("permissions", {})
    effective_locked = bool(policy.get("locked"))
    if locked_perms is not None:
        effective_locked = effective_locked or locked_perms
    ident = fragment.get("environment")
    native_options, _ = model_backend.split_harness_options(ident, native)
    codex_assignments = _extract_codex_assignments(native_options) if ident == "codex_cli" else ()
    if effective_locked:
        if (
            explicit in {"yolo", "sandboxed_bypass"}
            or default in {"yolo", "sandboxed_bypass"}
            or _native_requests_permission_bypass(ident, native_options, codex_assignments)
        ):
            raise ValueError("environment_permissions_locked")
        return "native"
    mode = explicit
    if not mode and default_overrides_profile and default:
        mode = default
    if not mode and policy.get("source") == "profile":
        mode = policy["mode"]
    if not mode and profile_config_mode:
        mode = profile_config_mode
    if not mode:
        mode = default or "native"
    if mode not in {"native", "sandboxed_bypass", "yolo"}:
        raise ValueError("permission_policy_unsupported")
    if permission_floor is not None:
        if agent_config.permission_rank(mode) < agent_config.permission_rank(permission_floor):
            raise ValueError("policy_widening_forbidden")
        if permission_floor != "yolo" and _native_requests_permission_bypass(
            ident, native_options, codex_assignments
        ):
            raise ValueError("policy_widening_forbidden")
    if mode in {"yolo", "sandboxed_bypass"} and not policy:
        raise ValueError("permission_policy_unsupported")
    return mode


def _resolve_plan_defaults(
    csk_home: Path,
    ident: str,
    *,
    profile: str,
    project_id: str | None,
    use_defaults: bool,
    interactive_operator: bool,
    legacy_v1_interactive: bool,
    owner: str,
    launch_class: str,
    non_interactive: bool,
) -> tuple[launch_defaults.ResolvedLaunchDefaults, bool, bool, bool]:
    """Load and merge launch-defaults.json with strict interactive-TTY gating for v2.

    Returns ``(resolved, has_scoped_model_or_effort, has_scoped_permissions, is_v2_file)``.
    """
    if not use_defaults:
        return launch_defaults.ResolvedLaunchDefaults(applied=False), False, False, False
    path = launch_defaults.launch_defaults_path(csk_home)
    if not os.path.lexists(path):
        return launch_defaults.ResolvedLaunchDefaults(applied=False), False, False, False
    if interactive_operator:
        store = launch_defaults.load_launch_defaults(csk_home)
        resolved = launch_defaults.resolve_launch_defaults(
            csk_home,
            ident,
            profile=profile,
            project_id=project_id,
            owner=owner,
            launch_class=launch_class,
            use_defaults=True,
            check_tty=True,
            non_interactive=non_interactive,
        )
        prof_entry = launch_defaults._lookup_profile_bucket(store.profiles, profile).get(ident)
        proj_entry = store.projects.get(project_id, {}).get(ident) if project_id else None
        has_scoped_model = any(
            entry is not None and (entry.model is not None or entry.effort is not None)
            for entry in (prof_entry, proj_entry)
        )
        has_scoped_perms = any(
            entry is not None and entry.permissions is not None
            for entry in (prof_entry, proj_entry)
        )
        return resolved, has_scoped_model, has_scoped_perms, (store.schema_version == 2)
    # Non-interactive / non-operator / non-TTY / station / CI path:
    # NEVER apply schema v2 launch_defaults! Only preserve legacy schema v1 compatibility
    # (model/effort for non-TTY v1 callers; v1 permissions only when stdin+stdout are TTY).
    try:
        raw_doc = protocol_json.loads(protocol_json.read_bytes(path, follow_symlinks=False))
    except FileNotFoundError:
        return launch_defaults.ResolvedLaunchDefaults(applied=False), False, False, False
    except (OSError, protocol_json.ProtocolJSONError):
        return launch_defaults.ResolvedLaunchDefaults(applied=False), False, False, False
    if not isinstance(raw_doc, dict) or raw_doc.get("schema_version") != 1:
        return launch_defaults.ResolvedLaunchDefaults(applied=False), False, False, False
    store = launch_defaults.load_launch_defaults(csk_home)
    entry = store.defaults.get(ident)
    if entry is None:
        return launch_defaults.ResolvedLaunchDefaults(applied=False), False, False, False
    v1_perms = entry.permissions if legacy_v1_interactive else None
    return (
        launch_defaults.ResolvedLaunchDefaults(
            model=entry.model,
            effort=entry.effort,
            permissions=v1_perms,
            allow_destructive_bypass=False,
            env={},
            args=(),
            applied=True,
        ),
        False,
        False,
        False,
    )


@dataclass(frozen=True)
class PlannedLaunch:
    """Result of offline ``plan()`` or live ``launch_plan()`` realization."""

    argv: tuple[str, ...]
    env: dict[str, str]
    route: gateway_config.ResolvedNetworkRoute
    offline: bool
    symbolic_gateway: dict[str, Any] | None = None
    cleanup_callbacks: tuple[Callable[[], None], ...] = ()
    settings_path: Path | None = None
    ca_bundle_path: Path | None = None
    mapped_providers: dict[str, dict[str, Any]] = field(default_factory=dict)
    backend: str | None = None
    symbolic_local_model: dict[str, Any] | None = None
    chain_digest_sha256: str | None = None
    slot_tag: str | None = None
    sandbox_tier: sandbox_runtime.SandboxTier = "none"
    sandbox_driver: sandbox_runtime.SandboxDriver = "none"
    workspace_isolation: sandbox_runtime.WorkspaceIsolation = "ro_git_hooks"
    sandboxed_bypass: bool = False
    destructive_bypass_in_sandbox: bool = False


_VALID_WORKSPACE_ISOLATION_MODES: frozenset[str] = frozenset({"ro_git_hooks", "clone_or_cow"})
_SANDBOX_HARNESS_MANAGED_RO_FILES: Mapping[str, tuple[str, ...]] = {
    "claude_code": ("settings.json", "settings.local.json", ".claude.json"),
    "codex_cli": ("config.toml", "csk-mcp.config.toml", "hooks.json"),
    "opencode": ("opencode.json", "opencode.jsonc"),
    "pi": ("models.json", "settings.json", "SYSTEM.md", "APPEND_SYSTEM.md", "AGENTS.override.md"),
    "antigravity": ("config/mcp_config.json", "config/GEMINI.md", "config/rules/GEMINI.md"),
    "muse": ("config/muse/settings.json", "config/muse/trust.json"),
}
_SANDBOX_HARNESS_MANAGED_RO_DIRS: Mapping[str, tuple[str, ...]] = {
    "codex_cli": ("rules",),
    "pi": ("extensions",),
    "antigravity": ("config/rules",),
}
_SANDBOX_STATIC_RO_ROOTS: tuple[Path, ...] = (
    Path("/usr"),
    Path("/bin"),
    Path("/lib"),
    Path("/lib64"),
    Path("/sbin"),
    Path("/etc"),
)


def _validate_workspace_isolation_arg(raw: str | None) -> sandbox_runtime.WorkspaceIsolation | None:
    if raw is None:
        return None
    if raw not in _VALID_WORKSPACE_ISOLATION_MODES:
        raise ValueError(
            f"invalid_argument: --workspace-isolation must be 'ro_git_hooks' or 'clone_or_cow' (got {raw!r})"
        )
    return cast(sandbox_runtime.WorkspaceIsolation, raw)


def _resolve_sandbox_config_layer(
    machine_cfg: config.GlobalConfig,
    *,
    root_profile: str | None,
    project_id: str | None,
    cli_sandbox: bool = False,
    cli_workspace_isolation: str | None = None,
) -> tuple[bool, sandbox_runtime.WorkspaceIsolation, bool, bool]:
    """Resolve Tier 2 sandbox settings strictly from ``config.json`` + System Policy.

    Never reads ``launch-defaults.json`` so headless non-TTY workers behave identically
    to interactive launches. Returns ``(sandbox_enabled, workspace_isolation,
    config_requests_adb_sandbox, profile_or_project_adb_opt_in)``.
    """
    validated_cli_wi = _validate_workspace_isolation_arg(cli_workspace_isolation)
    sb_profile_match = (
        agent_config._lookup_profile_ci(machine_cfg.environments_sandbox, root_profile)
        if root_profile
        else None
    )
    sb_profile = sb_profile_match[1] if sb_profile_match is not None else None
    sb_project = (
        machine_cfg.projects[project_id].sandbox
        if project_id and project_id in machine_cfg.projects
        else None
    )
    sys_locks = agent_config.system_locks()
    per_prof_sb_locks = agent_config._per_profile_locks(
        sys_locks, agent_config._PER_PROFILE_SANDBOX_LOCK_RE, "environments.sandbox."
    )
    sb_locked = ("environments.sandbox" in sys_locks) or (
        root_profile is not None and root_profile.casefold() in per_prof_sb_locks
    )
    sys_sb_floor = agent_config.profile_sandbox_floor(root_profile)
    sys_floor_enabled = sys_sb_floor[0] if sys_sb_floor is not None else False
    sys_floor_wi: sandbox_runtime.WorkspaceIsolation = (
        "clone_or_cow"
        if (sys_sb_floor is not None and sys_sb_floor[1] == "clone_or_cow")
        else "ro_git_hooks"
    )

    configured_enabled = (bool(sb_profile.enabled) if sb_profile is not None else False) or sys_floor_enabled
    effective_wi: sandbox_runtime.WorkspaceIsolation = (
        "clone_or_cow"
        if (
            sys_floor_wi == "clone_or_cow"
            or (sb_profile is not None and sb_profile.workspace_isolation == "clone_or_cow")
        )
        else "ro_git_hooks"
    )
    if sb_project is not None:
        proj_enabled_explicit = (
            sb_project.explicit_fields is None or "enabled" in sb_project.explicit_fields
        )
        proj_wi_explicit = (
            sb_project.explicit_fields is None or "workspace_isolation" in sb_project.explicit_fields
        )
        if proj_enabled_explicit:
            if sys_floor_enabled and not sb_project.enabled:
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "projects.<id>.sandbox.enabled=false weakens system environments.sandbox policy",
                )
            if sb_locked and sb_profile is not None and sb_profile.enabled and not sb_project.enabled:
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "projects.<id>.sandbox.enabled=false weakens locked system environments.sandbox policy",
                )
            configured_enabled = configured_enabled or bool(sb_project.enabled)
        if proj_wi_explicit:
            if sys_floor_wi == "clone_or_cow" and sb_project.workspace_isolation != "clone_or_cow":
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "projects.<id>.sandbox.workspace_isolation weakens system environments.sandbox policy",
                )
            if (
                sb_locked
                and sb_profile is not None
                and sb_profile.workspace_isolation == "clone_or_cow"
                and sb_project.workspace_isolation != "clone_or_cow"
            ):
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "projects.<id>.sandbox.workspace_isolation weakens locked system environments.sandbox policy",
                )
            if sb_project.workspace_isolation == "clone_or_cow":
                effective_wi = "clone_or_cow"

    if validated_cli_wi is not None:
        if (
            (sys_floor_wi == "clone_or_cow" or (sb_locked and effective_wi == "clone_or_cow"))
            and validated_cli_wi != "clone_or_cow"
        ):
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "--workspace-isolation weakens system environments.sandbox policy",
            )
        effective_wi = validated_cli_wi

    sandbox_enabled = bool(cli_sandbox) or configured_enabled
    proj_adb_explicit = (
        sb_project is not None
        and (sb_project.explicit_fields is None or "allow_destructive_bypass_in_sandbox" in sb_project.explicit_fields)
    )
    if proj_adb_explicit and sb_project is not None and not sb_project.allow_destructive_bypass_in_sandbox:
        profile_or_project_adb_opt_in = False
    else:
        profile_or_project_adb_opt_in = bool(
            (sb_profile is not None and sb_profile.allow_destructive_bypass_in_sandbox)
            or (proj_adb_explicit and sb_project is not None and sb_project.allow_destructive_bypass_in_sandbox)
        )
    config_requests_adb_sandbox = bool(
        machine_cfg.permissions.allow_destructive_bypass_in_sandbox or profile_or_project_adb_opt_in
    )
    return sandbox_enabled, effective_wi, config_requests_adb_sandbox, profile_or_project_adb_opt_in


def _should_enable_tier2_sandbox(
    machine_cfg: config.GlobalConfig,
    *,
    root_profile: str | None,
    project_id: str | None,
    cli_sandbox: bool = False,
) -> bool:
    """Return True when Tier 2 sandbox is activated by CLI flag or config.json/System Policy."""
    enabled, _, _, _ = _resolve_sandbox_config_layer(
        machine_cfg,
        root_profile=root_profile,
        project_id=project_id,
        cli_sandbox=cli_sandbox,
    )
    return enabled


def _collect_sandbox_managed_ro_paths(
    home: Path,
    env_id: str,
) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    """Mechanically collect non-symlink managed read-only directories and files inside ``home``."""
    adapter = ADAPTERS[env_id]
    if os.path.islink(home):
        raise sandbox_runtime.SandboxRuntimeError(
            "sandbox_spec_invalid",
            f"managed home must not be a symlink: {home}",
            reason_code="sandbox_spec_invalid",
        )
    ro_dirs: list[Path] = []
    seen_dirs: set[str] = set()

    def _add_ro_dir(candidate: Path) -> None:
        sandbox_runtime._assert_no_symlink_components(
            candidate,
            base=home,
            label="managed read-only directory",
        )
        if os.path.lexists(candidate) and not candidate.is_dir():
            raise sandbox_runtime.SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"managed read-only directory is not a directory: {candidate}",
                reason_code="sandbox_spec_invalid",
            )
        key = os.path.realpath(os.fspath(candidate))
        if key not in seen_dirs:
            seen_dirs.add(key)
            ro_dirs.append(candidate)

    if adapter.skills:
        _add_ro_dir(home / adapter.skills)
    _add_ro_dir(home / ".agent-context")
    for harness_dir_rel in _SANDBOX_HARNESS_MANAGED_RO_DIRS.get(env_id, ()):
        _add_ro_dir(home / harness_dir_rel)

    ro_files: list[Path] = []
    seen_files: set[str] = set()

    def _add_ro_file(candidate: Path) -> None:
        sandbox_runtime._assert_no_symlink_components(
            candidate,
            base=home,
            label="managed read-only file",
        )
        if os.path.lexists(candidate) and not candidate.is_file():
            raise sandbox_runtime.SandboxRuntimeError(
                "sandbox_spec_invalid",
                f"managed read-only file is not a regular file: {candidate}",
                reason_code="sandbox_spec_invalid",
            )
        key = os.path.realpath(os.fspath(candidate))
        if key not in seen_files:
            seen_files.add(key)
            ro_files.append(candidate)

    for baseline in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json"):
        _add_ro_file(home / baseline)
    if adapter.root:
        _add_ro_file(home / adapter.root)
    for harness_rel in _SANDBOX_HARNESS_MANAGED_RO_FILES.get(env_id, ()):
        _add_ro_file(home / harness_rel)

    def _safe_add_marker_ro_file(rel: object) -> None:
        if (
            not isinstance(rel, str)
            or not rel
            or "\x00" in rel
            or "\\" in rel
            or rel.startswith("/")
        ):
            return
        rel_path = Path(rel)
        if rel_path.is_absolute() or rel_path.drive or ".." in rel_path.parts:
            return
        with contextlib.suppress(ValueError, OSError):
            _add_ro_file(home / rel_path)

    marker_path = home / ".agent-environment.json"
    if os.path.lexists(marker_path) and not os.path.islink(marker_path) and marker_path.is_file():
        with contextlib.suppress(OSError, ValueError, protocol_json.ProtocolJSONError):
            marker_doc = protocol_json.loads(protocol_json.read_bytes(marker_path, follow_symlinks=False))
            surfaces = marker_doc.get("surfaces") if isinstance(marker_doc, dict) else None
            if isinstance(surfaces, dict):
                for surface_entry in surfaces.values():
                    paths_list = surface_entry.get("paths") if isinstance(surface_entry, dict) else None
                    if not isinstance(paths_list, list):
                        continue
                    for rel in paths_list:
                        _safe_add_marker_ro_file(rel)
            seeds = marker_doc.get("seeds") if isinstance(marker_doc, dict) else None
            if isinstance(seeds, list):
                for rel in seeds:
                    _safe_add_marker_ro_file(rel)

    return tuple(ro_dirs), tuple(ro_files)


def _is_path_equal_or_under(candidate: Path, ancestor: Path) -> bool:
    try:
        candidate.relative_to(ancestor)
        return True
    except ValueError:
        return False


def _is_safe_extra_ro_candidate(
    candidate_real: Path,
    *,
    user_home_real: Path,
    csk_home_real: Path,
    already_mounted: Sequence[Path],
) -> bool:
    """Return True iff ``candidate_real`` is a safe read-only toolchain prefix."""
    if not candidate_real.exists():
        return False
    cand_str = str(candidate_real)
    if (
        cand_str in sandbox_runtime._FORBIDDEN_WORKSPACE_EXACT_ROOTS
        or any(
            _is_path_equal_or_under(candidate_real, sys_root)
            for sys_root in sandbox_runtime._FORBIDDEN_EXTRA_RO_SUBTREE_ROOTS
        )
        or candidate_real == user_home_real
        or candidate_real == csk_home_real
    ):
        return False
    if _is_path_equal_or_under(user_home_real, candidate_real) or _is_path_equal_or_under(
        csk_home_real, candidate_real
    ):
        return False
    if candidate_real in (user_home_real / ".local", user_home_real / ".local" / "share"):
        return False
    if any(_is_path_equal_or_under(candidate_real, root) for root in already_mounted):
        return False
    for _, rel_parts, _ in sandbox_runtime._USER_CREDENTIAL_DENY_SPECS:
        cred_path = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, cred_path) or _is_path_equal_or_under(
            cred_path, candidate_real
        ):
            return False
    for rel_parts in sandbox_runtime._SENSITIVE_USER_LOCAL_SUBTREES:
        local_cred = user_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, local_cred) or _is_path_equal_or_under(
            local_cred, candidate_real
        ):
            return False
    for _, rel_parts, _ in sandbox_runtime._CURATOR_SENSITIVE_SUBTREES:
        sub_path = csk_home_real.joinpath(*rel_parts)
        if _is_path_equal_or_under(candidate_real, sub_path) or _is_path_equal_or_under(
            sub_path, candidate_real
        ):
            return False
    if _is_path_equal_or_under(candidate_real, csk_home_real):
        allowed_cmd_dir = csk_home_real / "environments" / "commands"
        if not _is_path_equal_or_under(candidate_real, allowed_cmd_dir):
            return False
    return True


def _extract_shebang_interpreter(executable: Path) -> Path | None:
    """Return the absolute interpreter path from a script's ``#!`` header, or None."""
    try:
        st = executable.stat()
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(executable, "rb") as fh:
            first_line = fh.readline(512)
    except OSError:
        return None
    if not first_line.startswith(b"#!"):
        return None
    try:
        header = first_line[2:].decode("utf-8", errors="ignore").strip()
    except ValueError:
        return None
    if not header:
        return None
    tokens = header.split()
    if not tokens:
        return None
    first = Path(tokens[0])
    if first.is_absolute():
        return first
    return None


def _collect_sandbox_extra_ro_paths(
    child_argv: Sequence[str],
    *,
    csk_home: Path,
    workspace_rw: Path,
    home_slot_data_rw: Path,
    store_ro: Path,
    session_dir_ro: Path,
    fragment: Mapping[str, Any] | None = None,
    settings_path: Path | None = None,
    ca_bundle_path: Path | None = None,
    user_home: Path | None = None,
) -> tuple[Path, ...]:
    """Mechanically collect read-only toolchain prefixes needed by the harness binary."""
    user_home_real = Path(os.path.realpath(os.fspath(user_home or Path.home())))
    csk_home_real = Path(os.path.realpath(os.fspath(csk_home)))
    already_mounted: tuple[Path, ...] = (
        *_SANDBOX_STATIC_RO_ROOTS,
        Path(os.path.realpath(os.fspath(workspace_rw))),
        Path(os.path.realpath(os.fspath(home_slot_data_rw))),
        Path(os.path.realpath(os.fspath(store_ro))),
        Path(os.path.realpath(os.fspath(session_dir_ro))),
    )

    extra: list[Path] = []
    seen: set[str] = set()

    def _maybe_add(path: Path | None) -> None:
        if path is None:
            return
        real = Path(os.path.realpath(os.fspath(path)))
        if not _is_safe_extra_ro_candidate(
            real,
            user_home_real=user_home_real,
            csk_home_real=csk_home_real,
            already_mounted=already_mounted,
        ):
            return
        real_str = str(real)
        if real_str not in seen:
            seen.add(real_str)
            extra.append(real)

    def _add_interpreter_prefix(interp: Path) -> None:
        if (interp.parent.parent / "pyvenv.cfg").is_file():
            _maybe_add(interp.parent.parent)
        _maybe_add(interp.parent)
        resolved = Path(os.path.realpath(os.fspath(interp)))
        _maybe_add(resolved.parent)
        if (resolved.parent.parent / "lib").is_dir():
            _maybe_add(resolved.parent.parent)

    if child_argv and child_argv[0]:
        exe = Path(child_argv[0])
        if exe.is_absolute():
            _maybe_add(exe.parent)
            resolved_exe = Path(os.path.realpath(os.fspath(exe)))
            _maybe_add(resolved_exe.parent)
            shebang = _extract_shebang_interpreter(resolved_exe)
            if shebang is not None:
                _add_interpreter_prefix(shebang)

    if fragment is not None:
        cmd_root = fragment.get("command_root")
        if isinstance(cmd_root, str) and cmd_root:
            _maybe_add(Path(cmd_root))
        path_prepend = fragment.get("path_prepend")
        if isinstance(path_prepend, (list, tuple)):
            for item in path_prepend:
                if isinstance(item, str) and item:
                    _maybe_add(Path(item))

    if settings_path is not None:
        _maybe_add(settings_path)
    if ca_bundle_path is not None:
        _maybe_add(ca_bundle_path)

    return tuple(extra)


def _remove_sandbox_dir_best_effort(path: Path) -> None:
    if not os.path.lexists(path):
        return
    with contextlib.suppress(OSError):
        shutil.rmtree(path, ignore_errors=True)


def _make_cleanup_sandbox_dir(path: Path) -> Callable[[], None]:
    def _cleanup() -> None:
        _remove_sandbox_dir_best_effort(path)

    return _cleanup


def prepare_tier2_sandbox_execution(
    csk_home: Path,
    *,
    env_id: str,
    home: Path,
    workspace_dir: Path,
    child_argv: Sequence[str],
    child_env: Mapping[str, str],
    workspace_isolation: sandbox_runtime.WorkspaceIsolation = "ro_git_hooks",
    session_dir: Path | None = None,
    endpoints_dir: Path | None = None,
    gateway_session: gateway_sidecar.GatewaySession | None = None,
    local_binding: model_backend.LocalModelBinding | None = None,
    fragment: Mapping[str, Any] | None = None,
    settings_path: Path | None = None,
    ca_bundle_path: Path | None = None,
    cleanup_callbacks: list[Callable[[], None]] | None = None,
    cwd: Path | None = None,
    platform_override: str | None = None,
    user_home: Path | None = None,
) -> tuple[list[str], dict[str, str], sandbox_runtime.PreparedSandboxCommand]:
    """Compile a Tier 2 OS sandbox launch command and set up any required host UDS bridges.

    Caller MUST hold ``home_lease`` (``O_RDWR``) strictly outside the sandbox and launch the
    returned command with ``pass_fds=()``.
    """
    local_cleanups: list[Callable[[], None]] = []

    def _register_cleanup(cb: Callable[[], None]) -> None:
        local_cleanups.append(cb)
        if cleanup_callbacks is not None:
            cleanup_callbacks.append(cb)

    try:
        home_slot_data_rw = home.parent if env_id == "opencode" else home
        store_ro = csk_home / "environments" / "store"

        if session_dir is not None:
            session_dir_ro = session_dir
            session_dir_ro.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(session_dir_ro, 0o700)
        else:
            session_dir_ro = Path(tempfile.mkdtemp(prefix="csk-sbsess-"))
            with contextlib.suppress(OSError):
                os.chmod(session_dir_ro, 0o700)
            _register_cleanup(_make_cleanup_sandbox_dir(session_dir_ro))

        tmp_rw = Path(tempfile.mkdtemp(prefix="csk-sbtmp-"))
        with contextlib.suppress(OSError):
            os.chmod(tmp_rw, 0o700)
        _register_cleanup(_make_cleanup_sandbox_dir(tmp_rw))

        ro_dirs, ro_files = _collect_sandbox_managed_ro_paths(home, env_id)

        platform_name = (platform_override or sys.platform).lower()
        is_linux = platform_name.startswith("linux")
        is_macos = platform_name == "darwin"

        allocated_ep_dir: Path | None = endpoints_dir
        allowed_endpoints: list[sandbox_runtime.SandboxAllowedEndpoint] = []

        def _ensure_endpoints_dir() -> Path:
            nonlocal allocated_ep_dir
            if allocated_ep_dir is None:
                allocated_ep_dir = sandbox_runtime.allocate_sandbox_endpoints_dir(
                    csk_home,
                    f"ep-{uuid.uuid4().hex[:12]}",
                )
                _register_cleanup(_make_cleanup_sandbox_dir(allocated_ep_dir))
            return allocated_ep_dir

        if gateway_session is not None:
            if is_linux:
                ep_dir = _ensure_endpoints_dir()
                gw_bridge = sandbox_runtime.HostUdsToTcpBridge(
                    uds_path=ep_dir / "gateway.sock",
                    target_port=gateway_session.proxy_port,
                )
                gw_bridge.start()
                _register_cleanup(gw_bridge.stop)
                allowed_endpoints.append(
                    sandbox_runtime.SandboxAllowedEndpoint(
                        name="gateway",
                        transport="loopback_tcp",
                        port=gateway_session.proxy_port,
                        host_uds_path=gw_bridge.uds_path,
                    )
                )
                if gateway_session.connect_port is not None:
                    conn_bridge = sandbox_runtime.HostUdsToTcpBridge(
                        uds_path=ep_dir / "connect-relay.sock",
                        target_port=gateway_session.connect_port,
                    )
                    conn_bridge.start()
                    _register_cleanup(conn_bridge.stop)
                    allowed_endpoints.append(
                        sandbox_runtime.SandboxAllowedEndpoint(
                            name="connect-relay",
                            transport="loopback_tcp",
                            port=gateway_session.connect_port,
                            host_uds_path=conn_bridge.uds_path,
                        )
                    )
            elif is_macos:
                allowed_endpoints.append(
                    sandbox_runtime.SandboxAllowedEndpoint(
                        name="gateway",
                        transport="loopback_tcp",
                        port=gateway_session.proxy_port,
                    )
                )
                if gateway_session.uds_path is not None:
                    allowed_endpoints.append(
                        sandbox_runtime.SandboxAllowedEndpoint(
                            name="gateway-uds",
                            transport="uds",
                            uds_path=gateway_session.uds_path,
                        )
                    )
                if gateway_session.connect_port is not None:
                    allowed_endpoints.append(
                        sandbox_runtime.SandboxAllowedEndpoint(
                            name="connect-relay",
                            transport="loopback_tcp",
                            port=gateway_session.connect_port,
                        )
                    )

        if local_binding is not None:
            parsed_local = urllib.parse.urlsplit(local_binding.proxy_base_url)
            if parsed_local.port is not None and 1 <= parsed_local.port <= 65535:
                if is_linux:
                    ep_dir = _ensure_endpoints_dir()
                    local_bridge = sandbox_runtime.HostUdsToTcpBridge(
                        uds_path=ep_dir / "local-model.sock",
                        target_port=parsed_local.port,
                    )
                    local_bridge.start()
                    _register_cleanup(local_bridge.stop)
                    allowed_endpoints.append(
                        sandbox_runtime.SandboxAllowedEndpoint(
                            name="local-model",
                            transport="loopback_tcp",
                            port=parsed_local.port,
                            host_uds_path=local_bridge.uds_path,
                        )
                    )
                elif is_macos:
                    allowed_endpoints.append(
                        sandbox_runtime.SandboxAllowedEndpoint(
                            name="local-model",
                            transport="loopback_tcp",
                            port=parsed_local.port,
                        )
                    )

        extra_ro_paths = _collect_sandbox_extra_ro_paths(
            child_argv,
            csk_home=csk_home,
            workspace_rw=workspace_dir,
            home_slot_data_rw=home_slot_data_rw,
            store_ro=store_ro,
            session_dir_ro=session_dir_ro,
            fragment=fragment,
            settings_path=settings_path,
            ca_bundle_path=ca_bundle_path,
            user_home=user_home,
        )

        spec = sandbox_runtime.SandboxSpec(
            workspace_rw=workspace_dir,
            home_slot_data_rw=home_slot_data_rw,
            store_ro=store_ro,
            session_dir_ro=session_dir_ro,
            tmp_rw=tmp_rw,
            csk_home=csk_home,
            harness=env_id,
            workspace_isolation=workspace_isolation,
            home_managed_ro_dirs=ro_dirs,
            home_managed_ro_files=ro_files,
            allowed_endpoints=tuple(allowed_endpoints),
            extra_ro_paths=extra_ro_paths,
            user_home=user_home,
        )
        try:
            prepared = sandbox_runtime.build_sandbox_command(
                spec,
                child_argv,
                child_env,
                platform_override=platform_override,
                cwd=cwd,
            )
        except sandbox_runtime.SandboxRuntimeError as exc:
            raise _translate_sandbox_runtime_error(exc) from exc

        _register_cleanup(prepared.cleanup)
        merged_env = {**child_env, **prepared.env_overrides}
        return list(prepared.argv), merged_env, prepared
    except BaseException:
        if cleanup_callbacks is None:
            _run_cleanup_callbacks(local_cleanups)
        raise


@dataclass(frozen=True)
class BusyHomeDecision:
    """Explicit operator decision when a root profile home is already leased."""

    action: Literal["abort", "named_slot", "ephemeral_slot"]
    slot_tag: str | None = None


BusyHomePromptCallback = Callable[[str, str], BusyHomeDecision]
_BUSY_HOME_PROMPT_CALLBACK: BusyHomePromptCallback | None = None


def _parse_run_profile_and_slot(
    raw_profile: str | None,
    raw_slot: str | None,
) -> tuple[str | None, str | None]:
    """Parse CLI ``--profile`` (optional ``profile@slot``) and ``--slot`` at ingress."""
    if raw_profile is None:
        validated_slot = profile_slots.validate_slot_tag(raw_slot) if raw_slot is not None else None
        return None, validated_slot
    if "@" not in raw_profile and not is_valid_identifier(raw_profile):
        # Preserve exact machine code without echoing untrusted terminal bytes.
        raise ProfileError("profile_name_invalid")
    try:
        root_profile, parsed_slot = profile_slots.parse_profile_ref(
            raw_profile,
            explicit_slot=raw_slot,
        )
    except profile_slots.ProfileSlotError as exc:
        if exc.code == "profile_name_invalid":
            raise ProfileError("profile_name_invalid") from exc
        raise
    return root_profile, parsed_slot


def _is_home_leased_error(exc: BaseException) -> bool:
    code = getattr(exc, "code", None)
    if code == "environment_home_leased":
        return True
    text = str(exc).strip()
    return text == "environment_home_leased" or text.startswith("environment_home_leased:")


def _can_prompt_busy_home(
    args: argparse.Namespace,
    *,
    allow_slot_cloning: bool,
    station: bool,
) -> bool:
    if station or not allow_slot_cloning:
        return False
    return not is_non_interactive(args, require_stderr_tty=True)


def _prompt_busy_home(profile: str, env_id: str) -> BusyHomeDecision:
    """Present an explicit consent prompt on an interactive TTY when the root home is busy."""
    print(
        f"Managed home for profile {terminal_text(profile)} ({terminal_text(env_id)}) "
        "is already leased by another session.\n"
        "Choose an action:\n"
        "  1) Abort (default)\n"
        "  2) Fork a named persistent slot\n"
        "  3) Fork an ephemeral temporary slot (tmp-<12hex>)",
        file=sys.stderr,
    )
    sys.stderr.write("Selection [1/2/3]: ")
    sys.stderr.flush()
    try:
        choice_raw = sys.stdin.readline()
    except (EOFError, KeyboardInterrupt, OSError):
        return BusyHomeDecision(action="abort")
    if not choice_raw:
        return BusyHomeDecision(action="abort")
    choice = choice_raw.strip().lower()
    if choice in {"", "1", "a", "abort", "n", "no"}:
        return BusyHomeDecision(action="abort")
    if choice in {"2", "named", "slot"}:
        sys.stderr.write("Slot tag (SafeName, e.g. w1): ")
        sys.stderr.flush()
        try:
            tag_raw = sys.stdin.readline()
        except (EOFError, KeyboardInterrupt, OSError):
            return BusyHomeDecision(action="abort")
        tag = tag_raw.strip()
        if not tag:
            return BusyHomeDecision(action="abort")
        validated = profile_slots.validate_slot_tag(tag)
        if profile_slots.is_ephemeral_slot_tag(validated):
            raise profile_slots.ProfileSlotError(
                "slot_tag_invalid",
                f"named slot tag {validated!r} must not use the reserved ephemeral tmp-* prefix",
            )
        return BusyHomeDecision(action="named_slot", slot_tag=validated)
    if choice in {"3", "e", "ephemeral", "tmp"}:
        return BusyHomeDecision(action="ephemeral_slot")
    return BusyHomeDecision(action="abort")


def _default_slot_auth_mode_for_route(
    route: gateway_config.ResolvedNetworkRoute,
    *,
    effective_backend: str | None,
) -> profile_slots.SlotAuthMode:
    if effective_backend is None and route.route in {"gateway", "proxy"} and route.gateway is not None:
        hops = route.chain_gateways or (route.gateway,)
        if any(h.auth.swap_mode == "brokered_placeholder" for h in hops):
            return "brokered_placeholder"
    return "none"


def _ensure_slot_ready_for_run(
    root: Path,
    root_profile: str,
    slot_tag: str,
    *,
    env_id: str,
    machine_cfg: config.GlobalConfig,
    route: gateway_config.ResolvedNetworkRoute,
    effective_backend: str | None,
    requested_permissions: str | None,
    sandbox_enabled: bool = False,
    ephemeral: bool = False,
    locked: ManagerHomeLock | None = None,
) -> profile_slots.SlotMetadata:
    if locked is not None:
        agent_env._assert_home_lock(root, locked)
    perm_map = machine_cfg.environments.get("permissions", {})
    matched_perm = (
        agent_config._lookup_profile_ci(perm_map, root_profile)
        if isinstance(perm_map, Mapping)
        else None
    )
    root_perm = matched_perm[1] if matched_perm is not None else None
    perm_floor = agent_config.profile_permission_floor(root_profile, machine_cfg)
    effective_req_perm = requested_permissions if requested_permissions is not None else root_perm
    if perm_floor == "native":
        effective_req_perm = "native"
    is_sandboxed_bypass = (
        effective_req_perm == "sandboxed_bypass"
        or (sandbox_enabled and effective_req_perm == "yolo")
    )
    knobs = machine_cfg.agent_policy()
    raw_iso = knobs.get("isolation", {})
    prof_iso_raw = agent_config.lookup_profile_map(raw_iso, root_profile)
    prof_iso = prof_iso_raw if isinstance(prof_iso_raw, Mapping) else {}
    isolated_harnesses = frozenset(
        h for h, v in prof_iso.items() if isinstance(h, str) and v == "isolated"
    )
    existing = profile_slots.read_slot_metadata(root, root_profile, slot_tag)
    if existing is not None:
        profile_slots.validate_slot_auth_mode(
            existing.slot_auth_mode,
            harness=env_id,
            sandboxed_bypass=is_sandboxed_bypass,
            tier2_sandbox=sandbox_enabled,
        )
        return existing
    if not machine_cfg.allow_slot_cloning:
        raise profile_slots.ProfileSlotError(
            "policy_widening_forbidden",
            "slot cloning is disabled by policy (environments.allow_slot_cloning=false)",
            reason_code="slot_cloning_disabled",
        )
    default_auth_mode = _default_slot_auth_mode_for_route(route, effective_backend=effective_backend)
    is_ephemeral = bool(ephemeral or profile_slots.is_ephemeral_slot_tag(slot_tag))
    lock_cm: Any
    if locked is not None:
        agent_env._assert_home_lock(root, locked)
        lock_cm = contextlib.nullcontext(locked)
    else:
        lock_cm = ManagerHomeLock(root)
    with lock_cm:
        info = profile_slots.fork_slot(
            root,
            root_profile,
            slot_tag=slot_tag,
            auth_mode=default_auth_mode,
            ephemeral=is_ephemeral,
            track_parent=True,
            harness=env_id,
            allow_slot_cloning=bool(machine_cfg.allow_slot_cloning),
            sandboxed_bypass=is_sandboxed_bypass,
            isolated_harnesses=isolated_harnesses,
            exist_ok=True,
            tier2_sandbox=sandbox_enabled,
        )
    meta = profile_slots.read_slot_metadata(root, info.root_profile, info.slot_tag)
    if meta is None:
        raise profile_slots.ProfileSlotError(
            "slot_metadata_invalid",
            f"slot metadata missing after fork for {info.ref}",
        )
    return meta


def _bind_process_for_slot(
    root: Path,
    fragment: dict[str, Any],
    pid: int,
    holder: str,
    *,
    slot_tag: str | None = None,
    station: str = "",
) -> None:
    from .agent_process_lease import bind_process, check_free, incarnation

    if slot_tag is None:
        bind_process(root, fragment, pid, holder, station=station)
        return
    from .agent_env import Payload, _bytes, _publish, _state
    from .agent_env_adapters import wire

    directory = _state(root, fragment["profile"]["name"], fragment["environment"], slot_tag=slot_tag)
    with ManagerHomeLock(root) as lock:
        guard = directory / "station-reservation"
        if station:
            if _bytes(guard) != station.encode():
                raise ValueError("environment_lease_holder_mismatch")
        else:
            check_free(root, directory)
        process = incarnation(pid)
        if not process:
            raise ValueError("environment_lease_release_unconfirmed")
        row = {
            "kind": "csk-process-lease/1",
            "holder": holder,
            "request_id": uuid.uuid4().hex,
            "process": process,
            "lock_sha256": fragment["profile"]["lock_sha256"],
            "acquired_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        envelope = {
            "record": row,
            "sha256": hashlib.sha256(protocol_json.canonical_bytes(row)).hexdigest(),
        }
        changes: dict[Path, Payload] = {directory / "process-lease.json": wire(envelope)}
        if station:
            changes[guard] = None
        _publish(root, lock, changes)


def _validate_cli_gateway_arg(cli_gateway: str | None) -> str | None:
    if cli_gateway is None:
        return None
    if cli_gateway in {"direct", "inherit"} or is_valid_identifier(cli_gateway):
        return cli_gateway
    raise gateway_config.GatewayConfigError(
        "gateway_config_invalid",
        "invalid --gateway selector; must be a portable identifier or 'direct'",
    )


def _validate_cli_backend_arg(cli_backend: str | None) -> str | None:
    if cli_backend is None:
        return None
    if cli_backend == "inherit":
        return cli_backend
    if not cli_backend.startswith("local:") or not is_valid_identifier(cli_backend.removeprefix("local:")):
        raise ValueError("usage: --backend must match 'local:<id>'")
    return cli_backend


def _installed_harnesses_in_path(path_env: str | None = None) -> tuple[str, ...]:
    """Return canonical harness IDs whose executable is currently discoverable on PATH."""
    search = os.environ.get("PATH", "") if path_env is None else path_env
    if not search:
        return ()
    found: list[str] = []
    for ident, adapter in ADAPTERS.items():
        if shutil.which(adapter.executable, path=search) is not None:
            found.append(ident)
    return tuple(found)


def _resolve_effective_profile_name(
    machine_cfg: config.GlobalConfig,
    *,
    explicit_profile: str | None,
    project_id: str | None,
    env_id: str,
    station_record: Mapping[str, Any] | None = None,
) -> str | None:
    """Resolve effective profile name before network route evaluation."""
    if isinstance(explicit_profile, str) and explicit_profile:
        return explicit_profile
    if station_record is not None:
        raw_station_profile = station_record.get("profile")
        if isinstance(raw_station_profile, str) and raw_station_profile:
            return raw_station_profile
    if project_id:
        proj_cfg = machine_cfg.projects.get(project_id)
        proj_profile = getattr(proj_cfg, "default_profile", None) if proj_cfg is not None else None
        if isinstance(proj_profile, str) and proj_profile and proj_profile != "inherit":
            return proj_profile
    policy = machine_cfg.agent_policy()
    raw_scoped = policy.get("scoped_current", {}).get(env_id)
    if isinstance(raw_scoped, str) and raw_scoped:
        return raw_scoped
    raw_current = policy.get("current_profile")
    if isinstance(raw_current, str) and raw_current:
        return raw_current
    return None


def _derive_profile_gateway_binding(
    machine_cfg: config.GlobalConfig,
    profile_name: str | None,
    settings: Mapping[str, Any] | None = None,
) -> tuple[str | None, str | None]:
    """Return ``(profile_gateway, gateway_mode)`` from profile metadata and ``network.gateway_bindings``."""
    raw_gw = (settings.get("gateway") if isinstance(settings, Mapping) else None) or (
        agent_config.lookup_profile_map(machine_cfg.network.gateway_bindings, profile_name)
    )
    profile_gateway = raw_gw if isinstance(raw_gw, str) and raw_gw else None
    raw_mode = settings.get("gateway_mode") if isinstance(settings, Mapping) else None
    gateway_mode = raw_mode if isinstance(raw_mode, str) and raw_mode else None
    return profile_gateway, gateway_mode


def _enforce_required_profile_gateway(
    route: gateway_config.ResolvedNetworkRoute,
    *,
    profile_name: str | None,
    gateway_mode: str | None,
    offline: bool = False,
) -> None:
    """Fail closed with ``gateway_slot_unbound`` whenever ``gateway_mode == 'required'`` resolves to direct/None."""
    if gateway_mode != "required":
        return
    unbound = (
        route.route not in {"gateway", "proxy"}
        or route.gateway_id in (None, "", "direct")
        or (not offline and route.gateway is None)
    )
    if unbound:
        raise gateway_config.GatewayConfigError(
            "gateway_slot_unbound",
            f"profile {profile_name!r} requires a bound gateway (gateway_mode='required')",
        )


def _resolve_effective_network_route(
    machine_cfg: config.GlobalConfig,
    *,
    project_id: str | None = None,
    profile_gateway: str | None = None,
    cli_gateway: str | None = None,
    cli_route: str | None = None,
    offline: bool = False,
) -> gateway_config.ResolvedNetworkRoute:
    """Resolve monotonic network route with System Policy floor, lock, and sensitive_egress guards."""
    validated_gw = _validate_cli_gateway_arg(cli_gateway)
    locks = set(agent_config.system_locks())
    sys_route_floor = getattr(machine_cfg.network, "system_route_floor", None)
    proj_gw_raw = (
        machine_cfg.projects[project_id].gateway
        if project_id and project_id in machine_cfg.projects
        else None
    )
    direct_requested = (
        validated_gw == "direct"
        or cli_route == "direct"
        or profile_gateway == "direct"
        or proj_gw_raw == "direct"
    )
    if (direct_requested or cli_route == "auto") and sys_route_floor in {"gateway", "proxy"}:
        raise gateway_config.GatewayConfigError(
            "policy_widening_forbidden",
            "direct or auto route violates system policy network.route floor",
        )

    # Pre-check direct override refusals even when `network.gateways` has no profile records yet.
    if not machine_cfg.network.gateways and direct_requested:
        if (
            ("network.route" in locks and machine_cfg.network.route in {"gateway", "proxy"})
            or ("network.gateway" in locks and machine_cfg.network.gateway not in {None, "direct"})
            or ("network.sensitive_egress" in locks and machine_cfg.network.sensitive_egress)
        ):
            raise gateway_config.GatewayConfigError(
                "policy_widening_forbidden",
                "direct route violates locked system network policy",
            )
        if machine_cfg.network.sensitive_egress:
            raise gateway_config.GatewayConfigError(
                "network_route_conflict",
                "direct egress is forbidden while network.sensitive_egress=true",
            )

    try:
        return gateway_config.resolve_network_route(
            machine_cfg,
            system_locks=locks,
            profile_gateway=profile_gateway,
            project_id=project_id,
            cli_route=cli_route,
            cli_gateway=validated_gw,
        )
    except gateway_config.GatewayConfigError as exc:
        # Preserve offline `--check` compatibility when a symbolic gateway name is
        # configured in system/profile/project config without `network.gateways` definitions yet.
        if (
            exc.code == "gateway_unknown"
            and offline
            and validated_gw is None
            and cli_route is None
            and not machine_cfg.network.gateways
            and _resolve_active_gateway(machine_cfg, project_id, profile_gateway=profile_gateway)
        ):
            symbolic_id: str | None = machine_cfg.network.gateway
            if profile_gateway and profile_gateway not in {"", "inherit", "direct"} and "network.gateway" not in locks:
                symbolic_id = profile_gateway
            if project_id and project_id in machine_cfg.projects and "network.gateway" not in locks:
                proj_gw = machine_cfg.projects[project_id].gateway
                if isinstance(proj_gw, str) and proj_gw not in {"", "inherit", "direct"}:
                    symbolic_id = proj_gw
            return gateway_config.ResolvedNetworkRoute(
                route="gateway",
                gateway_id=symbolic_id,
                gateway=None,
                source="symbolic",
                locked=bool({"network.route", "network.gateway"} & locks),
                sensitive_egress=bool(machine_cfg.network.sensitive_egress),
                posture=machine_cfg.security_posture,
                internal_no_proxy_suffixes=tuple(machine_cfg.network.internal_no_proxy_suffixes),
            )
        raise


def _resolve_effective_backend(
    machine_cfg: config.GlobalConfig,
    *,
    project_id: str | None,
    cli_backend: str | None,
    cli_gateway: str | None,
) -> str | None:
    validated_backend = _validate_cli_backend_arg(cli_backend)
    if validated_backend is not None:
        return None if validated_backend == "inherit" else validated_backend
    if cli_gateway is not None:
        return None
    if project_id and project_id in machine_cfg.projects:
        proj_backend = machine_cfg.projects[project_id].backend
        if isinstance(proj_backend, str) and proj_backend and proj_backend != "inherit":
            return proj_backend
    return None


def _build_launch_plan(
    csk_home: Path,
    fragment: dict[str, Any],
    *,
    model: str | None = None,
    effort: str | None = None,
    permissions: str | None = None,
    native_args: list[str] | None = None,
    system_prompt: bool = True,
    mcp: bool = True,
    protocol_selection: dict[str, Any] | None = None,
    managed: bool = False,
    use_defaults: bool = True,
    extra_env: Mapping[str, str] | None = None,
    active_gateway: bool | None = None,
    core_launch_env: Mapping[str, str] | None = None,
    owner: str = "operator",
    launch_class: str | None = None,
    non_interactive: bool = False,
    station: bool = False,
    project_id: str | None = None,
    allow_destructive_bypass: bool | None = None,
    allow_destructive_bypass_in_sandbox: bool | None = None,
    harness_version: str | None = None,
    gateway_session: gateway_sidecar.GatewaySession | None = None,
    expected_chain_digest: str | None = None,
    offline: bool = False,
    cli_gateway: str | None = None,
    cli_route: str | None = None,
    backend: str | None = None,
    profile_gateway: str | None = None,
    session_dir: Path | None = None,
    cwd: Path | None = None,
    local_binding: model_backend.LocalModelBinding | None = None,
    allow_open_local_session: bool = False,
    opencode_version_probe: Callable[[str], str | None] | None = None,
    codex_help_probe: Callable[[str], str] | None = None,
    claude_version_probe: Callable[[str], str | None] | None = None,
    codex_version_probe: Callable[[str], str | None] | None = None,
    slot_tag: str | None = None,
    sandbox: bool = False,
    workspace_isolation: str | None = None,
    sandbox_probe: Callable[[], sandbox_runtime.SandboxProbeResult] | None = None,
) -> PlannedLaunch:
    revision = fragment.get("fragment")
    if revision not in {f"launch-env-fragment-v{n}" for n in (1, 2, 3, 4, 5, 7, 9)}:
        raise ValueError("environment_fragment_unsupported")
    if revision != "launch-env-fragment-v9" and ("command_root" in fragment or fragment.get("path_prepend")):
        raise ValueError("profile_command_root_invalid")
    _validate_launch_fragment(revision, fragment)
    validated_slot_tag = profile_slots.validate_slot_tag(slot_tag) if slot_tag is not None else None
    ident, raw_profile = fragment["environment"], fragment["profile"]["name"]
    root_profile = profile_slots.validate_root_profile(agent_config.root_profile_name(raw_profile))
    profile = root_profile
    home = agent_env.managed_home(csk_home, ident, root_profile, slot_tag=validated_slot_tag)
    if fragment["env"] != home_env(ident, home):
        raise ValueError("environment_fragment_home_invalid")
    if fragment.get("home") and fragment["home"] != {"transport": "flag", "path": str(home)}:
        raise ValueError("environment_fragment_home_invalid")
    cli_native = list(native_args or [])
    settings = agent_env.load_profile_for_slot(
        csk_home, root_profile, ident, slot_tag=validated_slot_tag
    )
    if validated_slot_tag is not None:
        pinned_meta = profile_slots.read_slot_metadata(csk_home, root_profile, validated_slot_tag)
        if pinned_meta is not None and not pinned_meta.track_parent:
            frag_sha = fragment["profile"]["lock_sha256"]
            if (
                pinned_meta.pinned_lock_sha256 is not None
                and pinned_meta.pinned_lock_sha256 != frag_sha
            ) or settings["pin"] != "sha256:" + frag_sha:
                raise ValueError("slot_pinned_generation_unavailable")
    advertised = {k: fragment[k] for k in ("path_prepend", "command_root") if k in fragment}
    if (
        settings["pin"] != "sha256:" + fragment["profile"]["lock_sha256"]
        or advertised != settings["command_fragment"]
    ):
        raise ValueError("profile_command_root_invalid")

    cfg_path = config.config_path()
    target_cfg_path = (
        cfg_path
        if cfg_path.parent == csk_home
        else (csk_home / "config.json" if (csk_home / "config.json").exists() else cfg_path)
    )
    machine_cfg = config.load_config(target_cfg_path, quiet=True)
    if project_id is None and cwd is not None:
        project_id = _match_registered_project_alias(machine_cfg, cwd)
    derived_profile_gw, profile_gateway_mode = _derive_profile_gateway_binding(machine_cfg, profile, settings)
    effective_profile_gateway = profile_gateway if profile_gateway is not None else derived_profile_gw
    effective_owner = "station" if (managed or station) else owner
    effective_launch_class = (
        launch_class
        if launch_class is not None
        else ("station" if (managed or station) else ("non_interactive" if non_interactive else "interactive"))
    )
    interactive_operator = is_interactive_operator_tty(
        owner=effective_owner,
        launch_class=effective_launch_class,
        non_interactive=non_interactive,
        managed=managed,
        station=station,
    )
    legacy_v1_interactive = _is_legacy_v1_interactive(
        owner=effective_owner,
        launch_class=effective_launch_class,
        non_interactive=non_interactive,
        managed=managed,
        station=station,
    )
    resolved_defaults, has_scoped_model, has_scoped_perms, is_v2_defaults = _resolve_plan_defaults(
        csk_home,
        ident,
        profile=profile,
        project_id=project_id,
        use_defaults=use_defaults,
        interactive_operator=interactive_operator,
        legacy_v1_interactive=legacy_v1_interactive,
        owner=effective_owner,
        launch_class=effective_launch_class,
        non_interactive=non_interactive,
    )
    root_profile = agent_config.root_profile_name(profile)
    perm_floor = agent_config.profile_permission_floor(root_profile, machine_cfg)
    locked_perms = bool(fragment.get("permissions", {}).get("locked")) or (perm_floor == "native")
    adb_locked_false = _is_destructive_bypass_locked_false(machine_cfg)
    # permissions.allow_destructive_bypass is a false_wins floor: it must be explicitly
    # granted by machine/System Policy even when the key is not locked.
    adb_machine_allowed = config.effective_allow_destructive_bypass(machine_cfg)
    if is_v2_defaults and resolved_defaults.applied:
        launch_defaults.enforce_launch_defaults_policy(
            resolved_defaults,
            permissions_locked_native=locked_perms,
            permission_floor=perm_floor,
            allow_destructive_bypass_locked_false=adb_locked_false or not adb_machine_allowed,
        )

    (
        sandbox_enabled,
        effective_workspace_isolation,
        config_requests_adb_sandbox,
        profile_or_project_adb_opt_in,
    ) = _resolve_sandbox_config_layer(
        machine_cfg,
        root_profile=root_profile,
        project_id=project_id,
        cli_sandbox=sandbox,
        cli_workspace_isolation=workspace_isolation,
    )
    if machine_cfg.security_posture == "hardened" and (
        allow_destructive_bypass_in_sandbox is True or config_requests_adb_sandbox
    ):
        raise launch_defaults.LaunchDefaultsError(
            "destructive_bypass_forbidden_in_hardened",
            "allow_destructive_bypass_in_sandbox is unconditionally forbidden in hardened posture",
        )
    if allow_destructive_bypass_in_sandbox is True:
        if agent_config.is_destructive_bypass_in_sandbox_locked_false(
            machine_cfg,
            profile=root_profile,
        ):
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "allow_destructive_bypass_in_sandbox is forbidden by system policy",
            )
        if not config.effective_allow_destructive_bypass_in_sandbox(
            machine_cfg,
            profile=root_profile,
            project_id=project_id,
        ):
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "allow_destructive_bypass_in_sandbox is not granted across all policy layers",
            )

    requested_destructive_bypass = (
        allow_destructive_bypass
        if allow_destructive_bypass is not None
        else (resolved_defaults.allow_destructive_bypass if resolved_defaults.applied else False)
    )
    observed_harness_version = harness_version
    if requested_destructive_bypass:
        if locked_perms or adb_locked_false or perm_floor in {"native", "sandboxed_bypass"}:
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "allow_destructive_bypass is forbidden by system policy",
            )
        if not adb_machine_allowed:
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "allow_destructive_bypass is not granted by machine policy "
                "(permissions.allow_destructive_bypass is false)",
            )
        if not interactive_operator:
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "allow_destructive_bypass requires an interactive operator TTY launch",
            )
        if ident != "claude_code" or (
            harness_version is not None and not _is_destructive_bypass_build_qualified(ident, harness_version)
        ):
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "allow_destructive_bypass requires a qualified harness build",
            )

    effective_backend = _resolve_effective_backend(
        machine_cfg,
        project_id=project_id,
        cli_backend=backend,
        cli_gateway=cli_gateway,
    )
    symbolic_local_model: dict[str, Any] | None = None
    local_session_cleanup: list[Callable[[], None]] = []

    if effective_backend is not None or local_binding is not None:
        if cli_gateway is not None or cli_route in {"gateway", "proxy"} or gateway_session is not None:
            raise gateway_config.GatewayConfigError(
                "network_route_conflict",
                "cannot combine an active managed gateway route with a local model backend",
            )
        strict_local_policy = local_models.enforce_local_models_enabled(machine_cfg)
        if local_binding is None and effective_backend is not None:
            model_id = effective_backend.removeprefix("local:")
            resolved_local_profile = local_models.get_local_model_profile(csk_home, model_id)
            local_models.enforce_local_model_policy(machine_cfg, resolved_local_profile)
            local_models.validate_harness_local_model_compatibility(ident, resolved_local_profile)
            if offline:
                local_binding = local_models.build_local_model_binding(
                    resolved_local_profile,
                    session_dir=session_dir,
                    offline=True,
                )
                symbolic_local_model = {
                    "backend": effective_backend,
                    "model_id": resolved_local_profile.id,
                    "engine": resolved_local_profile.engine,
                    "lifecycle": resolved_local_profile.lifecycle,
                    "served_model_id": resolved_local_profile.effective_served_model_id,
                    "dialects": list(resolved_local_profile.dialects),
                    "proxy_url": local_binding.proxy_base_url,
                    "admin_pinned": resolved_local_profile.admin_pinned,
                    "containment": local_models.TIER1_CONTAINMENT_LABEL,
                }
            elif allow_open_local_session:
                local_session = local_models.open_local_model_session(
                    csk_home,
                    model_id,
                    machine_cfg,
                    session_dir=session_dir,
                )
                local_session_cleanup.append(local_session.close)
                local_binding = local_session.binding
            else:
                raise local_models.LocalModelError(
                    "local_model_session_required",
                    f"live local model backend {effective_backend!r} requires a LocalModelBinding or cleanup_callbacks",
                )
        elif local_binding is not None:
            if effective_backend is not None:
                model_id = effective_backend.removeprefix("local:")
                resolved_local_profile = local_models.get_local_model_profile(csk_home, model_id)
                local_models.enforce_local_model_policy(machine_cfg, resolved_local_profile)
                local_models.validate_harness_local_model_compatibility(ident, resolved_local_profile)
            elif strict_local_policy:
                if not local_binding.admin_pinned:
                    raise local_models.LocalModelError(
                        "policy_widening_forbidden",
                        f"programmatic local_binding {local_binding.model_id!r} is not admin-pinned and "
                        "cannot run under sensitive_egress or locked System Policy gateway routing",
                    )
                sys_local_models = local_models.load_system_local_models()
                matched_sys = next(
                    (
                        prof
                        for prof in sys_local_models.values()
                        if prof.admin_pinned
                        and local_binding.model_id in {prof.id, prof.effective_served_model_id}
                    ),
                    None,
                )
                if matched_sys is None:
                    raise local_models.LocalModelError(
                        "policy_widening_forbidden",
                        f"programmatic local_binding {local_binding.model_id!r} does not match any "
                        "admin-pinned System Policy local model",
                    )
                local_models.enforce_local_model_policy(machine_cfg, matched_sys)
                local_models.validate_harness_local_model_compatibility(ident, matched_sys)

    try:
        if local_binding is not None:
            resolved_route = gateway_config.ResolvedNetworkRoute(
                route="direct",
                gateway_id=None,
                gateway=None,
                source="local_backend",
                locked=False,
                sensitive_egress=bool(machine_cfg.network.sensitive_egress),
                posture=machine_cfg.security_posture,
            )
            gateway_policy_active = False
            effective_active_gateway = True
        else:
            resolved_route = _resolve_effective_network_route(
                machine_cfg,
                project_id=project_id,
                profile_gateway=effective_profile_gateway,
                cli_gateway=cli_gateway,
                cli_route=cli_route,
                offline=offline,
            )
            _enforce_required_profile_gateway(
                resolved_route,
                profile_name=profile,
                gateway_mode=profile_gateway_mode,
                offline=offline,
            )
            gateway_policy_active = resolved_route.route in {"gateway", "proxy"} and resolved_route.gateway is not None
            if gateway_policy_active or resolved_route.route in {"gateway", "proxy"}:
                effective_active_gateway = True
            elif active_gateway is not None:
                effective_active_gateway = bool(active_gateway)
            else:
                effective_active_gateway = False

        # Live launch_plan() MUST fail closed with gateway_session_required whenever gateway
        # policy is active without an acquired GatewaySession, and refuse network_route_conflict
        # if a GatewaySession is passed while gateway policy is inactive.
        computed_chain_digest: str | None = None
        active_hops: tuple[gateway_config.GatewayProfile, ...] = ()
        if gateway_policy_active:
            assert resolved_route.gateway is not None
            if resolved_route.gateway.driver == "policy-proxy" or resolved_route.gateway.url is None:
                raise gateway_config.GatewayConfigError(
                    "gateway_chain_invalid",
                    f"standalone policy-proxy {resolved_route.gateway.id!r} requires a downstream egress hop",
                )
            active_hops = resolved_route.chain_gateways or (resolved_route.gateway,)
            if resolved_route.chain is not None:
                gateway_chain.validate_resolved_hops(
                    active_hops,
                    chain_id=resolved_route.chain.id,
                    min_custody_tier=machine_cfg.security_min_custody_tier,
                )
            else:
                for hop_profile in active_hops:
                    gateway_config.enforce_min_custody_tier(
                        machine_cfg.security_min_custody_tier,
                        actual_tier=hop_profile.custody_tier,
                        context=f"gateway {hop_profile.id!r}",
                    )
            computed_chain_digest = gateway_chain.compute_chain_digest_sha256(active_hops)
            if expected_chain_digest is not None:
                gateway_chain.verify_chain_digest(expected_chain_digest, active_hops)
            if not offline:
                if gateway_session is None:
                    raise gateway_config.GatewayConfigError(
                        "gateway_session_required",
                        f"active gateway {resolved_route.gateway.id!r} requires an acquired GatewaySession",
                    )
                allowed_session_ids = (
                    {resolved_route.chain_id}
                    if resolved_route.chain_id is not None
                    else {resolved_route.gateway.id}
                )
                if gateway_session.gateway_id not in allowed_session_ids:
                    raise gateway_config.GatewayConfigError(
                        "network_route_conflict",
                        f"gateway session {gateway_session.gateway_id!r} does not match resolved gateway "
                        f"{(resolved_route.chain_id or resolved_route.gateway.id)!r}",
                    )
                gateway_config.enforce_min_custody_tier(
                    machine_cfg.security_min_custody_tier,
                    actual_tier=gateway_session.custody_tier,
                    context=f"gateway session {gateway_session.gateway_id!r}",
                )
        elif gateway_session is not None:
            raise gateway_config.GatewayConfigError(
                "network_route_conflict",
                f"gateway session {gateway_session.gateway_id!r} cannot be supplied when gateway policy is inactive",
            )
        elif expected_chain_digest is not None:
            raise gateway_chain.GatewayChainError(
                "launch_digest_mismatch",
                "expected gateway chain digest cannot be supplied when gateway policy is inactive",
            )

        brokered_placeholder_active = bool(
            gateway_policy_active
            and resolved_route.gateway is not None
            and (
                (not offline and gateway_session is not None and gateway_session.swap_mode == "brokered_placeholder")
                or any(h.auth.swap_mode == "brokered_placeholder" for h in active_hops)
            )
        )

        default_args = list(resolved_defaults.args) if resolved_defaults.applied else []
        muse_subcommand: str | None = None
        if ident == "muse" and cli_native[:1] in (["exec"], ["serve"]):
            muse_subcommand = cli_native.pop(0)
        native = [*default_args, *cli_native]
        profile_model_choice = settings.get("models", {}).get(ident, {})
        choice: dict[str, Any] = {}
        if resolved_defaults.applied:
            if resolved_defaults.model is not None:
                choice["model"] = resolved_defaults.model
            if resolved_defaults.effort is not None:
                choice["effort"] = resolved_defaults.effort
        if has_scoped_model:
            choice = {**profile_model_choice, **choice}
        else:
            choice = {**choice, **profile_model_choice}
        default_perms = resolved_defaults.runtime_permissions if resolved_defaults.applied else None
        raw_cfg_perms = machine_cfg.environments.get("permissions", {})
        matched_cfg_perm = (
            agent_config._lookup_profile_ci(raw_cfg_perms, root_profile)
            if isinstance(raw_cfg_perms, Mapping)
            else None
        )
        profile_cfg_perm = (
            matched_cfg_perm[1]
            if matched_cfg_perm is not None and isinstance(matched_cfg_perm[1], str)
            else None
        )
        mode = _mode(
            fragment,
            permissions,
            default_perms,
            native,
            default_overrides_profile=has_scoped_perms,
            locked_perms=locked_perms,
            permission_floor=perm_floor,
            profile_config_mode=profile_cfg_perm,
        )
        native_options, _ = model_backend.split_harness_options(ident, native)
        assignments = _extract_codex_assignments(native_options)
        native_requests_bypass = _native_requests_permission_bypass(ident, native_options, assignments)
        slot_meta: profile_slots.SlotMetadata | None = None
        if validated_slot_tag is not None:
            slot_meta = profile_slots.read_slot_metadata(csk_home, root_profile, validated_slot_tag)
            if slot_meta is None:
                raise profile_slots.ProfileSlotError(
                    "slot_metadata_missing",
                    f"slot.json is missing for slot {root_profile}@{validated_slot_tag}",
                )
            effective_bypass_in_sandbox = (
                mode == "sandboxed_bypass"
                or (sandbox_enabled and (mode == "yolo" or native_requests_bypass))
            )
            profile_slots.validate_slot_auth_mode(
                slot_meta.slot_auth_mode,
                harness=ident,
                sandboxed_bypass=effective_bypass_in_sandbox,
                tier2_sandbox=sandbox_enabled,
            )
            if slot_meta.slot_auth_mode == "symlink_subscription":
                knobs_slot_check = machine_cfg.agent_policy()
                prof_iso_slot = agent_config.lookup_profile_map(
                    knobs_slot_check.get("isolation"), root_profile
                )
                if isinstance(prof_iso_slot, Mapping) and prof_iso_slot.get(ident) == "isolated":
                    raise profile_slots.ProfileSlotError(
                        "policy_widening_forbidden",
                        f"slot_auth_mode 'symlink_subscription' is forbidden when environments.isolation.{root_profile}.{ident}='isolated'",
                    )
        bypass_requires_sandbox = (
            mode == "sandboxed_bypass"
            or (machine_cfg.sandbox_required_for_bypass and (mode == "yolo" or native_requests_bypass))
            or allow_destructive_bypass_in_sandbox is True
        )
        if bypass_requires_sandbox and not sandbox_enabled:
            raise launch_defaults.LaunchDefaultsError(
                "sandbox_required_for_bypass",
                "bypass mode requires an active Tier 2 OS sandbox "
                "(--sandbox or environments.sandbox.<profile>.enabled=true)",
            )
        tier2_active = False
        sandbox_tier: sandbox_runtime.SandboxTier = sandbox_runtime.SANDBOX_TIER_NONE
        sandbox_driver: sandbox_runtime.SandboxDriver = sandbox_runtime.SANDBOX_DRIVER_NONE
        if sandbox_enabled:
            probe_result = (
                sandbox_probe()
                if sandbox_probe is not None
                else sandbox_runtime.probe_sandbox_runtime()
            )
            if not probe_result.available:
                if bypass_requires_sandbox:
                    raise launch_defaults.LaunchDefaultsError(
                        "sandbox_required_for_bypass",
                        probe_result.detail or "Tier 2 OS sandbox is unavailable for bypass",
                    )
                raise SandboxPolicyError(
                    "containment_unavailable",
                    probe_result.detail or "Tier 2 OS sandbox is unavailable",
                    reason_code=probe_result.reason_code or "containment_unavailable",
                )
            tier2_active = True
            sandbox_tier = probe_result.tier
            sandbox_driver = probe_result.driver
        if (sandbox_enabled and effective_workspace_isolation == "clone_or_cow") or (
            workspace_isolation == "clone_or_cow"
        ):
            raise SandboxPolicyError(
                "containment_unavailable",
                "workspace_isolation='clone_or_cow' is not yet implemented; use 'ro_git_hooks'",
                reason_code="workspace_isolation_unsupported",
            )

        from .agent_command_path import assemble

        selected_root = None
        if fragment.get("path_prepend") or fragment.get("command_root"):
            from .agent_profiles import verify_command_root

            selected_root = verify_command_root(csk_home, fragment, profile_data=settings)
        base_path, final_path = assemble(csk_home, selected_root, os.environ.get("PATH", ""), managed=managed)
        executable = shutil.which(ADAPTERS[ident].executable, path=base_path) if base_path else None
        if executable is None:
            raise ValueError("environment_executable_missing")
        argv = [str(Path(executable).absolute())]

        if requested_destructive_bypass and observed_harness_version is None and not offline:
            # Qualify the binary that will actually run; never trust the static adapter version.
            if claude_version_probe is not None:
                raw_version = claude_version_probe(argv[0])
            else:
                raw_version = probe_claude_version(argv[0], path_env=base_path)
            observed_harness_version = parse_claude_version(raw_version)
            if not _is_destructive_bypass_build_qualified(ident, observed_harness_version):
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "allow_destructive_bypass requires a qualified harness build "
                    f"(observed claude version: {observed_harness_version or 'unknown'})",
                )
        destructive_bypass_granted = (
            ident == "claude_code"
            and bool(requested_destructive_bypass)
            and interactive_operator
            and not locked_perms
            and not adb_locked_false
            and adb_machine_allowed
            and _is_destructive_bypass_build_qualified(ident, observed_harness_version)
        )

        # Resolve effective allow_destructive_bypass_in_sandbox (false_wins + hardened ban +
        # verified Tier 2 sandbox + clone_or_cow workspace isolation + build qualification).
        sandbox_destructive_bypass_granted = False
        if allow_destructive_bypass_in_sandbox is True:
            if effective_workspace_isolation != "clone_or_cow":
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "allow_destructive_bypass_in_sandbox requires isolated workspace "
                    "(workspace_isolation='clone_or_cow')",
                )
            if ident not in _QUALIFIED_SANDBOX_DESTRUCTIVE_BYPASS_VERSIONS:
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    f"allow_destructive_bypass_in_sandbox requires a qualified harness build (unsupported: {ident!r})",
                )
            if observed_harness_version is None and not offline:
                if ident == "claude_code":
                    raw_sb_ver = (
                        claude_version_probe(argv[0])
                        if claude_version_probe is not None
                        else probe_claude_version(argv[0], path_env=base_path)
                    )
                    observed_harness_version = parse_claude_version(raw_sb_ver)
                elif ident == "codex_cli":
                    raw_sb_ver = (
                        codex_version_probe(argv[0])
                        if codex_version_probe is not None
                        else probe_codex_version(argv[0], path_env=base_path)
                    )
                    observed_harness_version = parse_codex_version(raw_sb_ver)
            if not _is_sandbox_destructive_bypass_build_qualified(ident, observed_harness_version):
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "allow_destructive_bypass_in_sandbox requires a qualified harness build "
                    f"(observed {ident} version: {observed_harness_version or 'unknown'})",
                )
            sandbox_destructive_bypass_granted = mode in {"sandboxed_bypass", "yolo"}
        elif allow_destructive_bypass_in_sandbox is None and mode == "sandboxed_bypass":
            adb_sandbox_policy_granted = (
                machine_cfg.security_posture != "hardened"
                and not agent_config.is_destructive_bypass_in_sandbox_locked_false(
                    machine_cfg,
                    profile=root_profile,
                )
                and config.effective_allow_destructive_bypass_in_sandbox(
                    machine_cfg,
                    profile=root_profile,
                    project_id=project_id,
                )
                and profile_or_project_adb_opt_in
            )
            if (
                tier2_active
                and effective_workspace_isolation == "clone_or_cow"
                and adb_sandbox_policy_granted
                and ident in _QUALIFIED_SANDBOX_DESTRUCTIVE_BYPASS_VERSIONS
            ):
                if observed_harness_version is None and not offline:
                    if ident == "claude_code":
                        raw_sb_ver = (
                            claude_version_probe(argv[0])
                            if claude_version_probe is not None
                            else probe_claude_version(argv[0], path_env=base_path)
                        )
                        observed_harness_version = parse_claude_version(raw_sb_ver)
                    elif ident == "codex_cli":
                        raw_sb_ver = (
                            codex_version_probe(argv[0])
                            if codex_version_probe is not None
                            else probe_codex_version(argv[0], path_env=base_path)
                        )
                        observed_harness_version = parse_codex_version(raw_sb_ver)
                sandbox_destructive_bypass_granted = _is_sandbox_destructive_bypass_build_qualified(
                    ident, observed_harness_version
                )
        if machine_cfg.security_posture == "hardened" and (
            mode == "yolo" or (tier2_active and native_requests_bypass)
        ):
            raise launch_defaults.LaunchDefaultsError(
                "destructive_bypass_forbidden_in_hardened",
                "yolo mode and native permission-bypass flags are forbidden in hardened posture",
            )
        if tier2_active and (mode == "yolo" or native_requests_bypass) and not sandbox_destructive_bypass_granted:
            raise launch_defaults.LaunchDefaultsError(
                "policy_widening_forbidden",
                "yolo mode and native permission-bypass flags are forbidden inside Tier 2 sandbox",
            )
        knobs = machine_cfg.agent_policy()
        groups = settings.get("providers", {}).get(ident, {})

        # Fail closed deterministically on unmapped external profile.providers BEFORE env checks.
        if gateway_policy_active and groups:
            assert resolved_route.gateway is not None
            assert resolved_route.gateway.url is not None
            preview_base = (
                gateway_session.proxy_url
                if (not offline and gateway_session is not None)
                else resolved_route.gateway.url
            )
            gateway_config.map_profile_providers(
                resolved_route.gateway,
                {ident: groups},
                local_proxy_base_url=preview_base,
            )

        admitted_env: set[str] = set()
        passable = knobs.get("passable_env_names", [])
        if isinstance(passable, (list, tuple, set, frozenset)):
            admitted_env.update(item for item in passable if isinstance(item, str))
        provider_env_names = frozenset(entry["env_name"] for entry in groups.values())
        if not brokered_placeholder_active:
            admitted_env.update(provider_env_names)
        mcp_frag = fragment.get("mcp")
        if isinstance(mcp_frag, dict):
            admitted_env.update(item for item in mcp_frag.get("env_names", ()) if isinstance(item, str))
        mac_claude = ident == "claude_code" and sys.platform == "darwin"
        prof_iso_eff = agent_config.lookup_profile_map(knobs.get("isolation"), root_profile)
        isolation = (prof_iso_eff if isinstance(prof_iso_eff, Mapping) else {}).get(
            ident, "isolated" if mac_claude else "shared"
        )
        if slot_meta is not None and slot_meta.slot_auth_mode in {"none", "brokered_placeholder", "copy_api_token"}:
            isolation = "isolated"
        raw_xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
        real_xdg_data_home = Path(raw_xdg_data) if raw_xdg_data else None
        env = _scrub_child_env(
            os.environ,
            ident,
            isolation=isolation,
            has_providers=bool(groups),
            admitted=frozenset(admitted_env),
            active_gateway=effective_active_gateway,
            core_launch_env=core_launch_env,
            provider_env_names=(frozenset() if brokered_placeholder_active else provider_env_names),
            brokered_placeholder=brokered_placeholder_active,
            tier2_sandbox=tier2_active,
        )
        env.update(fragment["env"])
        env["PATH"] = final_path
        if ident == "antigravity":
            argv.extend(["--gemini_dir", str(home)])
        if ident == "muse" and muse_subcommand is not None:
            argv.append(muse_subcommand)
        if fragment.get("root_context", {}).get("exclusive"):
            if ident != "muse" or "serve" in argv:
                raise ValueError("environment_root_context_unsupported")
            argv.extend(
                ["--no-foreign-personal-context"] if "exec" in argv else ["-c", "context.foreign_personal_skills=false"]
            )
        if ident == "muse" and revision in {"launch-env-fragment-v1", "launch-env-fragment-v2", "launch-env-fragment-v3"}:
            raise ValueError("environment_fragment_unsupported")
        store = codex_overrides(fragment)
        if locked_perms and native_requests_bypass:
            raise ValueError("environment_permissions_locked")
        allowed_pi_providers: frozenset[str] | None = None
        if ident == "pi" and effective_active_gateway:
            if local_binding is not None:
                allowed_pi_providers = frozenset({"csk_local"})
            elif gateway_policy_active and resolved_route.gateway is not None:
                pi_allowed_set: set[str] = set(groups.keys())
                gw_prefixes = resolved_route.gateway.provider_prefixes
                if gw_prefixes.get("anthropic"):
                    pi_allowed_set.add("anthropic")
                if gw_prefixes.get("openai"):
                    pi_allowed_set.add("openai")
                    pi_allowed_set.add("openai-codex")
                if gw_prefixes.get("chatgpt_codex") or gw_prefixes.get("codex"):
                    pi_allowed_set.add("openai-codex")
                if gw_prefixes.get("openrouter"):
                    pi_allowed_set.add("openrouter")
                if not gw_prefixes and brokered_placeholder_active:
                    pi_allowed_set.update({"anthropic", "openai"})
                allowed_pi_providers = frozenset(pi_allowed_set)
            else:
                allowed_pi_providers = frozenset(groups.keys())
        _check_native_overrides(
            ident,
            fragment,
            native_options,
            assignments,
            system_prompt=system_prompt,
            has_providers=bool(groups),
            hardened=(machine_cfg.security_posture == "hardened"),
            active_gateway=effective_active_gateway,
            locked_perms=locked_perms,
            allowed_pi_providers=allowed_pi_providers,
        )
        if native_requests_bypass:
            if machine_cfg.security_posture == "hardened":
                raise launch_defaults.LaunchDefaultsError(
                    "destructive_bypass_forbidden_in_hardened",
                    "yolo mode and native permission-bypass flags are forbidden in hardened posture",
                )
            if tier2_active and not sandbox_destructive_bypass_granted:
                raise launch_defaults.LaunchDefaultsError(
                    "policy_widening_forbidden",
                    "yolo mode and native permission-bypass flags are forbidden inside Tier 2 sandbox",
                )
            if machine_cfg.sandbox_required_for_bypass and not tier2_active:
                raise launch_defaults.LaunchDefaultsError(
                    "sandbox_required_for_bypass",
                    "bypass flags require an active Tier 2 OS sandbox",
                )
        for key, value in store.items():
            if ident != "codex_cli" or key != "cli_auth_credentials_store" or value not in {"file", "keyring"}:
                raise ValueError("environment_credential_conflict")
            if any(_assignment_key_parts(setting) == (key,) for setting in assignments):
                raise ValueError("environment_credential_conflict")
            argv.extend(["-c", key + "=" + json.dumps(value)])
        if ident == "antigravity" and any(arg.split("=", 1)[0].lstrip("-") in {"gemini-dir", "gemini_dir"} for arg in native):
            raise ValueError("environment_fragment_home_invalid")
        _channels(fragment, home, argv, env, prompt=system_prompt, mcp=mcp)
        if groups:
            agent_models.admit_provider_names(settings, ident, knobs)
        if not brokered_placeholder_active:
            for entry in groups.values():
                if not env.get(entry["env_name"]):
                    raise ValueError("profile_provider_variable_missing")

        protected_runtime: set[str] = set(fragment["env"].keys())
        protected_runtime.update(entry["env_name"] for entry in groups.values())
        mcp_section = fragment.get("mcp")
        if isinstance(mcp_section, dict):
            protected_runtime.update(mcp_section.get("env_names", ()))
            for channel in mcp_section.get("channels", ()):
                if isinstance(channel, dict) and isinstance(channel.get("variable"), str):
                    protected_runtime.add(channel["variable"])
        precedence_env_keys: set[str] = set()
        if resolved_defaults.applied and resolved_defaults.env:
            protected_upper = frozenset(k.upper() for k in protected_runtime)
            for def_key, def_val in resolved_defaults.env.items():
                if def_key.upper() in protected_upper or (
                    effective_active_gateway and _is_managed_route_or_proxy_env(def_key)
                ):
                    raise launch_defaults.LaunchDefaultsError(
                        ENV_RESERVED_NAME,
                        f"launch defaults env {def_key!r} conflicts with protected runtime env",
                    )
                env[def_key] = def_val
                precedence_env_keys.add(def_key)
        if extra_env:
            validated_extra = _validate_extra_env_mapping(
                extra_env,
                protected_keys=protected_runtime,
                active_gateway=effective_active_gateway,
            )
            env.update(validated_extra)
            precedence_env_keys.update(validated_extra.keys())

        selected = model or choice.get("model")
        native_model, native_model_value = _parse_native_model(native_options, env_id=ident)
        if selected and not native_model:
            provider, bare = agent_models.provider_selection(ident, selected, groups)
            if provider and bare is not None:
                selected = provider + "/" + bare
        effort = effort or choice.get("effort")
        selected_for_adapter = selected if (protocol_selection is None or ident == "opencode") else None
        selected_provider_for_adapter: str | None = None
        if protocol_selection is not None:
            protocol_selection.update(model=selected, effort=effort)
            if ident == "codex_cli":
                if selected and "/" in selected:
                    provider, _, bare = selected.partition("/")
                    if provider in groups:
                        if bare not in groups[provider]["models"]:
                            raise ValueError("profile_provider_model_unknown")
                        protocol_selection.update(model=bare, provider=provider)
                if not protocol_selection.get("provider") and len(groups) == 1:
                    protocol_selection["provider"] = next(iter(groups))
                raw_selected_prov = protocol_selection.get("provider")
                if isinstance(raw_selected_prov, str) and raw_selected_prov:
                    selected_provider_for_adapter = raw_selected_prov
            selected = effort = None
        if selected and not native_model:
            parts = selected.split("/", 1)
            if ident == "codex_cli" and len(parts) == 2 and parts[0] in groups:
                if parts[1] not in groups[parts[0]]["models"]:
                    raise ValueError("profile_provider_model_unknown")
                argv.extend(["-c", "model_provider=" + json.dumps(parts[0]), "--model", parts[1]])
            else:
                argv.extend([ADAPTERS[ident].model_flag, selected])
        elif ident == "codex_cli" and groups and protocol_selection is None:
            resolved_provider: str | None = None
            if native_model and native_model_value:
                n_provider, n_bare = agent_models.provider_selection(ident, native_model_value, groups)
                if n_provider is not None:
                    resolved_provider = n_provider
                    if n_bare is not None and native_model_value == f"{n_provider}/{n_bare}":
                        _rewrite_native_model(native, native_model_value, n_bare)
            if resolved_provider is None and choice.get("model"):
                try:
                    c_provider, _ = agent_models.provider_selection(ident, choice.get("model"), groups)
                except ValueError:
                    c_provider = None
                resolved_provider = c_provider
            if resolved_provider is None and len(groups) == 1:
                resolved_provider = next(iter(groups))
            if resolved_provider is not None:
                argv.extend(["-c", "model_provider=" + json.dumps(resolved_provider)])
        effort_flag = ADAPTERS[ident].effort_flag
        if ident == "codex_cli":
            native_effort = any(_assignment_key_parts(item) == ("model_reasoning_effort",) for item in assignments)
        else:
            effort_names = {effort_flag, "--effort"} if ident == "muse" else {effort_flag}
            native_effort = any(arg.partition("=")[0] in effort_names for arg in native_options)
        if effort and not native_effort:
            argv.extend([effort_flag, "model_reasoning_effort=" + json.dumps(effort) if ident == "codex_cli" else effort])
        effective_claude_destructive_bypass = False
        if mode == "yolo":
            bypass = ADAPTERS[ident].yolo_flag
            if not bypass:
                raise ValueError("permission_policy_unsupported")
            argv.append(bypass)
            if destructive_bypass_granted or (ident == "claude_code" and sandbox_destructive_bypass_granted):
                effective_claude_destructive_bypass = True
                env[DESTRUCTIVE_BYPASS_ENV] = "1"
        elif mode == "sandboxed_bypass":
            destructive_bypass_granted = False
            if ident == "claude_code":
                if sandbox_destructive_bypass_granted:
                    argv.append("--dangerously-skip-permissions")
                    effective_claude_destructive_bypass = True
                    env[DESTRUCTIVE_BYPASS_ENV] = "1"
                else:
                    argv.extend(["--permission-mode", "bypassPermissions"])
            elif ident == "codex_cli":
                if sandbox_destructive_bypass_granted:
                    argv.append("--dangerously-bypass-approvals-and-sandbox")
                else:
                    argv.extend(["--ask-for-approval", "never", "--sandbox", "workspace-write"])
            elif ident == "opencode":
                # Keep len(argv) == 1 (never add CLI flags for opencode); auto-approve
                # permission config is injected via OPENCODE_CONFIG_CONTENT in model_backend.
                pass
            elif ident == "pi":
                if "--no-approve" not in argv and "--no-approve" not in native_options:
                    argv.append("--no-approve")
            else:
                raise ValueError("permission_policy_unsupported")
        else:
            destructive_bypass_granted = False
            sandbox_destructive_bypass_granted = False
        from .agent_machine_claude import apply

        apply(csk_home, ident, env, precedence_keys=frozenset(precedence_env_keys))
        if not effective_claude_destructive_bypass:
            env.pop(DESTRUCTIVE_BYPASS_ENV, None)

        final_argv = argv + native
        adapted_cleanup: list[Callable[[], None]] = list(local_session_cleanup)
        settings_path: Path | None = None
        ca_bundle_out: Path | None = None
        mapped_providers_out: dict[str, dict[str, Any]] = {}
        symbolic_gateway: dict[str, Any] | None = None

        state_dir = agent_env._state(csk_home, root_profile, ident, slot_tag=validated_slot_tag)
        if gateway_policy_active:
            assert resolved_route.gateway is not None
            route_no_proxy = tuple(resolved_route.internal_no_proxy_suffixes)
            if offline:
                gw_binding = model_backend.GatewaySessionBinding.offline_symbolic(
                    resolved_route.gateway,
                    posture=resolved_route.posture,
                    internal_no_proxy_suffixes=route_no_proxy,
                )
            else:
                assert gateway_session is not None
                gw_binding = model_backend.GatewaySessionBinding.from_session(
                    resolved_route.gateway,
                    gateway_session,
                    posture=resolved_route.posture,
                    session_dir=session_dir,
                    internal_no_proxy_suffixes=route_no_proxy,
                )
            adapted = model_backend.bind_model_backend(
                ident,
                final_argv,
                env,
                gateway_binding=gw_binding,
                home=home,
                state_dir=state_dir,
                project_dir=cwd,
                profile_providers=({ident: groups} if groups else None),
                selected_model=selected_for_adapter,
                selected_provider=selected_provider_for_adapter,
                harness_version=harness_version,
                opencode_version_probe=opencode_version_probe,
                codex_help_probe=codex_help_probe,
                real_xdg_data_home=real_xdg_data_home,
                claude_destructive_bypass=effective_claude_destructive_bypass,
                tier2_sandbox=tier2_active,
                sandboxed_bypass=(mode == "sandboxed_bypass"),
                slot_tag=validated_slot_tag,
            )
            final_argv = adapted.argv
            env = adapted.env
            if brokered_placeholder_active:
                for scrub_key in (*adapted.unset_env, "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
                    env.pop(scrub_key, None)
            adapted_cleanup.extend(adapted.cleanup_callbacks)
            settings_path = adapted.settings_path
            ca_bundle_out = adapted.ca_bundle_path
            mapped_providers_out = dict(adapted.mapped_providers)
            if ident == "opencode" and protocol_selection is not None:
                if adapted.provider_id:
                    protocol_selection["provider_id"] = adapted.provider_id
                oc_cfg = adapted.metadata.get("opencode_config")
                oc_model = oc_cfg.get("model") if isinstance(oc_cfg, Mapping) else None
                if isinstance(oc_model, str) and oc_model:
                    protocol_selection["model"] = oc_model
                else:
                    cur_model = protocol_selection.get("model")
                    id_map = adapted.metadata.get("opencode_provider_id_map")
                    if isinstance(cur_model, str) and "/" in cur_model and isinstance(id_map, Mapping):
                        orig_prov, orig_bare = cur_model.split("/", 1)
                        mapped_id = id_map.get(orig_prov)
                        if isinstance(mapped_id, str) and mapped_id:
                            protocol_selection["model"] = f"{mapped_id}/{orig_bare}"
            if offline:
                symbolic_gateway = {
                    "route": "gateway",
                    "gateway_id": resolved_route.gateway_id or resolved_route.gateway.id,
                    "url": resolved_route.gateway.url,
                    "proxy_url": gw_binding.proxy_base_url,
                    "capability_header": (
                        active_hops[0].capability_header if active_hops else resolved_route.gateway.capability_header
                    ),
                    "connect_relay": any(h.connect_relay is not None for h in active_hops),
                    "mapped_providers": sorted(mapped_providers_out.keys()),
                    "swap_mode": "brokered_placeholder" if brokered_placeholder_active else gw_binding.effective_swap_mode,
                    "custody_tier": resolved_route.gateway.custody_tier,
                    "lifecycle": "shared_pool" if gateway_pool.is_shared_pool_hops(active_hops) else "per_session",
                    "chain_digest_sha256": computed_chain_digest,
                }
                if resolved_route.chain_id is not None:
                    symbolic_gateway["chain_id"] = resolved_route.chain_id
                    symbolic_gateway["hops"] = [h.id for h in active_hops]
        elif local_binding is not None:
            adapted = model_backend.bind_model_backend(
                ident,
                final_argv,
                env,
                local_binding=local_binding,
                home=home,
                state_dir=state_dir,
                project_dir=cwd,
                selected_model=selected_for_adapter,
                selected_provider=selected_provider_for_adapter,
                harness_version=harness_version,
                opencode_version_probe=opencode_version_probe,
                codex_help_probe=codex_help_probe,
                real_xdg_data_home=real_xdg_data_home,
                claude_destructive_bypass=effective_claude_destructive_bypass,
                tier2_sandbox=tier2_active,
                sandboxed_bypass=(mode == "sandboxed_bypass"),
                slot_tag=validated_slot_tag,
            )
            final_argv = adapted.argv
            env = adapted.env
            adapted_cleanup.extend(adapted.cleanup_callbacks)
            settings_path = adapted.settings_path
            ca_bundle_out = adapted.ca_bundle_path
            if ident == "opencode" and protocol_selection is not None:
                if adapted.provider_id:
                    protocol_selection["provider_id"] = adapted.provider_id
                oc_cfg = adapted.metadata.get("opencode_config")
                oc_model = oc_cfg.get("model") if isinstance(oc_cfg, Mapping) else None
                if isinstance(oc_model, str) and oc_model:
                    protocol_selection["model"] = oc_model
        else:
            if resolved_route.route in {"gateway", "proxy"} and offline:
                symbolic_gateway = {
                    "route": "gateway",
                    "gateway_id": resolved_route.gateway_id,
                    "proxy_url": "http://127.0.0.1:<p1>",
                    "connect_relay": False,
                    "mapped_providers": [],
                }
            adapted = model_backend.bind_model_backend(
                ident,
                final_argv,
                env,
                home=home,
                state_dir=state_dir,
                real_xdg_data_home=real_xdg_data_home,
                claude_destructive_bypass=effective_claude_destructive_bypass,
                session_dir=session_dir,
                offline=offline,
                tier2_sandbox=tier2_active,
                sandboxed_bypass=(mode == "sandboxed_bypass"),
                slot_tag=validated_slot_tag,
            )
            final_argv = adapted.argv
            env = adapted.env
            adapted_cleanup.extend(adapted.cleanup_callbacks)
            settings_path = adapted.settings_path

        return PlannedLaunch(
            argv=tuple(final_argv),
            env=env,
            route=resolved_route,
            offline=offline,
            symbolic_gateway=symbolic_gateway,
            cleanup_callbacks=tuple(adapted_cleanup),
            settings_path=settings_path,
            ca_bundle_path=ca_bundle_out,
            mapped_providers=mapped_providers_out,
            backend=effective_backend,
            symbolic_local_model=symbolic_local_model,
            chain_digest_sha256=computed_chain_digest,
            slot_tag=validated_slot_tag,
            sandbox_tier=sandbox_tier,
            sandbox_driver=sandbox_driver,
            workspace_isolation=effective_workspace_isolation,
            sandboxed_bypass=(mode == "sandboxed_bypass"),
            destructive_bypass_in_sandbox=sandbox_destructive_bypass_granted,
        )
    except BaseException:
        if local_session_cleanup:
            with contextlib.suppress(Exception):
                _run_cleanup_callbacks(local_session_cleanup)
        raise


def plan(
    csk_home: Path,
    fragment: dict[str, Any],
    *,
    model: str | None = None,
    effort: str | None = None,
    permissions: str | None = None,
    native_args: list[str] | None = None,
    system_prompt: bool = True,
    mcp: bool = True,
    protocol_selection: dict[str, Any] | None = None,
    managed: bool = False,
    use_defaults: bool = True,
    extra_env: Mapping[str, str] | None = None,
    active_gateway: bool | None = None,
    core_launch_env: Mapping[str, str] | None = None,
    owner: str = "operator",
    launch_class: str | None = None,
    non_interactive: bool = False,
    station: bool = False,
    project_id: str | None = None,
    allow_destructive_bypass: bool | None = None,
    allow_destructive_bypass_in_sandbox: bool | None = None,
    harness_version: str | None = None,
    gateway_session: gateway_sidecar.GatewaySession | None = None,
    expected_chain_digest: str | None = None,
    offline: bool = True,
    cli_gateway: str | None = None,
    cli_route: str | None = None,
    backend: str | None = None,
    profile_gateway: str | None = None,
    session_dir: Path | None = None,
    cwd: Path | None = None,
    local_binding: model_backend.LocalModelBinding | None = None,
    opencode_version_probe: Callable[[str], str | None] | None = None,
    codex_help_probe: Callable[[str], str] | None = None,
    claude_version_probe: Callable[[str], str | None] | None = None,
    codex_version_probe: Callable[[str], str | None] | None = None,
    slot_tag: str | None = None,
    sandbox: bool = False,
    workspace_isolation: str | None = None,
    sandbox_probe: Callable[[], sandbox_runtime.SandboxProbeResult] | None = None,
) -> PlannedLaunch:
    """Offline symbolic planning (default ``offline=True``: zero sockets, network, tokens, or spawns)."""
    return _build_launch_plan(
        csk_home,
        fragment,
        model=model,
        effort=effort,
        permissions=permissions,
        native_args=native_args,
        system_prompt=system_prompt,
        mcp=mcp,
        protocol_selection=protocol_selection,
        managed=managed,
        use_defaults=use_defaults,
        extra_env=extra_env,
        active_gateway=active_gateway,
        core_launch_env=core_launch_env,
        owner=owner,
        launch_class=launch_class,
        non_interactive=non_interactive,
        station=station,
        project_id=project_id,
        allow_destructive_bypass=allow_destructive_bypass,
        allow_destructive_bypass_in_sandbox=allow_destructive_bypass_in_sandbox,
        harness_version=harness_version,
        gateway_session=gateway_session,
        expected_chain_digest=expected_chain_digest,
        offline=offline,
        cli_gateway=cli_gateway,
        cli_route=cli_route,
        backend=backend,
        profile_gateway=profile_gateway,
        session_dir=session_dir,
        cwd=cwd,
        local_binding=local_binding,
        opencode_version_probe=opencode_version_probe,
        codex_help_probe=codex_help_probe,
        claude_version_probe=claude_version_probe,
        codex_version_probe=codex_version_probe,
        slot_tag=slot_tag,
        sandbox=sandbox,
        workspace_isolation=workspace_isolation,
        sandbox_probe=sandbox_probe,
    )


def launch_plan(
    csk_home: Path,
    fragment: dict[str, Any],
    *,
    model: str | None = None,
    effort: str | None = None,
    permissions: str | None = None,
    native_args: list[str] | None = None,
    system_prompt: bool = True,
    mcp: bool = True,
    protocol_selection: dict[str, Any] | None = None,
    managed: bool = False,
    use_defaults: bool = True,
    extra_env: Mapping[str, str] | None = None,
    active_gateway: bool | None = None,
    core_launch_env: Mapping[str, str] | None = None,
    owner: str = "operator",
    launch_class: str | None = None,
    non_interactive: bool = False,
    station: bool = False,
    project_id: str | None = None,
    allow_destructive_bypass: bool | None = None,
    allow_destructive_bypass_in_sandbox: bool | None = None,
    harness_version: str | None = None,
    gateway_session: gateway_sidecar.GatewaySession | None = None,
    expected_chain_digest: str | None = None,
    offline: bool = False,
    cli_gateway: str | None = None,
    cli_route: str | None = None,
    backend: str | None = None,
    profile_gateway: str | None = None,
    cleanup_callbacks: list[Callable[[], None]] | None = None,
    session_dir: Path | None = None,
    cwd: Path | None = None,
    local_binding: model_backend.LocalModelBinding | None = None,
    opencode_version_probe: Callable[[str], str | None] | None = None,
    codex_help_probe: Callable[[str], str] | None = None,
    claude_version_probe: Callable[[str], str | None] | None = None,
    codex_version_probe: Callable[[str], str | None] | None = None,
    slot_tag: str | None = None,
    sandbox: bool = False,
    workspace_isolation: str | None = None,
    sandbox_probe: Callable[[], sandbox_runtime.SandboxProbeResult] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Realize live ``(argv, env)``; fails closed ``gateway_session_required`` if active gateway has no session."""
    prof_info = fragment.get("profile") if isinstance(fragment, Mapping) else None
    pre_root_profile = (
        str(prof_info.get("name"))
        if isinstance(prof_info, Mapping) and isinstance(prof_info.get("name"), str)
        else None
    )
    pre_cfg = config.load_config(csk_home / "config.json", quiet=True)
    effective_project_id = project_id
    if effective_project_id is None and cwd is not None:
        effective_project_id = _match_registered_project_alias(pre_cfg, cwd)
    from . import station_runtime

    if _should_enable_tier2_sandbox(
        pre_cfg,
        root_profile=pre_root_profile,
        project_id=effective_project_id,
        cli_sandbox=sandbox,
    ) or station_runtime._station_requires_tier2_sandbox(
        pre_cfg,
        root_profile=pre_root_profile,
        project_id=effective_project_id,
    ):
        raise SandboxPolicyError(
            "containment_unavailable",
            "Tier 2 OS sandbox is not supported for persistent/non-headless station runtimes",
            reason_code="sandbox_station_runtime_unsupported",
        )
    planned = _build_launch_plan(
        csk_home,
        fragment,
        model=model,
        effort=effort,
        permissions=permissions,
        native_args=native_args,
        system_prompt=system_prompt,
        mcp=mcp,
        protocol_selection=protocol_selection,
        managed=managed,
        use_defaults=use_defaults,
        extra_env=extra_env,
        active_gateway=active_gateway,
        core_launch_env=core_launch_env,
        owner=owner,
        launch_class=launch_class,
        non_interactive=non_interactive,
        station=station,
        project_id=project_id,
        allow_destructive_bypass=allow_destructive_bypass,
        allow_destructive_bypass_in_sandbox=allow_destructive_bypass_in_sandbox,
        harness_version=harness_version,
        gateway_session=gateway_session,
        expected_chain_digest=expected_chain_digest,
        offline=offline,
        cli_gateway=cli_gateway,
        cli_route=cli_route,
        backend=backend,
        profile_gateway=profile_gateway,
        session_dir=session_dir,
        cwd=cwd,
        local_binding=local_binding,
        allow_open_local_session=(cleanup_callbacks is not None and not offline),
        opencode_version_probe=opencode_version_probe,
        codex_help_probe=codex_help_probe,
        claude_version_probe=claude_version_probe,
        codex_version_probe=codex_version_probe,
        slot_tag=slot_tag,
        sandbox=sandbox,
        workspace_isolation=workspace_isolation,
        sandbox_probe=sandbox_probe,
    )
    if planned.sandbox_tier == sandbox_runtime.SANDBOX_TIER_TIER2:
        if planned.cleanup_callbacks:
            with contextlib.suppress(Exception):
                _run_cleanup_callbacks(list(planned.cleanup_callbacks))
        raise SandboxPolicyError(
            "containment_unavailable",
            "Tier 2 OS sandbox is not supported for persistent/non-headless station runtimes",
            reason_code="sandbox_station_runtime_unsupported",
        )
    if cleanup_callbacks is not None and planned.cleanup_callbacks:
        cleanup_callbacks.extend(planned.cleanup_callbacks)
    return list(planned.argv), dict(planned.env)


# ---------------------------------------------------------------------------
# Foreground Supervised Main-Thread Popen & In-Process Gateway Thread
# ---------------------------------------------------------------------------

_UNSET_SETPRIV: Any = object()
_TRUSTED_SETPRIV_PATHS: tuple[str, ...] = ("/usr/bin/setpriv", "/bin/setpriv")
_WIN_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_WIN_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_WIN_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_LINUX_PR_SET_PDEATHSIG = 1
_LINUX_PDEATHSIG_EXEC_SHIM = (
    "import ctypes,os,signal,sys;"
    "ppid=int(sys.argv[1]);argv=sys.argv[2:];"
    "libc=ctypes.CDLL(None);"
    "libc.prctl.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong];"
    "libc.prctl.restype=ctypes.c_int;"
    "rc=libc.prctl(1,signal.SIGTERM,0,0,0);"
    "(os.kill(os.getpid(),signal.SIGTERM) if rc==0 and os.getppid()!=ppid else None);"
    "os.execvp(argv[0],argv)"
)


def _configure_win32_supervision_kernel32(kernel32: Any) -> None:
    """Declare explicit 64-bit Win32 ABI signatures for Job Object and console APIs."""
    if kernel32 is None:
        return
    for name, argtypes, restype in (
        ("CreateJobObjectW", [ctypes.c_void_p, wintypes.LPCWSTR], wintypes.HANDLE),
        (
            "SetInformationJobObject",
            [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD],
            wintypes.BOOL,
        ),
        ("AssignProcessToJobObject", [wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL),
        ("CloseHandle", [wintypes.HANDLE], wintypes.BOOL),
        ("SetConsoleCtrlHandler", [ctypes.c_void_p, wintypes.BOOL], wintypes.BOOL),
    ):
        fn = getattr(kernel32, name, None)
        if fn is not None:
            with contextlib.suppress(AttributeError, TypeError):
                fn.argtypes = argtypes
                fn.restype = restype


class _WinBasicLimitInfo(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _WinIoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _WinExtendedLimitInfo(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _WinBasicLimitInfo),
        ("IoInfo", _WinIoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _WindowsJobObject:
    """Typed Windows Job Object wrapper configuring ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``."""

    def __init__(self, *, kernel32: Any = None) -> None:
        if kernel32 is None:
            windll = getattr(ctypes, "windll", None)
            kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
        self._kernel32 = kernel32
        _configure_win32_supervision_kernel32(self._kernel32)
        self._handle: Any = None

    @property
    def handle(self) -> Any:
        return self._handle

    def create(self) -> Any:
        if self._kernel32 is None:
            return None
        _configure_win32_supervision_kernel32(self._kernel32)
        handle = self._kernel32.CreateJobObjectW(None, None)
        if not handle or handle == _WIN_INVALID_HANDLE_VALUE:
            raise OSError("CreateJobObjectW failed")
        info = _WinExtendedLimitInfo()
        info.BasicLimitInformation.LimitFlags = _WIN_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = self._kernel32.SetInformationJobObject(
            handle,
            _WIN_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            self._kernel32.CloseHandle(handle)
            raise OSError("SetInformationJobObject failed")
        self._handle = handle
        return handle

    def assign(self, process_handle: Any) -> bool:
        if (
            self._kernel32 is None
            or not self._handle
            or not process_handle
            or process_handle == _WIN_INVALID_HANDLE_VALUE
        ):
            return False
        return bool(self._kernel32.AssignProcessToJobObject(self._handle, process_handle))

    def close(self) -> None:
        if self._kernel32 is not None and self._handle:
            handle = self._handle
            self._handle = None
            with contextlib.suppress(Exception):
                self._kernel32.CloseHandle(handle)

    def __enter__(self) -> _WindowsJobObject:
        self.create()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.close()


def _windows_set_ctrl_c_ignore(ignore: bool, *, kernel32: Any = None) -> bool:
    """Toggle Windows parent ``CTRL_C_EVENT`` ignoring via ``SetConsoleCtrlHandler(None, ignore)``."""
    if kernel32 is None:
        if sys.platform != "win32":
            return False
        windll = getattr(ctypes, "windll", None)
        kernel32 = getattr(windll, "kernel32", None) if windll is not None else None
    if kernel32 is None:
        return False
    _configure_win32_supervision_kernel32(kernel32)
    return bool(kernel32.SetConsoleCtrlHandler(None, bool(ignore)))


def _resolve_linux_setpriv() -> str | None:
    """Locate trusted Linux ``setpriv`` binary without consulting untrusted PATH entries."""
    if not sys.platform.startswith("linux"):
        return None
    for candidate in _TRUSTED_SETPRIV_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("setpriv", path=os.defpath)
    if found and os.path.isfile(found) and os.access(found, os.X_OK):
        return found
    return None


def _resolve_linux_pdeathsig_python(*, platform_name: str | None = None) -> str | None:
    """Locate isolated Python executable usable for the Linux ``PR_SET_PDEATHSIG`` exec-shim."""
    plat = sys.platform if platform_name is None else platform_name
    if not plat.startswith("linux"):
        return None
    if getattr(sys, "frozen", False):
        return None
    exe = sys.executable
    if not exe or not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        return None
    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None)
            if not hasattr(libc, "prctl"):
                return None
        except OSError:
            return None
    return exe


def _wrap_linux_pdeathsig(
    argv: Sequence[str],
    *,
    posture: str = "permissive",
    setpriv_path: Any = _UNSET_SETPRIV,
    exec_shim_python: Any = _UNSET_SETPRIV,
    platform_name: str | None = None,
) -> list[str]:
    """Wrap ``argv`` with Linux parent-death protection (never ``preexec_fn``).

    Prefers trusted ``setpriv --pdeathsig SIGTERM --``. When ``setpriv`` is absent:
      - In ``hardened`` posture, fails closed with ``gateway_pdeathsig_unavailable``.
      - In standard/permissive posture on minimal Linux, falls back to an isolated
        ``python -I -c`` exec-shim calling ``libc.prctl(PR_SET_PDEATHSIG, SIGTERM)``
        and ``os.execvp()``; degrades to unwrapped ``argv`` only if no shim
        interpreter is available.
    """
    plat = sys.platform if platform_name is None else platform_name
    if not plat.startswith("linux") or not argv:
        return list(argv)
    resolved = _resolve_linux_setpriv() if setpriv_path is _UNSET_SETPRIV else setpriv_path
    if isinstance(resolved, str) and resolved:
        return [resolved, "--pdeathsig", "SIGTERM", "--", *argv]
    if posture == "hardened":
        raise gateway_config.GatewayConfigError(
            "gateway_pdeathsig_unavailable",
            "Linux parent-death protection (setpriv) is unavailable in hardened posture",
        )
    shim_py = (
        _resolve_linux_pdeathsig_python(platform_name=plat)
        if exec_shim_python is _UNSET_SETPRIV
        else exec_shim_python
    )
    if isinstance(shim_py, str) and shim_py:
        return [shim_py, "-I", "-c", _LINUX_PDEATHSIG_EXEC_SHIM, str(os.getpid()), *argv]
    return list(argv)


def _run_cleanup_callbacks(callbacks: list[Callable[[], None]]) -> None:
    """Run registered cleanup callbacks in reverse order (idempotent; runs all even on error)."""
    pending = list(reversed(callbacks))
    callbacks.clear()
    first_exc: BaseException | None = None
    for cb in pending:
        try:
            cb()
        except BaseException as exc:
            if first_exc is None or (
                isinstance(exc, (sandbox_runtime.SandboxRuntimeError, RecursionError))
                and not isinstance(first_exc, (sandbox_runtime.SandboxRuntimeError, RecursionError))
            ):
                first_exc = exc
    if first_exc is not None:
        raise first_exc


def _translate_gateway_runtime_error(exc: BaseException) -> BaseException:
    if isinstance(
        exc,
        (
            gateway_auth.GatewayAuthError,
            gateway_keychain.GatewayKeychainError,
            gateway_proxy.GatewayProxyError,
            gateway_connect.ConnectRelayError,
            gateway_sidecar.GatewaySidecarError,
        ),
    ):
        return gateway_config.GatewayConfigError(exc.code, str(exc))
    return exc


class _InProcessGatewaySupervisor:
    """Dedicated background asyncio thread for ``:p1``, optional ``:p2``, and revocation watcher."""

    def __init__(
        self,
        csk_home: Path,
        gateway: gateway_config.GatewayProfile,
        *,
        posture: str = "permissive",
        captured_proxy: str | None = None,
        token_provider: gateway_proxy.TokenProvider | None = None,
        min_custody_tier: str | None = None,
        env_id: str | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
        telemetry_metadata: Mapping[str, Any] | None = None,
        listen_uds_path: Path | None = None,
    ) -> None:
        self._csk_home = csk_home
        self._gateway = gateway
        self._posture = posture
        self._captured_proxy = captured_proxy
        self._injected_token_provider = token_provider
        self._min_custody_tier = min_custody_tier
        self._env_id = env_id
        self._prefix_wire_headers = dict(prefix_wire_headers) if prefix_wire_headers is not None else None
        self._telemetry_metadata = dict(telemetry_metadata) if telemetry_metadata is not None else {}
        self._listen_uds_path = listen_uds_path
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._session: gateway_sidecar.GatewaySession | None = None
        self._startup_error: BaseException | None = None

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._serve())
        finally:
            try:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            finally:
                loop.close()
                self._loop = None

    async def _serve(self) -> None:
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        epoch_file = self._csk_home / "state" / "gateways" / f"{self._gateway.id}.epoch"
        token_provider: gateway_proxy.TokenProvider | None = None
        owns_manager = False
        proxy_server: gateway_proxy.ReverseProxyServer | None = None
        connect_server: gateway_connect.ConnectRelayServer | None = None

        try:
            if self._gateway.driver == "policy-proxy" or self._gateway.url is None:
                raise gateway_config.GatewayConfigError(
                    "gateway_chain_invalid",
                    f"standalone policy-proxy {self._gateway.id!r} requires a downstream egress hop",
                )
            gateway_config.enforce_min_custody_tier(
                self._min_custody_tier,
                actual_tier=self._gateway.custody_tier,
                context=f"gateway {self._gateway.id!r}",
            )
            if self._injected_token_provider is not None:
                token_provider = self._injected_token_provider
            elif self._gateway.auth.mode == "none":
                token_provider = gateway_proxy.StaticTokenProvider(
                    "",
                    epoch_file=epoch_file,
                    allow_empty=True,
                )
            else:
                manager = gateway_auth.GatewayTokenManager(
                    self._csk_home,
                    self._gateway,
                    posture=self._posture,
                    proxy_url=self._captured_proxy,
                    min_custody_tier=self._min_custody_tier,
                )
                token_provider = manager
                owns_manager = True

            # Verify custody tier, revocation, and credentials BEFORE binding local listeners
            # or spawning the harness so missing/revoked credentials fail closed upfront
            # (supporting both primary and prefix-only static_secret gateways).
            verify_live = getattr(token_provider, "verify_auth_live", None)
            if callable(verify_live):
                try:
                    await verify_live()
                except (
                    gateway_auth.GatewayAuthError,
                    gateway_keychain.GatewayKeychainError,
                    gateway_proxy.GatewayProxyError,
                ) as exc:
                    if exc.code in {
                        "gateway_not_authenticated",
                        "gateway_token_unavailable",
                        "gateway_token_expired",
                        "gateway_refresh_failed",
                    }:
                        raise gateway_auth.GatewayAuthError(
                            "gateway_login_required",
                            f"gateway {self._gateway.id!r} requires login: {exc}",
                        ) from exc
                    raise
            else:
                acheck_revoked = getattr(token_provider, "acheck_revoked", None)
                if callable(acheck_revoked):
                    if await acheck_revoked():
                        raise gateway_auth.GatewayAuthError(
                            "gateway_session_revoked",
                            f"gateway {self._gateway.id!r} session has been revoked",
                        )
                elif gateway_proxy._provider_is_revoked(token_provider):
                    raise gateway_auth.GatewayAuthError(
                        "gateway_session_revoked",
                        f"gateway {self._gateway.id!r} session has been revoked",
                    )
                if self._gateway.auth.mode != "none":
                    try:
                        token = await token_provider.get_access_token()
                    except (
                        gateway_auth.GatewayAuthError,
                        gateway_keychain.GatewayKeychainError,
                        gateway_proxy.GatewayProxyError,
                    ) as exc:
                        if exc.code in {
                            "gateway_not_authenticated",
                            "gateway_token_unavailable",
                            "gateway_token_expired",
                            "gateway_refresh_failed",
                        }:
                            raise gateway_auth.GatewayAuthError(
                                "gateway_login_required",
                                f"gateway {self._gateway.id!r} requires login: {exc}",
                            ) from exc
                        raise
                    if not isinstance(token, str) or not token:
                        raise gateway_auth.GatewayAuthError(
                            "gateway_login_required",
                            f"gateway {self._gateway.id!r} requires login",
                        )
            if owns_manager and isinstance(token_provider, gateway_auth.GatewayTokenManager):
                token_provider.start_revocation_watcher()

            eff_wire_headers: Mapping[str, str] | None = self._prefix_wire_headers
            if eff_wire_headers is None and self._env_id is not None:
                derived_hdrs = model_backend.expected_placeholder_wire_headers(self._env_id, self._gateway)
                if derived_hdrs:
                    eff_wire_headers = derived_hdrs
            meta = self._telemetry_metadata
            meta_launch_id = (
                str(meta["launch_id"])
                if isinstance(meta.get("launch_id"), str) and meta.get("launch_id")
                else None
            )
            raw_meta_profile = meta.get("profile") if meta.get("profile") is not None else meta.get("profile_name")
            meta_profile = str(raw_meta_profile) if isinstance(raw_meta_profile, str) and raw_meta_profile else None
            meta_slot = (
                str(meta["slot_tag"])
                if isinstance(meta.get("slot_tag"), str) and meta.get("slot_tag")
                else None
            )
            raw_meta_harness = meta.get("harness") if meta.get("harness") is not None else meta.get("harness_name")
            meta_harness = (
                str(raw_meta_harness)
                if isinstance(raw_meta_harness, str) and raw_meta_harness
                else self._env_id
            )
            proxy_cfg = gateway_proxy.ReverseProxyConfig.from_gateway_profile(
                self._gateway,
                captured_proxy=self._captured_proxy,
                epoch_file=epoch_file,
                prefix_wire_headers=eff_wire_headers,
                listen_uds_path=self._listen_uds_path,
                csk_home=self._csk_home,
                hop_index=0,
                gateway_id=self._gateway.id,
                launch_id=meta_launch_id,
                profile_name=meta_profile,
                slot_tag=meta_slot,
                harness_name=meta_harness,
            )
            proxy_server = gateway_proxy.ReverseProxyServer(proxy_cfg, token_provider)
            await proxy_server.start()

            if self._gateway.connect_relay is not None:
                connect_cfg = gateway_connect.ConnectRelayConfig.from_gateway_profile(
                    self._gateway,
                    posture=self._posture,
                    auth_mode="capability",
                    captured_proxy=self._captured_proxy,
                    epoch_file=epoch_file,
                )
                connect_server = gateway_connect.ConnectRelayServer(connect_cfg, token_provider)
                await connect_server.start()

            self._session = gateway_sidecar.GatewaySession(
                session_id="gw-fg-" + uuid.uuid4().hex,
                gateway_id=self._gateway.id,
                idempotency_token=uuid.uuid4().hex,
                holder_pid=os.getpid(),
                proxy_port=proxy_server.port,
                proxy_url=proxy_server.base_url,
                capability_header=proxy_server.capability_header,
                proxy_cap=proxy_server.capability,
                connect_port=connect_server.port if connect_server is not None else None,
                connect_url=connect_server.proxy_url if connect_server is not None else None,
                connect_cap=connect_server.capability if connect_server is not None else None,
                connect_auth_mode="capability" if connect_server is not None else "none",
                sidecar_pid=os.getpid(),
                state="bound",
                placeholders=proxy_server.placeholders,
                placeholder_wire_headers=proxy_server.placeholder_wire_headers,
                custody_tier=self._gateway.custody_tier,
                uds_path=proxy_server.uds_path,
                swap_mode=proxy_server.swap_mode,
            )
            self._ready.set()
            await stop_event.wait()
        except BaseException as exc:
            if not self._ready.is_set():
                self._startup_error = exc
                self._ready.set()
        finally:
            if proxy_server is not None:
                with contextlib.suppress(Exception):
                    await proxy_server.stop()
            if connect_server is not None:
                with contextlib.suppress(Exception):
                    await connect_server.stop()
            if owns_manager and isinstance(token_provider, gateway_auth.GatewayTokenManager):
                with contextlib.suppress(Exception):
                    await token_provider.stop_revocation_watcher()
                token_provider._cached_secret = None
            elif self._injected_token_provider is None and isinstance(
                token_provider, gateway_proxy.StaticTokenProvider
            ):
                token_provider.set_token("")

    def start(self, *, timeout: float = 15.0) -> gateway_sidecar.GatewaySession:
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f"csk-gateway-{self._gateway.id}",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            self.stop()
            raise gateway_config.GatewayConfigError(
                "gateway_unreachable",
                f"timed out starting local gateway proxy for {self._gateway.id!r}",
            )
        if self._startup_error is not None:
            err = _translate_gateway_runtime_error(self._startup_error)
            self.stop()
            raise err
        assert self._session is not None
        return self._session

    def stop(self, *, timeout: float = 10.0) -> None:
        loop = self._loop
        stop_ev = self._stop_event
        if loop is not None and stop_ev is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop_ev.set)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        self._session = None

    def __enter__(self) -> gateway_sidecar.GatewaySession:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.stop()


def _run_supervised_foreground(
    argv: Sequence[str],
    env: Mapping[str, str],
    *,
    cwd: Path | None = None,
    pass_fds: Sequence[int] = (),
    posture: str = "permissive",
    on_spawn: Callable[[int], None] | None = None,
    cleanup_callbacks: list[Callable[[], None]] | None = None,
    setpriv_path: Any = _UNSET_SETPRIV,
    use_pdeathsig: bool = True,
) -> int:
    """Spawn child strictly from the main thread in the foreground TTY process group.

    Guarantees:
      - NO ``start_new_session=True``, NO ``tcsetpgrp``, NO multithreaded ``preexec_fn``.
      - Installs Python no-op handlers (NEVER ``SIG_IGN``) for ``SIGINT`` and ``SIGQUIT``
        before ``Popen`` so the child inherits ``SIG_DFL`` and receives single ``SIGINT``
        delivery from the foreground TTY process group.
      - Forwards ``SIGTERM`` and ``SIGHUP`` to the child cleanly.
      - Preserves ``pass_fds`` inheritance (``home_lease`` + optional ``native.lock``).
      - Invokes ``on_spawn(child.pid)`` after spawn (for ``bind_process``).
      - Wraps with Linux ``setpriv --pdeathsig SIGTERM`` when available (fail-closed in
        ``hardened`` if unavailable); uses Windows Job Object ``KILL_ON_JOB_CLOSE`` +
        ``CTRL_C_EVENT`` handling on Windows.
      - Restores original signal handlers and runs ``cleanup_callbacks`` in ``finally``.
      - Returns exact child exit code (``128 + signum`` for signal termination).
    """
    if threading.current_thread() is not threading.main_thread():
        if cleanup_callbacks is not None:
            _run_cleanup_callbacks(cleanup_callbacks)
        raise ValueError("environment_foreground_main_thread_required")
    spawn_argv = (
        _wrap_linux_pdeathsig(argv, posture=posture, setpriv_path=setpriv_path)
        if use_pdeathsig
        else list(argv)
    )
    valid_pass_fds: tuple[int, ...] = ()
    if sys.platform != "win32" and os.name == "posix" and pass_fds:
        valid_pass_fds = tuple(sorted({fd for fd in pass_fds if isinstance(fd, int) and fd >= 0}))
        for fd in valid_pass_fds:
            os.set_inheritable(fd, True)

    child_ref: list[subprocess.Popen[bytes] | None] = [None]
    saved_signals: list[tuple[int, Any]] = []
    win_ctrl_c_installed = False
    win_job: _WindowsJobObject | None = None

    def _noop_foreground_signal(_signum: int, _frame: Any) -> None:
        return None

    def _forward_termination(signum: int, _frame: Any) -> None:
        proc = child_ref[0]
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.send_signal(signum)

    try:
        if sys.platform == "win32":
            if use_pdeathsig:
                win_job = _WindowsJobObject()
                try:
                    job_handle = win_job.create()
                except OSError as exc:
                    if posture == "hardened":
                        raise gateway_config.GatewayConfigError(
                            "gateway_pdeathsig_unavailable",
                            f"Windows Job Object parent-death protection failed in hardened posture: {exc}",
                        ) from exc
                    job_handle = None
                if not job_handle and posture == "hardened":
                    raise gateway_config.GatewayConfigError(
                        "gateway_pdeathsig_unavailable",
                        "Windows Job Object parent-death protection is unavailable in hardened posture",
                    )
        elif os.name == "posix":
            # Install Python no-op callables (NEVER SIG_IGN!) so execve resets child
            # SIGINT/SIGQUIT to SIG_DFL while the supervisor does not prematurely abort.
            for noop_sig_name in ("SIGINT", "SIGQUIT"):
                sig_num = getattr(signal, noop_sig_name, None)
                if isinstance(sig_num, int):
                    prev = signal.getsignal(sig_num)
                    signal.signal(sig_num, _noop_foreground_signal)
                    saved_signals.append((sig_num, prev))
            for fwd_sig_name in ("SIGTERM", "SIGHUP"):
                sig_num = getattr(signal, fwd_sig_name, None)
                if isinstance(sig_num, int):
                    prev = signal.getsignal(sig_num)
                    signal.signal(sig_num, _forward_termination)
                    saved_signals.append((sig_num, prev))

        popen_kwargs: dict[str, Any] = {
            "env": dict(env),
            "cwd": str(cwd) if cwd is not None else None,
        }
        if sys.platform != "win32" and os.name == "posix" and valid_pass_fds:
            popen_kwargs["pass_fds"] = valid_pass_fds

        # On Windows, SetConsoleCtrlHandler(None, True) MUST be installed strictly
        # AFTER Popen so IGNORE_CTRL_C is never inherited by the child harness.
        child = subprocess.Popen(spawn_argv, **popen_kwargs)
        child_ref[0] = child

        if sys.platform == "win32":
            if win_job is not None and win_job.handle:
                child_handle = getattr(child, "_handle", None)
                assigned = False
                assign_err: OSError | None = None
                if child_handle:
                    try:
                        assigned = bool(win_job.assign(child_handle))
                    except OSError as exc:
                        assign_err = exc
                if not assigned and posture == "hardened":
                    detail = "Windows Job Object process assignment failed in hardened posture"
                    if assign_err is not None:
                        detail = f"{detail}: {assign_err}"
                    raise gateway_config.GatewayConfigError(
                        "gateway_pdeathsig_unavailable",
                        detail,
                    ) from assign_err
            elif use_pdeathsig and posture == "hardened":
                raise gateway_config.GatewayConfigError(
                    "gateway_pdeathsig_unavailable",
                    "Windows Job Object parent-death protection is unavailable in hardened posture",
                )
            win_ctrl_c_installed = _windows_set_ctrl_c_ignore(True)

        if on_spawn is not None:
            try:
                on_spawn(int(child.pid))
            except ValueError as exc:
                # A fast-exiting child can be gone, or still inside exit, when bind_process
                # inspects its incarnation. If it exits within the grace, return its exit
                # status instead of a false lease failure; a child that keeps running is
                # stopped below and the refusal stands.
                if str(exc) == "environment_lease_release_unconfirmed":
                    from .agent_process_lease import exited_after_unconfirmed_release

                    if exited_after_unconfirmed_release(child):
                        rc = int(child.returncode)
                        return (128 + (-rc)) if rc < 0 else rc
                if child.poll() is None:
                    with contextlib.suppress(OSError):
                        child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        with contextlib.suppress(OSError):
                            child.kill()
                        with contextlib.suppress(Exception):
                            child.wait(timeout=3)
                raise
            except BaseException:
                if child.poll() is None:
                    with contextlib.suppress(OSError):
                        child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        with contextlib.suppress(OSError):
                            child.kill()
                        with contextlib.suppress(Exception):
                            child.wait(timeout=3)
                raise

        rc = int(child.wait())
        return (128 + (-rc)) if rc < 0 else rc
    finally:
        proc = child_ref[0]
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=3)
        if win_job is not None:
            win_job.close()
        if win_ctrl_c_installed:
            with contextlib.suppress(Exception):
                _windows_set_ctrl_c_ignore(False)
        for sig_num, prev in reversed(saved_signals):
            with contextlib.suppress(Exception):
                signal.signal(sig_num, prev)
        if cleanup_callbacks is not None:
            _run_cleanup_callbacks(cleanup_callbacks)


def run(
    args: argparse.Namespace,
    *,
    busy_home_prompt: BusyHomePromptCallback | None = None,
) -> int:
    harness_arg = getattr(args, "harness", None)
    target_arg = getattr(args, "target", None)
    cli_gateway = _validate_cli_gateway_arg(getattr(args, "gateway", None))
    cli_backend = _validate_cli_backend_arg(getattr(args, "backend", None))
    if cli_gateway is not None and cli_backend is not None:
        raise gateway_config.GatewayConfigError(
            "network_route_conflict",
            "cannot combine --gateway and --backend",
        )

    parsed_profile_arg, slot_tag = _parse_run_profile_and_slot(
        getattr(args, "profile", None),
        getattr(args, "slot", None),
    )
    args.profile = parsed_profile_arg

    explicit_env_id: str | None = None
    if harness_arg is not None:
        explicit_env_id = resolve_harness_id(harness_arg)
        project_target = target_arg
    elif target_arg in ADAPTERS:
        explicit_env_id = target_arg
        project_target = None
        short = HARNESS_SHORT_NAMES[explicit_env_id]
        print(
            f"deprecated: use --harness {short} (positional runtime id will be removed in the next major release)",
            file=sys.stderr,
        )
    elif target_arg in HARNESS_ALIASES:
        explicit_env_id = resolve_harness_id(target_arg)
        project_target = None
        short = HARNESS_SHORT_NAMES[explicit_env_id]
        print(
            f"deprecated: use --harness {short} (positional runtime id will be removed in the next major release)",
            file=sys.stderr,
        )
    else:
        project_target = target_arg

    want_json = bool(getattr(args, "json", False))
    if want_json and not args.check:
        raise ValueError("usage: --json is only supported with --check")
    station_arg = getattr(args, "station", None)
    if station_arg and (project_target is not None or getattr(args, "cwd", None) is not None):
        raise ValueError("usage: --station cannot be combined with a project target or --cwd")
    if station_arg and slot_tag is not None:
        raise ValueError("usage: --station cannot be combined with profile slots")
    if station_arg and bool(getattr(args, "sandbox", False)):
        raise SandboxPolicyError(
            "containment_unavailable",
            "Tier 2 OS sandbox cannot run --station native binding",
            reason_code="sandbox_station_runtime_unsupported",
        )

    use_defaults = not bool(getattr(args, "no_defaults", False))
    non_interactive = bool(getattr(args, "non_interactive", False))
    effective_owner = "station" if station_arg else "operator"
    effective_launch_class = "station" if station_arg else ("non_interactive" if non_interactive else "interactive")

    if station_arg:
        launch_cwd, project_id = None, None
    else:
        launch_cwd, project_id = _resolve_launch_target(project_target, getattr(args, "cwd", None))
    root = config.config_path().parent.absolute()
    machine_cfg = config.load_config(quiet=True)

    if explicit_env_id is not None:
        env_id = explicit_env_id
    else:
        selection = gateway_config.resolve_harness_selector(
            None,
            cfg=machine_cfg,
            project_id=project_id,
            installed_harnesses=_installed_harnesses_in_path(),
            owner=effective_owner,
            launch_class=effective_launch_class,
            non_interactive=non_interactive,
            use_defaults=use_defaults,
        )
        env_id = selection.harness_id
    args.env_id = env_id

    station = None
    if station_arg:
        pre_station_profile = args.profile
        if pre_station_profile is not None and "@" in pre_station_profile:
            pre_station_profile = agent_config.root_profile_name(pre_station_profile)
        from . import station_runtime

        if bool(getattr(args, "sandbox", False)) or station_runtime._station_requires_tier2_sandbox(
            machine_cfg,
            root_profile=pre_station_profile,
            project_id=project_id,
        ):
            raise SandboxPolicyError(
                "containment_unavailable",
                "Tier 2 OS sandbox cannot run --station native binding",
                reason_code="sandbox_station_runtime_unsupported",
            )
        from . import agent_native

        station = agent_native.select(root, args)
        launch_cwd = Path(station[1]["project"])
        project_id = _match_registered_project_alias(machine_cfg, launch_cwd)

    effective_profile = _resolve_effective_profile_name(
        machine_cfg,
        explicit_profile=args.profile,
        project_id=project_id,
        env_id=env_id,
        station_record=(station[1] if station else None),
    )
    if effective_profile is not None and "@" in effective_profile:
        effective_profile, slot_tag = profile_slots.parse_profile_ref(
            effective_profile,
            explicit_slot=slot_tag,
        )
    profile_settings: dict[str, Any] = {}
    if effective_profile and is_valid_identifier(effective_profile):
        with contextlib.suppress(ProfileError):
            if slot_tag is not None and profile_slots.slot_exists(root, effective_profile, slot_tag):
                profile_settings = agent_env.load_profile_for_slot(
                    root, effective_profile, env_id, slot_tag=slot_tag
                )
            else:
                profile_settings = load_profile(root, effective_profile, env_id)
    profile_gateway, profile_gateway_mode = _derive_profile_gateway_binding(
        machine_cfg,
        effective_profile,
        profile_settings,
    )

    effective_backend = _resolve_effective_backend(
        machine_cfg,
        project_id=project_id,
        cli_backend=cli_backend,
        cli_gateway=cli_gateway,
    )
    resolved_local_profile: local_models.LocalModelProfile | None = None
    if effective_backend is not None:
        local_models.enforce_local_models_enabled(machine_cfg)
        resolved_local_profile = local_models.get_local_model_profile(
            root,
            effective_backend.removeprefix("local:"),
        )
        local_models.enforce_local_model_policy(machine_cfg, resolved_local_profile)
        local_models.validate_harness_local_model_compatibility(env_id, resolved_local_profile)
        effective_route = gateway_config.ResolvedNetworkRoute(
            route="direct",
            gateway_id=None,
            gateway=None,
            source="local_backend",
            locked=False,
            sensitive_egress=bool(machine_cfg.network.sensitive_egress),
            posture=machine_cfg.security_posture,
        )
        active_gateway = True
    else:
        effective_route = _resolve_effective_network_route(
            machine_cfg,
            project_id=project_id,
            profile_gateway=profile_gateway,
            cli_gateway=cli_gateway,
            offline=bool(args.check),
        )
        _enforce_required_profile_gateway(
            effective_route,
            profile_name=effective_profile,
            gateway_mode=profile_gateway_mode,
            offline=bool(args.check),
        )
        active_gateway = effective_route.route in {"gateway", "proxy"}

    extra_env = parse_extra_env(
        list(getattr(args, "extra_env", []) or []),
        active_gateway=active_gateway,
    )
    from .agent_posture import admit_requested

    admit_requested(args)
    suffix = args.native_args
    options, _ = model_backend.split_harness_options(env_id, suffix)
    if (
        env_id == "claude_code"
        and (
            any(opt.partition("=")[0] in {"--bg", "--background", "--remote-control"} for opt in options)
            or model_backend._claude_first_subcommand(options) in model_backend._CLAUDE_FORBIDDEN_SUBCOMMANDS
        )
        or env_id == "codex_cli"
        and model_backend._codex_first_subcommand(options) in model_backend._CODEX_FORBIDDEN_SUBCOMMANDS
        or env_id == "antigravity"
        and "remote-control" in _antigravity_positionals(options)
    ):
        raise ValueError("environment_detached_lease_unverified")

    effective_cwd = Path(station[1]["project"]) if station else (launch_cwd or Path.cwd())
    cli_sandbox = bool(getattr(args, "sandbox", False))
    cli_workspace_isolation = _validate_workspace_isolation_arg(getattr(args, "workspace_isolation", None))
    preliminary_root = effective_profile
    if preliminary_root is None:
        with contextlib.suppress(ProfileError):
            preliminary_root = str(load_profile(root, None, env_id)["name"])
    prepare_tier2 = _should_enable_tier2_sandbox(
        machine_cfg,
        root_profile=preliminary_root,
        project_id=project_id,
        cli_sandbox=cli_sandbox,
    )
    if station_arg:
        from . import station_runtime

        if prepare_tier2 or station_runtime._station_requires_tier2_sandbox(
            machine_cfg,
            root_profile=preliminary_root,
            project_id=project_id,
        ):
            raise SandboxPolicyError(
                "containment_unavailable",
                "Tier 2 OS sandbox cannot run --station native binding",
                reason_code="sandbox_station_runtime_unsupported",
            )
    if prepare_tier2 and sys.platform == "win32":
        raise SandboxPolicyError(
            "containment_unavailable",
            "Tier 2 OS sandbox is not supported on Windows",
            reason_code="sandbox_platform_unsupported",
        )

    if args.check:
        # Strictly offline read-only validation: ZERO sockets, ZERO network calls,
        # ZERO tokens/secrets, ZERO harness spawns, and ZERO file repairs/writes.
        if slot_tag is not None:
            check_root = effective_profile or str(load_profile(root, None, env_id)["name"])
            if not profile_slots.slot_exists(root, check_root, slot_tag) and not machine_cfg.allow_slot_cloning:
                raise profile_slots.ProfileSlotError(
                    "policy_widening_forbidden",
                    "slot cloning is disabled by policy (environments.allow_slot_cloning=false)",
                    reason_code="slot_cloning_disabled",
                )
        fragment = agent_env.resolve_environment(
            root,
            env_id,
            effective_profile,
            repair=False,
            record_lapse=False,
            cwd=launch_cwd,
            slot_tag=slot_tag,
            tier2_sandbox=prepare_tier2,
        )
        profile = fragment["profile"]["name"]
        with agent_env._lease_fd(root, env_id, profile, create=False, exclusive=False, slot_tag=slot_tag):
            pass
        planned = plan(
            root,
            fragment,
            model=args.model,
            effort=args.effort,
            permissions=args.permissions,
            native_args=args.native_args,
            system_prompt=args.system_prompt,
            mcp=args.mcp,
            use_defaults=use_defaults,
            extra_env=extra_env,
            active_gateway=active_gateway,
            owner=effective_owner,
            launch_class=effective_launch_class,
            non_interactive=non_interactive,
            station=bool(station_arg),
            project_id=project_id,
            offline=True,
            cli_gateway=cli_gateway,
            backend=cli_backend,
            profile_gateway=profile_gateway,
            cwd=effective_cwd,
            slot_tag=slot_tag,
            sandbox=cli_sandbox,
            workspace_isolation=cli_workspace_isolation,
        )
        if station_arg and planned.sandbox_tier == sandbox_runtime.SANDBOX_TIER_TIER2:
            raise SandboxPolicyError(
                "containment_unavailable",
                "Tier 2 OS sandbox cannot run --station native binding",
                reason_code="sandbox_station_runtime_unsupported",
            )
        check_profile_data = (
            agent_env.load_profile_for_slot(root, profile, env_id, slot_tag=slot_tag)
            if (slot_tag is not None and profile_slots.slot_exists(root, profile, slot_tag))
            else load_profile(root, profile, env_id)
        )
        checked = agent_models.check_catalogue(
            env_id,
            list(planned.argv),
            planned.env,
            fragment,
            offline=True,
            profile_data=check_profile_data,
        )
        payload: dict[str, Any] = {
            "environment": env_id,
            "harness": HARNESS_SHORT_NAMES[env_id],
            "profile": profile,
            "model_checked": checked,
            "cwd": str(effective_cwd),
            "route": "local" if planned.backend is not None else planned.route.route,
            "sandbox_tier": planned.sandbox_tier,
            "sandbox_driver": planned.sandbox_driver,
            "workspace_isolation": planned.workspace_isolation,
            "sandboxed_bypass": planned.sandboxed_bypass,
        }
        if slot_tag is not None:
            payload["slot_tag"] = slot_tag
        if planned.backend is not None:
            payload["backend"] = planned.backend
            payload["containment"] = local_models.TIER1_CONTAINMENT_LABEL
        if planned.symbolic_local_model is not None:
            payload["symbolic_local_model"] = planned.symbolic_local_model
        if planned.route.gateway_id is not None:
            payload["gateway"] = planned.route.gateway_id
        if planned.route.chain_id is not None:
            payload["chain"] = planned.route.chain_id
        if planned.chain_digest_sha256 is not None:
            payload["chain_digest_sha256"] = planned.chain_digest_sha256
        if planned.symbolic_gateway is not None:
            payload["symbolic_binding"] = planned.symbolic_gateway
        if want_json:
            print(json.dumps(payload, sort_keys=True))
        else:
            extra_part = f" backend={terminal_text(planned.backend)}" if planned.backend else ""
            slot_part = f" slot={terminal_text(slot_tag)}" if slot_tag else ""
            sandbox_part = (
                f" sandbox={terminal_text(planned.sandbox_driver)}"
                if planned.sandbox_tier != sandbox_runtime.SANDBOX_TIER_NONE
                else ""
            )
            print(
                f"ok: harness={payload['harness']} ({payload['environment']}) "
                f"profile={terminal_text(profile)}{slot_part} cwd={terminal_text(payload['cwd'])}"
                f"{extra_part}{sandbox_part}"
            )
        return 0

    captured_proxy = gateway_config.capture_host_proxy_url(os.environ)

    def _refresh_route_for_profile(target_profile: str, *, active_slot_tag: str | None = None) -> None:
        nonlocal profile_gateway, profile_gateway_mode, effective_route, active_gateway
        if effective_backend is not None:
            return
        use_tag = active_slot_tag if active_slot_tag is not None else slot_tag
        if use_tag is not None and profile_slots.slot_exists(root, target_profile, use_tag):
            resolved_profile_settings = agent_env.load_profile_for_slot(
                root, target_profile, env_id, slot_tag=use_tag
            )
        else:
            resolved_profile_settings = load_profile(root, target_profile, env_id)
        profile_gateway, profile_gateway_mode = _derive_profile_gateway_binding(
            machine_cfg,
            target_profile,
            resolved_profile_settings,
        )
        effective_route = _resolve_effective_network_route(
            machine_cfg,
            project_id=project_id,
            profile_gateway=profile_gateway,
            cli_gateway=cli_gateway,
            offline=False,
        )
        _enforce_required_profile_gateway(
            effective_route,
            profile_name=target_profile,
            gateway_mode=profile_gateway_mode,
            offline=False,
        )
        active_gateway = effective_route.route in {"gateway", "proxy"}

    from .transactions import TransactionEngine

    def _prepare_and_lease_under_lock(
        target_profile: str | None,
        target_slot_tag: str | None,
        *,
        ephemeral_slot: bool = False,
    ) -> tuple[dict[str, Any], str, int]:
        nonlocal effective_profile, prepare_tier2
        with ManagerHomeLock(root) as held_lock:
            TransactionEngine(root).require_recovered(held_lock)
            resolved_prof = target_profile
            if target_slot_tag is not None:
                if (
                    resolved_prof is not None
                    and is_valid_identifier(resolved_prof)
                    and profile_slots.slot_exists(root, resolved_prof, target_slot_tag)
                ):
                    loaded_root = agent_env.load_profile_for_slot(
                        root, resolved_prof, env_id, slot_tag=target_slot_tag
                    )
                else:
                    loaded_root = load_profile(root, resolved_prof, env_id)
                resolved_root = str(loaded_root["name"])
                if resolved_root != effective_profile:
                    effective_profile = resolved_root
                    _refresh_route_for_profile(resolved_root, active_slot_tag=target_slot_tag)
                resolved_prof = resolved_root
                prepare_tier2 = _should_enable_tier2_sandbox(
                    machine_cfg,
                    root_profile=resolved_root,
                    project_id=project_id,
                    cli_sandbox=cli_sandbox,
                )
                _ensure_slot_ready_for_run(
                    root,
                    resolved_root,
                    target_slot_tag,
                    env_id=env_id,
                    machine_cfg=machine_cfg,
                    route=effective_route,
                    effective_backend=effective_backend,
                    requested_permissions=args.permissions,
                    sandbox_enabled=prepare_tier2,
                    ephemeral=ephemeral_slot,
                    locked=held_lock,
                )
            frag = agent_env.resolve_environment(
                root,
                env_id,
                resolved_prof,
                repair=True,
                locked=held_lock,
                cwd=launch_cwd,
                slot_tag=target_slot_tag,
                tier2_sandbox=prepare_tier2,
            )
            prof_name = str(frag["profile"]["name"])
            if prof_name != effective_profile:
                _refresh_route_for_profile(prof_name)
            prepare_tier2 = _should_enable_tier2_sandbox(
                machine_cfg,
                root_profile=prof_name,
                project_id=project_id,
                cli_sandbox=cli_sandbox,
            )
            if prepare_tier2 and env_id == "opencode":
                frag = agent_env.resolve_environment(
                    root,
                    env_id,
                    prof_name,
                    repair=True,
                    locked=held_lock,
                    cwd=launch_cwd,
                    slot_tag=target_slot_tag,
                    tier2_sandbox=True,
                )
            lease_fd_val = lease_stack.enter_context(
                agent_env._lease_fd(
                    root,
                    env_id,
                    prof_name,
                    create=True,
                    slot_tag=target_slot_tag,
                )
            )
            if (
                agent_env.resolve_environment(
                    root,
                    env_id,
                    prof_name,
                    repair=False,
                    locked=held_lock,
                    cwd=launch_cwd,
                    slot_tag=target_slot_tag,
                    tier2_sandbox=prepare_tier2,
                )
                != frag
            ):
                raise ValueError("environment_generation_changed")
            return frag, prof_name, lease_fd_val

    with contextlib.ExitStack() as lease_stack:
        try:
            fragment, profile, lease = _prepare_and_lease_under_lock(
                effective_profile,
                slot_tag,
            )
        except Exception as exc:
            if not _is_home_leased_error(exc):
                raise
            busy_profile = effective_profile or str(load_profile(root, None, env_id)["name"])
            if busy_profile != effective_profile:
                _refresh_route_for_profile(busy_profile)
            if slot_tag is not None:
                raise profile_slots.ProfileSlotError(
                    "lease_conflict",
                    f"slot {busy_profile}@{slot_tag} ({env_id}) is already leased (reason_code=home_busy)",
                    reason_code="home_busy",
                ) from exc
            if not _can_prompt_busy_home(
                args,
                allow_slot_cloning=bool(machine_cfg.allow_slot_cloning),
                station=bool(station_arg),
            ):
                raise profile_slots.ProfileSlotError(
                    "lease_conflict",
                    f"managed home for profile {busy_profile!r} ({env_id}) is already leased (reason_code=home_busy)",
                    reason_code="home_busy",
                ) from exc
            prompt_fn = busy_home_prompt or _BUSY_HOME_PROMPT_CALLBACK or _prompt_busy_home
            decision = prompt_fn(busy_profile, env_id)
            if decision.action == "abort":
                raise profile_slots.ProfileSlotError(
                    "lease_conflict",
                    f"launch aborted because managed home for profile {busy_profile!r} ({env_id}) "
                    "is already leased (reason_code=home_busy)",
                    reason_code="home_busy",
                ) from exc
            if decision.action == "named_slot":
                chosen_tag = profile_slots.validate_slot_tag(decision.slot_tag or "")
                if profile_slots.is_ephemeral_slot_tag(chosen_tag):
                    raise profile_slots.ProfileSlotError(
                        "slot_tag_invalid",
                        f"named slot tag {chosen_tag!r} must not use the reserved ephemeral tmp-* prefix",
                    )
                chosen_ephemeral = False
            elif decision.action == "ephemeral_slot":
                if decision.slot_tag:
                    chosen_tag = profile_slots.validate_slot_tag(decision.slot_tag)
                    if not profile_slots.is_ephemeral_slot_tag(chosen_tag):
                        raise profile_slots.ProfileSlotError(
                            "slot_tag_invalid",
                            f"ephemeral slot tag {chosen_tag!r} must match tmp-<12hex>",
                        )
                else:
                    chosen_tag = profile_slots.generate_ephemeral_slot_tag()
                chosen_ephemeral = True
            else:
                raise profile_slots.ProfileSlotError(
                    "lease_conflict",
                    f"launch aborted because managed home for profile {busy_profile!r} ({env_id}) "
                    "is already leased (reason_code=home_busy)",
                    reason_code="home_busy",
                ) from exc
            # Refresh machine_cfg after interactive prompt in case policy changed.
            machine_cfg = config.load_config(quiet=True)
            slot_tag = chosen_tag
            _refresh_route_for_profile(busy_profile, active_slot_tag=slot_tag)
            try:
                fragment, profile, lease = _prepare_and_lease_under_lock(
                    busy_profile,
                    slot_tag,
                    ephemeral_slot=chosen_ephemeral,
                )
            except Exception as slot_exc:
                if _is_home_leased_error(slot_exc):
                    raise profile_slots.ProfileSlotError(
                        "lease_conflict",
                        f"slot {busy_profile}@{slot_tag} ({env_id}) is already leased (reason_code=home_busy)",
                        reason_code="home_busy",
                    ) from slot_exc
                raise

        cleanup_callbacks: list[Callable[[], None]] = []
        sandbox_session_dir: Path | None = None
        sandbox_endpoints_dir: Path | None = None
        try:
            if prepare_tier2:
                sandbox_session_dir = Path(tempfile.mkdtemp(prefix="csk-sbsess-"))
                with contextlib.suppress(OSError):
                    os.chmod(sandbox_session_dir, 0o700)
                cleanup_callbacks.append(_make_cleanup_sandbox_dir(sandbox_session_dir))
                if sys.platform.startswith("linux"):
                    sandbox_endpoints_dir = sandbox_runtime.allocate_sandbox_endpoints_dir(
                        root,
                        f"run-{uuid.uuid4().hex[:12]}",
                    )
                    cleanup_callbacks.append(_make_cleanup_sandbox_dir(sandbox_endpoints_dir))

            planned_chain_digest: str | None = None
            if (
                effective_backend is None
                and effective_route.route in {"gateway", "proxy"}
                and effective_route.gateway is not None
            ):
                planned_hops = effective_route.chain_gateways or (effective_route.gateway,)
                if effective_route.chain is not None:
                    gateway_chain.validate_resolved_hops(
                        planned_hops,
                        chain_id=effective_route.chain.id,
                        min_custody_tier=machine_cfg.security_min_custody_tier,
                    )
                planned_chain_digest = gateway_chain.compute_chain_digest_sha256(planned_hops)

            gw_cm: contextlib.AbstractContextManager[gateway_sidecar.GatewaySession | None]
            if (
                effective_backend is None
                and effective_route.route in {"gateway", "proxy"}
                and effective_route.gateway is not None
            ):
                live_machine_cfg = config.load_config(quiet=True)
                live_route = _resolve_effective_network_route(
                    live_machine_cfg,
                    project_id=project_id,
                    profile_gateway=profile_gateway,
                    cli_gateway=cli_gateway,
                    offline=False,
                )
                if live_route.route not in {"gateway", "proxy"} or live_route.gateway is None:
                    raise gateway_chain.GatewayChainError(
                        "launch_digest_mismatch",
                        "live gateway route drifted away from planned gateway/chain binding",
                        reason_code="gateway_chain_binding_mismatch",
                    )
                live_hops = live_route.chain_gateways or (live_route.gateway,)
                if planned_chain_digest is not None:
                    gateway_chain.verify_chain_digest(planned_chain_digest, live_hops)
                if live_route.gateway.driver == "policy-proxy" or live_route.gateway.url is None:
                    raise gateway_config.GatewayConfigError(
                        "gateway_chain_invalid",
                        f"standalone policy-proxy {live_route.gateway.id!r} requires a downstream egress hop",
                    )
                for hop_profile in live_hops:
                    gateway_config.enforce_min_custody_tier(
                        live_machine_cfg.security_min_custody_tier,
                        actual_tier=hop_profile.custody_tier,
                        context=f"gateway {hop_profile.id!r}",
                    )
                launch_id = "run-" + uuid.uuid4().hex
                session_meta: dict[str, Any] = {
                    "session_id": "sess-" + uuid.uuid4().hex,
                    "launch_id": launch_id,
                    "profile": profile,
                    "slot_tag": slot_tag,
                    "harness": env_id,
                }
                if gateway_pool.is_shared_pool_hops(live_hops):
                    wire_hdrs: dict[str, str] = {}
                    for hop_p in live_hops:
                        if hop_p.auth.swap_mode == "brokered_placeholder":
                            wire_hdrs.update(model_backend.expected_placeholder_wire_headers(env_id, hop_p))
                    gw_cm = gateway_pool.PooledGatewaySession(
                        root,
                        live_route.chain_id or live_route.gateway.id,
                        cfg=live_machine_cfg,
                        expected_chain_digest=planned_chain_digest,
                        holder_pid=os.getpid(),
                        session_metadata=session_meta,
                        prefix_wire_headers=wire_hdrs or None,
                    )
                elif len(live_hops) > 1 or live_route.chain_id is not None:
                    gw_cm = gateway_chain.SyncGatewayChainSupervisor(
                        chain_id=live_route.chain_id or live_route.gateway.id,
                        csk_home=root,
                        hops=live_hops,
                        posture=live_route.posture,
                        min_custody_tier=live_machine_cfg.security_min_custody_tier,
                        captured_proxy=captured_proxy,
                        expected_chain_digest=planned_chain_digest,
                        holder_pid=os.getpid(),
                        env_id=env_id,
                        telemetry_metadata=session_meta,
                    )
                else:
                    gw_cm = _InProcessGatewaySupervisor(
                        root,
                        live_route.gateway,
                        posture=live_route.posture,
                        captured_proxy=captured_proxy,
                        min_custody_tier=live_machine_cfg.security_min_custody_tier,
                        env_id=env_id,
                        telemetry_metadata=session_meta,
                    )
            else:
                gw_cm = contextlib.nullcontext(None)

            local_session: local_models.LocalModelSession | None = None
            with gw_cm as gw_session:
                if effective_backend is not None:
                    local_session = local_models.open_local_model_session(
                        root,
                        effective_backend.removeprefix("local:"),
                        machine_cfg,
                        session_dir=sandbox_session_dir,
                    )
                    cleanup_callbacks.append(local_session.close)
                planned_live = _build_launch_plan(
                    root,
                    fragment,
                    model=args.model,
                    effort=args.effort,
                    permissions=args.permissions,
                    native_args=args.native_args,
                    system_prompt=args.system_prompt,
                    mcp=args.mcp,
                    use_defaults=use_defaults,
                    extra_env=extra_env,
                    active_gateway=active_gateway,
                    owner=effective_owner,
                    launch_class=effective_launch_class,
                    non_interactive=non_interactive,
                    station=bool(station_arg),
                    project_id=project_id,
                    gateway_session=gw_session,
                    expected_chain_digest=planned_chain_digest,
                    local_binding=(local_session.binding if local_session is not None else None),
                    offline=False,
                    cli_gateway=cli_gateway,
                    backend=cli_backend,
                    profile_gateway=profile_gateway,
                    session_dir=sandbox_session_dir,
                    cwd=effective_cwd,
                    slot_tag=slot_tag,
                    sandbox=cli_sandbox,
                    workspace_isolation=cli_workspace_isolation,
                )
                if planned_live.cleanup_callbacks:
                    cleanup_callbacks.extend(planned_live.cleanup_callbacks)
                argv = list(planned_live.argv)
                environment = dict(planned_live.env)
                if os.name == "posix":
                    from . import agent_native
                    from .agent_env_trust import record_launch

                    if planned_live.sandbox_tier == sandbox_runtime.SANDBOX_TIER_TIER2:
                        if station:
                            raise SandboxPolicyError(
                                "containment_unavailable",
                                "Tier 2 OS sandbox cannot run --station native binding",
                                reason_code="sandbox_station_runtime_unsupported",
                            )
                        home_path = agent_env.managed_home(root, env_id, profile, slot_tag=slot_tag)
                        # Tier 2 outside-sandbox supervisor invariant: hold O_RDWR home_lease
                        # strictly in the supervisor process and NEVER inherit it into the child.
                        os.set_inheritable(lease, False)
                        spawn_argv, spawn_env, _prepared = prepare_tier2_sandbox_execution(
                            root,
                            env_id=env_id,
                            home=home_path,
                            workspace_dir=effective_cwd,
                            child_argv=argv,
                            child_env=environment,
                            workspace_isolation=planned_live.workspace_isolation,
                            session_dir=sandbox_session_dir,
                            endpoints_dir=sandbox_endpoints_dir,
                            gateway_session=gw_session,
                            local_binding=(local_session.binding if local_session is not None else None),
                            fragment=fragment,
                            settings_path=planned_live.settings_path,
                            ca_bundle_path=planned_live.ca_bundle_path,
                            cleanup_callbacks=cleanup_callbacks,
                            cwd=effective_cwd,
                        )
                        record_launch(root, env_id, effective_cwd)
                        return _run_supervised_foreground(
                            spawn_argv,
                            spawn_env,
                            cwd=effective_cwd,
                            pass_fds=(),
                            posture=machine_cfg.security_posture,
                            on_spawn=lambda child_pid: _bind_process_for_slot(
                                root,
                                fragment,
                                child_pid,
                                "csk-run",
                                slot_tag=slot_tag,
                            ),
                            cleanup_callbacks=cleanup_callbacks,
                        )

                    os.set_inheritable(lease, True)
                    binding = (
                        agent_native.bind(*station, fragment, argv, environment, suffix=args.native_args)
                        if station
                        else contextlib.nullcontext(None)
                    )
                    with binding as native_fd:
                        record_launch(root, env_id, effective_cwd)
                        pass_fds: tuple[int, ...] = (lease, native_fd) if native_fd is not None else (lease,)
                        return _run_supervised_foreground(
                            argv,
                            environment,
                            cwd=effective_cwd,
                            pass_fds=pass_fds,
                            posture=machine_cfg.security_posture,
                            on_spawn=lambda child_pid: _bind_process_for_slot(
                                root,
                                fragment,
                                child_pid,
                                "csk-run",
                                slot_tag=slot_tag,
                            ),
                            cleanup_callbacks=cleanup_callbacks,
                        )
                return _run_supervised_foreground(
                    argv,
                    environment,
                    cwd=launch_cwd,
                    posture=machine_cfg.security_posture,
                    cleanup_callbacks=cleanup_callbacks,
                )
        finally:
            _run_cleanup_callbacks(cleanup_callbacks)


def register_run(subparsers: Any) -> None:
    parser = subparsers.add_parser("run", help="Launch a managed agent harness")
    from .agent_posture import register_launch

    register_launch(parser)
    parser.add_argument(
        "target",
        nargs="?",
        metavar="PROJECT_OR_PATH",
        help="Project alias or directory path (positional runtime id is deprecated)",
    )
    parser.add_argument(
        "--harness",
        choices=sorted(HARNESS_ALIASES),
        help="Target agent harness (claude, codex, antigravity, opencode, pi, muse)",
    )
    parser.add_argument("--profile", help="Installed profile name (supports <root>@<slot> syntax)")
    parser.add_argument(
        "--slot",
        dest="slot",
        default=None,
        metavar="TAG",
        help="SafeName profile slot tag for concurrent isolated homes",
    )
    parser.add_argument("--cwd", help="Working directory for the launched harness")
    route_group = parser.add_mutually_exclusive_group()
    route_group.add_argument(
        "--gateway",
        default=None,
        metavar="NAME|direct",
        help="Network gateway name, alias, or 'direct'",
    )
    route_group.add_argument(
        "--backend",
        default=None,
        metavar="local:ID",
        help="Local model backend selector (local:<id>)",
    )
    parser.add_argument(
        "--env",
        dest="extra_env",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="Additional environment variable for the harness (repeatable)",
    )
    parser.add_argument("--station", help="Bind a native launch to a local station record")
    parser.add_argument("--permissions", choices=("native", "sandboxed_bypass", "yolo"))
    parser.add_argument(
        "--sandbox",
        action="store_true",
        default=False,
        help="Run the harness inside a verified Tier 2 OS sandbox",
    )
    parser.add_argument(
        "--workspace-isolation",
        dest="workspace_isolation",
        choices=("ro_git_hooks", "clone_or_cow"),
        default=None,
        help="Workspace isolation mode inside Tier 2 OS sandbox (ro_git_hooks or clone_or_cow)",
    )
    parser.add_argument("--model")
    parser.add_argument("--effort")
    parser.add_argument("--check", action="store_true", help="Validate launch plan without executing (read-only)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    parser.add_argument("--no-defaults", action="store_true", help="Ignore machine launch-defaults.json")
    parser.add_argument("--non-interactive", action="store_true", help="Refuse interactive prompts")
    parser.add_argument("--system-prompt", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--mcp", action=argparse.BooleanOptionalAction, default=True)
    parser.set_defaults(agent_handler=run, native_args=[])
