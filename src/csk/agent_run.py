"""Apply an in-process environment fragment and enter the selected runtime."""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any
import unicodedata

from . import agent_env, agent_models, config, protocol_json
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
from .identifiers import is_valid_identifier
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
_FORBIDDEN_ENV_SUFFIXES = (
    "_KEY",
    "_KEYS",
    "_BASE_URL",
    "_ENDPOINT",
    "_PROXY",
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


def _validate_extra_env_mapping(
    extra_env: Mapping[str, str],
    *,
    protected_keys: set[str] | frozenset[str] = frozenset(),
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
        if _is_forbidden_env_name(name, protected_upper=protected_upper):
            raise ValueError("environment_env_forbidden")
        seen_upper.add(upper)
        validated[name] = value
    return validated


def parse_extra_env(
    entries: list[str],
    *,
    protected_keys: set[str] | frozenset[str] = frozenset(),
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
        if _is_forbidden_env_name(name, protected_upper=protected_upper):
            raise ValueError("environment_env_forbidden")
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


def _resolve_launch_cwd(target: str | None, cwd_arg: str | None) -> Path | None:
    if target is not None and cwd_arg is not None:
        raise ValueError("usage: positional target cannot be combined with --cwd")
    if cwd_arg is not None:
        candidate = Path(cwd_arg).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError("environment_cwd_invalid") from exc
        if not resolved.is_dir():
            raise ValueError("environment_cwd_invalid")
        return resolved
    if target is None:
        return None
    if _looks_like_path(target):
        candidate = Path(target).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError("environment_cwd_invalid") from exc
        if not resolved.is_dir():
            raise ValueError("environment_cwd_invalid")
        return resolved
    cfg = config.load_config(quiet=True)
    project = cfg.projects.get(target)
    if project is None:
        if is_valid_identifier(target):
            raise ValueError(f"project_unknown: Unknown project alias: {target}")
        raise ValueError("project_unknown: Unknown project alias")
    try:
        resolved = project.path.expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("environment_cwd_invalid") from exc
    if not resolved.is_dir():
        raise ValueError("environment_cwd_invalid")
    return resolved

def _defaults(root: Path, env_id: str) -> dict[str, Any]:
    try:
        data = protocol_json.loads(protocol_json.read_bytes(root / "launch-defaults.json", follow_symlinks=False))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or data.keys() != {"schema_version", "defaults"} or not isinstance(data["defaults"], dict):
        raise ValueError("defaults_config_invalid")
    selections = {}
    for key, original in data["defaults"].items():
        if not isinstance(original, dict) or not original or key not in ADAPTERS:
            raise ValueError("defaults_config_invalid")
        fields = dict(original)
        if fields.pop("permissions", "native") not in {"native", "yolo"}:
            raise ValueError("defaults_config_invalid")
        if fields:
            selections[key] = fields
    agent_models.validate({"schema_version": data["schema_version"], "models": selections})
    return dict(data["defaults"].get(env_id, {}))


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
        "--yolo",
        "--full-auto",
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
        "auto",
        "yolo",
        "never",
        "danger-full-access",
    }
)


def _native_requests_permission_bypass(
    ident: str | None,
    native_options: list[str],
    assignments: Sequence[str] = (),
) -> bool:
    bypass_flags = set(_PERMISSION_BYPASS_FLAGS)
    if ident and ident in ADAPTERS:
        yolo_flag = ADAPTERS[ident].yolo_flag
        if yolo_flag:
            bypass_flags.add(yolo_flag)
    if ident in {"antigravity", "muse"}:
        bypass_flags.add("-y")
    for idx, token in enumerate(native_options):
        flag, has_eq, val = token.partition("=")
        if flag in bypass_flags:
            return True
        if flag in _PERMISSION_BYPASS_VALUE_FLAGS:
            arg_val = val if has_eq else (native_options[idx + 1] if idx + 1 < len(native_options) else "")
            if arg_val.strip().strip("\"'").lower() in _PERMISSION_BYPASS_VALUES:
                return True
        if (
            not has_eq
            and len(token) > 2
            and token.startswith(_PERMISSION_BYPASS_SHORT_VALUE_FLAGS)
            and not token.startswith("--")
        ):
            attached = token[2:].strip().strip("\"'").lower()
            if attached in _PERMISSION_BYPASS_VALUES:
                return True
    if ident == "codex_cli":
        for setting in assignments:
            parts = _assignment_key_parts(setting)
            cleaned_key = parts[0] if len(parts) == 1 else ""
            cleaned_val = setting.partition("=")[2].strip().strip("\"'").lower()
            if (cleaned_key == "approval_policy" and cleaned_val == "never") or (
                cleaned_key == "sandbox_mode" and cleaned_val == "danger-full-access"
            ):
                return True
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
    "pi": frozenset(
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
_CODEX_ALWAYS_BLOCKED_CONFIG_KEYS = frozenset({"mcp_servers", "projects"})
_CODEX_ENDPOINT_OVERRIDE_KEYS = frozenset(
    {
        "model_providers",
        "openai_base_url",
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
) -> dict[str, str]:
    """Scrub cross-harness selectors, ``CSK_*``, and ambient auth in isolated/provider runs."""
    scrub_auth = isolation == "isolated" or has_providers
    ambient_for_ident = _AMBIENT_AUTH_ENV_VARS.get(ident, frozenset())
    cleaned: dict[str, str] = {}
    for key, value in raw_env.items():
        if key in admitted:
            cleaned[key] = value
            continue
        if key in _HARNESS_SELECTOR_ENV_VARS or key.startswith("CSK_"):
            continue
        if scrub_auth and key in ambient_for_ident:
            continue
        cleaned[key] = value
    return cleaned


def _assignment_key_parts(setting: str) -> tuple[str, ...]:
    """Parse a Codex ``-c`` dotted/quoted key path into lowercase segments."""
    raw_key = setting.partition("=")[0].strip()
    if not raw_key:
        return ()
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(raw_key):
        ch = raw_key[i]
        if quote is not None:
            if ch == "\\" and quote == '"' and i + 1 < len(raw_key):
                buf.append(raw_key[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
        elif ch in {'"', "'"}:
            quote = ch
        elif ch == ".":
            parts.append("".join(buf).strip().lower())
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf).strip().lower())
    return tuple(p for p in parts if p)


def _extract_codex_assignments(native_options: list[str]) -> list[str]:
    assignments: list[str] = []
    i = 0
    while i < len(native_options):
        token = native_options[i]
        if token in {"-c", "--config"} and i + 1 < len(native_options):
            assignments.append(native_options[i + 1])
            i += 2
        elif token.startswith("--config="):
            assignments.append(token.partition("=")[2])
            i += 1
        elif len(token) > 2 and token.startswith("-c") and not token.startswith("--"):
            assignments.append(token[2:].lstrip("="))
            i += 1
        else:
            i += 1
    return assignments


def _codex_has_profile_flag(native_options: list[str]) -> bool:
    i = 0
    while i < len(native_options):
        token = native_options[i]
        if token in {"-c", "--config", "-m", "--model"}:
            i += 2
            continue
        if (
            token in {"-p", "--profile"}
            or token.startswith("--profile=")
            or (len(token) > 2 and token.startswith("-p") and not token.startswith("--"))
        ):
            return True
        i += 1
    return False


def _parse_native_model(native_options: list[str]) -> tuple[bool, str | None]:
    found = False
    value: str | None = None
    i = 0
    while i < len(native_options):
        token = native_options[i]
        if token in {"-c", "--config"}:
            i += 2
            continue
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
        else:
            i += 1
    return found, value


def _rewrite_native_model(native: list[str], old_val: str, new_val: str) -> None:
    limit = native.index("--") if "--" in native else len(native)
    i = 0
    while i < limit:
        token = native[i]
        if token in {"-c", "--config"}:
            i += 2
            continue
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
) -> None:
    locked_perms = bool(fragment.get("permissions", {}).get("locked"))
    managed_prompt = system_prompt and "system_prompt" in fragment
    if ident == "codex_cli":
        if _codex_has_profile_flag(native_options):
            raise ValueError("environment_permissions_locked" if locked_perms else "environment_native_flag_forbidden")
        for setting in assignments:
            parts = _assignment_key_parts(setting)
            if not parts:
                continue
            head = parts[0]
            if head in _CODEX_ALWAYS_BLOCKED_CONFIG_KEYS:
                raise ValueError("environment_native_config_forbidden")
            if head == "profiles":
                raise ValueError(
                    "environment_permissions_locked" if locked_perms else "environment_native_config_forbidden"
                )
            if head == "model_instructions_file" and managed_prompt:
                raise ValueError("environment_launch_channel_conflict")
            if head in _CODEX_ENDPOINT_OVERRIDE_KEYS:
                raise ValueError("environment_provider_override_forbidden")
            if head == "model_provider" and (has_providers or hardened or locked_perms):
                raise ValueError("environment_provider_override_forbidden")
    elif ident == "claude_code" and managed_prompt:
        for token in native_options:
            flag = token.partition("=")[0]
            if flag in {"--system-prompt", "--system-prompt-file"}:
                raise ValueError("environment_launch_channel_conflict")
    elif ident == "pi" and managed_prompt:
        for token in native_options:
            flag = token.partition("=")[0]
            if flag in {"--system-prompt", "--append-system-prompt"}:
                raise ValueError("environment_launch_channel_conflict")


def _mode(fragment: dict[str, Any], explicit: str | None, default: str | None, native: list[str]) -> str:
    policy = fragment.get("permissions", {})
    if policy.get("locked"):
        native_options = native[: native.index("--")] if "--" in native else native
        if "yolo" in (explicit, default) or _native_requests_permission_bypass(
            fragment.get("environment"), native_options
        ):
            raise ValueError("environment_permissions_locked")
        return "native"
    mode = explicit
    if not mode and policy.get("source") == "profile":
        mode = policy["mode"]
    if not mode:
        mode = default or "native"
    if mode == "yolo" and not policy:
        raise ValueError("permission_policy_unsupported")
    return mode


def launch_plan(csk_home: Path, fragment: dict[str, Any], *, model: str | None = None,
                effort: str | None = None, permissions: str | None = None,
                native_args: list[str] | None = None, system_prompt: bool = True, mcp: bool = True,
                protocol_selection: dict[str, Any] | None = None, managed: bool = False,
                use_defaults: bool = True, extra_env: Mapping[str, str] | None = None) -> tuple[list[str], dict[str, str]]:
    revision = fragment.get("fragment")
    if revision not in {f"launch-env-fragment-v{n}" for n in (1, 2, 3, 4, 5, 7, 9)}:
        raise ValueError("environment_fragment_unsupported")
    if revision != "launch-env-fragment-v9" and ("command_root" in fragment or fragment.get("path_prepend")):
        raise ValueError("profile_command_root_invalid")
    validate_wire(revision, fragment)
    ident, profile = fragment["environment"], fragment["profile"]["name"]
    home = agent_env.managed_home(csk_home, ident, profile)
    if fragment["env"] != home_env(ident, home):
        raise ValueError("environment_fragment_home_invalid")
    if fragment.get("home") and fragment["home"] != {"transport": "flag", "path": str(home)}:
        raise ValueError("environment_fragment_home_invalid")
    native = list(native_args or [])
    settings = load_profile(csk_home,profile,ident)
    advertised = {k:fragment[k] for k in ("path_prepend","command_root") if k in fragment}
    if (settings["pin"] != "sha256:"+fragment["profile"]["lock_sha256"] or
            advertised != settings["command_fragment"]):
        raise ValueError("profile_command_root_invalid")
    machine = _defaults(csk_home, ident) if use_defaults else {}
    choice = {**machine, **settings.get("models", {}).get(ident, {})}
    mode = _mode(fragment, permissions, machine.get("permissions"), native)
    from .agent_command_path import assemble
    selected_root = None
    if fragment.get("path_prepend") or fragment.get("command_root"):
        from .agent_profiles import verify_command_root
        selected_root = verify_command_root(csk_home, fragment, profile_data=settings)
    base_path, final_path = assemble(csk_home, selected_root, os.environ.get("PATH",""), managed=managed)
    executable = shutil.which(ADAPTERS[ident].executable,path=base_path) if base_path else None
    if executable is None:
        raise ValueError("environment_executable_missing")
    argv = [str(Path(executable).absolute())]
    cfg_path = config.config_path()
    target_cfg_path = (
        cfg_path
        if cfg_path.parent == csk_home
        else (csk_home / "config.json" if (csk_home / "config.json").exists() else cfg_path)
    )
    machine_cfg = config.load_config(target_cfg_path, quiet=True)
    knobs = machine_cfg.agent_policy()
    groups = settings.get("providers", {}).get(ident, {})
    admitted_env: set[str] = set()
    passable = knobs.get("passable_env_names", [])
    if isinstance(passable, (list, tuple, set, frozenset)):
        admitted_env.update(item for item in passable if isinstance(item, str))
    admitted_env.update(entry["env_name"] for entry in groups.values())
    mcp_frag = fragment.get("mcp")
    if isinstance(mcp_frag, dict):
        admitted_env.update(item for item in mcp_frag.get("env_names", ()) if isinstance(item, str))
    mac_claude = ident == "claude_code" and sys.platform == "darwin"
    isolation = knobs.get("isolation", {}).get(profile, {}).get(
        ident, "isolated" if mac_claude else "shared"
    )
    env = _scrub_child_env(
        os.environ,
        ident,
        isolation=isolation,
        has_providers=bool(groups),
        admitted=frozenset(admitted_env),
    )
    env.update(fragment["env"])
    env["PATH"] = final_path
    if ident == "antigravity":
        argv.extend(["--gemini_dir", str(home)])
    if ident == "muse" and native[:1] in (["exec"], ["serve"]):
        argv.append(native.pop(0))
    if fragment.get("root_context", {}).get("exclusive"):
        if ident != "muse" or "serve" in argv:
            raise ValueError("environment_root_context_unsupported")
        argv.extend(["--no-foreign-personal-context"] if "exec" in argv else ["-c", "context.foreign_personal_skills=false"])
    if ident == "muse" and revision in {"launch-env-fragment-v1", "launch-env-fragment-v2", "launch-env-fragment-v3"}:
        raise ValueError("environment_fragment_unsupported")
    store = codex_overrides(fragment)
    native_options = native[:native.index("--")] if "--" in native else native
    assignments = _extract_codex_assignments(native_options)
    if fragment.get("permissions", {}).get("locked") and _native_requests_permission_bypass(
        ident, native_options, assignments
    ):
        raise ValueError("environment_permissions_locked")
    _check_native_overrides(
        ident,
        fragment,
        native_options,
        assignments,
        system_prompt=system_prompt,
        has_providers=bool(groups),
        hardened=(machine_cfg.security_posture == "hardened"),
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
    for entry in groups.values():
        if not env.get(entry["env_name"]):
            raise ValueError("profile_provider_variable_missing")
    if extra_env:
        protected_runtime: set[str] = set(fragment["env"].keys())
        protected_runtime.update(entry["env_name"] for entry in groups.values())
        mcp_section = fragment.get("mcp")
        if isinstance(mcp_section, dict):
            protected_runtime.update(mcp_section.get("env_names", ()))
            for channel in mcp_section.get("channels", ()):
                if isinstance(channel, dict) and isinstance(channel.get("variable"), str):
                    protected_runtime.add(channel["variable"])
        validated_extra = _validate_extra_env_mapping(extra_env, protected_keys=protected_runtime)
        env.update(validated_extra)
    selected = model or choice.get("model")
    native_model, native_model_value = _parse_native_model(native_options)
    if selected and not native_model:
        provider, bare = agent_models.provider_selection(ident, selected, groups)
        if provider and bare is not None:
            selected = provider + "/" + bare
    effort = effort or choice.get("effort")
    if protocol_selection is not None:
        protocol_selection.update(model=selected, effort=effort)
        if ident == "codex_cli" and selected and "/" in selected:
            provider, _, bare = selected.partition("/")
            if provider in groups:
                if bare not in groups[provider]["models"]:
                    raise ValueError("profile_provider_model_unknown")
                protocol_selection.update(model=bare, provider=provider)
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
    if mode == "yolo":
        bypass = ADAPTERS[ident].yolo_flag
        if not bypass:
            raise ValueError("permission_policy_unsupported")
        argv.append(bypass)
    from .agent_machine_claude import apply
    apply(csk_home, ident, env)
    return argv + native, env


def run(args: argparse.Namespace) -> int:
    harness_arg = getattr(args, "harness", None)
    target_arg = getattr(args, "target", None)
    if harness_arg is not None:
        env_id = resolve_harness_id(harness_arg)
        project_target = target_arg
    elif target_arg in ADAPTERS:
        env_id = target_arg
        project_target = None
        short = HARNESS_SHORT_NAMES[env_id]
        print(
            f"deprecated: use --harness {short} (positional runtime id will be removed in the next major release)",
            file=sys.stderr,
        )
    elif target_arg in HARNESS_ALIASES:
        env_id = resolve_harness_id(target_arg)
        project_target = None
        short = HARNESS_SHORT_NAMES[env_id]
        print(
            f"deprecated: use --harness {short} (positional runtime id will be removed in the next major release)",
            file=sys.stderr,
        )
    else:
        raise ValueError("usage: --harness is required")
    args.env_id = env_id
    want_json = bool(getattr(args, "json", False))
    if want_json and not args.check:
        raise ValueError("usage: --json is only supported with --check")
    extra_env = parse_extra_env(list(getattr(args, "extra_env", []) or []))
    station_arg = getattr(args, "station", None)
    if station_arg and (project_target is not None or getattr(args, "cwd", None) is not None):
        raise ValueError("usage: --station cannot be combined with a project target or --cwd")
    launch_cwd = _resolve_launch_cwd(project_target, getattr(args, "cwd", None))
    from .agent_posture import admit_requested
    admit_requested(args)
    suffix = args.native_args
    options = suffix[:suffix.index("--")] if "--" in suffix else suffix
    if (env_id == "claude_code" and (
            any(opt.partition("=")[0] in {"--bg", "--background"} for opt in options)
            or options[:1] == ["respawn"])
            or env_id == "antigravity" and options[:2] == ["remote-control", "start"]):
        raise ValueError("environment_detached_lease_unverified")
    root = config.config_path().parent.absolute()
    use_defaults = not bool(getattr(args, "no_defaults", False))
    station = None
    if station_arg:
        from . import agent_native
        station = agent_native.select(root, args)
        launch_cwd = Path(station[1]["project"])
    if args.check:
        # Strictly read-only validation: never repair files, take write locks, or record trust lapses.
        fragment = agent_env.resolve_environment(
            root, env_id, args.profile, repair=False, record_lapse=False, cwd=launch_cwd
        )
        profile = fragment["profile"]["name"]
        with agent_env._lease_fd(root, env_id, profile, create=False, exclusive=False):
            pass
        argv, environment = launch_plan(
            root, fragment, model=args.model, effort=args.effort,
            permissions=args.permissions, native_args=args.native_args,
            system_prompt=args.system_prompt, mcp=args.mcp,
            use_defaults=use_defaults, extra_env=extra_env,
        )
        checked = agent_models.check_catalogue(env_id, argv, environment, fragment)
        payload = {
            "environment": env_id,
            "harness": HARNESS_SHORT_NAMES[env_id],
            "profile": profile,
            "model_checked": checked,
            "cwd": str(launch_cwd or Path.cwd()),
        }
        if want_json:
            print(json.dumps(payload, sort_keys=True))
        else:
            print(
                f"ok: harness={payload['harness']} ({payload['environment']}) "
                f"profile={terminal_text(profile)} cwd={terminal_text(payload['cwd'])}"
            )
        return 0
    fragment = agent_env.resolve_environment(root, env_id, args.profile, repair=True, cwd=launch_cwd)
    profile = fragment["profile"]["name"]
    with agent_env.home_lease(root, env_id, profile) as lease:
        if agent_env.resolve_environment(root, env_id, profile, cwd=launch_cwd) != fragment:
            raise ValueError("environment_generation_changed")
        argv, environment = launch_plan(
            root, fragment, model=args.model, effort=args.effort,
            permissions=args.permissions, native_args=args.native_args,
            system_prompt=args.system_prompt, mcp=args.mcp,
            use_defaults=use_defaults, extra_env=extra_env,
        )
        if os.name == "posix":
            os.set_inheritable(lease, True)
            binding = agent_native.bind(*station, fragment, argv, environment, suffix=args.native_args) if station else contextlib.nullcontext()
            with binding:
                if station:
                    os.chdir(station[1]["project"])
                elif launch_cwd is not None:
                    os.chdir(launch_cwd)
                from .agent_env_trust import record_launch
                record_launch(root, env_id, Path.cwd())
                from .agent_process_lease import bind_process
                bind_process(root, fragment, os.getpid(), "csk-run")
                os.execve(argv[0], argv, environment)
        with subprocess.Popen(argv, env=environment, cwd=str(launch_cwd) if launch_cwd is not None else None) as child:
            try:
                return child.wait()
            except KeyboardInterrupt:
                return child.wait()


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
    parser.add_argument("--profile", help="Installed profile name")
    parser.add_argument("--cwd", help="Working directory for the launched harness")
    parser.add_argument(
        "--env",
        dest="extra_env",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="Additional environment variable for the harness (repeatable)",
    )
    parser.add_argument("--station", help="Bind a native launch to a local station record")
    parser.add_argument("--permissions", choices=("native", "yolo"))
    parser.add_argument("--model")
    parser.add_argument("--effort")
    parser.add_argument("--check", action="store_true", help="Validate launch plan without executing (read-only)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    parser.add_argument("--no-defaults", action="store_true", help="Ignore machine launch-defaults.json")
    parser.add_argument("--non-interactive", action="store_true", help="Refuse interactive prompts")
    parser.add_argument("--system-prompt", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--mcp", action=argparse.BooleanOptionalAction, default=True)
    parser.set_defaults(agent_handler=run, native_args=[])
