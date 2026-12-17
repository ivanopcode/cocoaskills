"""Unified harness route adapters for direct, managed gateway, and local-model backends.

Supports the exact 6 managed harnesses:
  - ``claude_code`` (Claude Code): launch-env host-managed provider vars + single
    unified ``0600`` ``--settings <file>`` pinning all 25 ``2.1.345`` selectors empty
    and all 12 proxy/no-proxy vars (composable with ``station_hooks.py``).
  - ``codex_cli`` (Codex CLI): ``-c`` provider/compression/auth overrides using
    ``env_http_headers`` + ``CSK_GATEWAY_CAP``, ``-p csk-mcp`` preservation/wiring,
    help-gated ``--no-daemon``, and authenticated ``:p2`` proxy env.
  - ``opencode`` (OpenCode): qualified ``1.18.30`` build enforcement (refusing
    unqualified ``2.x`` builds fail-closed under active gateway while keeping
    ``direct`` native), pre-flight upward repo config gate (``opencode.json`` /
    ``opencode.jsonc`` / ``.opencode/opencode.json*``), ``OPENCODE_CONFIG_CONTENT``
    merging with persistent per-home opaque IDs (custom/API-key/local) and full
    canonical OAuth provider/whitelist/per-model pinning, ``/v1/responses`` &
    ``/chat/completions`` ChatGPT ``baseURL`` ban, and per-profile ``XDG_DATA_HOME``
    isolation.
  - ``pi``: atomic ``0600`` ``models.json`` + mode-tagged ``provider-pin`` receipt
    under caller-held ``LOCK_EX`` lease, remapping/disabling all built-in providers,
    ``"${CSK_GATEWAY_CAP}"`` reference, ``$``/``!command`` validation, ``--no-approve``,
    ``NODE_USE_ENV_PROXY=1``, and clean exit/crash-recovery baseline restore.
  - ``muse`` & ``antigravity`` (``agy``): native parity in ``direct``; fail-closed
    under active gateway (``muse`` -> ``gateway_harness_unsupported``; ``antigravity``
    routes only when gateway advertises matching dialect prefix, else
    ``gateway_dialect_unsupported``; ``--remote-agent`` / ``--remote-control`` always
    refused).
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Literal
import unicodedata
import urllib.parse

from . import gateway_config, protocol_json, transactions
from .agent_env_adapters import ADAPTERS, resolve_harness_id

BackendMode = Literal["direct", "gateway", "local"]
CodexAuthMode = Literal["subscription", "api_key"]
LocalWireApi = Literal["responses", "chat"]

SUPPORTED_HARNESSES: frozenset[str] = frozenset(ADAPTERS.keys())
NODE_HARNESSES: frozenset[str] = frozenset({"claude_code", "opencode", "pi"})

QUALIFIED_OPENCODE_GATEWAY_VERSION = "1.18.30"
QUALIFIED_OPENCODE_GATEWAY_VERSIONS: frozenset[str] = frozenset({QUALIFIED_OPENCODE_GATEWAY_VERSION})

CSK_GATEWAY_CAP_ENV = "CSK_GATEWAY_CAP"
CSK_GATEWAY_PLACEHOLDER_KEY_ENV = "CSK_GATEWAY_PLACEHOLDER_KEY"
CSK_GATEWAY_PLACEHOLDER_ENV_PREFIX = "CSK_GATEWAY_PLACEHOLDER_"
CSK_LOCAL_MODEL_KEY_ENV = "CSK_LOCAL_MODEL_KEY"
LOCAL_MODEL_DUMMY_AUTH_TOKEN = "csk-local-model-dummy"

ALL_12_PROXY_ENV_VARS: tuple[str, ...] = (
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
)

# All 25 Claude Code 2.1.345 provider selector / base-URL / auth-skip pins that
# MUST be pinned to "" inside the unified 0600 --settings file.
CLAUDE_EMPTY_SELECTOR_PINS: tuple[str, ...] = (
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_BEDROCK_MANTLE",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
    "CLAUDE_CODE_USE_GATEWAY",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL",
    "ANTHROPIC_FOUNDRY_RESOURCE",
    "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
    "ANTHROPIC_AWS_BASE_URL",
    "ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
    "ANTHROPIC_GATEWAY_BASE_URL",
    "ANTHROPIC_UNIX_SOCKET",
    "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
    "CLAUDE_CODE_SKIP_BEDROCK_MANTLE_AUTH",
    "CLAUDE_CODE_SKIP_VERTEX_AUTH",
    "CLAUDE_CODE_SKIP_FOUNDRY_AUTH",
    "CLAUDE_CODE_SKIP_MANTLE_AUTH",
    "CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH",
    "CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH",
    "CLAUDE_CODE_SKIP_GATEWAY_AUTH",
)

# Destructive-bypass escalation variable: pinned to "" inside the managed Claude
# --settings document whenever destructive bypass is not granted (all modes).
CLAUDE_DESTRUCTIVE_BYPASS_ENV = "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS"
CLAUDE_OFFLINE_SETTINGS_PLACEHOLDER = "<session-claude-settings>"

# Built-in pi providers that must ALL be explicitly remapped or disabled under
# active gateway / local-model routing so pi cannot fall back to direct egress.
PI_BUILTIN_PROVIDERS: tuple[str, ...] = (
    "anthropic",
    "openai",
    "openai-codex",
    "google",
    "google-gemini-cli",
    "google-antigravity",
    "google-vertex",
    "openrouter",
    "amazon-bedrock",
    "azure-openai-responses",
    "xai",
    "groq",
    "cerebras",
    "mistral",
    "huggingface",
    "github-copilot",
    "minimax",
    "minimax-cn",
    "zai",
    "zai-coding-cn",
    "kimi-coding",
    "vercel-ai-gateway",
    "opencode",
    "opencode-go",
    "ant-ling",
    "baseten",
    "cloudflare-ai-gateway",
    "cloudflare-workers-ai",
    "deepseek",
    "fireworks",
    "moonshotai",
    "moonshotai-cn",
    "nvidia",
    "qwen-token-plan",
    "qwen-token-plan-cn",
    "qwen-token-plan-individual",
    "radius",
    "together",
    "xiaomi",
    "xiaomi-token-plan-ams",
    "xiaomi-token-plan-cn",
    "xiaomi-token-plan-sgp",
)

# Complete ambient provider credential/config environment variables read by pi
# built-in providers; scrubbed under active gateway/local routing unless
# explicitly admitted as a mapped profile provider env_name.
PI_AMBIENT_AUTH_ENV_VARS: frozenset[str] = frozenset(
    {
        "AI_GATEWAY_API_KEY",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_OAUTH_TOKEN",
        "ANT_LING_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_BEARER_TOKEN_BEDROCK",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_PROFILE",
        "AWS_REGION",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AZURE_OPENAI_API_KEY",
        "AZURE_OPENAI_API_VERSION",
        "AZURE_OPENAI_BASE_URL",
        "AZURE_OPENAI_DEPLOYMENT_NAME_MAP",
        "AZURE_OPENAI_RESOURCE_NAME",
        "BASETEN_API_KEY",
        "CEREBRAS_API_KEY",
        "CLOUDFLARE_ACCOUNT_ID",
        "CLOUDFLARE_API_KEY",
        "CLOUDFLARE_GATEWAY_ID",
        "COPILOT_GITHUB_TOKEN",
        "DEEPSEEK_API_KEY",
        "FIREWORKS_API_KEY",
        "GCLOUD_PROJECT",
        "GEMINI_API_BASE",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CLOUD_API_KEY",
        "GOOGLE_CLOUD_LOCATION",
        "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_GEMINI_BASE_URL",
        "GROQ_API_KEY",
        "HF_TOKEN",
        "HUGGINGFACE_HUB_TOKEN",
        "KIMI_API_KEY",
        "MINIMAX_API_KEY",
        "MINIMAX_CN_API_KEY",
        "MISTRAL_API_KEY",
        "MOONSHOT_API_KEY",
        "NVIDIA_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENCODE_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENROUTER_BASE_URL",
        "QWEN_TOKEN_PLAN_API_KEY",
        "QWEN_TOKEN_PLAN_CN_API_KEY",
        "RADIUS_API_KEY",
        "TOGETHER_API_KEY",
        "XAI_API_KEY",
        "XIAOMI_API_KEY",
        "XIAOMI_TOKEN_PLAN_AMS_API_KEY",
        "XIAOMI_TOKEN_PLAN_CN_API_KEY",
        "XIAOMI_TOKEN_PLAN_SGP_API_KEY",
        "ZAI_API_KEY",
        "ZAI_CODING_CN_API_KEY",
    }
)

# Default model catalogs used when gateway/caller does not specify an explicit whitelist.
DEFAULT_OPENCODE_OAUTH_MODELS: dict[str, tuple[str, ...]] = {
    "openai": (
        "gpt-5.4",
        "gpt-5.4-mini",
        "gpt-5.3-codex",
        "gpt-5.2",
        "gpt-5.1-codex",
        "o3",
        "o4-mini",
    ),
    "anthropic": (
        "claude-opus-4-6",
        "claude-sonnet-4-6",
        "claude-haiku-4-5",
        "claude-sonnet-4-5",
    ),
}

DEFAULT_OPENCODE_NPM_BY_PROVIDER: dict[str, str] = {
    "anthropic": "@ai-sdk/anthropic",
    "openai": "@ai-sdk/openai",
}

DEFAULT_PI_MODELS_BY_PROVIDER: dict[str, tuple[str, ...]] = {
    "anthropic": ("claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5"),
    "openai": ("gpt-5.4", "gpt-5.4-mini", "o3"),
    "openai-codex": ("gpt-5.3-codex", "gpt-5.1-codex"),
    "openrouter": ("openai/gpt-5.4", "anthropic/claude-sonnet-4-6"),
}

PI_PROVIDER_PIN_FILENAME = "provider-pin"
PI_BASELINE_BACKUP_FILENAME = "models.json.direct-baseline"
OPENCODE_PROVIDER_ID_FILENAME = ".csk-provider-id"
OPENCODE_REPO_CONFIG_RELPATHS: tuple[tuple[str, ...], ...] = (
    ("opencode.json",),
    ("opencode.jsonc",),
    (".opencode", "opencode.json"),
    (".opencode", "opencode.jsonc"),
)

_OPAQUE_PROVIDER_ID_RE = re.compile(r"^csk_(?:gw|local)_[0-9a-f]{16}$")
_SEMVER_RE = re.compile(r"(?<![.\d])\bv?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)\b(?![.\d])")
_NO_DAEMON_FLAG_RE = re.compile(r"(?:^|[\s,\[])--no-daemon(?:$|[\s,=\]])")
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_PI_PROVIDER_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CODEX_BARE_VALUE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CODEX_VALUE_FLAGS = frozenset(
    {
        "-c",
        "--config",
        "-p",
        "--profile",
        "-m",
        "--model",
        "-C",
        "--cd",
        "-i",
        "--image",
        "-s",
        "--sandbox",
        "-a",
        "--ask-for-approval",
        "--enable",
        "--disable",
        "--remote",
        "--remote-auth-token-env",
        "--env",
        "--local-provider",
        "--add-dir",
        "--thread-source",
        "--cyber-access-program",
        "--output-schema",
        "--color",
        "-o",
        "--output-last-message",
    }
)
_CODEX_MANAGED_FORBIDDEN_FLAGS = frozenset(
    {
        "--oss",
        "--local-provider",
        "--enable",
        "--disable",
        "--remote",
        "--remote-auth-token-env",
        "--cloud",
        "--env",
        "--ignore-user-config",
        "--ignore-rules",
        "--approve-for-me",
        "--dangerously-bypass-hook-trust",
    }
)
_CODEX_SUBCOMMANDS = frozenset(
    {
        "exec",
        "e",
        "review",
        "fork",
        "agents",
        "resume",
        "app-server",
        "login",
        "logout",
        "mcp",
        "apply",
        "completion",
    }
)
_CODEX_FORBIDDEN_SUBCOMMANDS = frozenset({"remote-control", "exec-server"})
_CLAUDE_FORBIDDEN_SUBCOMMANDS = frozenset({"remote-control", "rc", "respawn"})
_OPENCODE_FORBIDDEN_MANAGED_SUBCOMMANDS = frozenset({"attach"})
_CODEX_ALWAYS_BLOCKED_CONFIG_KEYS = frozenset(
    {
        "features",
        "mcp_servers",
        "projects",
        "profiles",
        "sandbox_workspace_write",
        "shell_environment_policy",
    }
)
_CODEX_BLOCKED_ENDPOINT_KEYS = frozenset(
    {
        "model_providers",
        "openai_base_url",
        "openai_api_base",
        "chatgpt_base_url",
        "oss_provider",
        "features",
        "mcp_servers",
        "projects",
        "profiles",
    }
)
_CLAUDE_VALUE_FLAGS = frozenset(
    {
        "-m",
        "--model",
        "--effort",
        "--settings",
        "--setting-sources",
        "--system-prompt",
        "--system-prompt-file",
        "--append-system-prompt",
        "--append-system-prompt-file",
        "--permission-mode",
        "--permission-prompts",
        "--permission-prompt-tool",
        "--add-dir",
        "--agent",
        "--agents",
        "--allowedTools",
        "--allowed-tools",
        "--disallowedTools",
        "--disallowed-tools",
        "--tools",
        "--autocompact",
        "--betas",
        "--cloud",
        "-d",
        "--debug",
        "--debug-file",
        "--environment",
        "--fallback-model",
        "--file",
        "--from-pr",
        "--input-format",
        "--output-format",
        "--json-schema",
        "--max-budget-usd",
        "--max-turns",
        "--mcp-config",
        "-n",
        "--name",
        "--plugin-dir",
        "--plugin-url",
        "--prompt-suggestions",
        "--remote-control",
        "--remote-control-session-name-prefix",
        "-r",
        "--resume",
        "--session-id",
        "--system-prompt-snapshot",
        "--teammate-mode",
        "--teleport",
        "-w",
        "--worktree",
    }
)
_CLAUDE_OPTIONAL_VALUE_FLAGS = frozenset(
    {
        "--cloud",
        "-d",
        "--debug",
        "--from-pr",
        "--prompt-suggestions",
        "--remote-control",
        "-r",
        "--resume",
        "--teleport",
        "-w",
        "--worktree",
    }
)
_PI_VALUE_LONG_FLAGS = frozenset(
    {
        "--mode",
        "--provider",
        "--model",
        "--api-key",
        "--system-prompt",
        "--append-system-prompt",
        "--name",
        "--session",
        "--session-id",
        "--fork",
        "--session-dir",
        "--models",
        "--tools",
        "--exclude-tools",
        "--thinking",
        "--export",
        "--extension",
        "--skill",
        "--prompt-template",
        "--theme",
        "--use-theme",
        "--tui-mode",
    }
)
_PI_VALUE_SHORT_FLAGS = frozenset({"-n", "-t", "-e", "-xt"})
_PI_VALUE_FLAGS = _PI_VALUE_LONG_FLAGS | _PI_VALUE_SHORT_FLAGS
_PI_SAFE_NEGATED_SHORT_FLAGS = frozenset({"-na", "-nt", "-nbt", "-ne", "-ns", "-np", "-nc"})
_OPENCODE_VALUE_FLAGS = frozenset(
    {
        "-m",
        "--model",
        "--agent",
        "--session",
        "-s",
        "--format",
        "--file",
        "-f",
        "--title",
        "--port",
        "--hostname",
        "--attach",
        "--command",
        "--variant",
        "--dir",
        "--config",
        "--log-level",
        "-p",
        "--password",
        "-u",
        "--username",
        "--prompt",
        "--mdns-domain",
        "--cors",
        "--replay-limit",
    }
)
_ANTIGRAVITY_VALUE_FLAGS = frozenset(
    {
        "-m",
        "--model",
        "--add-dir",
        "--agent",
        "--color",
        "--conversation",
        "-r",
        "--resume",
        "--effort",
        "--input-format",
        "--json-schema",
        "--log-file",
        "--mode",
        "--output-format",
        "--port",
        "--print-timeout",
        "--project",
        "--settings",
        "--theme",
        "--gemini_dir",
        "--gemini-dir",
        "--prompt-interactive",
        "-i",
    }
)
_ANTIGRAVITY_SHORT_VALUE_FLAGS = frozenset({"-m", "-r", "-i"})
_MUSE_VALUE_FLAGS = frozenset(
    {
        "-m",
        "--model",
        "-c",
        "--config",
        "--effort",
        "--session-id",
        "--approval-mode",
        "--permission-mode",
        "--system-prompt",
        "--system-prompt-file",
        "--mcp-config",
        "--cwd",
        "-C",
    }
)
_DEFAULT_HARNESS_VALUE_FLAGS = frozenset({"-m", "--model", "-c", "--config", "-p", "--profile"})
_HARNESS_VALUE_FLAGS: dict[str | None, frozenset[str]] = {
    "claude_code": _CLAUDE_VALUE_FLAGS,
    "codex_cli": _CODEX_VALUE_FLAGS,
    "pi": _PI_VALUE_FLAGS,
    "opencode": _OPENCODE_VALUE_FLAGS,
    "antigravity": _ANTIGRAVITY_VALUE_FLAGS,
    "muse": _MUSE_VALUE_FLAGS,
}
_HARNESS_OPTIONAL_VALUE_FLAGS: dict[str | None, frozenset[str]] = {
    "claude_code": _CLAUDE_OPTIONAL_VALUE_FLAGS,
}
_HARNESS_BOOL_SHORT_FLAGS: dict[str | None, frozenset[str]] = {
    "claude_code": frozenset({"-c", "-h", "-p", "-v"}),
    "codex_cli": frozenset({"-h", "-V"}),
    "opencode": frozenset({"-c", "-h", "-v"}),
    "antigravity": frozenset({"-y", "-h", "-v"}),
    "muse": frozenset({"-y", "-h", "-v"}),
}
_CLAUDE_BOOL_LONG_FLAGS = frozenset(
    {
        "--allow-account-switch",
        "--allow-dangerously-skip-permissions",
        "--ax-screen-reader",
        "--background",
        "--bare",
        "--bg",
        "--brief",
        "--chrome",
        "--continue",
        "--dangerously-skip-permissions",
        "--desktop",
        "--disable-slash-commands",
        "--exclude-dynamic-system-prompt-sections",
        "--fork-session",
        "--forward-subagent-text",
        "--help",
        "--ide",
        "--include-hook-events",
        "--include-partial-messages",
        "--no-chrome",
        "--no-session-persistence",
        "--print",
        "--replay-user-messages",
        "--restricted",
        "--safe-mode",
        "--strict-mcp-config",
        "--tmux",
        "--verbose",
        "--version",
    }
)
_CODEX_BOOL_LONG_FLAGS = frozenset(
    {
        "--approve-for-me",
        "--cloud",
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-bypass-hook-trust",
        "--ephemeral",
        "--full-auto",
        "--help",
        "--ignore-rules",
        "--ignore-user-config",
        "--json",
        "--last",
        "--no-alt-screen",
        "--no-daemon",
        "--oss",
        "--quiet",
        "--search",
        "--skip-git-repo-check",
        "--strict-config",
        "--trust",
        "--verbose",
        "--version",
        "--worktree",
        "--yolo",
    }
)
_OPENCODE_BOOL_LONG_FLAGS = frozenset(
    {
        "--auto",
        "--continue",
        "--fork",
        "--help",
        "--mdns",
        "--no-auto",
        "--print-logs",
        "--pure",
        "--share",
        "--thinking",
        "--verbose",
        "--version",
    }
)
_PI_BOOL_LONG_FLAGS = frozenset(
    {
        "--approve",
        "--continue",
        "--help",
        "--list-models",
        "--no-approve",
        "--no-session",
        "--print",
        "--verbose",
        "--version",
    }
)
_ANTIGRAVITY_BOOL_LONG_FLAGS = frozenset(
    {
        "--continue",
        "--debug",
        "--help",
        "--no-browser",
        "--no-sandbox",
        "--print",
        "--remote-agent",
        "--remote-control",
        "--sandbox",
        "--verbose",
        "--version",
        "--yolo",
    }
)
_MUSE_BOOL_LONG_FLAGS = frozenset(
    {
        "--continue",
        "--help",
        "--json",
        "--list-models",
        "--no-foreign-personal-context",
        "--print",
        "--verbose",
        "--version",
        "--yolo",
    }
)
_DEFAULT_HARNESS_BOOL_LONG_FLAGS = frozenset(
    {
        "--continue",
        "--dangerously-skip-permissions",
        "--full-auto",
        "--help",
        "--no-approve",
        "--no-daemon",
        "--no-session",
        "--print",
        "--skip-git-repo-check",
        "--verbose",
        "--version",
        "--yolo",
    }
)
_HARNESS_BOOL_LONG_FLAGS: dict[str | None, frozenset[str]] = {
    "claude_code": _CLAUDE_BOOL_LONG_FLAGS,
    "codex_cli": _CODEX_BOOL_LONG_FLAGS,
    "pi": _PI_BOOL_LONG_FLAGS,
    "opencode": _OPENCODE_BOOL_LONG_FLAGS,
    "antigravity": _ANTIGRAVITY_BOOL_LONG_FLAGS,
    "muse": _MUSE_BOOL_LONG_FLAGS,
}
_OPENCODE_SHORT_VALUE_CHARS = frozenset(
    f[1] for f in _OPENCODE_VALUE_FLAGS if len(f) == 2 and f.startswith("-") and not f.startswith("--")
)
_OPENCODE_FORBIDDEN_BASEURL_SUFFIXES: tuple[str, ...] = (
    "/v1/responses",
    "/chat/completions",
)
_PI_DISABLED_BASE_URL = "http://127.0.0.1:1/csk-disabled"
_PI_DISABLED_API_KEY = "CSK_PROVIDER_DISABLED"
_MAX_REPO_CONFIG_BYTES = 2 * 1024 * 1024


class ModelBackendError(ValueError):
    """Typed refusal raised by harness route adapters carrying a stable machine code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _normalize_placeholder_prefix(prefix: str) -> str:
    stripped = prefix.strip()
    if not stripped or stripped == "/":
        return "/"
    return "/" + stripped.strip("/")


def _placeholder_env_var_name(provider_id: str) -> str:
    sanitized = re.sub(r"[^A-Z0-9]+", "_", provider_id.upper()).strip("_")
    if not sanitized:
        sanitized = "DEFAULT"
    return f"{CSK_GATEWAY_PLACEHOLDER_ENV_PREFIX}{sanitized[:48]}"


def _match_mapped_endpoint_prefix(
    gw: gateway_config.GatewayProfile,
    endpoint: str,
    proxy_base_url: str,
) -> str:
    """Extract the gateway provider prefix corresponding to a mapped local proxy endpoint."""
    base = proxy_base_url.rstrip("/")
    if endpoint.startswith(base):
        rel = endpoint[len(base) :]
        ep_path = urllib.parse.urlsplit(rel).path or "/"
    else:
        ep_path = urllib.parse.urlsplit(endpoint).path or "/"
    matched = gw.match_provider_prefix(ep_path)
    if matched is not None:
        return _normalize_placeholder_prefix(matched[1])
    return "/"


def expected_placeholder_wire_headers(
    harness: str | None,
    gateway: gateway_config.GatewayProfile,
) -> dict[str, str]:
    """Return expected client wire auth headers per prefix for ``harness`` under ``brokered_placeholder``.

    Aligns the loopback proxy's Stage 3b placeholder header expectation with the exact
    HTTP header each harness emits when configured with a brokered placeholder:
      - ``claude_code``: ``ANTHROPIC_AUTH_TOKEN`` -> ``Authorization: Bearer <placeholder>``
      - ``codex_cli``: ``env_key`` + ``requires_openai_auth=false`` -> ``Authorization: Bearer <placeholder>``
      - ``pi``: ``anthropic-messages`` -> ``x-api-key``; OpenAI/OpenRouter -> ``authorization``
      - ``opencode``: ``@ai-sdk/anthropic`` -> ``x-api-key``; OpenAI/compatible -> ``authorization``
    """
    if gateway.auth.swap_mode != "brokered_placeholder":
        return {}
    canonical = _canonical_env_id_or_none(harness)
    if canonical is None:
        return {}
    prefixes = gateway.provider_prefixes
    out: dict[str, str] = {}
    if canonical == "claude_code":
        anth_pfx = prefixes.get("anthropic")
        if anth_pfx:
            out[_normalize_placeholder_prefix(anth_pfx)] = "authorization"
        elif not prefixes:
            out["/"] = "authorization"
        return out
    if canonical == "codex_cli":
        if not prefixes:
            out["/"] = "authorization"
        else:
            for pfx in prefixes.values():
                out[_normalize_placeholder_prefix(pfx)] = "authorization"
        return out
    if canonical == "pi":
        if not prefixes:
            return {}
        for prov_key, pfx in prefixes.items():
            norm = _normalize_placeholder_prefix(pfx)
            if prov_key == "anthropic":
                out[norm] = "x-api-key"
            elif prov_key in {"openai", "codex", "chatgpt_codex", "openrouter"}:
                out[norm] = "authorization"
        return out
    if canonical == "opencode":
        if not prefixes:
            return {}
        for prov_key, pfx in prefixes.items():
            norm = _normalize_placeholder_prefix(pfx)
            if prov_key == "anthropic":
                out[norm] = "x-api-key"
            else:
                out[norm] = "authorization"
        return out
    return out


@dataclass(frozen=True)
class GatewaySessionBinding:
    """Active per-session managed gateway binding consumed by ``bind_model_backend``."""

    gateway: gateway_config.GatewayProfile
    proxy_port: int
    proxy_cap: str = field(repr=False)
    capability_header: str = gateway_config.DEFAULT_CAPABILITY_HEADER
    connect_port: int | None = None
    connect_cap: str | None = field(default=None, repr=False)
    proxy_host: str = "127.0.0.1"
    connect_host: str = "127.0.0.1"
    auth_mode: CodexAuthMode = "subscription"
    api_key_env: str | None = None
    posture: str = "permissive"
    session_dir: Path | None = None
    offline: bool = False
    internal_no_proxy_suffixes: tuple[str, ...] = ()
    swap_mode: gateway_config.GatewaySwapMode | None = None
    placeholders: Mapping[str, str] = field(default_factory=dict, repr=False)
    placeholder_wire_headers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.gateway.driver == "policy-proxy" or self.gateway.url is None:
            raise ModelBackendError(
                "gateway_chain_invalid",
                f"standalone policy-proxy {self.gateway.id!r} requires a downstream egress hop",
            )
        eff_swap = self.swap_mode if self.swap_mode is not None else self.gateway.auth.swap_mode
        if eff_swap not in ("passthrough", "brokered_placeholder"):
            raise ModelBackendError("gateway_config_invalid", f"unsupported swap_mode {eff_swap!r}")
        object.__setattr__(self, "swap_mode", eff_swap)

        raw_ph: Any = self.placeholders
        norm_placeholders: dict[str, str] = {}
        if raw_ph:
            ph_items = raw_ph.items() if isinstance(raw_ph, Mapping) else raw_ph
            for raw_k, raw_v in ph_items:
                norm_placeholders[_normalize_placeholder_prefix(str(raw_k))] = str(raw_v)
        object.__setattr__(self, "placeholders", norm_placeholders)

        raw_hdrs: Any = self.placeholder_wire_headers
        norm_hdrs: dict[str, str] = {}
        if raw_hdrs:
            hdr_items = raw_hdrs.items() if isinstance(raw_hdrs, Mapping) else raw_hdrs
            for raw_k, raw_v in hdr_items:
                norm_hdrs[_normalize_placeholder_prefix(str(raw_k))] = str(raw_v).lower()
        object.__setattr__(self, "placeholder_wire_headers", norm_hdrs)

        relay_suffixes = (
            self.gateway.connect_relay.internal_no_proxy_suffixes
            if self.gateway.connect_relay is not None
            else ()
        )
        merged: list[str] = []
        seen: set[str] = set()
        for item in (*self.internal_no_proxy_suffixes, *relay_suffixes):
            suffix = str(item).strip()
            if suffix and suffix.lower() not in seen:
                seen.add(suffix.lower())
                merged.append(suffix)
        object.__setattr__(self, "internal_no_proxy_suffixes", tuple(merged))

    @property
    def effective_swap_mode(self) -> gateway_config.GatewaySwapMode:
        if self.swap_mode == "brokered_placeholder":
            return "brokered_placeholder"
        return "passthrough"

    @property
    def is_brokered_placeholder(self) -> bool:
        return self.effective_swap_mode == "brokered_placeholder"

    def placeholder_for_prefix(self, prefix: str | None) -> str | None:
        """Resolve the prefix-bound brokered placeholder, falling back to ``'/'`` when present."""
        if not self.is_brokered_placeholder:
            return None
        if self.offline:
            norm = _normalize_placeholder_prefix(prefix) if prefix else "/"
            return f"<placeholder:{norm}>"
        if prefix:
            norm = _normalize_placeholder_prefix(prefix)
            direct = self.placeholders.get(norm)
            if direct:
                return direct
        fallback = self.placeholders.get("/")
        if fallback:
            return fallback
        return None

    @property
    def proxy_base_url(self) -> str:
        if self.offline and self.proxy_port == 0:
            return f"http://{self.proxy_host}:<p1>"
        return f"http://{self.proxy_host}:{self.proxy_port}"

    @property
    def effective_proxy_cap(self) -> str:
        if self.offline:
            return "<cap1>"
        return self.proxy_cap

    @property
    def connect_active(self) -> bool:
        if self.connect_port is not None:
            return True
        return self.offline and self.gateway.connect_relay is not None

    @classmethod
    def from_session(
        cls,
        gateway: gateway_config.GatewayProfile,
        session: Any,
        *,
        auth_mode: CodexAuthMode = "subscription",
        api_key_env: str | None = None,
        posture: str = "permissive",
        session_dir: Path | None = None,
        internal_no_proxy_suffixes: Sequence[str] = (),
    ) -> GatewaySessionBinding:
        """Build a ``GatewaySessionBinding`` from a ``gateway_sidecar.GatewaySession`` or proxy handle."""
        raw_swap = getattr(session, "swap_mode", None)
        resolved_swap: gateway_config.GatewaySwapMode = (
            "brokered_placeholder"
            if raw_swap == "brokered_placeholder"
            else ("passthrough" if raw_swap == "passthrough" else gateway.auth.swap_mode)
        )
        raw_placeholders = getattr(session, "placeholders", None)
        placeholders: dict[str, str] = (
            {str(k): str(v) for k, v in raw_placeholders.items()}
            if isinstance(raw_placeholders, Mapping)
            else {}
        )
        raw_wire_hdrs = getattr(session, "placeholder_wire_headers", None)
        placeholder_wire_headers: dict[str, str] = (
            {str(k): str(v) for k, v in raw_wire_hdrs.items()}
            if isinstance(raw_wire_hdrs, Mapping)
            else {}
        )
        return cls(
            gateway=gateway,
            proxy_port=int(session.proxy_port),
            proxy_cap=str(session.proxy_cap),
            capability_header=str(getattr(session, "capability_header", gateway.capability_header)),
            connect_port=int(session.connect_port) if getattr(session, "connect_port", None) is not None else None,
            connect_cap=str(session.connect_cap) if getattr(session, "connect_cap", None) is not None else None,
            auth_mode=auth_mode,
            api_key_env=api_key_env,
            posture=posture,
            session_dir=session_dir,
            offline=False,
            internal_no_proxy_suffixes=tuple(internal_no_proxy_suffixes),
            swap_mode=resolved_swap,
            placeholders=placeholders,
            placeholder_wire_headers=placeholder_wire_headers,
        )

    @classmethod
    def offline_symbolic(
        cls,
        gateway: gateway_config.GatewayProfile,
        *,
        auth_mode: CodexAuthMode = "subscription",
        api_key_env: str | None = None,
        posture: str = "permissive",
        internal_no_proxy_suffixes: Sequence[str] = (),
    ) -> GatewaySessionBinding:
        """Build a strictly symbolic offline binding (zero sockets, files, or secrets)."""
        return cls(
            gateway=gateway,
            proxy_port=0,
            proxy_cap="",
            capability_header=gateway.capability_header,
            connect_port=None,
            connect_cap=None,
            auth_mode=auth_mode,
            api_key_env=api_key_env,
            posture=posture,
            session_dir=None,
            offline=True,
            internal_no_proxy_suffixes=tuple(internal_no_proxy_suffixes),
            swap_mode=gateway.auth.swap_mode,
            placeholders={},
            placeholder_wire_headers={},
        )


@dataclass(frozen=True)
class LocalModelBinding:
    """Local-model loopback guard binding reused across supported harnesses."""

    model_id: str
    proxy_port: int
    proxy_cap: str = field(repr=False)
    capability_header: str = gateway_config.DEFAULT_CAPABILITY_HEADER
    proxy_host: str = "127.0.0.1"
    dialects: tuple[str, ...] = ("openai_responses", "openai_chat", "anthropic")
    dialect_prefixes: Mapping[str, str] = field(
        default_factory=lambda: {
            "openai_responses": "/v1",
            "openai_chat": "/v1",
            "openai_completions": "/v1",
            "anthropic": "",
        }
    )
    wire_api: LocalWireApi = "responses"
    anthropic_model: str | None = None
    anthropic_opus_model: str | None = None
    anthropic_sonnet_model: str | None = None
    anthropic_haiku_model: str | None = None
    anthropic_small_fast_model: str | None = None
    subagent_model: str | None = None
    context_window: int | None = None
    max_tokens: int | None = None
    ca_bundle_path: str | None = None
    session_dir: Path | None = None
    offline: bool = False
    admin_pinned: bool = False

    @property
    def proxy_base_url(self) -> str:
        if self.offline and self.proxy_port == 0:
            return f"http://{self.proxy_host}:<local-port>"
        return f"http://{self.proxy_host}:{self.proxy_port}"

    @property
    def effective_proxy_cap(self) -> str:
        if self.offline:
            return "<local-cap>"
        return self.proxy_cap

    def prefix_for_dialect(self, dialect: str, default: str = "") -> str:
        raw = self.dialect_prefixes.get(dialect, default)
        if not raw:
            return ""
        return gateway_config.validate_path_prefix(raw, context=f"local_model.dialect_prefixes.{dialect}")


@dataclass
class AdaptedLaunch:
    """Adapted argv, environment, generated session artifacts, and cleanup hooks."""

    env_id: str
    mode: BackendMode
    argv: list[str]
    env: dict[str, str]
    unset_env: tuple[str, ...] = ()
    settings_path: Path | None = None
    ca_bundle_path: Path | None = None
    provider_id: str | None = None
    mapped_providers: dict[str, dict[str, Any]] = field(default_factory=dict)
    cleanup_callbacks: list[Callable[[], None]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def cleanup(self) -> None:
        """Execute all registered cleanup callbacks in reverse order (idempotent)."""
        callbacks = list(reversed(self.cleanup_callbacks))
        self.cleanup_callbacks.clear()
        first_exc: BaseException | None = None
        for cb in callbacks:
            try:
                cb()
            except BaseException as exc:
                if first_exc is None:
                    first_exc = exc
        if first_exc is not None:
            raise first_exc


# ---------------------------------------------------------------------------
# Low-level atomic file, validation, and JSONC helpers
# ---------------------------------------------------------------------------


def _has_control_or_newline(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in {"Cc", "Cs", "Zl", "Zp"}
        for ch in value
    )


def _ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise ModelBackendError("gateway_config_invalid", f"directory must not be a symlink: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32" and os.name == "posix":
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ModelBackendError("gateway_config_invalid", f"path is not a real directory: {path}")
        if info.st_uid != os.geteuid():
            raise ModelBackendError("gateway_config_invalid", f"directory is not owned by current user: {path}")
        if info.st_mode & 0o077:
            os.chmod(path, 0o700)


def _atomic_write_0600(dest: Path, payload: bytes) -> None:
    _ensure_private_dir(dest.parent)
    if os.path.lexists(dest) and dest.is_symlink():
        raise ModelBackendError("gateway_config_invalid", f"refusing to overwrite symlink: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32" and os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    finally:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
    try:
        transactions._sync_directory(dest.parent)
    except OSError:
        pass


def _read_private_regular_bytes(
    path: Path,
    *,
    max_bytes: int = _MAX_REPO_CONFIG_BYTES,
    max_mode_mask: int = 0o077,
) -> bytes:
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ModelBackendError("gateway_config_invalid", f"cannot stat {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ModelBackendError("gateway_config_invalid", f"untrusted file entry: {path}")
    if sys.platform != "win32" and os.name == "posix" and (info.st_uid != os.geteuid() or (info.st_mode & max_mode_mask)):
        raise ModelBackendError("gateway_config_invalid", f"file has unsafe ownership or permissions: {path}")
    if info.st_size > max_bytes:
        raise ModelBackendError("gateway_config_invalid", f"file exceeds size bound: {path}")
    return protocol_json.read_bytes(path, follow_symlinks=False)


def _prepare_session_dir(
    session_dir: Path | None,
    cleanup_callbacks: list[Callable[[], None]],
) -> Path:
    if session_dir is not None:
        _ensure_private_dir(session_dir)
        return session_dir
    created = Path(tempfile.mkdtemp(prefix="csk-session-"))
    if os.name == "posix":
        os.chmod(created, 0o700)

    def _rm_created() -> None:
        shutil.rmtree(created, ignore_errors=True)

    cleanup_callbacks.append(_rm_created)
    return created


def _validate_live_gateway_binding(binding: GatewaySessionBinding) -> None:
    if binding.gateway.driver == "policy-proxy" or binding.gateway.url is None:
        raise ModelBackendError(
            "gateway_chain_invalid",
            f"standalone policy-proxy {binding.gateway.id!r} requires a downstream egress hop",
        )
    if binding.offline:
        return
    if not (1 <= binding.proxy_port <= 65535):
        raise ModelBackendError("gateway_session_required", "valid loopback proxy port (:p1) is required")
    if not binding.proxy_cap or _has_control_or_newline(binding.proxy_cap):
        raise ModelBackendError("gateway_session_required", "valid loopback capability token (<cap1>) is required")
    if binding.is_brokered_placeholder:
        if not binding.placeholders:
            raise ModelBackendError(
                "gateway_session_required",
                "brokered_placeholder mode requires prefix-bound session placeholders",
            )
        for pfx, ph_val in binding.placeholders.items():
            if not ph_val or _has_control_or_newline(ph_val):
                raise ModelBackendError(
                    "gateway_session_required",
                    f"invalid brokered placeholder for prefix {pfx!r}",
                )
    if binding.connect_port is not None:
        if not (1 <= binding.connect_port <= 65535):
            raise ModelBackendError("gateway_session_required", "valid CONNECT relay port (:p2) is required")
        if not binding.connect_cap or _has_control_or_newline(binding.connect_cap):
            raise ModelBackendError("gateway_session_required", "CONNECT relay capability token (<cap2>) is required")


def _validate_live_local_binding(binding: LocalModelBinding) -> None:
    if not binding.model_id or _has_control_or_newline(binding.model_id):
        raise ModelBackendError("local_model_config_invalid", "local model_id must be a non-empty string")
    if binding.offline:
        return
    if not (1 <= binding.proxy_port <= 65535):
        raise ModelBackendError("local_model_unavailable", "valid local-model guard port is required")
    if not binding.proxy_cap or _has_control_or_newline(binding.proxy_cap):
        raise ModelBackendError("local_model_unavailable", "valid local-model capability token is required")


def _canonical_env_id_or_none(env_id: str | None) -> str | None:
    if not env_id:
        return None
    if env_id in SUPPORTED_HARNESSES:
        return env_id
    try:
        return resolve_harness_id(env_id)
    except ValueError:
        return None


def _find_harness_separator_index(env_id: str | None, tokens: Sequence[str]) -> int:
    """Return index of the first unconsumed ``--`` option terminator, or ``len(tokens)``."""
    canonical = _canonical_env_id_or_none(env_id)
    if canonical == "pi":
        return len(tokens)
    value_flags = _HARNESS_VALUE_FLAGS.get(canonical, _DEFAULT_HARNESS_VALUE_FLAGS)
    optional_value_flags = _HARNESS_OPTIONAL_VALUE_FLAGS.get(canonical, frozenset())
    bool_short_flags = _HARNESS_BOOL_SHORT_FLAGS.get(canonical, frozenset())
    bool_long_flags = _HARNESS_BOOL_LONG_FLAGS.get(canonical, _DEFAULT_HARNESS_BOOL_LONG_FLAGS)
    short_value_chars = frozenset(
        f[1] for f in value_flags if len(f) == 2 and f.startswith("-") and not f.startswith("--")
    )
    short_bool_chars = frozenset(
        f[1] for f in bool_short_flags if len(f) == 2 and f.startswith("-") and not f.startswith("--")
    )
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            return i
        if tok in value_flags:
            if tok in optional_value_flags and i + 1 < n and tokens[i + 1].startswith("-") and tokens[i + 1] != "--":
                i += 1
            else:
                i += 2
            continue
        if tok.startswith("--"):
            if "=" in tok or tok in bool_long_flags:
                i += 1
                continue
            # Fail closed: an unknown long flag immediately preceding '--' may be value-taking.
            if i + 1 < n and tokens[i + 1] == "--":
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
            head, has_eq, _ = tok.partition("=")
            body = head[1:]
            j = 0
            while j < len(body) and body[j] in short_bool_chars:
                j += 1
            if j == len(body):
                i += 1
                continue
            ch = body[j]
            if ch in short_value_chars:
                if has_eq:
                    i += 1
                    continue
                if j == len(body) - 1:
                    final_flag = f"-{ch}"
                    if (
                        final_flag in optional_value_flags
                        and i + 1 < n
                        and tokens[i + 1].startswith("-")
                        and tokens[i + 1] != "--"
                    ):
                        i += 1
                    else:
                        i += 2
                    continue
                # A value-taking short flag before body[-1] carries an attached value (e.g.
                # -mgpt-5.4, -C/tmp, -nfoo) and does NOT consume '--', except when all trailing
                # chars are known boolean short flags (e.g. -np) where parsers may split flags.
                if (
                    all(rest_ch in short_bool_chars for rest_ch in body[j + 1 :])
                    and i + 1 < n
                    and tokens[i + 1] == "--"
                ):
                    i += 2
                    continue
                i += 1
                continue
            if not has_eq and i + 1 < n and tokens[i + 1] == "--":
                i += 2
                continue
        i += 1
    return n


def split_harness_options(env_id: str | None, tokens: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split harness CLI tokens at the first unconsumed ``--`` end-of-options separator.

    A ``--`` token immediately following a value-taking option (without inline ``=``) is
    consumed as that option's value rather than terminating option scanning.
    """
    sep = _find_harness_separator_index(env_id, tokens)
    return list(tokens[:sep]), list(tokens[sep:])


def _insert_before_separator(
    argv: list[str],
    extra: Sequence[str],
    *,
    index: int | None = None,
    env_id: str | None = None,
) -> list[str]:
    out = list(argv)
    if not extra:
        return out
    sep = (1 + _find_harness_separator_index(env_id, out[1:])) if len(out) > 1 else len(out)
    pos = sep if index is None else min(index, sep)
    out[pos:pos] = list(extra)
    return out


def _strip_jsonc_comments_and_trailing_commas(text: str) -> str:
    """Strip JSONC comments (``//`` and ``/* ... */``) and trailing commas strictly outside strings."""
    # Pass 1: strip comments while preserving string literals verbatim.
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated JSONC block comment")
            # Preserve line breaks for cleaner diagnostics and token separation.
            for c in text[i + 2 : end]:
                if c in ("\n", "\r"):
                    out.append(c)
            out.append(" ")
            i = end + 2
            continue
        out.append(ch)
        i += 1
    if in_string:
        raise ValueError("unterminated JSONC string literal")

    no_comments = "".join(out)

    # Pass 2: remove trailing commas immediately before `}` or `]` outside strings.
    cleaned: list[str] = []
    i = 0
    n = len(no_comments)
    in_string = False
    while i < n:
        ch = no_comments[i]
        if in_string:
            cleaned.append(ch)
            if ch == "\\" and i + 1 < n:
                cleaned.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and no_comments[j] in (" ", "\t", "\n", "\r"):
                j += 1
            if j < n and no_comments[j] in ("}", "]"):
                i += 1
                continue
        cleaned.append(ch)
        i += 1
    return "".join(cleaned)


def parse_jsonc(text: str) -> Any:
    """Strictly parse a JSON or JSONC document into Python values."""
    normalized = _strip_jsonc_comments_and_trailing_commas(text)
    return json.loads(normalized)


# ---------------------------------------------------------------------------
# Shared runtime helpers (CA bundle export, :p2 proxy env, provider mapping)
# ---------------------------------------------------------------------------


def export_combined_ca_env(
    ca_bundle_path: str | Path | None,
    *,
    session_dir: Path | None = None,
    offline: bool = False,
) -> tuple[dict[str, str], Path | None, Callable[[], None] | None]:
    """Export per-session ``0600`` combined OS+corporate CA bundle env variables.

    Sets ``SSL_CERT_FILE``, ``REQUESTS_CA_BUNDLE``, ``CURL_CA_BUNDLE``, and
    ``CODEX_CA_CERTIFICATE`` to the synthesized combined OS+corporate bundle, and
    sets ``NODE_EXTRA_CA_CERTS`` exclusively to the corporate CA chain path.
    """
    if ca_bundle_path is None:
        return {}, None, None
    corp_path, _ = gateway_config.validate_ca_bundle_path(ca_bundle_path)
    if offline:
        return (
            {
                "SSL_CERT_FILE": "<session-combined-ca-bundle>",
                "REQUESTS_CA_BUNDLE": "<session-combined-ca-bundle>",
                "CURL_CA_BUNDLE": "<session-combined-ca-bundle>",
                "CODEX_CA_CERTIFICATE": "<session-combined-ca-bundle>",
                "NODE_EXTRA_CA_CERTS": str(corp_path),
            },
            None,
            None,
        )
    owned_dir: Path | None = None
    if session_dir is None:
        owned_dir = Path(tempfile.mkdtemp(prefix="csk-ca-"))
        if os.name == "posix":
            os.chmod(owned_dir, 0o700)
        target_dir = owned_dir
    else:
        _ensure_private_dir(session_dir)
        target_dir = session_dir

    filename = f"ca-bundle-{secrets.token_hex(8)}.pem"
    combined_path = gateway_config.synthesize_combined_ca_bundle(
        target_dir,
        corp_path,
        filename=filename,
    )

    def _cleanup() -> None:
        combined_path.unlink(missing_ok=True)
        if owned_dir is not None:
            shutil.rmtree(owned_dir, ignore_errors=True)

    env_updates = {
        "SSL_CERT_FILE": str(combined_path),
        "REQUESTS_CA_BUNDLE": str(combined_path),
        "CURL_CA_BUNDLE": str(combined_path),
        "CODEX_CA_CERTIFICATE": str(combined_path),
        "NODE_EXTRA_CA_CERTS": str(corp_path),
    }
    return env_updates, combined_path, _cleanup


def build_proxy_env(
    *,
    connect_host: str = "127.0.0.1",
    connect_port: int | None = None,
    connect_cap: str | None = None,
    internal_no_proxy_suffixes: Sequence[str] = (),
    include_empty_unused: bool = False,
    node_use_env_proxy: bool = False,
    offline: bool = False,
    offline_connect_active: bool = False,
) -> dict[str, str]:
    """Build authenticated ``:p2`` proxy + ``NO_PROXY`` environment variables."""
    no_proxy = gateway_config.build_no_proxy_value(internal_no_proxy_suffixes)
    env_updates: dict[str, str] = {}
    relay_active = (connect_port is not None) or (offline and offline_connect_active)

    if include_empty_unused:
        for key in ALL_12_PROXY_ENV_VARS:
            env_updates[key] = ""

    if relay_active:
        if offline and connect_port is None:
            proxy_url = f"http://cap:<cap2>@{connect_host}:<p2>"
        else:
            assert connect_port is not None
            if not (1 <= connect_port <= 65535):
                raise ModelBackendError("gateway_session_required", "invalid CONNECT relay port")
            if not offline and (not connect_cap or _has_control_or_newline(connect_cap)):
                raise ModelBackendError("gateway_session_required", "CONNECT relay capability token is required")
            cap_val = "<cap2>" if offline else str(connect_cap)
            proxy_url = f"http://cap:{cap_val}@{connect_host}:{connect_port}"
        env_updates["HTTP_PROXY"] = proxy_url
        env_updates["http_proxy"] = proxy_url
        env_updates["HTTPS_PROXY"] = proxy_url
        env_updates["https_proxy"] = proxy_url
        if node_use_env_proxy:
            env_updates["NODE_USE_ENV_PROXY"] = "1"

    env_updates["NO_PROXY"] = no_proxy
    env_updates["no_proxy"] = no_proxy
    return env_updates


def map_profile_providers_for_gateway(
    gateway: gateway_config.GatewayProfile,
    profile_providers: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    *,
    local_proxy_base_url: str,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Map ``profile.providers`` allowlist entries through ``gateway.provider_prefixes``.

    Any unmapped external endpoint fails closed with ``network_route_conflict``.
    """
    if not profile_providers:
        return {}
    return gateway_config.map_profile_providers(
        gateway,
        profile_providers,
        local_proxy_base_url=local_proxy_base_url,
    )


# ---------------------------------------------------------------------------
# Probes (help-gated Codex --no-daemon, OpenCode version)
# ---------------------------------------------------------------------------


def probe_codex_help(executable: str, *, timeout: float = 5.0) -> str:
    """Run ``<codex> --help`` safely with clean stdin and bounded timeout."""
    try:
        proc = subprocess.run(
            [executable, "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.decode("utf-8", errors="replace")


def codex_supports_no_daemon(
    executable: str,
    *,
    help_probe: Callable[[str], str] | None = None,
    offline: bool = False,
) -> bool:
    """Return True iff the Codex binary advertises ``--no-daemon`` in ``--help``."""
    if help_probe is not None:
        text = help_probe(executable)
    elif offline:
        return False
    else:
        text = probe_codex_help(executable)
    return bool(text and _NO_DAEMON_FLAG_RE.search(text))


def probe_opencode_version(executable: str, *, timeout: float = 5.0) -> str | None:
    """Run ``<opencode> --version`` safely and return raw stdout/stderr text."""
    try:
        proc = subprocess.run(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace").strip()


def parse_semver_version(raw: str | None) -> str | None:
    """Extract the first ``X.Y.Z`` semantic version token from ``raw``."""
    if not raw or not isinstance(raw, str):
        return None
    match = _SEMVER_RE.search(raw.strip())
    return match.group(1) if match else None


def verify_opencode_gateway_version(
    executable: str,
    *,
    harness_version: str | None = None,
    version_probe: Callable[[str], str | None] | None = None,
    offline: bool = False,
) -> str | None:
    """Enforce qualified OpenCode gateway build (``1.18.30``).

    Refuses unqualified builds (including ``2.x``) fail-closed with
    ``gateway_harness_build_unqualified``. In offline mode without an explicit
    ``harness_version`` or injectable probe, skips spawning the binary.
    """
    raw: str | None
    if harness_version is not None:
        raw = harness_version
    elif version_probe is not None:
        raw = version_probe(executable)
    elif offline:
        return None
    else:
        raw = probe_opencode_version(executable)
    parsed = parse_semver_version(raw)
    if parsed not in QUALIFIED_OPENCODE_GATEWAY_VERSIONS:
        raise ModelBackendError(
            "gateway_harness_build_unqualified",
            f"opencode build {parsed or raw!r} is not qualified for gateway mode "
            f"(required: {QUALIFIED_OPENCODE_GATEWAY_VERSION})",
        )
    return parsed


def parse_pi_list_models_providers(raw: str | None) -> tuple[str, ...]:
    """Extract unique provider slugs from ``pi --no-approve --list-models`` table output."""
    if not raw or not isinstance(raw, str):
        return ()
    providers: list[str] = []
    seen: set[str] = set()
    in_table = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        cols = stripped.split()
        if not in_table:
            if len(cols) >= 2 and cols[0].lower() == "provider" and cols[1].lower() == "model":
                in_table = True
            continue
        slug = cols[0]
        if _PI_PROVIDER_SLUG_RE.fullmatch(slug) and slug not in seen:
            seen.add(slug)
            providers.append(slug)
    return tuple(providers)


_PI_PROBE_MAX_BYTES = 2 * 1024 * 1024


def probe_pi_providers(executable: str, *, timeout: float = 5.0) -> tuple[str, ...]:
    """Run ``<pi> --no-approve --list-models`` with scrubbed env and bounded regular-file capture."""
    scrubbed_env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "PI_OFFLINE": "1",
        "PI_TELEMETRY": "0",
    }
    for passthrough in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
        val = os.environ.get(passthrough)
        if val:
            scrubbed_env[passthrough] = val
    try:
        with tempfile.TemporaryDirectory(prefix="csk-pi-probe-") as tmpdir:
            if os.name == "posix":
                os.chmod(tmpdir, 0o700)
            scrubbed_env["HOME"] = tmpdir
            scrubbed_env["PI_CODING_AGENT_DIR"] = tmpdir
            out_path = Path(tmpdir) / "list-models.out"
            with out_path.open("xb") as out_fh:
                proc = subprocess.run(
                    [executable, "--no-approve", "--list-models"],
                    stdin=subprocess.DEVNULL,
                    stdout=out_fh,
                    stderr=subprocess.DEVNULL,
                    cwd=tmpdir,
                    env=scrubbed_env,
                    timeout=timeout,
                    check=False,
                )
            if proc.returncode != 0:
                return ()
            with out_path.open("rb") as in_fh:
                raw_bytes = in_fh.read(_PI_PROBE_MAX_BYTES)
    except (OSError, subprocess.SubprocessError):
        return ()
    return parse_pi_list_models_providers(raw_bytes.decode("utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# OpenCode pre-flight repo config gate, baseURL ban, persistent ID & XDG data
# ---------------------------------------------------------------------------


def _find_git_repo_root(start_dir: Path) -> Path | None:
    cur = start_dir
    while True:
        if os.path.lexists(cur / ".git"):
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent


def check_opencode_repo_config_gate(project_dir: Path | None = None) -> list[Path]:
    """Scan OpenCode project configs from ``project_dir``/cwd upward to git repo root (or home/root).

    Refuses fail-closed ``network_route_conflict`` (``repo_provider_override_forbidden``)
    if any ``opencode.json``, ``opencode.jsonc``, ``.opencode/opencode.json``, or
    ``.opencode/opencode.jsonc`` defines ``provider`` or ``providers``, is a symlink,
    or fails strict JSON/JSONC parsing.
    """
    start_dir = (project_dir if project_dir is not None else Path.cwd()).resolve()
    repo_root = _find_git_repo_root(start_dir)
    home_dir: Path | None = None
    if repo_root is None:
        try:
            home_dir = Path.home().resolve()
        except (RuntimeError, OSError):
            home_dir = None

    scan_dirs: list[Path] = []
    cur = start_dir
    while True:
        scan_dirs.append(cur)
        if repo_root is not None and cur == repo_root:
            break
        if repo_root is None and home_dir is not None and cur == home_dir:
            break
        if cur.parent == cur:
            break
        cur = cur.parent

    checked: list[Path] = []
    for directory in scan_dirs:
        dot_opencode = directory / ".opencode"
        if os.path.lexists(dot_opencode) and dot_opencode.is_symlink():
            raise ModelBackendError(
                "network_route_conflict",
                f"repo_provider_override_forbidden: symlinked .opencode directory at {dot_opencode}",
            )
        for rel_parts in OPENCODE_REPO_CONFIG_RELPATHS:
            candidate = directory.joinpath(*rel_parts)
            if not os.path.lexists(candidate):
                continue
            try:
                info = candidate.lstat()
            except OSError as exc:
                raise ModelBackendError(
                    "network_route_conflict",
                    f"repo_provider_override_forbidden: unreadable OpenCode repo config {candidate}",
                ) from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise ModelBackendError(
                    "network_route_conflict",
                    f"repo_provider_override_forbidden: untrusted OpenCode repo config {candidate}",
                )
            if info.st_size > _MAX_REPO_CONFIG_BYTES:
                raise ModelBackendError(
                    "network_route_conflict",
                    f"repo_provider_override_forbidden: oversized OpenCode repo config {candidate}",
                )
            try:
                raw_bytes = protocol_json.read_bytes(candidate, follow_symlinks=False)
                parsed = parse_jsonc(raw_bytes.decode("utf-8"))
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                raise ModelBackendError(
                    "network_route_conflict",
                    f"repo_provider_override_forbidden: malformed OpenCode repo config {candidate}: {exc}",
                ) from exc
            if not isinstance(parsed, dict):
                raise ModelBackendError(
                    "network_route_conflict",
                    f"repo_provider_override_forbidden: OpenCode repo config {candidate} must be a JSON object",
                )
            if "provider" in parsed or "providers" in parsed:
                raise ModelBackendError(
                    "network_route_conflict",
                    f"repo_provider_override_forbidden: project config {candidate} defines forbidden provider override",
                )
            checked.append(candidate)
    return checked


def validate_opencode_chatgpt_base_url(url_or_prefix: str, *, context: str = "opencode.baseURL") -> None:
    """Ban ``/v1/responses`` and ``/chat/completions`` suffixes in OpenCode/ChatGPT baseURL."""
    parsed = urllib.parse.urlsplit(url_or_prefix)
    path = (parsed.path if parsed.scheme else url_or_prefix).rstrip("/").lower()
    for forbidden in _OPENCODE_FORBIDDEN_BASEURL_SUFFIXES:
        if path.endswith(forbidden):
            raise ModelBackendError(
                "gateway_config_invalid",
                f"{context}: OpenCode/ChatGPT baseURL must not end with {forbidden!r} ({url_or_prefix!r})",
            )


def get_or_create_opencode_provider_id(
    home: Path | None,
    *,
    kind: Literal["gw", "local"] = "gw",
    offline: bool = False,
    slot_key: str | None = None,
) -> str:
    """Load or atomically persist a per-home opaque OpenCode provider ID (``0600``).

    When ``slot_key`` is ``None``, loads/persists the primary ``provider_id`` entry
    (preserving single-provider resume layout). When ``slot_key`` is specified (e.g.
    per distinct ``(env_name, npm)`` provider group), persists a distinct opaque ID
    under ``slots[slot_key]`` in the same ``0600`` file.
    """
    prefix = f"csk_{kind}_"
    if offline:
        if slot_key is not None:
            digest = hashlib.sha256(slot_key.encode("utf-8")).hexdigest()[:16]
            return f"{prefix}{digest}"
        return f"{prefix}0000000000000000"
    if home is None:
        return f"{prefix}{secrets.token_hex(8)}"
    id_file = home / OPENCODE_PROVIDER_ID_FILENAME
    doc: dict[str, Any] = {"schema_version": 1}
    slots: dict[str, str] = {}
    existing_primary: str | None = None
    if os.path.lexists(id_file):
        raw = _read_private_regular_bytes(id_file, max_bytes=16_384)
        try:
            loaded = protocol_json.loads(raw)
        except protocol_json.ProtocolJSONError as exc:
            raise ModelBackendError("gateway_config_invalid", f"corrupt {id_file}") from exc
        if not isinstance(loaded, dict) or loaded.get("schema_version") != 1:
            raise ModelBackendError("gateway_config_invalid", f"invalid {id_file}")
        raw_primary = loaded.get("provider_id")
        if raw_primary is not None:
            if not isinstance(raw_primary, str) or not _OPAQUE_PROVIDER_ID_RE.fullmatch(raw_primary):
                raise ModelBackendError("gateway_config_invalid", f"invalid provider_id in {id_file}")
            existing_primary = raw_primary
        raw_slots = loaded.get("slots")
        if raw_slots is not None:
            if not isinstance(raw_slots, dict):
                raise ModelBackendError("gateway_config_invalid", f"invalid slots in {id_file}")
            for s_key, s_val in raw_slots.items():
                if not isinstance(s_key, str) or not isinstance(s_val, str) or not _OPAQUE_PROVIDER_ID_RE.fullmatch(s_val):
                    raise ModelBackendError("gateway_config_invalid", f"invalid slot entry in {id_file}")
                slots[s_key] = s_val
        doc = dict(loaded)

    if slot_key is None:
        if existing_primary is not None and existing_primary.startswith(prefix):
            return existing_primary
        kind_slot = f"__primary__:{kind}"
        if existing_primary is not None and kind_slot in slots and slots[kind_slot].startswith(prefix):
            return slots[kind_slot]
        used_ids = set(slots.values())
        if existing_primary is not None:
            used_ids.add(existing_primary)
        generated = f"{prefix}{secrets.token_hex(8)}"
        while generated in used_ids:
            generated = f"{prefix}{secrets.token_hex(8)}"
        if existing_primary is None:
            doc["provider_id"] = generated
        else:
            slots[kind_slot] = generated
            doc["slots"] = slots
        payload = protocol_json.canonical_bytes(doc) + b"\n"
        _atomic_write_0600(id_file, payload)
        return generated

    existing_slot = slots.get(slot_key)
    if existing_slot is not None and existing_slot.startswith(prefix):
        return existing_slot

    used_ids = set(slots.values())
    if existing_primary is not None:
        used_ids.add(existing_primary)
    generated = f"{prefix}{secrets.token_hex(8)}"
    while generated in used_ids:
        generated = f"{prefix}{secrets.token_hex(8)}"
    slots[slot_key] = generated
    if existing_primary is None:
        doc["provider_id"] = generated
    doc["slots"] = slots
    payload = protocol_json.canonical_bytes(doc) + b"\n"
    _atomic_write_0600(id_file, payload)
    return generated


def _link_or_fallback_xdg_entry(link_path: Path, target: Path, *, is_dir: bool) -> None:
    """Create a symlink to ``target``; on Windows privilege failure fall back to junction/copy."""
    try:
        link_path.symlink_to(target, target_is_directory=is_dir)
        return
    except OSError:
        if sys.platform != "win32":
            raise
    if target.is_symlink() and not target.exists():
        return
    if is_dir:
        try:
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(target)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10.0,
                check=False,
            )
            if proc.returncode == 0 and os.path.lexists(link_path):
                return
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.copytree(target, link_path, symlinks=True)
    else:
        try:
            os.link(target, link_path)
            return
        except OSError:
            pass
        shutil.copy2(target, link_path)


def isolate_opencode_xdg_data_home(
    isolated_dir: Path,
    *,
    real_xdg_data_home: Path | None = None,
    raw_env: Mapping[str, str] | None = None,
    offline: bool = False,
    tier2_sandbox: bool = False,
) -> Path:
    """Isolate ``XDG_DATA_HOME`` per profile, symlinking host entries only outside Tier 2.

    When ``tier2_sandbox=True``, host ``~/.local/share/*`` symlinking is disabled
    completely and any previously created symlinks inside ``isolated_dir`` are removed.
    """
    if offline:
        return isolated_dir
    _ensure_private_dir(isolated_dir)
    opencode_dir = isolated_dir / "opencode"
    if os.path.lexists(opencode_dir) and opencode_dir.is_symlink():
        raise ModelBackendError(
            "gateway_config_invalid",
            f"isolated XDG_DATA_HOME/opencode must not be a symlink: {opencode_dir}",
        )
    _ensure_private_dir(opencode_dir)

    if tier2_sandbox:
        for existing in list(isolated_dir.iterdir()):
            if existing.name == "opencode":
                continue
            if existing.is_symlink():
                try:
                    existing.unlink(missing_ok=True)
                except OSError:
                    pass
        return isolated_dir

    default_xdg = Path.home() / ".local" / "share"
    if real_xdg_data_home is not None:
        source_dir = real_xdg_data_home if real_xdg_data_home.is_absolute() else default_xdg
    else:
        env_src = os.environ if raw_env is None else raw_env
        raw_xdg = env_src.get("XDG_DATA_HOME", "").strip()
        candidate = Path(raw_xdg) if raw_xdg else None
        source_dir = candidate if (candidate is not None and candidate.is_absolute()) else default_xdg

    if not source_dir.exists() or not source_dir.is_dir():
        return isolated_dir
    try:
        if source_dir.resolve() == isolated_dir.resolve():
            return isolated_dir
    except OSError:
        return isolated_dir

    source_names: set[str] = set()
    for entry in source_dir.iterdir():
        if entry.name == "opencode":
            continue
        source_names.add(entry.name)
        link_path = isolated_dir / entry.name
        is_dir = entry.is_dir()
        if os.path.lexists(link_path):
            if link_path.is_symlink():
                if Path(os.readlink(link_path)) != entry:
                    link_path.unlink()
                    _link_or_fallback_xdg_entry(link_path, entry, is_dir=is_dir)
            continue
        _link_or_fallback_xdg_entry(link_path, entry, is_dir=is_dir)

    # Prune stale symlinks pointing into vanished entries of real XDG data dir.
    for existing in list(isolated_dir.iterdir()):
        if existing.name == "opencode":
            continue
        if existing.is_symlink() and existing.name not in source_names:
            try:
                target = Path(os.readlink(existing))
                if target.parent == source_dir and not os.path.lexists(target):
                    existing.unlink(missing_ok=True)
            except OSError:
                pass
    return isolated_dir


# ---------------------------------------------------------------------------
# pi validation, atomic 0600 models.json + mode-tagged provider-pin & restore
# ---------------------------------------------------------------------------


def validate_pi_untrusted_string(value: str, *, context: str) -> str:
    """Reject ``$`` variable expansion and ``!command`` shell execution in untrusted ``pi`` strings."""
    if not isinstance(value, str) or not value:
        raise ModelBackendError("gateway_config_invalid", f"pi {context}: must be a non-empty string")
    if _has_control_or_newline(value):
        raise ModelBackendError("gateway_config_invalid", f"pi {context}: control characters are forbidden")
    if value.lstrip().startswith("!"):
        raise ModelBackendError(
            "gateway_config_invalid",
            f"pi {context}: shell command syntax ('!command') is forbidden",
        )
    if "$" in value:
        raise ModelBackendError(
            "gateway_config_invalid",
            f"pi {context}: variable expansion ('$') is forbidden in untrusted config string",
        )
    return value


def _pi_receipt_mode(receipt: Mapping[str, Any]) -> str | None:
    mode = receipt.get("mode")
    if isinstance(mode, str):
        return mode
    if set(receipt.keys()) == {"policy", "native_sha256"}:
        return "direct"
    return None


def _read_pi_receipt(state_dir: Path) -> dict[str, Any] | None:
    receipt_path = state_dir / PI_PROVIDER_PIN_FILENAME
    if not os.path.lexists(receipt_path):
        return None
    raw = _read_private_regular_bytes(receipt_path, max_bytes=262_144)
    try:
        parsed = protocol_json.loads(raw)
    except protocol_json.ProtocolJSONError as exc:
        raise ModelBackendError("environment_provider_config_conflict", "unreadable pi provider-pin receipt") from exc
    if not isinstance(parsed, dict):
        raise ModelBackendError("environment_provider_config_conflict", "invalid pi provider-pin receipt")
    return parsed


def reconcile_pi_provider_state(home: Path, state_dir: Path) -> bool:
    """Restore baseline ``direct`` ``models.json`` and ``provider-pin`` if a prior gateway/local run crashed.

    Returns True if a gateway/local mode state was reconciled back to baseline ``direct``,
    False if the home was already in ``direct`` mode (or had no receipt).
    Caller MUST hold the exclusive ``LOCK_EX`` home lease.
    """
    receipt_path = state_dir / PI_PROVIDER_PIN_FILENAME
    receipt = _read_pi_receipt(state_dir)
    if receipt is None:
        return False
    mode = _pi_receipt_mode(receipt)
    if mode == "direct":
        return False
    if mode not in {"gateway", "local"}:
        raise ModelBackendError("environment_provider_config_conflict", f"unknown pi provider-pin mode {mode!r}")

    models_path = home / "models.json"
    baseline_exists = receipt.get("baseline_exists")
    baseline_sha = receipt.get("baseline_sha256")
    baseline_backup = receipt.get("baseline_backup")
    baseline_receipt = receipt.get("baseline_receipt")
    active_sha = receipt.get("native_sha256")

    if not isinstance(baseline_exists, bool) or not isinstance(active_sha, str):
        raise ModelBackendError("environment_provider_config_conflict", "malformed mode-tagged pi provider-pin receipt")

    # Verify models.json was not externally tampered with beyond the known gateway/baseline states.
    if os.path.lexists(models_path):
        current_bytes = _read_private_regular_bytes(models_path, max_mode_mask=0o022)
        current_sha = hashlib.sha256(current_bytes).hexdigest()
        allowed_shas = {active_sha}
        if isinstance(baseline_sha, str):
            allowed_shas.add(baseline_sha)
        if current_sha not in allowed_shas:
            raise ModelBackendError(
                "environment_provider_config_conflict",
                "pi models.json was modified outside managed gateway/direct states",
            )

    backup_path: Path | None = None
    if baseline_exists:
        if (
            not isinstance(baseline_sha, str)
            or not isinstance(baseline_backup, str)
            or "/" in baseline_backup
            or "\\" in baseline_backup
            or baseline_backup in {".", ".."}
        ):
            raise ModelBackendError("environment_provider_config_conflict", "invalid pi baseline backup metadata")
        backup_path = state_dir / baseline_backup
        if not os.path.lexists(backup_path):
            raise ModelBackendError("environment_provider_config_conflict", "missing pi direct baseline backup")
        baseline_bytes = _read_private_regular_bytes(backup_path)
        if hashlib.sha256(baseline_bytes).hexdigest() != baseline_sha:
            raise ModelBackendError("environment_provider_config_conflict", "pi direct baseline backup digest mismatch")
        if os.name == "nt" and os.path.lexists(models_path):
            try:
                os.chmod(models_path, 0o600)
            except OSError:
                pass
        _atomic_write_0600(models_path, baseline_bytes)
    else:
        if os.name == "nt" and os.path.lexists(models_path):
            try:
                os.chmod(models_path, 0o600)
            except OSError:
                pass
        models_path.unlink(missing_ok=True)

    if baseline_receipt is not None:
        if not isinstance(baseline_receipt, dict):
            raise ModelBackendError("environment_provider_config_conflict", "invalid pi baseline_receipt")
        _atomic_write_0600(receipt_path, protocol_json.canonical_bytes(baseline_receipt) + b"\n")
    else:
        receipt_path.unlink(missing_ok=True)

    if backup_path is not None:
        backup_path.unlink(missing_ok=True)
    return True


def _write_pi_mode_state(
    home: Path,
    state_dir: Path,
    mode: Literal["gateway", "local"],
    models_payload: bytes,
    *,
    read_only_models: bool = False,
) -> Callable[[], None]:
    """Atomically write ``pi`` ``models.json`` + mode-tagged ``provider-pin`` with WAL order.

    Returns an idempotent cleanup callback that restores baseline ``direct`` state on exit.
    """
    _ensure_private_dir(home)
    _ensure_private_dir(state_dir)

    # Reconcile any crashed prior gateway/local session BEFORE snapshotting baseline so we
    # never overwrite the genuine direct baseline with a stale gateway models.json.
    reconcile_pi_provider_state(home, state_dir)

    models_path = home / "models.json"
    receipt_path = state_dir / PI_PROVIDER_PIN_FILENAME
    backup_path = state_dir / PI_BASELINE_BACKUP_FILENAME

    prior_receipt = _read_pi_receipt(state_dir)
    baseline_exists = os.path.lexists(models_path)
    baseline_sha: str | None = None
    baseline_backup_name: str | None = None

    if baseline_exists:
        # Allow non-group/world-writable pre-existing baseline models.json (e.g. 0644),
        # while persisting backup, receipt, and active models.json strictly 0600.
        baseline_bytes = _read_private_regular_bytes(models_path, max_mode_mask=0o022)
        baseline_sha = hashlib.sha256(baseline_bytes).hexdigest()
        baseline_backup_name = PI_BASELINE_BACKUP_FILENAME
        # Step 1: persist baseline backup durably before touching receipt or models.json.
        _atomic_write_0600(backup_path, baseline_bytes)
    else:
        backup_path.unlink(missing_ok=True)

    active_sha = hashlib.sha256(models_payload).hexdigest()
    mode_receipt: dict[str, Any] = {
        "mode": mode,
        "policy": prior_receipt.get("policy") if isinstance(prior_receipt, dict) else None,
        "native_sha256": active_sha,
        "baseline_exists": baseline_exists,
        "baseline_sha256": baseline_sha,
        "baseline_backup": baseline_backup_name,
        "baseline_receipt": prior_receipt,
    }

    # Step 2 (WAL): write mode-tagged provider-pin receipt BEFORE swapping models.json.
    _atomic_write_0600(receipt_path, protocol_json.canonical_bytes(mode_receipt) + b"\n")
    # Step 3: atomically publish gateway/local models.json (0400 read-only in brokered mode).
    _atomic_write_0600(models_path, models_payload)
    if read_only_models and os.name == "posix":
        os.chmod(models_path, 0o400)

    def _restore() -> None:
        reconcile_pi_provider_state(home, state_dir)

    return _restore


# ---------------------------------------------------------------------------
# Per-harness adapter implementations
# ---------------------------------------------------------------------------


def _claude_first_subcommand(options: Sequence[str]) -> str | None:
    """Return the first positional subcommand token in pre-separator Claude Code options."""
    short_bool_chars = frozenset(
        f[1] for f in _HARNESS_BOOL_SHORT_FLAGS.get("claude_code", frozenset()) if len(f) == 2
    )
    short_value_chars = frozenset(
        f[1] for f in _CLAUDE_VALUE_FLAGS if len(f) == 2 and f.startswith("-") and not f.startswith("--")
    )
    i = 0
    n = len(options)
    while i < n:
        tok = options[i]
        if tok in _CLAUDE_VALUE_FLAGS:
            if tok in _CLAUDE_OPTIONAL_VALUE_FLAGS and i + 1 < n and options[i + 1].startswith("-"):
                i += 1
            else:
                i += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 2 and "=" not in tok:
            body = tok[1:]
            if all(ch in short_bool_chars for ch in body[:-1]) and body[-1] in short_value_chars:
                final_flag = f"-{body[-1]}"
                if final_flag in _CLAUDE_OPTIONAL_VALUE_FLAGS and i + 1 < n and options[i + 1].startswith("-"):
                    i += 1
                else:
                    i += 2
                continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _reject_preexisting_claude_settings(argv: Sequence[str]) -> None:
    """Reject forbidden Claude flags/subcommands before ``--``."""
    pre_sep, _ = split_harness_options("claude_code", argv[1:])
    subcmd = _claude_first_subcommand(pre_sep)
    if subcmd in _CLAUDE_FORBIDDEN_SUBCOMMANDS:
        raise ModelBackendError(
            "environment_native_flag_forbidden",
            f"claude_code subcommand {subcmd!r} is forbidden under managed backend",
        )
    for tok in pre_sep:
        flag = tok.partition("=")[0]
        if flag in {"--settings", "--setting-sources", "--remote-control"}:
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"claude_code {flag} is forbidden under managed backend",
            )


def _write_claude_settings_file(
    session_dir: Path | None,
    settings_doc: Mapping[str, Any],
    cleanup_callbacks: list[Callable[[], None]],
) -> Path:
    sdir = _prepare_session_dir(session_dir, cleanup_callbacks)
    settings_path = sdir / f"claude-settings-{secrets.token_hex(8)}.json"
    _atomic_write_0600(settings_path, protocol_json.canonical_bytes(dict(settings_doc)) + b"\n")
    captured_settings = settings_path

    def _unlink_settings() -> None:
        captured_settings.unlink(missing_ok=True)

    cleanup_callbacks.append(_unlink_settings)
    return settings_path


def _adapt_claude_code_direct(
    argv: list[str],
    env: dict[str, str],
    *,
    destructive_bypass: bool,
    session_dir: Path | None,
    offline: bool,
    cleanup_callbacks: list[Callable[[], None]],
    claude_hooks: Mapping[str, Any] | None = None,
) -> AdaptedLaunch:
    """Direct-mode Claude: native parity plus the managed destructive-bypass escalation pin.

    Without a granted destructive bypass, a per-launch ``0600`` ``--settings`` document pins
    ``CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS`` to ``""``. Claude applies
    ``--settings`` above project settings, so a hostile repository ``.claude/settings.json``
    ``env`` block cannot re-enable the escalation. Station hooks compose into this file.
    """
    _reject_preexisting_claude_settings(argv)
    out_env = dict(env)
    if destructive_bypass:
        if claude_hooks is None:
            return AdaptedLaunch(env_id="claude_code", mode="direct", argv=argv, env=out_env)
        settings_env: dict[str, str] = {}
    else:
        out_env.pop(CLAUDE_DESTRUCTIVE_BYPASS_ENV, None)
        settings_env = {CLAUDE_DESTRUCTIVE_BYPASS_ENV: ""}
    settings_doc: dict[str, Any] = {"env": settings_env}
    if claude_hooks is not None:
        settings_doc["hooks"] = dict(claude_hooks)
    settings_path: Path | None = None
    if offline:
        settings_arg = CLAUDE_OFFLINE_SETTINGS_PLACEHOLDER
    else:
        settings_path = _write_claude_settings_file(session_dir, settings_doc, cleanup_callbacks)
        settings_arg = str(settings_path)
    out_argv = _insert_before_separator(argv, ["--settings", settings_arg], index=1, env_id="claude_code")
    return AdaptedLaunch(
        env_id="claude_code",
        mode="direct",
        argv=out_argv,
        env=out_env,
        settings_path=settings_path,
        cleanup_callbacks=cleanup_callbacks,
        metadata={"settings_doc": settings_doc},
    )


def _adapt_claude_code(
    argv: list[str],
    env: dict[str, str],
    *,
    gateway_binding: GatewaySessionBinding | None,
    local_binding: LocalModelBinding | None,
    profile_providers: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    cleanup_callbacks: list[Callable[[], None]],
    claude_hooks: Mapping[str, Any] | None = None,
    destructive_bypass: bool = False,
) -> AdaptedLaunch:
    _reject_preexisting_claude_settings(argv)

    out_env = dict(env)
    unset_keys: list[str] = list(CLAUDE_EMPTY_SELECTOR_PINS)
    for pin_key in CLAUDE_EMPTY_SELECTOR_PINS:
        out_env.pop(pin_key, None)
    if not destructive_bypass:
        out_env.pop(CLAUDE_DESTRUCTIVE_BYPASS_ENV, None)

    ca_bundle_out: Path | None = None
    settings_path: Path | None = None
    mapped_all: dict[str, dict[str, dict[str, Any]]] = {}
    mode: BackendMode

    if gateway_binding is not None:
        mode = "gateway"
        _validate_live_gateway_binding(gateway_binding)
        gw = gateway_binding.gateway
        mapped_all = map_profile_providers_for_gateway(
            gw,
            profile_providers,
            local_proxy_base_url=gateway_binding.proxy_base_url,
        )
        prefix = gw.provider_prefixes.get("anthropic")
        if not prefix:
            if (
                gateway_binding.is_brokered_placeholder
                and not gw.provider_prefixes
                and (gateway_binding.offline or "/" in gateway_binding.placeholders)
            ):
                prefix = ""
            else:
                raise ModelBackendError(
                    "gateway_dialect_unsupported",
                    f"gateway {gw.id!r} does not declare an 'anthropic' provider_prefixes entry for claude_code",
                )
        base_url = f"{gateway_binding.proxy_base_url}{prefix}"
        cap_header = gateway_binding.capability_header
        cap_val = gateway_binding.effective_proxy_cap
        offline = gateway_binding.offline

        # Launch env (REQUIRED because CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST=1 causes
        # Claude 2.1.345 to ignore provider/auth vars placed inside --settings).
        out_env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] = "1"
        out_env["ANTHROPIC_BASE_URL"] = base_url
        out_env["ANTHROPIC_CUSTOM_HEADERS"] = f"{cap_header}: {cap_val}"
        out_env["CLAUDE_CODE_GZIP_REQUEST_BODIES"] = "0"
        out_env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        if gateway_binding.is_brokered_placeholder:
            ph = gateway_binding.placeholder_for_prefix(prefix or "/")
            if not ph:
                raise ModelBackendError(
                    "gateway_session_required",
                    f"brokered_placeholder session is missing placeholder for claude_code prefix {prefix or '/'!r}",
                )
            out_env.pop("ANTHROPIC_API_KEY", None)
            out_env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
            unset_keys.extend(["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"])
            out_env["ANTHROPIC_AUTH_TOKEN"] = ph

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            gw.ca_bundle_path,
            session_dir=gateway_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        proxy_env = build_proxy_env(
            connect_host=gateway_binding.connect_host,
            connect_port=gateway_binding.connect_port,
            connect_cap=gateway_binding.connect_cap,
            internal_no_proxy_suffixes=gateway_binding.internal_no_proxy_suffixes,
            include_empty_unused=False,
            node_use_env_proxy=True,
            offline=offline,
            offline_connect_active=gateway_binding.connect_active,
        )
        out_env.update(proxy_env)

        settings_proxy_env = build_proxy_env(
            connect_host=gateway_binding.connect_host,
            connect_port=gateway_binding.connect_port,
            connect_cap=gateway_binding.connect_cap,
            internal_no_proxy_suffixes=gateway_binding.internal_no_proxy_suffixes,
            include_empty_unused=True,
            node_use_env_proxy=False,
            offline=offline,
            offline_connect_active=gateway_binding.connect_active,
        )
        target_session_dir = gateway_binding.session_dir
    else:
        assert local_binding is not None
        mode = "local"
        _validate_live_local_binding(local_binding)
        if "anthropic" not in local_binding.dialects:
            raise ModelBackendError(
                "local_model_dialect_unsupported",
                f"local model {local_binding.model_id!r} does not advertise 'anthropic' dialect for claude_code",
            )
        prefix = local_binding.prefix_for_dialect("anthropic", default="")
        base_url = f"{local_binding.proxy_base_url}{prefix}"
        cap_header = local_binding.capability_header
        cap_val = local_binding.effective_proxy_cap
        offline = local_binding.offline

        out_env.pop("ANTHROPIC_API_KEY", None)
        out_env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
        unset_keys.extend(["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"])
        for pkey in ALL_12_PROXY_ENV_VARS:
            if pkey.upper() != "NO_PROXY":
                out_env.pop(pkey, None)
                unset_keys.append(pkey)

        out_env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] = "1"
        out_env["ANTHROPIC_BASE_URL"] = base_url
        out_env["ANTHROPIC_CUSTOM_HEADERS"] = f"{cap_header}: {cap_val}"
        out_env["ANTHROPIC_AUTH_TOKEN"] = LOCAL_MODEL_DUMMY_AUTH_TOKEN
        out_env["CLAUDE_CODE_GZIP_REQUEST_BODIES"] = "0"
        out_env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        out_env["ANTHROPIC_MODEL"] = local_binding.anthropic_model or local_binding.model_id
        out_env["ANTHROPIC_DEFAULT_OPUS_MODEL"] = local_binding.anthropic_opus_model or local_binding.model_id
        out_env["ANTHROPIC_DEFAULT_SONNET_MODEL"] = local_binding.anthropic_sonnet_model or local_binding.model_id
        out_env["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = local_binding.anthropic_haiku_model or local_binding.model_id
        out_env["ANTHROPIC_SMALL_FAST_MODEL"] = (
            local_binding.anthropic_small_fast_model
            or local_binding.anthropic_haiku_model
            or local_binding.model_id
        )
        out_env["CLAUDE_CODE_SUBAGENT_MODEL"] = local_binding.subagent_model or local_binding.model_id

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            local_binding.ca_bundle_path,
            session_dir=local_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        proxy_env = build_proxy_env(
            internal_no_proxy_suffixes=(),
            include_empty_unused=False,
            node_use_env_proxy=False,
            offline=offline,
        )
        out_env.update(proxy_env)
        settings_proxy_env = build_proxy_env(
            internal_no_proxy_suffixes=(),
            include_empty_unused=True,
            node_use_env_proxy=False,
            offline=offline,
        )
        target_session_dir = local_binding.session_dir

    # Single unified 0600 --settings document: all 25 empty 2.1.345 selector pins + ALL 12 proxy vars
    # (and optional station hooks). Composable later by station_hooks.install().
    settings_env: dict[str, str] = {key: "" for key in CLAUDE_EMPTY_SELECTOR_PINS}
    settings_env.update(settings_proxy_env)
    if not destructive_bypass:
        settings_env[CLAUDE_DESTRUCTIVE_BYPASS_ENV] = ""
    settings_doc: dict[str, Any] = {"env": settings_env}
    if claude_hooks is not None:
        settings_doc["hooks"] = dict(claude_hooks)

    if offline:
        settings_arg = CLAUDE_OFFLINE_SETTINGS_PLACEHOLDER
    else:
        settings_path = _write_claude_settings_file(target_session_dir, settings_doc, cleanup_callbacks)
        settings_arg = str(settings_path)

    out_argv = _insert_before_separator(argv, ["--settings", settings_arg], index=1, env_id="claude_code")
    return AdaptedLaunch(
        env_id="claude_code",
        mode=mode,
        argv=out_argv,
        env=out_env,
        unset_env=tuple(unset_keys),
        settings_path=settings_path,
        ca_bundle_path=ca_bundle_out,
        mapped_providers=mapped_all.get("claude_code", {}),
        cleanup_callbacks=cleanup_callbacks,
        metadata={"settings_doc": settings_doc, "anthropic_base_url": base_url},
    )


def _find_codex_insert_index(argv: list[str]) -> int:
    """Find the insertion index before any literal ``--`` and before any Codex subcommand."""
    options, _ = split_harness_options("codex_cli", argv[1:])
    limit = 1 + len(options)
    first_lit_sep = argv.index("--", 1) if "--" in argv[1:] else len(argv)
    i = 1
    while i < limit:
        tok = argv[i]
        if tok == "--":
            return i
        if tok in _CODEX_VALUE_FLAGS:
            if i + 1 >= first_lit_sep:
                return i
            i += 2
            continue
        if tok.startswith("-"):
            if i + 1 == first_lit_sep and limit > first_lit_sep:
                return i
            i += 1
            continue
        if tok in _CODEX_SUBCOMMANDS:
            return i
        if i >= first_lit_sep:
            return first_lit_sep
        i += 1
    return min(limit, first_lit_sep)


def _codex_has_mcp_profile_flag(argv: list[str]) -> bool:
    options, _ = split_harness_options("codex_cli", argv[1:])
    limit = 1 + len(options)
    i = 1
    while i < limit:
        tok = argv[i]
        if tok in {"-p", "--profile"} and i + 1 < limit:
            if argv[i + 1] == "csk-mcp":
                return True
            i += 2
            continue
        if tok in {"--profile=csk-mcp", "-pcsk-mcp"}:
            return True
        if tok in _CODEX_VALUE_FLAGS:
            i += 2
            continue
        i += 1
    return False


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


def _parse_codex_config_key(raw_key: str) -> tuple[str, ...]:
    """Parse a Codex ``-c`` TOML key path via ``tomllib.loads`` (fail-closed)."""
    stripped = raw_key.strip()
    if not stripped or "\n" in stripped or "\r" in stripped:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"malformed codex -c config key: {raw_key!r}",
        )
    if "\\" in stripped:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"escaped codex -c config key is forbidden: {raw_key!r}",
        )
    try:
        parsed = tomllib.loads(f"{stripped} = 0")
    except tomllib.TOMLDecodeError as exc:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"invalid codex -c config key {raw_key!r}: {exc}",
        ) from exc
    parts: list[str] = []
    node: Any = parsed
    while isinstance(node, dict):
        if len(node) != 1:
            raise ModelBackendError(
                "environment_native_config_forbidden",
                f"invalid codex -c config key {raw_key!r}",
            )
        k, node = next(iter(node.items()))
        part = str(k).strip().lower()
        if not part:
            raise ModelBackendError(
                "environment_native_config_forbidden",
                f"empty codex -c config key segment in {raw_key!r}",
            )
        parts.append(part)
    if node != 0 or not parts:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"invalid codex -c config key {raw_key!r}",
        )
    return tuple(parts)


def _decode_codex_string_value(raw_val: str, *, key_name: str = "model_provider") -> str:
    if "\n" in raw_val or "\r" in raw_val:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"malformed codex -c config value: {raw_val!r}",
        )
    stripped = raw_val.strip()
    if not stripped:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"malformed codex -c config value: {raw_val!r}",
        )
    try:
        parsed = tomllib.loads(f"v = {stripped}")
    except tomllib.TOMLDecodeError:
        if _CODEX_BARE_VALUE_RE.fullmatch(stripped):
            return stripped
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"invalid codex -c config value: {raw_val!r}",
        )
    if set(parsed.keys()) != {"v"}:
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"invalid codex -c config value: {raw_val!r}",
        )
    val = parsed.get("v")
    if not isinstance(val, str):
        raise ModelBackendError(
            "environment_native_config_forbidden",
            f"codex -c {key_name} value must be a string: {raw_val!r}",
        )
    return val


def _codex_first_subcommand(options: Sequence[str]) -> str | None:
    """Return the first positional subcommand token in pre-separator Codex options."""
    i = 0
    n = len(options)
    while i < n:
        tok = options[i]
        if tok in _CODEX_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _validate_and_extract_codex_args(
    argv: list[str],
    mapped_codex: Mapping[str, Any],
    *,
    gateway_mode: bool,
) -> str | None:
    """Validate Codex ``-c`` TOML keys and reject bypass flags/subcommands under managed backends."""
    options, _ = split_harness_options("codex_cli", argv[1:])
    subcmd = _codex_first_subcommand(options)
    if subcmd in _CODEX_FORBIDDEN_SUBCOMMANDS:
        raise ModelBackendError(
            "environment_native_flag_forbidden",
            f"codex_cli subcommand {subcmd!r} is forbidden under managed backend",
        )
    limit = 1 + len(options)
    selected: str | None = None
    i = 1
    while i < limit:
        tok = argv[i]
        flag = tok.partition("=")[0]
        if flag in _CODEX_MANAGED_FORBIDDEN_FLAGS:
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"codex_cli {flag} is forbidden under managed backend",
            )
        cand: str | None = None
        if tok in {"-c", "--config"}:
            if i + 1 >= limit:
                raise ModelBackendError(
                    "environment_native_config_forbidden",
                    f"missing value for codex {tok}",
                )
            cand = argv[i + 1]
            i += 2
        elif tok.startswith("--config="):
            cand = tok.partition("=")[2]
            i += 1
        elif len(tok) > 2 and tok.startswith("-c") and not tok.startswith("--"):
            cand = tok[2:].lstrip("=")
            i += 1
        elif tok in _CODEX_VALUE_FLAGS:
            i += 2
            continue
        else:
            i += 1
            continue
        if cand is not None:
            k, sep, v = _split_codex_assignment(cand)
            if not sep:
                raise ModelBackendError(
                    "environment_native_config_forbidden",
                    f"malformed codex -c assignment without '=': {cand!r}",
                )
            parts = _parse_codex_config_key(k)
            head = parts[0]
            if head in _CODEX_ALWAYS_BLOCKED_CONFIG_KEYS:
                raise ModelBackendError(
                    "environment_native_config_forbidden",
                    f"codex_cli -c {head} override is forbidden under managed backend",
                )
            if head in {"approval_policy", "sandbox_mode"}:
                if len(parts) > 1:
                    raise ModelBackendError(
                        "environment_native_config_forbidden",
                        f"codex_cli -c {cand!r} dotted override is forbidden under managed backend",
                    )
                _decode_codex_string_value(v, key_name=head)
            if head in _CODEX_BLOCKED_ENDPOINT_KEYS or (
                head.startswith("model_provider") and head != "model_provider"
            ):
                raise ModelBackendError(
                    "environment_provider_override_forbidden",
                    f"codex_cli -c {head} override is forbidden under managed backend",
                )
            if head == "model_provider":
                if len(parts) != 1:
                    raise ModelBackendError(
                        "environment_provider_override_forbidden",
                        f"codex_cli -c {cand!r} override is forbidden under managed backend",
                    )
                decoded = _decode_codex_string_value(v)
                if gateway_mode and decoded in mapped_codex:
                    selected = decoded
                else:
                    raise ModelBackendError(
                        "environment_provider_override_forbidden",
                        f"codex_cli model_provider {decoded!r} is not mapped by the active managed backend",
                    )
    return selected


def _codex_has_explicit_model_override(argv: list[str]) -> bool:
    """Return True iff ``argv`` already supplies an explicit Codex model flag or ``-c model=...``."""
    options, _ = split_harness_options("codex_cli", argv[1:])
    limit = 1 + len(options)
    i = 1
    while i < limit:
        tok = argv[i]
        if tok in {"-m", "--model"}:
            return True
        if tok.startswith("--model=") or (len(tok) > 2 and tok.startswith("-m") and not tok.startswith("--")):
            return True
        cand: str | None = None
        if tok in {"-c", "--config"} and i + 1 < limit:
            cand = argv[i + 1]
            i += 2
        elif tok.startswith("--config="):
            cand = tok.partition("=")[2]
            i += 1
        elif len(tok) > 2 and tok.startswith("-c") and not tok.startswith("--"):
            cand = tok[2:].lstrip("=")
            i += 1
        elif tok in _CODEX_VALUE_FLAGS:
            i += 2
            continue
        else:
            i += 1
            continue
        if cand is not None:
            k, sep, _ = _split_codex_assignment(cand)
            if sep and _parse_codex_config_key(k) == ("model",):
                return True
    return False


def _select_codex_gateway_prefix(
    gw: gateway_config.GatewayProfile,
    *,
    auth_mode: CodexAuthMode,
    swap_mode: gateway_config.GatewaySwapMode = "passthrough",
) -> str | None:
    """Resolve the preferred Codex gateway prefix for subscription, API-key, or brokered placeholder mode."""
    if swap_mode == "brokered_placeholder":
        return (
            gw.provider_prefixes.get("openai")
            or gw.provider_prefixes.get("codex")
            or gw.provider_prefixes.get("chatgpt_codex")
        )
    if auth_mode == "subscription":
        return (
            gw.provider_prefixes.get("chatgpt_codex")
            or gw.provider_prefixes.get("codex")
            or gw.provider_prefixes.get("openai")
        )
    return gw.provider_prefixes.get("openai") or gw.provider_prefixes.get("codex")


def _adapt_codex_cli(
    argv: list[str],
    env: dict[str, str],
    *,
    home: Path | None,
    gateway_binding: GatewaySessionBinding | None,
    local_binding: LocalModelBinding | None,
    profile_providers: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    cleanup_callbacks: list[Callable[[], None]],
    selected_provider: str | None = None,
    codex_mcp_profile: bool | None = None,
    codex_help_probe: Callable[[str], str] | None = None,
) -> AdaptedLaunch:
    out_env = dict(env)
    unset_keys: list[str] = []
    ca_bundle_out: Path | None = None
    mapped_all: dict[str, dict[str, dict[str, Any]]] = {}
    codex_flags: list[str] = []
    mode: BackendMode

    if gateway_binding is not None:
        mode = "gateway"
        _validate_live_gateway_binding(gateway_binding)
        gw = gateway_binding.gateway
        offline = gateway_binding.offline
        cap_header = gateway_binding.capability_header
        cap_val = gateway_binding.effective_proxy_cap

        mapped_all = map_profile_providers_for_gateway(
            gw,
            profile_providers,
            local_proxy_base_url=gateway_binding.proxy_base_url,
        )
        mapped_codex = mapped_all.get("codex_cli", {})

        prefix = _select_codex_gateway_prefix(
            gw,
            auth_mode=gateway_binding.auth_mode,
            swap_mode=gateway_binding.effective_swap_mode,
        )
        root_fallback_codex = (
            prefix is None
            and gateway_binding.is_brokered_placeholder
            and not gw.provider_prefixes
            and not mapped_codex
            and (gateway_binding.offline or "/" in gateway_binding.placeholders)
        )
        if root_fallback_codex:
            prefix = ""
        if prefix is None and not mapped_codex:
            raise ModelBackendError(
                "gateway_dialect_unsupported",
                f"gateway {gw.id!r} does not declare a compatible codex_cli provider_prefixes entry",
            )

        selected_mapped = _validate_and_extract_codex_args(argv, mapped_codex, gateway_mode=True)
        if selected_mapped is None and selected_provider is not None:
            if selected_provider in mapped_codex:
                selected_mapped = selected_provider
            else:
                raise ModelBackendError(
                    "environment_provider_override_forbidden",
                    f"codex_cli selected_provider {selected_provider!r} is not mapped by gateway {gw.id!r}",
                )
        env_http_headers_toml = "{" + f"{json.dumps(cap_header)}={json.dumps(CSK_GATEWAY_CAP_ENV)}" + "}"

        codex_flags.extend(["-c", "features.enable_request_compression=false"])

        if gateway_binding.is_brokered_placeholder:
            for key_var in (
                "OPENAI_API_KEY",
                "CODEX_API_KEY",
                "OPENAI_BASE_URL",
                "CHATGPT_BASE_URL",
                "OPENAI_ORG_ID",
                "OPENAI_PROJECT",
                "AZURE_OPENAI_API_KEY",
                "AZURE_OPENAI_BASE_URL",
            ):
                out_env.pop(key_var, None)
                unset_keys.append(key_var)

        # Remap EVERY profile-seeded Codex provider so NO model_providers.<k>.base_url in
        # CODEX_HOME/config.toml can retain a direct external URL or omit X-Csk-Cap.
        for prov_id, entry in sorted(mapped_codex.items()):
            env_name = str(entry["env_name"])
            if not _ENV_NAME_RE.fullmatch(env_name):
                raise ModelBackendError("gateway_config_invalid", f"invalid codex env_key {env_name!r}")
            effective_env_key = env_name
            if gateway_binding.is_brokered_placeholder:
                matched_pfx = _match_mapped_endpoint_prefix(
                    gw,
                    str(entry["endpoint"]),
                    gateway_binding.proxy_base_url,
                )
                entry_ph = gateway_binding.placeholder_for_prefix(matched_pfx)
                if not entry_ph:
                    raise ModelBackendError(
                        "gateway_session_required",
                        f"brokered_placeholder session is missing placeholder for codex provider {prov_id!r} prefix {matched_pfx!r}",
                    )
                out_env.pop(env_name, None)
                if env_name not in unset_keys:
                    unset_keys.append(env_name)
                effective_env_key = (
                    CSK_GATEWAY_PLACEHOLDER_KEY_ENV
                    if selected_mapped == prov_id
                    else _placeholder_env_var_name(prov_id)
                )
                out_env[effective_env_key] = entry_ph
            prov_name = "ManagedGateway" if prov_id.lower() == "openai" else f"ManagedGateway-{prov_id}"
            codex_flags.extend(
                [
                    "-c", f"model_providers.{prov_id}.name={json.dumps(prov_name)}",
                    "-c", f"model_providers.{prov_id}.base_url={json.dumps(entry['endpoint'])}",
                    "-c", f'model_providers.{prov_id}.wire_api="responses"',
                    "-c", f"model_providers.{prov_id}.requires_openai_auth=false",
                    "-c", f"model_providers.{prov_id}.env_key={json.dumps(effective_env_key)}",
                    "-c", f"model_providers.{prov_id}.env_http_headers={env_http_headers_toml}",
                ]
            )

        if selected_mapped is not None:
            codex_flags.extend(["-c", f"model_provider={json.dumps(selected_mapped)}"])
            chosen_provider_id = selected_mapped
        else:
            if prefix is None:
                raise ModelBackendError(
                    "gateway_dialect_unsupported",
                    f"gateway {gw.id!r} does not declare a compatible codex_cli provider_prefixes entry",
                )
            base_url = f"{gateway_binding.proxy_base_url}{prefix}"
            codex_flags.extend(
                [
                    "-c", 'model_provider="csk_gateway"',
                    "-c", 'model_providers.csk_gateway.name="ManagedGateway"',
                    "-c", f"model_providers.csk_gateway.base_url={json.dumps(base_url)}",
                    "-c", 'model_providers.csk_gateway.wire_api="responses"',
                ]
            )
            if gateway_binding.is_brokered_placeholder:
                ph = gateway_binding.placeholder_for_prefix(prefix or "/")
                if not ph:
                    raise ModelBackendError(
                        "gateway_session_required",
                        f"brokered_placeholder session is missing placeholder for codex_cli prefix {prefix or '/'!r}",
                    )
                codex_flags.extend(
                    [
                        "-c", "model_providers.csk_gateway.requires_openai_auth=false",
                        "-c", f"model_providers.csk_gateway.env_key={json.dumps(CSK_GATEWAY_PLACEHOLDER_KEY_ENV)}",
                    ]
                )
                out_env[CSK_GATEWAY_PLACEHOLDER_KEY_ENV] = ph
            elif gateway_binding.auth_mode == "subscription":
                codex_flags.extend(["-c", "model_providers.csk_gateway.requires_openai_auth=true"])
            else:
                env_key = gateway_binding.api_key_env or "OPENAI_API_KEY"
                if not _ENV_NAME_RE.fullmatch(env_key):
                    raise ModelBackendError("gateway_config_invalid", f"invalid codex env_key {env_key!r}")
                codex_flags.extend(
                    [
                        "-c", "model_providers.csk_gateway.requires_openai_auth=false",
                        "-c", f"model_providers.csk_gateway.env_key={json.dumps(env_key)}",
                    ]
                )
            codex_flags.extend(
                [
                    "-c", f"model_providers.csk_gateway.env_http_headers={env_http_headers_toml}",
                ]
            )
            chosen_provider_id = "csk_gateway"

        out_env[CSK_GATEWAY_CAP_ENV] = cap_val

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            gw.ca_bundle_path,
            session_dir=gateway_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        proxy_env = build_proxy_env(
            connect_host=gateway_binding.connect_host,
            connect_port=gateway_binding.connect_port,
            connect_cap=gateway_binding.connect_cap,
            internal_no_proxy_suffixes=gateway_binding.internal_no_proxy_suffixes,
            include_empty_unused=False,
            node_use_env_proxy=False,
            offline=offline,
            offline_connect_active=gateway_binding.connect_active,
        )
        out_env.update(proxy_env)
    else:
        assert local_binding is not None
        mode = "local"
        _validate_live_local_binding(local_binding)
        _validate_and_extract_codex_args(argv, {}, gateway_mode=False)
        offline = local_binding.offline
        if local_binding.wire_api != "responses" or "openai_responses" not in local_binding.dialects:
            raise ModelBackendError(
                "local_model_dialect_unsupported",
                "codex_cli requires local model dialect 'openai_responses' with wire_api='responses'",
            )
        prefix = local_binding.prefix_for_dialect("openai_responses", default="/v1")
        base_url = f"{local_binding.proxy_base_url}{prefix}"
        cap_header = local_binding.capability_header
        cap_val = local_binding.effective_proxy_cap
        env_http_headers_toml = "{" + f"{json.dumps(cap_header)}={json.dumps(CSK_GATEWAY_CAP_ENV)}" + "}"

        codex_flags.extend(
            [
                "-c", "features.enable_request_compression=false",
                "-c", 'model_provider="csk_local"',
                "-c", 'model_providers.csk_local.name="ManagedLocalModel"',
                "-c", f"model_providers.csk_local.base_url={json.dumps(base_url)}",
                "-c", 'model_providers.csk_local.wire_api="responses"',
                "-c", "model_providers.csk_local.requires_openai_auth=false",
                "-c", f"model_providers.csk_local.env_key={json.dumps(CSK_LOCAL_MODEL_KEY_ENV)}",
                "-c", f"model_providers.csk_local.env_http_headers={env_http_headers_toml}",
            ]
        )
        if not _codex_has_explicit_model_override(argv):
            codex_flags.extend(["-c", f"model={json.dumps(local_binding.model_id)}"])
        chosen_provider_id = "csk_local"
        for key_var in (
            "OPENAI_API_KEY",
            "CODEX_API_KEY",
            "OPENAI_BASE_URL",
            "CHATGPT_BASE_URL",
            "OPENAI_ORG_ID",
            "OPENAI_PROJECT",
            "AZURE_OPENAI_API_KEY",
            "AZURE_OPENAI_BASE_URL",
        ):
            out_env.pop(key_var, None)
            unset_keys.append(key_var)
        for pkey in ALL_12_PROXY_ENV_VARS:
            if pkey.upper() != "NO_PROXY":
                out_env.pop(pkey, None)
                unset_keys.append(pkey)
        out_env[CSK_GATEWAY_CAP_ENV] = cap_val
        out_env[CSK_LOCAL_MODEL_KEY_ENV] = LOCAL_MODEL_DUMMY_AUTH_TOKEN

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            local_binding.ca_bundle_path,
            session_dir=local_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        out_env.update(build_proxy_env(offline=offline))

    # Preserve or wire `-p csk-mcp` when requested or when csk-mcp.config.toml is present.
    want_mcp_profile = (
        codex_mcp_profile
        if codex_mcp_profile is not None
        else (home is not None and (home / "csk-mcp.config.toml").is_file())
    )
    if want_mcp_profile and not _codex_has_mcp_profile_flag(argv):
        codex_flags.extend(["-p", "csk-mcp"])

    # Help-gated `--no-daemon` (zero subprocess spawns in offline mode unless probe injected).
    pre_sep, _ = split_harness_options("codex_cli", argv[1:])
    if "--no-daemon" not in pre_sep and codex_supports_no_daemon(
        argv[0],
        help_probe=codex_help_probe,
        offline=offline,
    ):
        codex_flags.append("--no-daemon")

    insert_idx = _find_codex_insert_index(argv)
    out_argv = _insert_before_separator(argv, codex_flags, index=insert_idx, env_id="codex_cli")
    return AdaptedLaunch(
        env_id="codex_cli",
        mode=mode,
        argv=out_argv,
        env=out_env,
        unset_env=tuple(unset_keys),
        ca_bundle_path=ca_bundle_out,
        provider_id=chosen_provider_id,
        mapped_providers=mapped_all.get("codex_cli", {}),
        cleanup_callbacks=cleanup_callbacks,
    )


def _normalize_opencode_api_url(api_url: str, *, npm: str) -> str:
    """Append ``/v1`` for ``@ai-sdk/anthropic`` baseURLs when absent so requests hit ``/v1/messages``."""
    if npm != "@ai-sdk/anthropic":
        return api_url
    stripped = api_url.rstrip("/")
    if stripped.endswith("/v1"):
        return stripped
    return f"{stripped}/v1"


def _infer_opencode_mapped_npm(
    prov_key: str,
    entry: Mapping[str, Any],
    gw: gateway_config.GatewayProfile,
) -> str:
    explicit_npm = entry.get("npm")
    if isinstance(explicit_npm, str) and explicit_npm.strip():
        return explicit_npm.strip()
    if prov_key.lower() == "anthropic":
        return "@ai-sdk/anthropic"
    anth_prefix = gw.provider_prefixes.get("anthropic")
    if anth_prefix:
        ep_path = urllib.parse.urlsplit(str(entry["endpoint"])).path.rstrip("/")
        norm_anth = anth_prefix.rstrip("/")
        if ep_path == norm_anth or ep_path.startswith(norm_anth + "/"):
            return "@ai-sdk/anthropic"
    return "@ai-sdk/openai-compatible"


def _opencode_clustered_model_parts(tok: str) -> tuple[str, bool, str] | None:
    """Parse an OpenCode clustered short model flag (e.g. ``-cm``, ``-im``, ``-cm=prov/m``)."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) <= 2:
        return None
    head, sep, eq_val = tok.partition("=")
    body = head[1:]
    if len(body) <= 1 or body[-1] != "m":
        return None
    if all(ch.isalpha() and ch not in _OPENCODE_SHORT_VALUE_CHARS for ch in body[:-1]):
        return head, bool(sep), eq_val
    return None


def _opencode_is_clustered_non_model_value_flag(tok: str) -> bool:
    """Return True if ``tok`` is an OpenCode clustered short value flag ending in a non-``m`` value option."""
    if not tok.startswith("-") or tok.startswith("--") or len(tok) <= 2 or "=" in tok:
        return False
    body = tok[1:]
    if body[-1] not in (_OPENCODE_SHORT_VALUE_CHARS - {"m"}):
        return False
    return all(ch.isalpha() and ch not in _OPENCODE_SHORT_VALUE_CHARS for ch in body[:-1])


def _opencode_is_clustered_model_flag(tok: str) -> bool:
    """Return True if ``tok`` is an OpenCode clustered short model flag without inline ``=``."""
    parts = _opencode_clustered_model_parts(tok)
    return parts is not None and not parts[1]


def _opencode_first_subcommand(options: Sequence[str]) -> str | None:
    """Return the first positional subcommand token in pre-separator OpenCode options."""
    i = 0
    n = len(options)
    while i < n:
        tok = options[i]
        if tok in _OPENCODE_VALUE_FLAGS:
            i += 2
            continue
        if _opencode_is_clustered_model_flag(tok) or _opencode_is_clustered_non_model_value_flag(tok):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _validate_opencode_managed_flags(argv: Sequence[str]) -> None:
    """Reject forbidden OpenCode flags/subcommands (``--attach``, ``attach``, ``--auto``) under managed backends."""
    options, _ = split_harness_options("opencode", argv[1:])
    subcmd = _opencode_first_subcommand(options)
    if subcmd in _OPENCODE_FORBIDDEN_MANAGED_SUBCOMMANDS:
        raise ModelBackendError(
            "environment_native_flag_forbidden",
            f"opencode subcommand {subcmd!r} is forbidden under managed backend",
        )
    i = 0
    n = len(options)
    while i < n:
        tok = options[i]
        flag, has_eq, _ = tok.partition("=")
        if flag in {"--attach", "--auto"}:
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"opencode {flag} is forbidden under managed backend",
            )
        if not has_eq and tok in _OPENCODE_VALUE_FLAGS:
            i += 2
            continue
        if _opencode_is_clustered_model_flag(tok) or _opencode_is_clustered_non_model_value_flag(tok):
            i += 2
            continue
        i += 1


def _extract_opencode_argv_models(argv: Sequence[str]) -> list[str]:
    options, _ = split_harness_options("opencode", argv[1:])
    limit = 1 + len(options)
    found: list[str] = []
    i = 1
    while i < limit:
        tok = argv[i]
        if tok in {"--model", "-m"} and i + 1 < limit:
            found.append(argv[i + 1])
            i += 2
        elif tok.startswith(("--model=", "-m=")):
            found.append(tok.partition("=")[2])
            i += 1
        elif len(tok) > 2 and tok.startswith("-m") and not tok.startswith("--"):
            found.append(tok[2:])
            i += 1
        elif (clustered := _opencode_clustered_model_parts(tok)) is not None:
            _, has_eq, eq_val = clustered
            if has_eq:
                found.append(eq_val)
                i += 1
            elif i + 1 < limit:
                found.append(argv[i + 1])
                i += 2
            else:
                i += 1
        elif tok in _OPENCODE_VALUE_FLAGS or _opencode_is_clustered_non_model_value_flag(tok):
            i += 2
        else:
            i += 1
    return found


def _rewrite_opencode_argv_model(
    argv: list[str],
    provider_id_map: Mapping[str, str],
    *,
    local_opaque_id: str | None = None,
    local_model_id: str | None = None,
) -> tuple[list[str], str | None]:
    """Rewrite ``--model`` / ``-m`` ``<prov>/<m>`` tokens to ``<opaque_id>/<m>`` in place."""
    out = list(argv)
    options, _ = split_harness_options("opencode", out[1:])
    limit = 1 + len(options)
    matched_opaque: str | None = None

    def _rewrite_val(val: str) -> str:
        nonlocal matched_opaque
        if "/" not in val:
            return val
        prov, bare = val.split("/", 1)
        if not prov or not bare:
            return val
        if prov in provider_id_map:
            opaque = provider_id_map[prov]
            matched_opaque = opaque
            return f"{opaque}/{bare}"
        if local_opaque_id is not None and prov != local_opaque_id and (local_model_id is None or bare == local_model_id):
            matched_opaque = local_opaque_id
            return f"{local_opaque_id}/{bare}"
        return val

    i = 1
    while i < limit:
        tok = out[i]
        if tok in {"--model", "-m"} and i + 1 < limit:
            out[i + 1] = _rewrite_val(out[i + 1])
            i += 2
        elif tok.startswith(("--model=", "-m=")):
            flag, _, val = tok.partition("=")
            out[i] = f"{flag}={_rewrite_val(val)}"
            i += 1
        elif len(tok) > 2 and tok.startswith("-m") and not tok.startswith("--"):
            out[i] = f"-m{_rewrite_val(tok[2:])}"
            i += 1
        elif (clustered := _opencode_clustered_model_parts(tok)) is not None:
            head, has_eq, eq_val = clustered
            if has_eq:
                out[i] = f"{head}={_rewrite_val(eq_val)}"
                i += 1
            elif i + 1 < limit:
                out[i + 1] = _rewrite_val(out[i + 1])
                i += 2
            else:
                i += 1
        elif tok in _OPENCODE_VALUE_FLAGS or _opencode_is_clustered_non_model_value_flag(tok):
            i += 2
        else:
            i += 1
    return out, matched_opaque


def _opencode_build_provider_entry(
    *,
    npm: str,
    api_url: str,
    cap_header: str,
    cap_val: str,
    whitelist: Sequence[str],
    name: str | None = None,
    api_key: str | None = None,
    per_model_api: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    validate_opencode_chatgpt_base_url(api_url, context=f"opencode.{name or 'provider'}.api")
    effective_api_url = _normalize_opencode_api_url(api_url, npm=npm)
    validate_opencode_chatgpt_base_url(effective_api_url, context=f"opencode.{name or 'provider'}.api")
    options: dict[str, Any] = {
        "baseURL": effective_api_url,
        "headers": {cap_header: cap_val},
    }
    if api_key is not None:
        options["apiKey"] = api_key
    models_obj: dict[str, Any] = {}
    unique_whitelist: list[str] = []
    seen: set[str] = set()
    for mid in whitelist:
        if not mid or mid in seen:
            continue
        seen.add(mid)
        unique_whitelist.append(mid)
        raw_model_api = per_model_api.get(mid, api_url) if per_model_api else api_url
        validate_opencode_chatgpt_base_url(raw_model_api, context=f"opencode.models.{mid}.provider.api")
        model_api = _normalize_opencode_api_url(raw_model_api, npm=npm)
        validate_opencode_chatgpt_base_url(model_api, context=f"opencode.models.{mid}.provider.api")
        models_obj[mid] = {
            "id": mid,
            "name": mid,
            "provider": {
                "npm": npm,
                "api": model_api,
            },
        }
    entry: dict[str, Any] = {
        "npm": npm,
        "api": effective_api_url,
        "options": options,
        "headers": {cap_header: cap_val},
        "whitelist": unique_whitelist,
        "models": models_obj,
    }
    if name is not None:
        entry["name"] = name
    return entry


def _adapt_opencode_direct(
    argv: list[str],
    env: dict[str, str],
    *,
    home: Path | None,
    state_dir: Path | None,
    session_dir: Path | None,
    cleanup_callbacks: list[Callable[[], None]],
    real_xdg_data_home: Path | None = None,
    offline: bool = False,
    tier2_sandbox: bool = False,
    sandboxed_bypass: bool = False,
    slot_tag: str | None = None,
) -> AdaptedLaunch:
    """Direct-mode OpenCode adaptation when Tier 2 sandbox or ``sandboxed_bypass`` is active.

    Preserves ``len(argv)`` unchanged (never adds CLI flags) while injecting
    auto-approve permission config into ``OPENCODE_CONFIG_CONTENT`` under
    ``sandboxed_bypass`` and isolating ``XDG_DATA_HOME`` without host symlinks
    under ``tier2_sandbox``.
    """
    out_env = dict(env)
    merged_config: dict[str, Any] | None = None
    if sandboxed_bypass:
        existing_content_raw = out_env.get("OPENCODE_CONFIG_CONTENT")
        merged_config = {}
        if existing_content_raw:
            try:
                parsed_existing = protocol_json.loads(existing_content_raw)
            except protocol_json.ProtocolJSONError as exc:
                raise ModelBackendError("gateway_config_invalid", "invalid existing OPENCODE_CONFIG_CONTENT") from exc
            if not isinstance(parsed_existing, dict):
                raise ModelBackendError("gateway_config_invalid", "existing OPENCODE_CONFIG_CONTENT must be an object")
            merged_config = dict(parsed_existing)
        merged_config.pop("providers", None)
        merged_config["permission"] = {"*": "allow"}
        out_env["OPENCODE_CONFIG_CONTENT"] = json.dumps(merged_config, sort_keys=True, separators=(",", ":"))

    resolved_xdg: Path | None = None
    if tier2_sandbox or slot_tag is not None:
        if home is not None:
            iso_xdg_data = home / ".csk-xdg-data"
        elif state_dir is not None:
            iso_xdg_data = state_dir / "xdg-data"
        else:
            iso_xdg_data = _prepare_session_dir(session_dir, cleanup_callbacks) / "xdg-data"
        resolved_xdg = isolate_opencode_xdg_data_home(
            iso_xdg_data,
            real_xdg_data_home=real_xdg_data_home,
            raw_env=env,
            offline=offline,
            tier2_sandbox=True,
        )
        out_env["XDG_DATA_HOME"] = str(resolved_xdg)

    metadata: dict[str, Any] = {}
    if merged_config is not None:
        metadata["opencode_config"] = merged_config
    if resolved_xdg is not None:
        metadata["xdg_data_home"] = str(resolved_xdg)
    return AdaptedLaunch(
        env_id="opencode",
        mode="direct",
        argv=list(argv),
        env=out_env,
        cleanup_callbacks=cleanup_callbacks,
        metadata=metadata,
    )


def _adapt_opencode(
    argv: list[str],
    env: dict[str, str],
    *,
    home: Path | None,
    state_dir: Path | None,
    project_dir: Path | None,
    gateway_binding: GatewaySessionBinding | None,
    local_binding: LocalModelBinding | None,
    profile_providers: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    cleanup_callbacks: list[Callable[[], None]],
    selected_model: str | None = None,
    harness_version: str | None = None,
    opencode_version_probe: Callable[[str], str | None] | None = None,
    opencode_models: Mapping[str, Sequence[str]] | None = None,
    real_xdg_data_home: Path | None = None,
    tier2_sandbox: bool = False,
    sandboxed_bypass: bool = False,
    slot_tag: str | None = None,
) -> AdaptedLaunch:
    # 1. Pre-flight repo config gate and managed flag/subcommand guard BEFORE spawn.
    check_opencode_repo_config_gate(project_dir)
    _validate_opencode_managed_flags(argv)

    out_env = dict(env)
    # Explicitly unset OPENCODE_EXPERIMENTAL_WEBSOCKETS so WebSocket transport cannot bypass :p1.
    out_env.pop("OPENCODE_EXPERIMENTAL_WEBSOCKETS", None)
    unset_keys: list[str] = ["OPENCODE_EXPERIMENTAL_WEBSOCKETS"]

    # Preserve existing OPENCODE_CONFIG_CONTENT (e.g., mcp / csk-mail), stripping legacy plural "providers".
    existing_content_raw = out_env.get("OPENCODE_CONFIG_CONTENT")
    merged_config: dict[str, Any] = {}
    if existing_content_raw:
        try:
            parsed_existing = protocol_json.loads(existing_content_raw)
        except protocol_json.ProtocolJSONError as exc:
            raise ModelBackendError("gateway_config_invalid", "invalid existing OPENCODE_CONFIG_CONTENT") from exc
        if not isinstance(parsed_existing, dict):
            raise ModelBackendError("gateway_config_invalid", "existing OPENCODE_CONFIG_CONTENT must be an object")
        merged_config = dict(parsed_existing)
    merged_config.pop("providers", None)

    providers_section: dict[str, Any] = {}
    ca_bundle_out: Path | None = None
    mapped_all: dict[str, dict[str, dict[str, Any]]] = {}
    provider_id_map: dict[str, str] = {}
    allocated_opaque_ids: list[str] = []
    opaque_provider_id: str | None = None
    out_argv = list(argv)
    detected_version: str | None = None
    mode: BackendMode

    if gateway_binding is not None:
        mode = "gateway"
        _validate_live_gateway_binding(gateway_binding)
        gw = gateway_binding.gateway
        offline = gateway_binding.offline

        # 2. Enforce qualified gateway build (1.18.30); refuse unqualified 2.x fail-closed.
        detected_version = verify_opencode_gateway_version(
            argv[0],
            harness_version=harness_version,
            version_probe=opencode_version_probe,
            offline=offline,
        )

        # 3. Map profile.providers (fail-closed network_route_conflict on unmapped external URLs).
        mapped_all = map_profile_providers_for_gateway(
            gw,
            profile_providers,
            local_proxy_base_url=gateway_binding.proxy_base_url,
        )
        mapped_oc = mapped_all.get("opencode", {})

        # 4. Validate all gateway prefixes against ChatGPT /v1/responses & /chat/completions ban.
        for pkey, pprefix in gw.provider_prefixes.items():
            validate_opencode_chatgpt_base_url(pprefix, context=f"gateway.provider_prefixes.{pkey}")

        cap_header = gateway_binding.capability_header
        cap_val = gateway_binding.effective_proxy_cap
        requested_models: list[str] = _extract_opencode_argv_models(argv)
        if selected_model:
            requested_models.append(selected_model)

        is_brokered = gateway_binding.is_brokered_placeholder
        if is_brokered:
            oc_scrub_vars = set(PI_AMBIENT_AUTH_ENV_VARS) | {
                "OPENAI_API_KEY",
                "ANTHROPIC_API_KEY",
                "GEMINI_API_KEY",
                "OPENROUTER_API_KEY",
                "OPENCODE_API_KEY",
            }
            for _pid, _pentry in mapped_oc.items():
                mapped_env_name = _pentry.get("env_name")
                if isinstance(mapped_env_name, str) and mapped_env_name:
                    oc_scrub_vars.add(mapped_env_name)
            oc_scrub_upper = {k.upper() for k in oc_scrub_vars}
            for env_k in list(out_env.keys()):
                if env_k.upper() in oc_scrub_upper:
                    out_env.pop(env_k, None)
            for amb_key in sorted(oc_scrub_vars):
                if amb_key not in unset_keys:
                    unset_keys.append(amb_key)

        # (b) OAuth-bound built-in providers (`openai`, `anthropic`) on 1.18.30 when subscription mode.
        oauth_keys = ("openai", "anthropic")
        if gateway_binding.auth_mode == "subscription":
            for builtin_id in oauth_keys:
                prefix = gw.provider_prefixes.get(builtin_id)
                if not prefix:
                    continue
                pinned_npm = DEFAULT_OPENCODE_NPM_BY_PROVIDER[builtin_id]
                pinned_api = f"{gateway_binding.proxy_base_url}{prefix}"
                wl: list[str] = list(
                    opencode_models[builtin_id]
                    if opencode_models and builtin_id in opencode_models
                    else DEFAULT_OPENCODE_OAUTH_MODELS[builtin_id]
                )
                for req_m in requested_models:
                    if req_m.startswith(builtin_id + "/"):
                        bare_sel = req_m.split("/", 1)[1]
                        if bare_sel and bare_sel not in wl:
                            wl.append(bare_sel)
                builtin_api_key: str | None = None
                if is_brokered:
                    builtin_api_key = gateway_binding.placeholder_for_prefix(prefix)
                    if not builtin_api_key:
                        raise ModelBackendError(
                            "gateway_session_required",
                            f"brokered_placeholder session is missing placeholder for opencode provider {builtin_id!r} prefix {prefix!r}",
                        )
                providers_section[builtin_id] = _opencode_build_provider_entry(
                    npm=pinned_npm,
                    api_url=pinned_api,
                    cap_header=cap_header,
                    cap_val=cap_val,
                    whitelist=wl,
                    api_key=builtin_api_key,
                )

        # (a) Custom / API-key / non-OAuth providers grouped by distinct (env_name, npm, placeholder_prefix)
        # tuple so credentials, placeholders, and AI SDK wire dialects never bleed across providers.
        custom_groups: dict[tuple[str | None, str, str | None], dict[str, Any]] = {}

        def _ensure_custom_group(
            env_name: str | None,
            npm: str,
            placeholder_prefix: str | None = None,
        ) -> dict[str, Any]:
            gkey = (env_name, npm, placeholder_prefix)
            grp = custom_groups.get(gkey)
            if grp is None:
                grp = {
                    "env_name": env_name,
                    "npm": npm,
                    "placeholder_prefix": placeholder_prefix,
                    "placeholder_value": None,
                    "base_url": None,
                    "models": [],
                    "per_model_api": {},
                    "source_keys": [],
                    "is_profile_mapped": False,
                }
                custom_groups[gkey] = grp
            return grp

        if mapped_oc:
            for prov_key, entry in sorted(mapped_oc.items()):
                ep = str(entry["endpoint"])
                validate_opencode_chatgpt_base_url(ep, context=f"profile.providers.opencode.{prov_key}")
                env_name = str(entry["env_name"])
                if not _ENV_NAME_RE.fullmatch(env_name):
                    raise ModelBackendError("gateway_config_invalid", f"invalid opencode env_name {env_name!r}")
                entry_npm = _infer_opencode_mapped_npm(prov_key, entry, gw)
                if is_brokered:
                    matched_pfx = _match_mapped_endpoint_prefix(gw, ep, gateway_binding.proxy_base_url)
                    entry_ph = gateway_binding.placeholder_for_prefix(matched_pfx)
                    if not entry_ph:
                        raise ModelBackendError(
                            "gateway_session_required",
                            f"brokered_placeholder session is missing placeholder for opencode provider {prov_key!r} prefix {matched_pfx!r}",
                        )
                    out_env.pop(env_name, None)
                    if env_name not in unset_keys:
                        unset_keys.append(env_name)
                    grp = _ensure_custom_group(None, entry_npm, matched_pfx)
                    grp["placeholder_value"] = entry_ph
                else:
                    grp = _ensure_custom_group(env_name, entry_npm)
                grp["is_profile_mapped"] = True
                if grp["base_url"] is None:
                    grp["base_url"] = ep
                grp["source_keys"].append(prov_key)
                for mid_raw in entry.get("models", ()):
                    mid = str(mid_raw)
                    existing_ep = grp["per_model_api"].get(mid)
                    if existing_ep is not None and existing_ep != ep:
                        raise ModelBackendError(
                            "gateway_config_invalid",
                            f"conflicting endpoints for opencode model {mid!r} under env_name {env_name!r}",
                        )
                    grp["models"].append(mid)
                    grp["per_model_api"][mid] = ep

        if gateway_binding.auth_mode == "api_key":
            if is_brokered and not mapped_oc and gw.provider_prefixes:
                for pkey, pprefix in sorted(gw.provider_prefixes.items()):
                    ep = f"{gateway_binding.proxy_base_url}{pprefix}"
                    api_npm = (
                        "@ai-sdk/anthropic"
                        if pkey == "anthropic"
                        else ("@ai-sdk/openai" if pkey == "openai" else "@ai-sdk/openai-compatible")
                    )
                    ph_val = gateway_binding.placeholder_for_prefix(pprefix)
                    if not ph_val:
                        raise ModelBackendError(
                            "gateway_session_required",
                            f"brokered_placeholder session is missing placeholder for opencode prefix {pprefix!r}",
                        )
                    grp = _ensure_custom_group(None, api_npm, _normalize_placeholder_prefix(pprefix))
                    grp["placeholder_value"] = ph_val
                    grp["base_url"] = ep
                    grp["source_keys"].append(pkey)
                    if opencode_models and pkey in opencode_models:
                        grp["models"].extend(opencode_models[pkey])
                    elif pkey in DEFAULT_OPENCODE_OAUTH_MODELS:
                        grp["models"].extend(DEFAULT_OPENCODE_OAUTH_MODELS[pkey])
                    else:
                        grp["models"].append(f"{pkey}-default")
            else:
                primary_key = (
                    "openai"
                    if "openai" in gw.provider_prefixes
                    else ("anthropic" if "anthropic" in gw.provider_prefixes else next(iter(sorted(gw.provider_prefixes)), None))
                )
                if primary_key is not None and not mapped_oc:
                    ep = f"{gateway_binding.proxy_base_url}{gw.provider_prefixes[primary_key]}"
                    api_npm = "@ai-sdk/anthropic" if primary_key == "anthropic" else "@ai-sdk/openai-compatible"
                    env_name_opt = gateway_binding.api_key_env
                    if env_name_opt is not None and not _ENV_NAME_RE.fullmatch(env_name_opt):
                        raise ModelBackendError("gateway_config_invalid", f"invalid opencode api_key_env {env_name_opt!r}")
                    grp = _ensure_custom_group(env_name_opt, api_npm)
                    grp["base_url"] = ep
                    grp["source_keys"].append(primary_key)
                    if opencode_models and primary_key in opencode_models:
                        grp["models"].extend(opencode_models[primary_key])
                    elif primary_key in DEFAULT_OPENCODE_OAUTH_MODELS:
                        grp["models"].extend(DEFAULT_OPENCODE_OAUTH_MODELS[primary_key])
        else:
            # Non-OAuth prefixes (e.g., openrouter / custom) bind under their own custom group.
            for pkey, pprefix in sorted(gw.provider_prefixes.items()):
                if pkey in oauth_keys:
                    continue
                ep = f"{gateway_binding.proxy_base_url}{pprefix}"
                if is_brokered:
                    ph_val = gateway_binding.placeholder_for_prefix(pprefix)
                    if not ph_val:
                        raise ModelBackendError(
                            "gateway_session_required",
                            f"brokered_placeholder session is missing placeholder for opencode prefix {pprefix!r}",
                        )
                    grp = _ensure_custom_group(None, "@ai-sdk/openai-compatible", _normalize_placeholder_prefix(pprefix))
                    grp["placeholder_value"] = ph_val
                else:
                    grp = _ensure_custom_group(None, "@ai-sdk/openai-compatible")
                if grp["base_url"] is None:
                    grp["base_url"] = ep
                grp["source_keys"].append(pkey)
                extra_wl = list(opencode_models[pkey]) if opencode_models and pkey in opencode_models else [f"{pkey}-default"]
                for mid in extra_wl:
                    grp["models"].append(mid)
                    grp["per_model_api"][mid] = ep

        if (
            is_brokered
            and not providers_section
            and not custom_groups
            and not gw.provider_prefixes
            and (gateway_binding.offline or "/" in gateway_binding.placeholders)
        ):
            root_ph = gateway_binding.placeholder_for_prefix("/")
            if not root_ph:
                raise ModelBackendError(
                    "gateway_session_required",
                    "brokered_placeholder session is missing root '/' placeholder for opencode",
                )
            root_npm = (
                "@ai-sdk/anthropic"
                if gateway_binding.placeholder_wire_headers.get("/") == "x-api-key"
                else "@ai-sdk/openai-compatible"
            )
            grp = _ensure_custom_group(None, root_npm, "/")
            grp["placeholder_value"] = root_ph
            grp["base_url"] = gateway_binding.proxy_base_url
            grp["source_keys"].append("default")
            grp["models"].append("default")

        multi_group = len(custom_groups) > 1
        ordered_groups = sorted(custom_groups.items(), key=lambda kv: (kv[0][0] or "", kv[0][1], kv[0][2] or ""))
        for (env_name_opt, grp_npm, ph_pfx), grp in ordered_groups:
            if multi_group:
                slot_key = (
                    f"gw:{env_name_opt or ''}:{grp_npm}:{ph_pfx}"
                    if ph_pfx is not None
                    else f"gw:{env_name_opt or ''}:{grp_npm}"
                )
            else:
                slot_key = None
            gid = get_or_create_opencode_provider_id(home, kind="gw", offline=offline, slot_key=slot_key)
            allocated_opaque_ids.append(gid)
            for skey in grp["source_keys"]:
                provider_id_map[skey] = gid
            grp_models: list[str] = list(grp["models"])
            for req_m in requested_models:
                if "/" in req_m:
                    req_prov, req_bare = req_m.split("/", 1)
                    if req_bare and (
                        req_prov == gid
                        or (not grp["is_profile_mapped"] and req_prov in grp["source_keys"])
                    ):
                        if req_bare not in grp_models:
                            grp_models.append(req_bare)
            if not grp_models:
                grp_models.append("default")
            if grp["placeholder_value"] is not None:
                grp_api_key: str | None = str(grp["placeholder_value"])
            else:
                grp_api_key = ("{env:" + env_name_opt + "}") if env_name_opt else None
            providers_section[gid] = _opencode_build_provider_entry(
                npm=grp_npm,
                api_url=str(grp["base_url"]),
                cap_header=cap_header,
                cap_val=cap_val,
                whitelist=grp_models,
                name="ManagedGateway",
                api_key=grp_api_key,
                per_model_api=grp["per_model_api"],
            )

        if not providers_section:
            raise ModelBackendError(
                "gateway_dialect_unsupported",
                f"gateway {gw.id!r} declares no OpenCode-compatible provider_prefixes",
            )

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            gw.ca_bundle_path,
            session_dir=gateway_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        proxy_env = build_proxy_env(
            connect_host=gateway_binding.connect_host,
            connect_port=gateway_binding.connect_port,
            connect_cap=gateway_binding.connect_cap,
            internal_no_proxy_suffixes=gateway_binding.internal_no_proxy_suffixes,
            include_empty_unused=False,
            node_use_env_proxy=True,
            offline=offline,
            offline_connect_active=gateway_binding.connect_active,
        )
        out_env.update(proxy_env)

        # Rewrite any CLI --model / -m `<prov>/<m>` referencing a remapped opaque provider.
        out_argv, argv_opaque = _rewrite_opencode_argv_model(argv, provider_id_map)
        selected_opaque: str | None = argv_opaque

        # Do NOT force model/small_model in gateway mode unless caller explicitly selected one.
        if selected_model:
            effective_model = selected_model
            if "/" in selected_model:
                sel_prov, sel_bare = selected_model.split("/", 1)
                if sel_prov in provider_id_map and sel_bare:
                    target_gid = provider_id_map[sel_prov]
                    target_wl = providers_section[target_gid]["whitelist"]
                    if sel_bare in target_wl:
                        effective_model = f"{target_gid}/{sel_bare}"
                        selected_opaque = target_gid
                elif sel_prov in allocated_opaque_ids:
                    selected_opaque = sel_prov
            merged_config["model"] = effective_model

        opaque_provider_id = selected_opaque or (allocated_opaque_ids[0] if allocated_opaque_ids else None)
    else:
        assert local_binding is not None
        mode = "local"
        _validate_live_local_binding(local_binding)
        offline = local_binding.offline
        if "openai_completions" in local_binding.dialects or "openai_chat" in local_binding.dialects:
            dialect_key = (
                "openai_chat"
                if "openai_chat" in local_binding.dialects
                and (
                    "openai_chat" in local_binding.dialect_prefixes
                    or "openai_completions" not in local_binding.dialects
                )
                else "openai_completions"
            )
            prefix = local_binding.prefix_for_dialect(dialect_key, default="/v1")
            local_npm = "@ai-sdk/openai-compatible"
        elif "openai_responses" in local_binding.dialects:
            prefix = local_binding.prefix_for_dialect("openai_responses", default="/v1")
            local_npm = "@ai-sdk/openai"
        elif "anthropic" in local_binding.dialects:
            prefix = local_binding.prefix_for_dialect("anthropic", default="")
            local_npm = "@ai-sdk/anthropic"
        else:
            raise ModelBackendError(
                "local_model_dialect_unsupported",
                f"local model {local_binding.model_id!r} exposes no OpenCode-compatible dialect",
            )
        base_url = f"{local_binding.proxy_base_url}{prefix}"
        opaque_provider_id = get_or_create_opencode_provider_id(home, kind="local", offline=offline)
        providers_section[opaque_provider_id] = _opencode_build_provider_entry(
            npm=local_npm,
            api_url=base_url,
            cap_header=local_binding.capability_header,
            cap_val=local_binding.effective_proxy_cap,
            whitelist=[local_binding.model_id],
            name="ManagedLocalModel",
            api_key=LOCAL_MODEL_DUMMY_AUTH_TOKEN,
        )
        qualified_local_model = f"{opaque_provider_id}/{local_binding.model_id}"
        merged_config["model"] = qualified_local_model
        merged_config["small_model"] = qualified_local_model
        out_argv, _ = _rewrite_opencode_argv_model(
            argv,
            {},
            local_opaque_id=opaque_provider_id,
            local_model_id=local_binding.model_id,
        )

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            local_binding.ca_bundle_path,
            session_dir=local_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)
        out_env.update(build_proxy_env(offline=offline))

    merged_config["provider"] = providers_section
    merged_config["enabled_providers"] = sorted(providers_section.keys())
    if sandboxed_bypass:
        merged_config["permission"] = {"*": "allow"}
    out_env["OPENCODE_CONFIG_CONTENT"] = json.dumps(merged_config, sort_keys=True, separators=(",", ":"))

    # Isolate XDG_DATA_HOME per profile. Under Tier 2 sandbox or profile slots,
    # place it inside the writable managed home and disable host symlinks.
    if (tier2_sandbox or slot_tag is not None) and home is not None:
        iso_xdg_data = home / ".csk-xdg-data"
    elif state_dir is not None:
        iso_xdg_data = state_dir / "xdg-data"
    elif home is not None:
        iso_xdg_data = home / ".csk-xdg-data"
    else:
        iso_xdg_data = _prepare_session_dir(
            gateway_binding.session_dir if gateway_binding is not None else (local_binding.session_dir if local_binding is not None else None),
            cleanup_callbacks,
        ) / "xdg-data"
    resolved_xdg = isolate_opencode_xdg_data_home(
        iso_xdg_data,
        real_xdg_data_home=real_xdg_data_home,
        raw_env=env,
        offline=offline,
        tier2_sandbox=bool(tier2_sandbox or slot_tag is not None),
    )
    out_env["XDG_DATA_HOME"] = str(resolved_xdg)

    # CRITICAL INVARIANT: never add argv flags for opencode (keeps len(cmd) == 1 for agent_opencode.py!).
    return AdaptedLaunch(
        env_id="opencode",
        mode=mode,
        argv=out_argv,
        env=out_env,
        unset_env=tuple(unset_keys),
        ca_bundle_path=ca_bundle_out,
        provider_id=opaque_provider_id,
        mapped_providers=mapped_all.get("opencode", {}),
        cleanup_callbacks=cleanup_callbacks,
        metadata={
            "opencode_version": detected_version,
            "opencode_config": merged_config,
            "opencode_provider_id_map": dict(provider_id_map),
            "xdg_data_home": str(resolved_xdg),
        },
    )


def _pi_disabled_provider_entry() -> dict[str, Any]:
    return {
        "baseUrl": _PI_DISABLED_BASE_URL,
        "apiKey": _PI_DISABLED_API_KEY,
        "api": "openai-completions",
        "disabled": True,
        "models": [],
    }


def _pi_token_is_approve_flag(tok: str) -> bool:
    """Return True if ``tok`` is ``--approve``, ``-a``, or a bundled short cluster containing ``a``."""
    flag, _, _ = tok.partition("=")
    if flag in {"--approve", "-a"}:
        return True
    if flag.startswith("-") and not flag.startswith("--") and len(flag) > 2:
        if flag in _PI_SAFE_NEGATED_SHORT_FLAGS:
            return False
        if flag[:2] in {"-n", "-t", "-e"} or flag.startswith("-xt"):
            return False
        if "a" in flag[1:]:
            return True
    return False


def _check_pi_approve_flags(argv: Sequence[str]) -> None:
    """Reject ``--approve``, ``-a``, and bundled short-option clusters containing ``a`` before ``--``."""
    pre_sep, _ = split_harness_options("pi", argv[1:])
    i = 0
    while i < len(pre_sep):
        tok = pre_sep[i]
        if _pi_token_is_approve_flag(tok):
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"pi approval override flag {tok!r} is forbidden",
            )
        if tok in _PI_VALUE_FLAGS and i + 1 < len(pre_sep) and not pre_sep[i + 1].startswith("-"):
            i += 2
            continue
        i += 1


def _validate_pi_managed_flags(argv: Sequence[str], enabled_providers: frozenset[str]) -> None:
    """Enforce ``pi`` flag restrictions under active gateway/local routing."""
    pre_sep, _ = split_harness_options("pi", argv[1:])
    i = 0
    while i < len(pre_sep):
        tok = pre_sep[i]
        if _pi_token_is_approve_flag(tok):
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"pi approval override flag {tok!r} is forbidden",
            )
        flag, has_eq, val = tok.partition("=")
        if flag == "--api-key":
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                "pi --api-key is forbidden under managed backend",
            )
        if flag == "--provider":
            if has_eq:
                prov_val = val
                step = 1
            elif i + 1 < len(pre_sep):
                prov_val = pre_sep[i + 1]
                step = 2
            else:
                prov_val = ""
                step = 1
            if not prov_val or prov_val not in enabled_providers:
                raise ModelBackendError(
                    "environment_provider_override_forbidden",
                    f"pi --provider {prov_val!r} is not mapped by the active managed backend",
                )
            i += step
            continue
        if tok in _PI_VALUE_FLAGS and i + 1 < len(pre_sep) and not pre_sep[i + 1].startswith("-"):
            i += 2
            continue
        i += 1


def _adapt_pi(
    argv: list[str],
    env: dict[str, str],
    *,
    home: Path | None,
    state_dir: Path | None,
    gateway_binding: GatewaySessionBinding | None,
    local_binding: LocalModelBinding | None,
    profile_providers: Mapping[str, Mapping[str, Mapping[str, Any]]] | None,
    cleanup_callbacks: list[Callable[[], None]],
    pi_models: Mapping[str, Sequence[str]] | None = None,
    pi_extra_strings: Mapping[str, str] | None = None,
    pi_providers_probe: Callable[[str], Sequence[str] | str | None] | None = None,
) -> AdaptedLaunch:
    # Reject forbidden approve flags immediately before writing any files.
    _check_pi_approve_flags(argv)

    # Validate any extra untrusted config strings before constructing models.json.
    if pi_extra_strings:
        for k, v in pi_extra_strings.items():
            validate_pi_untrusted_string(k, context="extra_config.key")
            validate_pi_untrusted_string(v, context=f"extra_config.{k}")

    out_env = dict(env)
    ca_bundle_out: Path | None = None
    mapped_all: dict[str, dict[str, dict[str, Any]]] = {}
    providers_doc: dict[str, Any] = {pid: _pi_disabled_provider_entry() for pid in PI_BUILTIN_PROVIDERS}
    cap_ref = f"${{{CSK_GATEWAY_CAP_ENV}}}"
    mode: BackendMode
    offline = gateway_binding.offline if gateway_binding is not None else (
        local_binding.offline if local_binding is not None else False
    )

    # Dynamically merge installed pi built-in providers when available (never during offline check).
    discovered_providers: Sequence[str] = ()
    if pi_providers_probe is not None:
        raw_discovered = pi_providers_probe(argv[0])
        if isinstance(raw_discovered, str):
            discovered_providers = parse_pi_list_models_providers(raw_discovered)
        elif raw_discovered is not None:
            discovered_providers = tuple(
                slug for slug in raw_discovered if isinstance(slug, str) and _PI_PROVIDER_SLUG_RE.fullmatch(slug)
            )
    elif not offline:
        discovered_providers = probe_pi_providers(argv[0])
    for dyn_pid in discovered_providers:
        if dyn_pid not in providers_doc:
            providers_doc[dyn_pid] = _pi_disabled_provider_entry()

    enabled_pi_providers: set[str] = set()
    allowed_pi_env_names: set[str] = set()

    if gateway_binding is not None:
        mode = "gateway"
        _validate_live_gateway_binding(gateway_binding)
        gw = gateway_binding.gateway
        cap_header = validate_pi_untrusted_string(gateway_binding.capability_header, context="capability_header")
        cap_val = gateway_binding.effective_proxy_cap

        mapped_all = map_profile_providers_for_gateway(
            gw,
            profile_providers,
            local_proxy_base_url=gateway_binding.proxy_base_url,
        )
        mapped_pi = mapped_all.get("pi", {})

        # Map built-in pi providers backed by gateway.provider_prefixes.
        builtin_map: tuple[tuple[str, tuple[str, ...], str], ...] = (
            ("anthropic", ("anthropic",), "anthropic-messages"),
            ("openai", ("openai",), "openai-responses"),
            ("openai-codex", ("chatgpt_codex", "codex", "openai"), "openai-responses"),
            ("openrouter", ("openrouter",), "openai-completions"),
        )
        enabled_count = 0
        for pi_prov, gw_keys, api_kind in builtin_map:
            chosen_key: str | None = None
            prefix: str | None = None
            for candidate_key in gw_keys:
                cand_prefix = gw.provider_prefixes.get(candidate_key)
                if cand_prefix:
                    chosen_key = candidate_key
                    prefix = cand_prefix
                    break
            if not prefix or chosen_key is None:
                continue
            validate_pi_untrusted_string(prefix, context=f"provider_prefixes.{chosen_key}")
            base_url = f"{gateway_binding.proxy_base_url}{prefix}"
            model_list = (
                list(pi_models[pi_prov])
                if pi_models and pi_prov in pi_models
                else list(DEFAULT_PI_MODELS_BY_PROVIDER.get(pi_prov, ()))
            )
            models_entries: list[dict[str, Any]] = []
            for mid in model_list:
                clean_mid = validate_pi_untrusted_string(mid, context=f"models.{pi_prov}")
                models_entries.append({"id": clean_mid, "name": clean_mid})
            entry_doc: dict[str, Any] = {
                "baseUrl": base_url,
                "api": api_kind,
                "headers": {cap_header: cap_ref},
                "models": models_entries,
            }
            if gateway_binding.is_brokered_placeholder:
                ph_val = gateway_binding.placeholder_for_prefix(prefix)
                if not ph_val:
                    raise ModelBackendError(
                        "gateway_session_required",
                        f"brokered_placeholder session is missing placeholder for pi provider {pi_prov!r} prefix {prefix!r}",
                    )
                entry_doc["apiKey"] = validate_pi_untrusted_string(ph_val, context=f"placeholder.{pi_prov}")
            providers_doc[pi_prov] = entry_doc
            enabled_pi_providers.add(pi_prov)
            enabled_count += 1

        # Add mapped profile.providers["pi"] entries.
        scrubbed_custom_pi_env_names: set[str] = set()
        for prov_id, entry in sorted(mapped_pi.items()):
            clean_pid = validate_pi_untrusted_string(prov_id, context="profile.provider_id")
            ep = validate_pi_untrusted_string(str(entry["endpoint"]), context=f"profile.{clean_pid}.endpoint")
            env_name = str(entry["env_name"])
            if not _ENV_NAME_RE.fullmatch(env_name):
                raise ModelBackendError("gateway_config_invalid", f"invalid pi provider env_name {env_name!r}")
            models_entries = []
            for mid in entry.get("models", ()):
                clean_mid = validate_pi_untrusted_string(str(mid), context=f"profile.{clean_pid}.model")
                models_entries.append({"id": clean_mid, "name": clean_mid})
            if gateway_binding.is_brokered_placeholder:
                scrubbed_custom_pi_env_names.add(env_name)
                matched_pfx = _match_mapped_endpoint_prefix(gw, ep, gateway_binding.proxy_base_url)
                entry_ph = gateway_binding.placeholder_for_prefix(matched_pfx)
                if not entry_ph:
                    raise ModelBackendError(
                        "gateway_session_required",
                        f"brokered_placeholder session is missing placeholder for pi provider {clean_pid!r} prefix {matched_pfx!r}",
                    )
                pi_api_key = validate_pi_untrusted_string(entry_ph, context=f"placeholder.{clean_pid}")
            else:
                allowed_pi_env_names.add(env_name)
                pi_api_key = f"${{{env_name}}}"
            providers_doc[clean_pid] = {
                "baseUrl": ep,
                "apiKey": pi_api_key,
                "api": "openai-completions",
                "headers": {cap_header: cap_ref},
                "models": models_entries,
            }
            enabled_pi_providers.add(clean_pid)
            enabled_count += 1

        if (
            enabled_count == 0
            and gateway_binding.is_brokered_placeholder
            and not gw.provider_prefixes
            and (gateway_binding.offline or "/" in gateway_binding.placeholders)
        ):
            root_ph = gateway_binding.placeholder_for_prefix("/")
            if not root_ph:
                raise ModelBackendError(
                    "gateway_session_required",
                    "brokered_placeholder session is missing root '/' placeholder for pi",
                )
            root_is_anth = gateway_binding.placeholder_wire_headers.get("/") == "x-api-key"
            root_prov = "anthropic" if root_is_anth else "openai"
            root_api = "anthropic-messages" if root_is_anth else "openai-responses"
            model_list = (
                list(pi_models[root_prov])
                if pi_models and root_prov in pi_models
                else list(DEFAULT_PI_MODELS_BY_PROVIDER.get(root_prov, ()))
            )
            models_entries = [
                {"id": validate_pi_untrusted_string(mid, context=f"models.{root_prov}"), "name": mid}
                for mid in model_list
            ]
            providers_doc[root_prov] = {
                "baseUrl": gateway_binding.proxy_base_url,
                "apiKey": validate_pi_untrusted_string(root_ph, context=f"placeholder.{root_prov}"),
                "api": root_api,
                "headers": {cap_header: cap_ref},
                "models": models_entries,
            }
            enabled_pi_providers.add(root_prov)
            enabled_count += 1

        if enabled_count == 0:
            raise ModelBackendError(
                "gateway_dialect_unsupported",
                f"gateway {gw.id!r} declares no pi-compatible provider_prefixes",
            )

        _validate_pi_managed_flags(argv, frozenset(enabled_pi_providers))

        out_env[CSK_GATEWAY_CAP_ENV] = cap_val
        out_env["NODE_USE_ENV_PROXY"] = "1"

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            gw.ca_bundle_path,
            session_dir=gateway_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        proxy_env = build_proxy_env(
            connect_host=gateway_binding.connect_host,
            connect_port=gateway_binding.connect_port,
            connect_cap=gateway_binding.connect_cap,
            internal_no_proxy_suffixes=gateway_binding.internal_no_proxy_suffixes,
            include_empty_unused=False,
            node_use_env_proxy=True,
            offline=offline,
            offline_connect_active=gateway_binding.connect_active,
        )
        out_env.update(proxy_env)
    else:
        assert local_binding is not None
        mode = "local"
        _validate_live_local_binding(local_binding)
        clean_mid = validate_pi_untrusted_string(local_binding.model_id, context="local_model.model_id")
        cap_header = validate_pi_untrusted_string(local_binding.capability_header, context="local_model.capability_header")
        if "openai_completions" in local_binding.dialects or "openai_chat" in local_binding.dialects:
            dialect_key = (
                "openai_chat"
                if "openai_chat" in local_binding.dialects
                and (
                    "openai_chat" in local_binding.dialect_prefixes
                    or "openai_completions" not in local_binding.dialects
                )
                else "openai_completions"
            )
            prefix = local_binding.prefix_for_dialect(dialect_key, default="/v1")
            api_kind = "openai-completions"
        elif "openai_responses" in local_binding.dialects:
            prefix = local_binding.prefix_for_dialect("openai_responses", default="/v1")
            api_kind = "openai-responses"
        elif "anthropic" in local_binding.dialects:
            prefix = local_binding.prefix_for_dialect("anthropic", default="")
            api_kind = "anthropic-messages"
        else:
            raise ModelBackendError(
                "local_model_dialect_unsupported",
                f"local model {local_binding.model_id!r} exposes no pi-compatible dialect",
            )
        if prefix:
            validate_pi_untrusted_string(prefix, context="local_model.prefix")
        base_url = f"{local_binding.proxy_base_url}{prefix}"
        providers_doc["csk_local"] = {
            "baseUrl": base_url,
            "apiKey": LOCAL_MODEL_DUMMY_AUTH_TOKEN,
            "api": api_kind,
            "headers": {cap_header: cap_ref},
            "models": [{"id": clean_mid, "name": clean_mid}],
        }
        enabled_pi_providers.add("csk_local")
        _validate_pi_managed_flags(argv, frozenset(enabled_pi_providers))

        out_env[CSK_GATEWAY_CAP_ENV] = local_binding.effective_proxy_cap
        out_env["NODE_USE_ENV_PROXY"] = "1"
        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            local_binding.ca_bundle_path,
            session_dir=local_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)
        out_env.update(build_proxy_env(offline=offline))

    # Scrub all ambient pi provider auth/config variables unless explicitly mapped in profile.providers["pi"].
    allowed_upper = frozenset(name.upper() for name in allowed_pi_env_names)
    pi_scrub_set = set(PI_AMBIENT_AUTH_ENV_VARS) | (
        scrubbed_custom_pi_env_names if gateway_binding is not None else set()
    )
    pi_scrub_upper = frozenset(name.upper() for name in pi_scrub_set)
    for env_key in list(out_env.keys()):
        if env_key.upper() in pi_scrub_upper and env_key.upper() not in allowed_upper:
            out_env.pop(env_key, None)
    pi_unset_env = tuple(sorted(k for k in pi_scrub_set if k.upper() not in allowed_upper))

    models_doc: dict[str, Any] = {"providers": providers_doc}
    models_payload = (json.dumps(models_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if not offline:
        if home is None:
            raise ModelBackendError("gateway_config_invalid", "pi gateway/local adaptation requires managed home path")
        effective_state_dir = state_dir if state_dir is not None else (home / ".csk-state")
        restore_cb = _write_pi_mode_state(
            home,
            effective_state_dir,
            mode,
            models_payload,
            read_only_models=bool(gateway_binding is not None and gateway_binding.is_brokered_placeholder),
        )
        cleanup_callbacks.append(restore_cb)

    pre_sep, _ = split_harness_options("pi", argv[1:])
    extra_pi_flags: list[str] = []
    if "--no-approve" not in pre_sep:
        extra_pi_flags.append("--no-approve")
    out_argv = _insert_before_separator(argv, extra_pi_flags, index=1, env_id="pi")

    return AdaptedLaunch(
        env_id="pi",
        mode=mode,
        argv=out_argv,
        env=out_env,
        unset_env=pi_unset_env,
        ca_bundle_path=ca_bundle_out,
        mapped_providers=mapped_all.get("pi", {}),
        cleanup_callbacks=cleanup_callbacks,
        metadata={"pi_models_doc": models_doc},
    )


def _antigravity_positionals(options: Sequence[str]) -> list[str]:
    """Return pre-``--`` positional arguments from antigravity CLI options, aligned with ``split_harness_options``."""
    pre_sep, _ = split_harness_options("antigravity", options)
    bool_long_flags = _HARNESS_BOOL_LONG_FLAGS.get("antigravity", _DEFAULT_HARNESS_BOOL_LONG_FLAGS)
    bool_short_chars = frozenset(
        f[1]
        for f in _HARNESS_BOOL_SHORT_FLAGS.get("antigravity", frozenset())
        if len(f) == 2 and f.startswith("-") and not f.startswith("--")
    )
    out: list[str] = []
    idx = 0
    n = len(pre_sep)
    while idx < n:
        tok = pre_sep[idx]
        flag, has_eq, _ = tok.partition("=")
        if not has_eq and flag in _ANTIGRAVITY_VALUE_FLAGS:
            idx += 2 if idx + 1 < n else 1
            continue
        if (
            not has_eq
            and flag.startswith("-")
            and not flag.startswith("--")
            and len(flag) > 2
            and flag[:2] not in _ANTIGRAVITY_SHORT_VALUE_FLAGS
            and flag[-1] in {"m", "r", "i"}
            and all(ch in bool_short_chars for ch in flag[1:-1])
        ):
            idx += 2 if idx + 1 < n else 1
            continue
        if (
            not has_eq
            and tok.startswith("--")
            and tok != "--"
            and tok not in bool_long_flags
            and idx + 1 < n
            and pre_sep[idx + 1] == "--"
        ):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        out.append(tok)
        idx += 1
    return out


def _muse_token_is_config_flag(token: str) -> bool:
    """Return True if ``token`` is ``-c``/``--config``, attached ``-c<val>``, or short cluster containing ``c``."""
    flag = token.partition("=")[0]
    if flag in {"-c", "--config"}:
        return True
    if flag.startswith("-") and not flag.startswith("--") and len(flag) > 2:
        if flag.startswith("-c"):
            return True
        for ch in flag[1:]:
            if ch == "c":
                return True
            if ch in {"m", "C"}:
                return False
    return False


def _check_antigravity_forbidden_flags(argv: Sequence[str]) -> None:
    pre_sep, _ = split_harness_options("antigravity", argv[1:])
    for tok in pre_sep:
        flag = tok.partition("=")[0]
        if flag in {"--remote-agent", "--remote-control", "--settings"}:
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"antigravity {flag} is forbidden",
            )
    if "remote-control" in _antigravity_positionals(pre_sep):
        raise ModelBackendError(
            "environment_native_flag_forbidden",
            "antigravity remote-control subcommand is forbidden",
        )


def _check_muse_forbidden_flags(argv: Sequence[str]) -> None:
    pre_sep, _ = split_harness_options("muse", argv[1:])
    idx = 0
    while idx < len(pre_sep):
        tok = pre_sep[idx]
        if (
            tok == "-c"
            and idx + 1 < len(pre_sep)
            and pre_sep[idx + 1] == "context.foreign_personal_skills=false"
        ):
            idx += 2
            continue
        flag = tok.partition("=")[0]
        if _muse_token_is_config_flag(tok) or flag in {
            "--permission-profile",
            "--base-url",
            "--sandbox-network",
            "--mcp-config",
            "--disable-approval",
            "--disable-sandbox",
            "--trust-workspace",
        }:
            raise ModelBackendError(
                "environment_native_flag_forbidden",
                f"muse {flag} is forbidden",
            )
        idx += 1


def _adapt_muse_or_antigravity(
    env_id: str,
    argv: list[str],
    env: dict[str, str],
    *,
    gateway_binding: GatewaySessionBinding | None,
    local_binding: LocalModelBinding | None,
    cleanup_callbacks: list[Callable[[], None]],
) -> AdaptedLaunch:
    if env_id == "antigravity":
        _check_antigravity_forbidden_flags(argv)
    elif env_id == "muse":
        _check_muse_forbidden_flags(argv)

    if gateway_binding is None and local_binding is None:
        return AdaptedLaunch(env_id=env_id, mode="direct", argv=list(argv), env=dict(env))

    if env_id == "muse":
        if gateway_binding is not None:
            raise ModelBackendError(
                "gateway_harness_unsupported",
                "muse is not supported under an active managed gateway",
            )
        raise ModelBackendError(
            "local_model_harness_unsupported",
            "muse is not supported under a managed local-model backend",
        )

    # antigravity under gateway or local model: fail closed unless matching dialect is explicitly advertised.
    out_env = dict(env)
    ca_bundle_out: Path | None = None
    if gateway_binding is not None:
        _validate_live_gateway_binding(gateway_binding)
        gw = gateway_binding.gateway
        prefix = gw.provider_prefixes.get("antigravity") or gw.provider_prefixes.get("agy")
        if not prefix:
            raise ModelBackendError(
                "gateway_dialect_unsupported",
                f"gateway {gw.id!r} does not advertise an 'antigravity' dialect prefix",
            )
        offline = gateway_binding.offline
        base_url = f"{gateway_binding.proxy_base_url}{prefix}"
        out_env["AGY_BASE_URL"] = base_url
        out_env[CSK_GATEWAY_CAP_ENV] = gateway_binding.effective_proxy_cap

        ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
            gw.ca_bundle_path,
            session_dir=gateway_binding.session_dir,
            offline=offline,
        )
        out_env.update(ca_env)
        if ca_cleanup is not None:
            cleanup_callbacks.append(ca_cleanup)

        out_env.update(
            build_proxy_env(
                connect_host=gateway_binding.connect_host,
                connect_port=gateway_binding.connect_port,
                connect_cap=gateway_binding.connect_cap,
                internal_no_proxy_suffixes=gateway_binding.internal_no_proxy_suffixes,
                include_empty_unused=False,
                node_use_env_proxy=False,
                offline=offline,
                offline_connect_active=gateway_binding.connect_active,
            )
        )
        return AdaptedLaunch(
            env_id="antigravity",
            mode="gateway",
            argv=list(argv),
            env=out_env,
            ca_bundle_path=ca_bundle_out,
            cleanup_callbacks=cleanup_callbacks,
            metadata={"antigravity_base_url": base_url},
        )

    assert local_binding is not None
    _validate_live_local_binding(local_binding)
    if "antigravity" not in local_binding.dialects:
        raise ModelBackendError(
            "local_model_dialect_unsupported",
            f"local model {local_binding.model_id!r} does not advertise an 'antigravity' dialect",
        )
    prefix = local_binding.prefix_for_dialect("antigravity", default="")
    base_url = f"{local_binding.proxy_base_url}{prefix}"
    out_env["AGY_BASE_URL"] = base_url
    out_env[CSK_GATEWAY_CAP_ENV] = local_binding.effective_proxy_cap
    ca_env, ca_bundle_out, ca_cleanup = export_combined_ca_env(
        local_binding.ca_bundle_path,
        session_dir=local_binding.session_dir,
        offline=local_binding.offline,
    )
    out_env.update(ca_env)
    if ca_cleanup is not None:
        cleanup_callbacks.append(ca_cleanup)
    out_env.update(build_proxy_env(offline=local_binding.offline))
    return AdaptedLaunch(
        env_id="antigravity",
        mode="local",
        argv=list(argv),
        env=out_env,
        ca_bundle_path=ca_bundle_out,
        cleanup_callbacks=cleanup_callbacks,
        metadata={"antigravity_base_url": base_url},
    )


# ---------------------------------------------------------------------------
# Unified public entrypoint
# ---------------------------------------------------------------------------


def bind_model_backend(
    harness: str,
    argv: Sequence[str],
    env: Mapping[str, str],
    *,
    gateway_binding: GatewaySessionBinding | None = None,
    local_binding: LocalModelBinding | None = None,
    home: Path | None = None,
    state_dir: Path | None = None,
    project_dir: Path | None = None,
    profile_providers: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
    selected_model: str | None = None,
    selected_provider: str | None = None,
    claude_hooks: Mapping[str, Any] | None = None,
    codex_mcp_profile: bool | None = None,
    codex_help_probe: Callable[[str], str] | None = None,
    harness_version: str | None = None,
    opencode_version_probe: Callable[[str], str | None] | None = None,
    opencode_models: Mapping[str, Sequence[str]] | None = None,
    real_xdg_data_home: Path | None = None,
    pi_models: Mapping[str, Sequence[str]] | None = None,
    pi_extra_strings: Mapping[str, str] | None = None,
    pi_providers_probe: Callable[[str], Sequence[str] | str | None] | None = None,
    claude_destructive_bypass: bool = False,
    session_dir: Path | None = None,
    offline: bool = False,
    tier2_sandbox: bool = False,
    sandboxed_bypass: bool = False,
    slot_tag: str | None = None,
) -> AdaptedLaunch:
    """Adapt launch ``argv`` and ``env`` for one of the 6 supported harnesses.

    Modes:
      - ``gateway_binding is None and local_binding is None`` -> ``direct`` (native parity).
      - ``gateway_binding is not None`` -> ``gateway`` (managed gateway route adaptation).
      - ``local_binding is not None`` -> ``local`` (managed local-model loopback adaptation).

    Setting both ``gateway_binding`` and ``local_binding`` simultaneously is refused
    fail-closed with ``network_route_conflict``.

    For ``claude_code`` in every mode, unless ``claude_destructive_bypass`` is granted,
    the managed ``0600`` ``--settings`` document pins the destructive-bypass escalation
    variable to ``""`` so a repository ``.claude/settings.json`` cannot re-enable it.
    ``session_dir`` / ``offline`` only apply to the direct-mode settings document (the
    bindings carry their own for gateway/local modes).
    """
    try:
        env_id = resolve_harness_id(harness)
    except ValueError as exc:
        raise ModelBackendError("environment_unsupported", f"unsupported harness {harness!r}") from exc

    if env_id not in SUPPORTED_HARNESSES:
        raise ModelBackendError("environment_unsupported", f"unsupported harness {harness!r}")
    if not argv or not argv[0]:
        raise ModelBackendError("gateway_config_invalid", "argv must contain executable at index 0")
    if gateway_binding is not None and local_binding is not None:
        raise ModelBackendError(
            "network_route_conflict",
            "cannot bind both a gateway_binding and a local_binding simultaneously",
        )
    if sandboxed_bypass and not tier2_sandbox:
        raise ModelBackendError(
            "sandbox_required_for_bypass",
            "sandboxed_bypass requires an active Tier 2 OS sandbox",
        )

    argv_copy = list(argv)
    env_copy = dict(env)

    effective_offline = (
        offline
        or (gateway_binding is not None and gateway_binding.offline)
        or (local_binding is not None and local_binding.offline)
    )
    if env_id == "codex_cli" and not effective_offline and home is not None and state_dir is not None:
        from . import station_gui
        from .station_store import StationError

        try:
            station_gui.reconcile_codex_gui_provider_state(home, state_dir)
        except StationError as exc:
            raise ModelBackendError("environment_provider_config_conflict", str(exc)) from exc

    # Direct mode preserves native parity across all 6 harnesses (still blocking forbidden flags).
    if gateway_binding is None and local_binding is None:
        if env_id == "antigravity":
            _check_antigravity_forbidden_flags(argv_copy)
        if env_id == "muse":
            _check_muse_forbidden_flags(argv_copy)
        if env_id == "pi":
            _check_pi_approve_flags(argv_copy)
            if sandboxed_bypass:
                pre_sep, _ = split_harness_options("pi", argv_copy[1:])
                if "--no-approve" not in pre_sep:
                    argv_copy = _insert_before_separator(argv_copy, ["--no-approve"], index=1, env_id="pi")
        if env_id == "opencode" and (tier2_sandbox or sandboxed_bypass or slot_tag is not None):
            direct_oc_cleanup: list[Callable[[], None]] = []
            try:
                return _adapt_opencode_direct(
                    argv_copy,
                    env_copy,
                    home=home,
                    state_dir=state_dir,
                    session_dir=session_dir,
                    cleanup_callbacks=direct_oc_cleanup,
                    real_xdg_data_home=real_xdg_data_home,
                    offline=offline,
                    tier2_sandbox=tier2_sandbox,
                    sandboxed_bypass=sandboxed_bypass,
                    slot_tag=slot_tag,
                )
            except BaseException:
                for cb in reversed(direct_oc_cleanup):
                    try:
                        cb()
                    except Exception:
                        pass
                raise
        if env_id == "claude_code":
            direct_cleanup: list[Callable[[], None]] = []
            try:
                return _adapt_claude_code_direct(
                    argv_copy,
                    env_copy,
                    destructive_bypass=claude_destructive_bypass,
                    session_dir=session_dir,
                    offline=offline,
                    cleanup_callbacks=direct_cleanup,
                    claude_hooks=claude_hooks,
                )
            except BaseException:
                for cb in reversed(direct_cleanup):
                    try:
                        cb()
                    except Exception:
                        pass
                raise
        return AdaptedLaunch(env_id=env_id, mode="direct", argv=argv_copy, env=env_copy)

    cleanup_callbacks: list[Callable[[], None]] = []
    try:
        if env_id == "claude_code":
            return _adapt_claude_code(
                argv_copy,
                env_copy,
                gateway_binding=gateway_binding,
                local_binding=local_binding,
                profile_providers=profile_providers,
                cleanup_callbacks=cleanup_callbacks,
                claude_hooks=claude_hooks,
                destructive_bypass=claude_destructive_bypass,
            )
        if env_id == "codex_cli":
            return _adapt_codex_cli(
                argv_copy,
                env_copy,
                home=home,
                gateway_binding=gateway_binding,
                local_binding=local_binding,
                profile_providers=profile_providers,
                cleanup_callbacks=cleanup_callbacks,
                selected_provider=selected_provider,
                codex_mcp_profile=codex_mcp_profile,
                codex_help_probe=codex_help_probe,
            )
        if env_id == "opencode":
            return _adapt_opencode(
                argv_copy,
                env_copy,
                home=home,
                state_dir=state_dir,
                project_dir=project_dir,
                gateway_binding=gateway_binding,
                local_binding=local_binding,
                profile_providers=profile_providers,
                cleanup_callbacks=cleanup_callbacks,
                selected_model=selected_model,
                harness_version=harness_version,
                opencode_version_probe=opencode_version_probe,
                opencode_models=opencode_models,
                real_xdg_data_home=real_xdg_data_home,
                tier2_sandbox=tier2_sandbox,
                sandboxed_bypass=sandboxed_bypass,
                slot_tag=slot_tag,
            )
        if env_id == "pi":
            return _adapt_pi(
                argv_copy,
                env_copy,
                home=home,
                state_dir=state_dir,
                gateway_binding=gateway_binding,
                local_binding=local_binding,
                profile_providers=profile_providers,
                cleanup_callbacks=cleanup_callbacks,
                pi_models=pi_models,
                pi_extra_strings=pi_extra_strings,
                pi_providers_probe=pi_providers_probe,
            )
        return _adapt_muse_or_antigravity(
            env_id,
            argv_copy,
            env_copy,
            gateway_binding=gateway_binding,
            local_binding=local_binding,
            cleanup_callbacks=cleanup_callbacks,
        )
    except BaseException:
        # Roll back any partial session files/temp dirs on error so failed binds leave 0 artifacts.
        for cb in reversed(cleanup_callbacks):
            try:
                cb()
            except Exception:
                pass
        raise
