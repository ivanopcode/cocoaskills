from __future__ import annotations

from .terminal import terminal_text

import dataclasses
import json
import ipaddress
import os
import re
import stat
import sys
import tempfile
import unicodedata
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from . import build_https as build_https_module
from . import build_ssh as build_ssh_module
from . import identifiers, protocol_json
from .audit import backend_config
from .audit.source_policy import SourcePolicy, SourcePolicyError, parse_source_policy


SCHEMA_VERSION = 1
_AGENT_MACHINE_FIELDS = ("schema_version", "environments", "security_posture", "extensions")
DEFAULT_CONFIG_PATH = Path.home() / ".cocoaskills" / "config.json"
# Enforced machine configuration read before the user config. An organization
# distributes this file through device management; keys it lists under 'locked'
# cannot be overridden from the user config (RFC 0008 section 10).
if os.name == "nt":
    DEFAULT_SYSTEM_CONFIG_PATH = Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "cocoaskills" / "config.json"
else:
    DEFAULT_SYSTEM_CONFIG_PATH = Path("/etc/cocoaskills/config.json")
# Top-level keys an organization may lock from the system config.
# build_ssh and build_https are deliberately absent: operator credential
# selections are never lockable by a system configuration (ratified
# 2026-08-23; spec manager profile, system-configuration clause).
LOCKABLE_KEYS = frozenset(
    {"audit_registries", "disable_builtin_registries", "allowed_sources", "audit"}
)
DEFAULT_AGENTS = ["codex_cli"]
DEFAULT_WORKTREE_ALIAS_PATTERN = r"[A-Z]+-[0-9]+"
AUDIT_REVOCATION_HASH_RE = re.compile(r"^(?:sha256:)?[A-Fa-f0-9]{64}$")
PINNED_KEY_RE = re.compile(r"^(?:ed25519:)?[A-Za-z0-9+/]{43}=$")
REGISTRY_HOST_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
DEFAULT_SNAPSHOT_MAX_AGE_SECONDS = 604_800
DEFAULT_SNAPSHOT_CLOCK_SKEW_SECONDS = 300
DEFAULT_CACHE_TTL_SECONDS = 3_600
DEFAULT_OFFLINE_GRACE_SECONDS = 604_800
MAX_DURATION_SECONDS = 2_147_483_647

MANAGER_KEYS = frozenset(
    {
        "schema_version",
        "skills_root",
        "default_agents",
        "preferred_locale",
        "adapter_mode",
        "worktree_alias_pattern",
        "projects",
        "allowed_sources",
        "audit",
        "audit_registries",
        "build_https",
        "build_ssh",
        "builds",
        "git",
        "disable_builtin_registries",
        "experimental",
    }
)

# Legacy schema-2 opt-in key and environment variable. Both remain accepted
# for existing configurations, but neither controls schema support.
SKILLFILE_SOURCES_ENV_VAR = "CSK_EXPERIMENTAL_SKILLFILE_SOURCES"
SOURCE_POLICY_ENV_VAR = "CSK_SOURCE_POLICY"
SOURCE_POLICY_FILENAME = "source-policy.json"
DEFAULT_SOURCE_POLICY_PATH = DEFAULT_CONFIG_PATH.parent / SOURCE_POLICY_FILENAME
GO_FUTURE_FAMILIES_ENV_VAR = "CSK_GO_FUTURE_FAMILIES"
GO_FUTURE_FAMILY_MODES = frozenset({"warn", "refuse"})


class ConfigError(Exception):
    pass


class MalformedConfig(ConfigError):
    """A corrupt config file. Never include raw JSON or credential-bearing fragments."""


@dataclass(frozen=True)
class ProjectConfig:
    alias: str
    path: Path
    agents: list[str] = field(default_factory=list)
    project_alias: str | None = None
    checkout_alias: str | None = None


# Built-in trusted registries shipped with a release. Empty until the central
# registry is deployed and its public key is generated; a real pinned key ships
# with the release that turns this on (RFC 0008).
BUILTIN_REGISTRIES: tuple["RegistryConfig", ...] = ()


@dataclass(frozen=True)
class RegistryConfig:
    name: str
    url: str
    public_keys: tuple[str, ...] = ()
    enabled: bool = True
    bootstrap_checkpoint: str | None = None
    mirror_group: str | None = None


@dataclass(frozen=True)
class AuditConfig:
    enabled: bool = False
    mode: str = "advisory"
    fail_on: str = "high"
    backend: str = "null"
    model: str | None = None
    allow_cloud: bool = False
    max_request_bytes: int = backend_config.DEFAULT_MAX_REQUEST_BYTES
    backends: dict[str, Any] = field(default_factory=dict)
    grants: list[dict[str, Any]] = field(default_factory=list)
    revocations: list[str] = field(default_factory=list)
    source_policy: SourcePolicy = field(default_factory=SourcePolicy)
    # How registry lookups affect the install: 'advisory' warns on an unknown
    # or unreachable artifact, 'strict' fails it. A revocation always denies.
    registry_policy: str = "advisory"
    snapshot_max_age_seconds: int = DEFAULT_SNAPSHOT_MAX_AGE_SECONDS
    snapshot_clock_skew_seconds: int = DEFAULT_SNAPSHOT_CLOCK_SKEW_SECONDS
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS
    offline_grace_seconds: int = DEFAULT_OFFLINE_GRACE_SECONDS


@dataclass(frozen=True)
class ExperimentalConfig:
    """Legacy feature switches retained so existing config files still parse."""

    skillfile_sources: bool = False


@dataclass(frozen=True)
class BuildConfig:
    """Operator policy for manager-controlled build toolchains."""

    go_future_families: str = "warn"


@dataclass(frozen=True)
class GitConfig:
    https_ca_bundle: str | None = None


@dataclass(frozen=True)
class GlobalConfig:
    path: Path
    skills_root: Path
    preferred_locale: str | None
    default_agents: list[str]
    adapter_mode: str
    worktree_alias_pattern: str
    projects: dict[str, ProjectConfig]
    audit: AuditConfig = field(default_factory=AuditConfig)
    # Canonical "host/path" prefixes the resolver may fetch from. An empty
    # tuple allows every source; organizations pin the list to their hosting.
    allowed_sources: tuple[str, ...] = ()
    # Trusted audit registries, built-in defaults merged with configured
    # entries unless the defaults are disabled (RFC 0008).
    audit_registries: tuple[RegistryConfig, ...] = ()
    disable_builtin_registries: bool = False
    # Operator-scoped SSH selections for external build repositories: canonical
    # identity prefixes mapped to credential material. Flags and CSK_BUILD_SSH_*
    # keep precedence; see build_ssh.parse_rules for the closed grammar.
    build_ssh: tuple[build_ssh_module.BuildSSHRule, ...] = ()
    # Operator-scoped HTTPS token selections for external build repositories:
    # canonical identity prefixes mapped to a token *source* (never a secret).
    # The run-wide CSK_BUILD_HTTPS_TOKEN environment value keeps precedence.
    build_https: tuple[build_https_module.BuildHTTPSRule, ...] = ()
    builds: BuildConfig = field(default_factory=BuildConfig)
    git: GitConfig = field(default_factory=GitConfig)
    # Legacy feature switches. They are parsed for configuration compatibility.
    experimental: ExperimentalConfig = field(default_factory=ExperimentalConfig)
    # Optional values supplied only by the system file stay there on later writes.
    user_file_was_missing: bool = field(default=False, compare=False, repr=False)
    _inherited_values: dict[str, Any] = field(default_factory=dict, compare=False, repr=False)

    # Provenance belongs to the effective read and is never written into the config.
    posture_sources: dict[str, str] = field(default_factory=dict, compare=False, repr=False)
    schema_version: int = 1
    extensions: dict[str, Any] = field(default_factory=dict)
    environments: dict[str, Any] = field(default_factory=dict)
    security_posture: str = "permissive"

    _user_machine_fields: dict[str, Any] | None = field(default=None, compare=False, repr=False)

    def agent_policy(self) -> dict[str, Any]:
        policy = dict(self.environments)
        if self.security_posture == "hardened":
            if policy.get("passable_env_names", []) is None:
                raise ConfigError("passable_env_names_unbounded_refused")
            policy.setdefault("require_source_signers", True)
            policy.setdefault("transitive_system_modules", "error")
        return policy

    def trusted_registries(self) -> tuple[RegistryConfig, ...]:
        """Effective registries: built-in defaults plus configured entries.

        A configured entry with the same url overrides a built-in one. The
        built-in defaults are dropped when disable_builtin_registries is set.
        """
        by_url: dict[str, RegistryConfig] = {}
        if not self.disable_builtin_registries:
            for entry in BUILTIN_REGISTRIES:
                by_url[entry.url] = entry
        for entry in self.audit_registries:
            by_url[entry.url] = entry
        return tuple(entry for entry in by_url.values() if entry.enabled)


def config_path() -> Path:
    override = os.environ.get("CSK_CONFIG")
    if override:
        return Path(override).expanduser()
    return DEFAULT_CONFIG_PATH


def source_policy_path(config: Path | None = None) -> Path:
    """Return the operator-owned source policy beside the global config.

    ``CSK_SOURCE_POLICY`` is an explicit test/CI and operator override.  When
    it is absent, a custom ``CSK_CONFIG`` naturally moves the policy beside
    that config rather than falling back to the real user home.
    """

    override = os.environ.get(SOURCE_POLICY_ENV_VAR)
    if override:
        return Path(override).expanduser()
    resolved_config = (config or config_path()).expanduser()
    return resolved_config.parent / SOURCE_POLICY_FILENAME


def load_source_policy(
    path: Path | None = None,
    *,
    reader_revision: int = 2,
) -> Any:
    """Load the separate operator-owned endpoint policy lazily.

    The import is intentionally local because ``repository_policy`` uses this
    locator as its default path.  ``Any`` keeps config.py independent from the
    source module's type surface while callers receive its validated
    ``RepositoryPolicy`` or ``None`` for an absent file.
    """

    from .sources.repository_policy import load_policy

    # Let repository_policy own the complete locator/read/parse boundary.  In
    # particular, source_policy_path() may expand an operator override and
    # that expansion must be typed as repository_policy_invalid by the loader.
    return load_policy(path, reader_revision=reader_revision)


def system_config_path() -> Path:
    override = os.environ.get("CSK_SYSTEM_CONFIG")
    return Path(override).expanduser() if override else DEFAULT_SYSTEM_CONFIG_PATH


def config_file_missing(path: Path) -> bool:
    """Distinguish an absent file from a broken link, wrong type or I/O failure."""
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            # ENOENT can also be a dangling link in an ancestor. Inspect the
            # nearest named component before treating the missing path as optional.
            for parent in path.absolute().parents:
                try:
                    parent.lstat()
                except FileNotFoundError:
                    continue
                try:
                    if not stat.S_ISDIR(parent.stat().st_mode):
                        raise ConfigError(f"Config parent must be a directory: {parent}")
                except FileNotFoundError as exc:
                    raise ConfigError(f"Config path has a dangling ancestor: {parent}") from exc
                return True
            raise ConfigError(f"Cannot determine config path: {path}")
        if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)):
            try:
                info = path.stat()
            except FileNotFoundError as exc:
                raise ConfigError(f"Config path is a dangling link: {path}") from exc
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError(f"Config path must be a regular file: {path}")
        return False
    except OSError as exc:
        raise ConfigError(f"Cannot inspect config path {path}: {exc}") from exc


def _read_config_object(path: Path, label: str) -> dict[str, Any] | None:
    try:
        data = protocol_json.loads(protocol_json.read_bytes(path))
    except FileNotFoundError:
        if config_file_missing(path):
            return None
        raise ConfigError(f"{label.capitalize()} config changed during read: {path}")
    except protocol_json.ProtocolJSONError as exc:
        raise MalformedConfig(f"Malformed JSON in {label} config {path}: invalid JSON document") from exc
    except OSError as exc:
        raise ConfigError(f"Cannot read {label} config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{label.capitalize()} config must be a JSON object: {path}")
    return data


def _with_system_config(
    user_data: dict[str, Any], *, quiet: bool, locked_keys: set[str] | None = None
) -> dict[str, Any]:
    path = system_config_path()
    data = _read_config_object(path, "system")
    if data is None:
        return user_data
    merged = _apply_system_config(data, user_data, path, quiet=quiet)
    if locked_keys is not None:
        locked_keys.update(data.get("locked", []))
    return merged


_POSTURE_GATE_KEYS = {
    "security_posture": "security_posture",
    "audit-mode": "audit",
    "registry-policy": "audit",
    "source-allowlist": "allowed_sources",
    "transitive-system-modules": "environments.transitive_system_modules",
    "source-signers": "environments.require_source_signers",
    "mcp-package-allowlist": "environments.mcp_package_allowlist",
}


def _remember_system_defaults(
    config: GlobalConfig, system_only: set[str],
) -> GlobalConfig:
    # Manager profile section 10: `explicit` means the machine file sets the
    # knob. A value an unlocked system default supplied fills an absent knob,
    # so it is reported as a default (`profile`), never as explicit.
    sources = {
        gate: source for gate, source in config.posture_sources.items()
        if source != "explicit" or (
            _POSTURE_GATE_KEYS[gate] not in system_only and _POSTURE_GATE_KEYS[gate].split(".")[0] not in system_only
        )
    }
    if sources != config.posture_sources:
        config = dataclasses.replace(config, posture_sources=sources)
    # The frozen file format requires all three of these keys on disk.
    optional = system_only - {"schema_version", "skills_root", "projects"}
    if not optional:
        return config
    serialized = _serialize_config(config)
    inherited = {key: serialized[key] for key in optional if key in serialized}
    return dataclasses.replace(config, _inherited_values=inherited)


def default_config(
    path: Path, *, quiet: bool = False, explicit_fields: frozenset[str] = frozenset()
) -> GlobalConfig:
    """Effective first-run configuration, without creating any machine state."""
    locked_keys: set[str] = set()
    data = _with_system_config({"schema_version": SCHEMA_VERSION}, quiet=quiet, locked_keys=locked_keys)
    system_only = data.keys() - explicit_fields
    data.setdefault("skills_root", str(path.absolute().parent / "skills"))
    data.setdefault("projects", {})
    parsed = parse_config(data, path, locked_keys=frozenset(locked_keys))
    parsed = _remember_system_defaults(parsed, system_only)
    return dataclasses.replace(parsed, _user_machine_fields={"schema_version": SCHEMA_VERSION})


def load_config(path: Path | None = None, *, quiet: bool = False) -> GlobalConfig:
    resolved = path or config_path()
    user_data = _read_config_object(resolved, "global")
    if user_data is None:
        return dataclasses.replace(default_config(resolved, quiet=quiet), user_file_was_missing=True)
    return validate_effective_config(user_data, resolved, quiet=quiet)


def validate_effective_config(
    user_data: dict[str, Any], path: Path, *, quiet: bool = False
) -> GlobalConfig:
    """Apply machine policy to this user document without reopening its path."""
    schema = _config_schema(user_data, path)
    locked_keys: set[str] = set()
    merged = _with_system_config(user_data, quiet=quiet, locked_keys=locked_keys)
    if "skills_root" not in user_data:
        # The on-disk schema still requires this field in the user file.
        inherited_root = merged.pop("skills_root", None)
        if inherited_root is not None:
            # 0.24.1 accepted the system value here; name both files and the fix.
            value = (json.dumps(inherited_root, ensure_ascii=False)
                     if isinstance(inherited_root, str) and 0 < len(inherited_root) <= 4096
                     else "a non-empty string path")
            raise ConfigError(
                f"Global config {path} is missing required field 'skills_root'. "
                f"The system config {system_config_path()} sets skills_root, but schema_version {schema} "
                f"also requires it in the user config file. Add \"skills_root\": {value} to {path}."
            )
    parsed = parse_config(merged, path, locked_keys=frozenset(locked_keys))
    system_only = merged.keys() - user_data.keys()
    for key in parsed.environments.keys() - user_data.get("environments", {}).keys():
        system_only.add(f"environments.{key}")
    parsed = _remember_system_defaults(parsed, system_only)
    return dataclasses.replace(
        parsed, _user_machine_fields={k: user_data[k] for k in _AGENT_MACHINE_FIELDS if k in user_data}
    )


def _apply_system_config(
    system_data: dict[str, Any],
    user_data: dict[str, Any],
    system_path: Path,
    *,
    quiet: bool = False,
) -> dict[str, Any]:
    """Overlay the system config, enforcing its locked keys over the user config.

    A key listed under 'locked' takes its value from the system config, and a
    user override of that key is ignored with a warning. Other system keys act
    as defaults the user config may override. ``quiet`` suppresses that
    warning for callers that need a silent config read.
    """
    schema = system_data.get("schema_version")
    if type(schema) is int and schema == 2:
        from .agent_config import merge_system
        return merge_system(system_data, user_data, system_path, quiet)
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != SCHEMA_VERSION:
        raise ConfigError(f"System config {system_path} requires schema_version 1")
    if "security_posture" in system_data:
        raise ConfigError(_posture_field_error(f"System config {system_path}"))
    unknown = sorted(set(system_data) - MANAGER_KEYS - {"locked"})
    if unknown:
        joined = ", ".join(repr(item) for item in unknown)
        raise ConfigError(f"System config {system_path} has unsupported field(s): {joined}")
    locked_raw = system_data.get("locked", [])
    if not _is_str_list(locked_raw):
        raise ConfigError(f"System config {system_path} field 'locked' must be a list of strings")
    if len(set(locked_raw)) != len(locked_raw):
        raise ConfigError(f"System config {system_path} field 'locked' must not contain duplicates")
    unsupported_locks = sorted(set(locked_raw) - LOCKABLE_KEYS)
    if unsupported_locks:
        raise ConfigError(f"System config {system_path} cannot lock {unsupported_locks[0]!r}")
    locked = set(locked_raw)
    merged = dict(user_data)
    for key, value in system_data.items():
        if key in {"locked", "schema_version"}:
            continue
        if key in locked:
            if key in user_data and user_data[key] != value:
                if not quiet:
                    print(
                        f"warning: config key {terminal_text(key)!r} is locked by {terminal_text(system_path)}; "
                        "the user override is ignored",
                        file=sys.stderr,
                    )
            merged[key] = value
        else:
            merged.setdefault(key, value)
    for key in locked:
        if key not in system_data:
            raise ConfigError(f"System config {system_path} locks {key!r} but does not set it")
    return merged


def _config_schema(data: dict[str, Any], path: Path) -> int:
    """Validate the document's own revision before a system overlay can raise it."""
    schema = data.get("schema_version")
    if schema is None:
        raise ConfigError("Global config is missing required field 'schema_version'")
    if not isinstance(schema, int) or isinstance(schema, bool):
        raise ConfigError(f"Global config field 'schema_version' must be an integer, got {schema!r}")
    if schema not in (1, 2, 3, 5, 6, 9):
        raise ConfigError(
            f"Unsupported config schema_version {schema}; this config requires a newer csk"
        )
    if schema == 1 and "security_posture" in data:
        raise ConfigError(_posture_field_error(f"Global config {path}"))
    allowed = set(MANAGER_KEYS)
    if schema >= 2:
        allowed.update(("environments", "security_posture"))
    if schema == 9:
        allowed.add("extensions")
    _reject_unknown_fields(data, allowed, "top level")
    return schema


def parse_config(
    data: dict[str, Any], path: Path, *, locked_keys: frozenset[str] = frozenset()
) -> GlobalConfig:
    if not isinstance(data, dict):
        raise ConfigError("Global config must be a JSON object")
    schema = _config_schema(data, path)
    if schema >= 2:
        from .agent_config import validate_wire
        # Existing csk extension fields retain the schema-1 parsers below.
        changed = {"schema_version", "skills_root", "projects", "environments", "security_posture", "audit_registries"}
        if schema == 9:
            from .agent_machine_claude import declaration
            extensions = data.get("extensions", {})
            if not isinstance(extensions, dict):
                raise ConfigError("claude_env_invalid: extensions.claude_env")
            if "claude_env" in extensions:
                declaration(extensions["claude_env"])
            changed.add("extensions")
        validate_wire(f"manager-config-v{schema}", {k: v for k, v in data.items() if k in changed})
    skills_root_raw = data.get("skills_root")
    if not isinstance(skills_root_raw, str) or not skills_root_raw or len(skills_root_raw) > 4096:
        raise ConfigError("Global config requires non-empty string field 'skills_root'")

    default_agents = data.get("default_agents", DEFAULT_AGENTS)
    default_agents = _identifier_list(default_agents, "default_agents")

    preferred_locale = data.get("preferred_locale")
    if preferred_locale is not None and (
        not isinstance(preferred_locale, str) or not identifiers.is_valid_locale(preferred_locale)
    ):
        raise ConfigError(
            "Global config field 'preferred_locale' must be null or a 1-64 character ASCII locale selector"
        )

    adapter_mode = data.get("adapter_mode", "auto")
    if adapter_mode not in {"auto", "symlink", "copy"}:
        raise ConfigError("Global config field 'adapter_mode' must be auto, symlink, or copy")

    worktree_alias_pattern = data.get("worktree_alias_pattern", DEFAULT_WORKTREE_ALIAS_PATTERN)
    if (
        not isinstance(worktree_alias_pattern, str)
        or not worktree_alias_pattern
        or len(worktree_alias_pattern) > 1024
    ):
        raise ConfigError("Global config field 'worktree_alias_pattern' must be a non-empty string")
    try:
        re.compile(worktree_alias_pattern)
    except re.error as exc:
        raise ConfigError(f"Global config field 'worktree_alias_pattern' is not a valid regex: {exc}") from exc

    posture = data.get("security_posture", "permissive")
    audit = _parse_audit_config(data.get("audit"), default_mode="strict" if posture == "hardened" else "advisory")
    builds = _parse_build_config(data.get("builds"))
    git_raw = data.get("git", {})
    if not isinstance(git_raw, dict):
        raise ConfigError("Global config field 'git' must be an object")
    _reject_unknown_fields(git_raw, {"https_ca_bundle"}, "git")
    ca_bundle = git_raw.get("https_ca_bundle")
    if ca_bundle is not None and (not isinstance(ca_bundle, str) or not ca_bundle):
        raise ConfigError("Global config field 'git.https_ca_bundle' must be a non-empty string")
    # Validate the environment override during config loading without copying
    # it into the file-backed value that save_config persists.
    resolve_go_future_families(builds)

    allowed_sources_raw = data.get("allowed_sources", [])
    if (
        not _is_str_list(allowed_sources_raw)
        or any(not item.strip() or len(item) > 4096 for item in allowed_sources_raw)
        or len(set(allowed_sources_raw)) != len(allowed_sources_raw)
    ):
        raise ConfigError("Global config field 'allowed_sources' must be a list of non-empty strings")

    audit_registries = _parse_audit_registries(data.get("audit_registries"), extended=schema >= 2)
    try:
        build_ssh_rules = build_ssh_module.parse_rules(data.get("build_ssh"))
    except build_ssh_module.BuildSSHError as exc:
        raise ConfigError(f"Global config field 'build_ssh' is invalid: {exc}") from exc
    try:
        build_https_rules = build_https_module.parse_rules(data.get("build_https"))
    except build_https_module.BuildHTTPSError as exc:
        raise ConfigError(f"Global config field 'build_https' is invalid: {exc}") from exc
    disable_builtin = data.get("disable_builtin_registries", False)
    if not isinstance(disable_builtin, bool):
        raise ConfigError("Global config field 'disable_builtin_registries' must be a boolean")

    experimental = _parse_experimental_config(data.get("experimental"))

    if "projects" not in data:
        raise ConfigError("Global config requires field 'projects'")
    projects_raw = data.get("projects")
    if not isinstance(projects_raw, dict):
        raise ConfigError("Global config field 'projects' must be an object")

    projects: dict[str, ProjectConfig] = {}
    for alias, raw in projects_raw.items():
        if not isinstance(alias, str) or not identifiers.is_valid_identifier(alias):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}': "
                f"Project alias {alias!r} must be a portable identifier"
            )
        if not isinstance(raw, dict):
            raise ConfigError(f"Global config {path} key 'projects.{alias}': Project {alias!r} config must be an object")
        _reject_unknown_fields(
            raw,
            {"path", "agents", "project_alias", "checkout_alias"},
            f"projects.{alias}",
        )
        project_path = raw.get("path")
        if not isinstance(project_path, str) or not project_path or len(project_path) > 4096:
            raise ConfigError(f"Project {alias!r} requires non-empty string field 'path'")
        agents = raw.get("agents", [])
        agents = _identifier_list(agents, f"projects.{alias}.agents")
        project_alias = raw.get("project_alias", alias)
        if project_alias is None:
            project_alias = alias
        if not isinstance(project_alias, str) or not identifiers.is_valid_identifier(project_alias):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}.project_alias': "
                f"Project {alias!r} field 'project_alias' must be a portable identifier when present"
            )
        checkout_alias = raw.get("checkout_alias", alias)
        if checkout_alias is None:
            checkout_alias = alias
        if not isinstance(checkout_alias, str) or not identifiers.is_valid_identifier(checkout_alias):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}.checkout_alias': "
                f"Project {alias!r} field 'checkout_alias' must be a portable identifier when present"
            )
        projects[alias] = ProjectConfig(
            alias=alias,
            path=Path(project_path).expanduser(),
            agents=list(agents),
            project_alias=project_alias,
            checkout_alias=checkout_alias,
        )

    posture_sources: dict[str, str] = {}
    for member, gate in (("mode", "audit-mode"), ("registry_policy", "registry-policy")):
        if "audit" in locked_keys:
            # A locked audit object replaces all user members, including an absent member.
            posture_sources[gate] = "lock"
        elif member in (data.get("audit") or {}):
            posture_sources[gate] = "explicit"
    if "security_posture" in data:
        posture_sources["security_posture"] = "lock" if "security_posture" in locked_keys else "explicit"
    environments = data.get("environments", {})
    for member, gate in (
        ("transitive_system_modules", "transitive-system-modules"),
        ("require_source_signers", "source-signers"),
        ("mcp_package_allowlist", "mcp-package-allowlist"),
    ):
        if member in environments:
            posture_sources[gate] = "lock" if f"environments.{member}" in locked_keys else "explicit"
    if "allowed_sources" in data:
        posture_sources["source-allowlist"] = "lock" if "allowed_sources" in locked_keys else "explicit"

    return GlobalConfig(
        posture_sources=posture_sources,
        path=path,
        skills_root=Path(skills_root_raw).expanduser(),
        preferred_locale=preferred_locale,
        default_agents=list(default_agents),
        adapter_mode=adapter_mode,
        worktree_alias_pattern=worktree_alias_pattern,
        projects=projects,
        audit=audit,
        allowed_sources=tuple(allowed_sources_raw),
        audit_registries=audit_registries,
        disable_builtin_registries=disable_builtin,
        build_ssh=build_ssh_rules,
        build_https=build_https_rules,
        builds=builds,
        git=GitConfig(https_ca_bundle=ca_bundle),
        schema_version=schema,
        environments=environments,
        extensions=data.get("extensions", {}),
        security_posture=posture,
        experimental=experimental,
    )


def _serialize_config(config: GlobalConfig) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": config.schema_version,
        **({"extensions": config.extensions} if config.schema_version == 9 else {}),
        **({"security_posture": config.security_posture, "environments": config.environments} if config.schema_version >= 2 else {}),
        "skills_root": str(config.skills_root),
        "preferred_locale": config.preferred_locale,
        "default_agents": config.default_agents,
        "adapter_mode": config.adapter_mode,
        "worktree_alias_pattern": config.worktree_alias_pattern,
        "projects": {
            alias: {
                "path": str(project.path),
                "agents": project.agents,
                "project_alias": project.project_alias or alias,
                "checkout_alias": project.checkout_alias or alias,
            }
            for alias, project in config.projects.items()
        },
    }
    audit = _serialize_audit_config(config.audit)
    default_mode = "strict" if config.security_posture == "hardened" else "advisory"
    for member, gate in (("mode", "audit-mode"), ("registry_policy", "registry-policy")):
        value = getattr(config.audit, member)
        if value != default_mode or gate in config.posture_sources:
            audit[member] = value
    if audit:
        data["audit"] = audit
    if config.allowed_sources or "source-allowlist" in config.posture_sources:
        data["allowed_sources"] = list(config.allowed_sources)
    if config.audit_registries:
        data["audit_registries"] = [
            {
                "name": entry.name,
                "url": entry.url,
                "public_keys": list(entry.public_keys),
                "enabled": entry.enabled,
                **({"bootstrap_checkpoint": entry.bootstrap_checkpoint} if entry.bootstrap_checkpoint else {}),
                **({"mirror_group": entry.mirror_group} if entry.mirror_group else {}),
            }
            for entry in config.audit_registries
        ]
    if config.disable_builtin_registries:
        data["disable_builtin_registries"] = True
    if config.build_ssh:
        data["build_ssh"] = build_ssh_module.serialize_rules(config.build_ssh)
    if config.build_https:
        data["build_https"] = build_https_module.serialize_rules(config.build_https)
    if config.git.https_ca_bundle is not None:
        data["git"] = {"https_ca_bundle": config.git.https_ca_bundle}
    if config.builds.go_future_families != "warn":
        data["builds"] = {
            "go_future_families": config.builds.go_future_families,
        }
    if config.experimental.skillfile_sources:
        data["experimental"] = {"skillfile_sources": True}
    return data


def validate_config(config: GlobalConfig) -> dict[str, Any]:
    """Serialize and validate a config with the same parser that load uses."""
    data = _serialize_config(config)
    parse_config(data, config.path)
    return data


def _user_config_data(config: GlobalConfig) -> dict[str, Any]:
    data = validate_config(config)
    for key, inherited in config._inherited_values.items():
        if data.get(key) == inherited:
            data.pop(key, None)
    if config._user_machine_fields is not None:
        for key in _AGENT_MACHINE_FIELDS:
            data.pop(key, None)
        data.update(config._user_machine_fields)
    # The on-disk revision can be older than the effective system overlay.
    parse_config(data, config.path)
    return data


def create_config_file(config: GlobalConfig) -> None:
    """Publish the validated config only if the destination is still vacant."""
    _write_json_atomic(config.path, _user_config_data(config), only_if_missing=True)


def save_config(config: GlobalConfig, *, replace_existing: bool = False) -> None:
    from .locking import manager_config_write_lock
    if config.user_file_was_missing:
        _save_config_locked(config)
        return
    with manager_config_write_lock(config.path.parent):
        if not replace_existing and config._user_machine_fields is not None:
            current = _read_config_object(config.path, "global")
            if current is not None:
                # A profile upgrade may have published a newer policy since this read.
                _config_schema(current, config.path)
                config = dataclasses.replace(config, _user_machine_fields={
                    k: current[k] for k in _AGENT_MACHINE_FIELDS if k in current})
        _save_config_locked(config)


def _save_config_locked(config: GlobalConfig) -> None:
    try:
        if config.user_file_was_missing:
            create_config_file(config)
        else:
            _write_json_atomic(config.path, _user_config_data(config))
    except FileExistsError as exc:
        if not config.user_file_was_missing:
            raise
        raise ConfigError(f"Another command created {config.path}; retry with the current configuration") from exc


def ensure_config_file(config: GlobalConfig) -> None:
    """A registration creates one complete config without replacing an existing one."""
    if config_file_missing(config.path):
        try:
            create_config_file(config)
        except FileExistsError:
            load_config(config.path, quiet=True)
        except OSError as exc:
            raise ConfigError(f"Cannot create global config at {config.path}: {exc}") from exc
    else:
        load_config(config.path, quiet=True)


def repair_remove_build_scope(
    section: Literal["build_ssh", "build_https"],
    scope: str,
    path: Path | None = None,
) -> tuple[bool, str | None]:
    """Remove a broken build-credential scope when full load fails on that section.

    Returns ``(removed, remaining_warning)``. Raises ``ConfigError`` without
    writing whenever the config cannot be read, the scope is absent, or the
    config has an invalid field outside ``section``.
    """
    resolved = path or config_path()
    user_data = _read_config_object(resolved, "global")
    if user_data is None:
        raise ConfigError(f"Global config not found: {resolved}")

    raw_section = user_data.get(section)
    if not isinstance(raw_section, dict) or scope not in raw_section:
        return False, None

    repaired = dict(user_data)
    updated_section = {k: v for k, v in raw_section.items() if k != scope}
    if updated_section:
        repaired[section] = updated_section
    else:
        repaired.pop(section, None)

    def _validate_with_optional_system(candidate: dict[str, Any]) -> None:
        parse_config(_with_system_config(candidate, quiet=True), resolved)

    remaining_warning: str | None = None
    try:
        _validate_with_optional_system(repaired)
    except ConfigError as remaining_error:
        # Allow stepwise repair only when the remaining failure is another
        # invalid entry in the same build credential section and the rest of
        # the config validates cleanly.
        without_section = {k: v for k, v in repaired.items() if k != section}
        _validate_with_optional_system(without_section)
        remaining_warning = str(remaining_error)

    _write_json_atomic(resolved, repaired)
    return True, remaining_warning


def skillfile_sources_enabled(config: GlobalConfig | None = None) -> bool:
    """Return whether Skillfile schema 2 is supported.

    The old config key and environment variable are accepted as no-ops. Keep
    this helper for callers that used the previous API; schema 2 is supported
    regardless of either value.
    """
    del config
    return True


def _parse_experimental_config(raw: Any) -> ExperimentalConfig:
    if raw is None:
        return ExperimentalConfig()
    if not isinstance(raw, dict):
        raise ConfigError("Global config field 'experimental' must be an object")
    _reject_unknown_fields(raw, {"skillfile_sources"}, "experimental")
    flag = raw.get("skillfile_sources", False)
    if not isinstance(flag, bool):
        raise ConfigError("Global config field 'experimental.skillfile_sources' must be a boolean")
    return ExperimentalConfig(skillfile_sources=flag)


def _parse_build_config(raw: Any) -> BuildConfig:
    if raw is None:
        return BuildConfig()
    if not isinstance(raw, dict):
        raise ConfigError("Global config field 'builds' must be an object")
    _reject_unknown_fields(raw, {"go_future_families"}, "builds")
    value = raw.get("go_future_families", "warn")
    return BuildConfig(go_future_families=_go_future_families_value(value, "builds.go_future_families"))


def resolve_go_future_families(
    builds: BuildConfig,
    environment: Mapping[str, str] | None = None,
) -> str:
    """Resolve the Go future-family mode, with the operator env override."""

    source = os.environ if environment is None else environment
    value = source.get(GO_FUTURE_FAMILIES_ENV_VAR, builds.go_future_families)
    return _go_future_families_value(value, GO_FUTURE_FAMILIES_ENV_VAR)


def _go_future_families_value(value: Any, label: str) -> str:
    if not isinstance(value, str) or value not in GO_FUTURE_FAMILY_MODES:
        expected = ", ".join(sorted(GO_FUTURE_FAMILY_MODES))
        raise ConfigError(f"{label} must be one of {expected}")
    return value


def _write_json_atomic(
    path: Path, data: dict[str, Any], *, only_if_missing: bool = False, label: str = "Config"
) -> None:
    # Writing the global config is the other way a manager home comes into
    # existence, and Windows only gives a home its private state when the
    # manager stamps the directory it just created.
    from . import locking

    locking.provision_new_manager_home(path.parent)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        try:
            os.fchmod(descriptor, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            descriptor = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if only_if_missing:
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)

    # Commit the published name and removal of its temporary name together.
    from .transactions import _sync_directory

    try:
        _sync_directory(path.parent)
    except OSError as exc:
        raise ConfigError(f"{label} published at {path}, but directory sync failed: {exc}") from exc


def add_project(
    config: GlobalConfig,
    alias: str,
    path: Path,
    agents: list[str] | None = None,
    *,
    project_alias: str | None = None,
    checkout_alias: str | None = None,
) -> GlobalConfig:
    if not alias:
        raise ConfigError("Project alias must be non-empty")
    projects = dict(config.projects)
    projects[alias] = ProjectConfig(
        alias=alias,
        path=path.expanduser(),
        agents=list(agents if agents is not None else config.default_agents),
        project_alias=project_alias or alias,
        checkout_alias=checkout_alias or alias,
    )
    # dataclasses.replace keeps every other field, so a new config field can
    # never be silently dropped by project registration again.
    return dataclasses.replace(config, projects=projects)


def remove_project(config: GlobalConfig, alias: str) -> GlobalConfig:
    if alias not in config.projects:
        raise ValueError(f"project_unknown: Unknown project alias: {alias}")
    projects = {key: value for key, value in config.projects.items() if key != alias}
    return dataclasses.replace(config, projects=projects)


def validate_skills_root_for_work(config: GlobalConfig) -> None:
    if config.skills_root.exists() and not config.skills_root.is_dir():
        raise ConfigError(f"skills_root exists but is not a directory: {config.skills_root}")
    if config.skills_root == config.path.absolute().parent / "skills":
        from . import locking

        locking.provision_new_manager_home(config.path.parent)
    config.skills_root.mkdir(parents=True, exist_ok=True)


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _identifier_list(value: Any, field: str) -> list[str]:
    if (
        not _is_str_list(value)
        or any(not identifiers.is_valid_identifier(item) for item in value)
        or len(set(value)) != len(value)
    ):
        raise ConfigError(f"Global config field '{field}' must contain unique portable identifiers")
    return list(value)


def _bounded_integer(value: Any, field: str, *, minimum: int, maximum: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < minimum
        or value > maximum
    ):
        raise ConfigError(
            f"Global config field '{field}' must be an integer between {minimum} and {maximum}"
        )
    return value


def _parse_audit_registries(raw: Any, *, extended: bool = False) -> tuple[RegistryConfig, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigError("Global config field 'audit_registries' must be a list")
    registries: list[RegistryConfig] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ConfigError(f"audit_registries[{index}] must be an object")
        _reject_unknown_fields(
            item,
            {"name", "url", "public_keys", "enabled"} | ({"bootstrap_checkpoint", "mirror_group"} if extended else set()),
            f"audit_registries[{index}]",
        )
        name = item.get("name")
        if not isinstance(name, str) or not identifiers.is_valid_identifier(name):
            raise ConfigError(f"audit_registries[{index}].name must be a portable identifier")
        raw_url = item.get("url")
        if not isinstance(raw_url, str):
            raise ConfigError(f"audit_registries[{index}] requires an http(s) 'url'")
        url = canonical_registry_url(raw_url, field=f"audit_registries[{index}].url")
        if url in seen:
            raise ConfigError(f"audit_registries[{index}] duplicates url {url!r}")
        seen.add(url)
        keys = item.get("public_keys", [])
        if (
            not _is_str_list(keys)
            or any(PINNED_KEY_RE.fullmatch(key) is None for key in keys)
            or len(set(keys)) != len(keys)
        ):
            raise ConfigError(
                f"audit_registries[{index}].public_keys must contain unique canonical Ed25519 public keys"
            )
        enabled = item.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"audit_registries[{index}].enabled must be a boolean")
        registries.append(RegistryConfig(name=name, url=url, public_keys=tuple(keys), enabled=enabled,
                                         bootstrap_checkpoint=item.get("bootstrap_checkpoint"),
                                         mirror_group=item.get("mirror_group")))
    return tuple(registries)


def canonical_registry_url(value: str, *, field: str = "registry URL") -> str:
    if not value or len(value) > 4096:
        raise ConfigError(f"{field} must contain at most 4096 characters")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{field} is malformed") from exc
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        raise ConfigError(f"{field} requires an http(s) URL with a host")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ConfigError(f"{field} must not contain credentials, a query, or a fragment")
    if "%" in value:
        raise ConfigError(f"{field} must not contain percent escapes")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        if len(host) > 253 or REGISTRY_HOST_RE.fullmatch(host) is None:
            raise ConfigError(f"{field} requires a portable ASCII DNS host or IP literal")
    else:
        host = str(address)
    if scheme == "http":
        loopback = address.is_loopback if address is not None else host == "localhost"
        if not loopback:
            raise ConfigError(f"{field} permits plain HTTP only for an explicitly configured loopback host")
    authority = f"[{host}]" if ":" in host else host
    if port is not None and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        authority = f"{authority}:{port}"
    if "//" in parsed.path or "\\" in parsed.path:
        raise ConfigError(f"{field} path must not contain doubled separators or backslashes")
    path = parsed.path.rstrip("/")
    if any(
        ord(character) > 0x7F
        or character.isspace()
        or unicodedata.category(character) == "Cc"
        for character in path
    ):
        raise ConfigError(f"{field} path must contain only printable non-space ASCII characters")
    if any(component in {".", ".."} for component in path.strip("/").split("/")):
        raise ConfigError(f"{field} path must not contain dot segments")
    canonical = urllib.parse.urlunsplit((scheme, authority, path, "", ""))
    if len(canonical) > 4096:
        raise ConfigError(f"{field} canonical URL exceeds 4096 characters")
    return canonical


def _parse_audit_config(raw: Any, *, default_mode: str = "advisory") -> AuditConfig:
    if raw is None:
        return AuditConfig(mode=default_mode, registry_policy=default_mode)
    if not isinstance(raw, dict):
        raise ConfigError("Global config field 'audit' must be an object")
    _reject_unknown_fields(
        raw,
        {
            "enabled",
            "mode",
            "fail_on",
            "backend",
            "model",
            "allow_cloud",
            "max_request_bytes",
            "backends",
            "grants",
            "revocations",
            "source_policy",
            "registry_policy",
            "snapshot_max_age_seconds",
            "snapshot_clock_skew_seconds",
            "cache_ttl_seconds",
            "offline_grace_seconds",
        },
        "audit",
    )

    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("Global config field 'audit.enabled' must be a boolean")

    mode = raw.get("mode", default_mode)
    if mode not in {"advisory", "strict"}:
        raise ConfigError("Global config field 'audit.mode' must be advisory or strict")

    fail_on = raw.get("fail_on", "high")
    if fail_on not in {"off", "low", "medium", "high", "critical"}:
        raise ConfigError("Global config field 'audit.fail_on' must be off, low, medium, high, or critical")

    backend = raw.get("backend", "null")
    if not isinstance(backend, str) or not backend or len(backend) > 128:
        raise ConfigError("Global config field 'audit.backend' must be a non-empty string of at most 128 characters")

    model = raw.get("model")
    if model is not None and (not isinstance(model, str) or not model or len(model) > 1024):
        raise ConfigError(
            "Global config field 'audit.model' must be a non-empty string of at most 1024 characters when present"
        )

    allow_cloud = raw.get("allow_cloud", False)
    if not isinstance(allow_cloud, bool):
        raise ConfigError("Global config field 'audit.allow_cloud' must be a boolean")

    max_request_bytes = raw.get("max_request_bytes", backend_config.DEFAULT_MAX_REQUEST_BYTES)
    if (
        isinstance(max_request_bytes, bool)
        or not isinstance(max_request_bytes, int)
        or max_request_bytes < 1
        or max_request_bytes > backend_config.MAX_MAX_REQUEST_BYTES
    ):
        raise ConfigError(
            "Global config field 'audit.max_request_bytes' must be an integer "
            f"between 1 and {backend_config.MAX_MAX_REQUEST_BYTES}"
        )

    backends = raw.get("backends", {})
    if not isinstance(backends, dict):
        raise ConfigError("Global config field 'audit.backends' must be an object")
    try:
        backend_config.parse_backend_configs(backends, global_model=model, allow_cloud=allow_cloud)
        backend_config.resolve_backend_config(backend, backends, global_model=model, allow_cloud=allow_cloud)
    except backend_config.BackendConfigError as exc:
        raise ConfigError(str(exc)) from exc

    grants = raw.get("grants", [])
    if not isinstance(grants, list) or not all(isinstance(item, dict) for item in grants):
        raise ConfigError("Global config field 'audit.grants' must be a list of objects")

    revocations = raw.get("revocations", [])
    if not _is_str_list(revocations):
        raise ConfigError("Global config field 'audit.revocations' must be a list of strings")
    for index, item in enumerate(revocations):
        _validate_audit_revocation(item, f"audit.revocations[{index}]")

    try:
        source_policy = parse_source_policy(raw.get("source_policy"))
    except SourcePolicyError as exc:
        raise ConfigError(str(exc)) from exc

    registry_policy = raw.get("registry_policy", default_mode)
    if registry_policy not in {"advisory", "strict"}:
        raise ConfigError("Global config field 'audit.registry_policy' must be advisory or strict")

    snapshot_max_age_seconds = _bounded_integer(
        raw.get("snapshot_max_age_seconds", DEFAULT_SNAPSHOT_MAX_AGE_SECONDS),
        "audit.snapshot_max_age_seconds",
        minimum=1,
        maximum=MAX_DURATION_SECONDS,
    )
    snapshot_clock_skew_seconds = _bounded_integer(
        raw.get("snapshot_clock_skew_seconds", DEFAULT_SNAPSHOT_CLOCK_SKEW_SECONDS),
        "audit.snapshot_clock_skew_seconds",
        minimum=0,
        maximum=MAX_DURATION_SECONDS,
    )
    cache_ttl_seconds = _bounded_integer(
        raw.get("cache_ttl_seconds", DEFAULT_CACHE_TTL_SECONDS),
        "audit.cache_ttl_seconds",
        minimum=0,
        maximum=MAX_DURATION_SECONDS,
    )
    offline_grace_seconds = _bounded_integer(
        raw.get("offline_grace_seconds", DEFAULT_OFFLINE_GRACE_SECONDS),
        "audit.offline_grace_seconds",
        minimum=0,
        maximum=MAX_DURATION_SECONDS,
    )

    return AuditConfig(
        enabled=enabled,
        mode=mode,
        fail_on=fail_on,
        backend=backend,
        model=model,
        allow_cloud=allow_cloud,
        max_request_bytes=max_request_bytes,
        backends=dict(backends),
        grants=list(grants),
        revocations=list(revocations),
        source_policy=source_policy,
        registry_policy=registry_policy,
        snapshot_max_age_seconds=snapshot_max_age_seconds,
        snapshot_clock_skew_seconds=snapshot_clock_skew_seconds,
        cache_ttl_seconds=cache_ttl_seconds,
        offline_grace_seconds=offline_grace_seconds,
    )


def _serialize_audit_config(audit: AuditConfig) -> dict[str, Any]:
    data: dict[str, Any] = {}
    if audit.enabled:
        data["enabled"] = audit.enabled
    if audit.fail_on != "high":
        data["fail_on"] = audit.fail_on
    if audit.backend != "null":
        data["backend"] = audit.backend
    if audit.model is not None:
        data["model"] = audit.model
    if audit.allow_cloud:
        data["allow_cloud"] = audit.allow_cloud
    if audit.max_request_bytes != backend_config.DEFAULT_MAX_REQUEST_BYTES:
        data["max_request_bytes"] = audit.max_request_bytes
    if audit.backends:
        data["backends"] = audit.backends
    if audit.grants:
        data["grants"] = audit.grants
    if audit.revocations:
        data["revocations"] = audit.revocations
    source_policy = _serialize_source_policy(audit.source_policy)
    if source_policy:
        data["source_policy"] = source_policy
    if audit.snapshot_max_age_seconds != DEFAULT_SNAPSHOT_MAX_AGE_SECONDS:
        data["snapshot_max_age_seconds"] = audit.snapshot_max_age_seconds
    if audit.snapshot_clock_skew_seconds != DEFAULT_SNAPSHOT_CLOCK_SKEW_SECONDS:
        data["snapshot_clock_skew_seconds"] = audit.snapshot_clock_skew_seconds
    if audit.cache_ttl_seconds != DEFAULT_CACHE_TTL_SECONDS:
        data["cache_ttl_seconds"] = audit.cache_ttl_seconds
    if audit.offline_grace_seconds != DEFAULT_OFFLINE_GRACE_SECONDS:
        data["offline_grace_seconds"] = audit.offline_grace_seconds
    return data


def _serialize_source_policy(source_policy: SourcePolicy) -> dict[str, Any]:
    data: dict[str, Any] = {}
    if source_policy.default_class != "internal":
        data["default_class"] = source_policy.default_class
    if source_policy.rules:
        data["rules"] = [
            {"pattern": rule.pattern, "class": rule.source_class}
            for rule in source_policy.rules
        ]
    return data


def _validate_audit_revocation(value: str, field: str) -> None:
    if AUDIT_REVOCATION_HASH_RE.fullmatch(value):
        return
    if value.startswith("source:") and value.removeprefix("source:").strip():
        return
    raise ConfigError(f"Global config field '{field}' must be a SHA256 hash or source:<pattern>")


def _posture_field_error(source: str) -> str:
    # Manager profile section 1: the knob exists from configuration schema 2;
    # a schema-1 reader runs the permissive posture unconditionally.
    return (
        f"{source} field 'security_posture' requires configuration schema 2 or later. "
        "Upgrade this configuration to schema 2 before setting the field. "
        "Schema 1 always uses the permissive posture on its own."
    )


def _reject_unknown_fields(data: dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        joined = ", ".join(repr(item) for item in unknown)
        raise ConfigError(f"Global config field '{label}' has unsupported field(s): {joined}")


def agent_permissions_locked() -> bool:
    from .agent_config import system_locks
    return "environments.permissions" in system_locks()
