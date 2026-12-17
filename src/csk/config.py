from __future__ import annotations

from .terminal import terminal_text

import dataclasses
import errno
import inspect
import json
import ipaddress
import ntpath
import os
import re
import stat
import sys
import tempfile
import unicodedata
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from .gateway_config import GatewayChainConfig

from . import build_https as build_https_module
from . import build_ssh as build_ssh_module
from . import identifiers, protocol_json
from .audit import backend_config
from .audit.source_policy import SourcePolicy, SourcePolicyError, parse_source_policy


SCHEMA_VERSION = 1
LATEST_SCHEMA_VERSION = 11
SUPPORTED_CONFIG_SCHEMA_VERSIONS: frozenset[int] = frozenset({1, 2, 3, 5, 6, 9, 10, 11})
SUPPORTED_SYSTEM_SCHEMA_VERSIONS: frozenset[int] = frozenset({1, 2, 3, 4})
_SCHEMA_10_TOP_FIELDS: frozenset[str] = frozenset({"network", "catalogs", "defaults", "permissions"})
_SCHEMA_11_TOP_FIELDS: frozenset[str] = frozenset({"security", "sandbox"})
_SCHEMA_10_PROJECT_FIELDS: frozenset[str] = frozenset(
    {"default_profile", "default_harness", "gateway", "backend"}
)
_SCHEMA_11_PROJECT_FIELDS: frozenset[str] = frozenset({"sandbox"})
_CANONICAL_HARNESS_IDS: frozenset[str] = frozenset(
    {"claude_code", "codex_cli", "opencode", "pi", "muse", "antigravity"}
)
_CUSTODY_TIERS: frozenset[str] = frozenset(
    {
        "tier1_same_uid_scripting",
        "tier2_app_bound_keychain",
        "tier3_hardware_non_exportable",
    }
)
_WORKSPACE_ISOLATION_MODES: frozenset[str] = frozenset({"ro_git_hooks", "clone_or_cow"})
_AGENT_MACHINE_FIELDS = (
    "schema_version",
    "environments",
    "security_posture",
    "extensions",
    "network",
    "catalogs",
    "defaults",
    "permissions",
    "security",
    "sandbox",
)
SYSTEM_CONFIG_STRICT_CUSTODY_ENV = "CSK_SYSTEM_CONFIG_STRICT_CUSTODY"
_TRUSTED_ADMIN_GIDS: frozenset[int] = frozenset({0, 80} if sys.platform == "darwin" else {0})
_SYSTEM_CONFIG_TEST_MODE_OVERRIDE: bool | None = None
_TRUTHY_FLAG_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
DEFAULT_CONFIG_PATH = Path.home() / ".cocoaskills" / "config.json"
_FOLDERID_PROGRAM_DATA = "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97"
_WINDOWS_PROGRAM_DATA_FALLBACK = "C:\\ProgramData"


def _windows_program_data_folder() -> Path:
    """Resolve ``FOLDERID_ProgramData`` through ``SHGetKnownFolderPath``.

    The ambient ``ProgramData`` environment variable is never consulted: a
    user-controlled environment must not be able to relocate machine policy.
    On API failure the fixed system default is used instead.
    """
    import ctypes
    import uuid

    class _GUID(ctypes.Structure):
        _fields_ = [
            ("data1", ctypes.c_uint32),
            ("data2", ctypes.c_uint16),
            ("data3", ctypes.c_uint16),
            ("data4", ctypes.c_ubyte * 8),
        ]

    try:
        folder = _GUID.from_buffer_copy(uuid.UUID(_FOLDERID_PROGRAM_DATA).bytes_le)
        dll = getattr(ctypes, "WinDLL")
        shell = dll("shell32.dll", winmode=0x800)
        ole = dll("ole32.dll", winmode=0x800)
        get = shell.SHGetKnownFolderPath
        get.argtypes = [ctypes.POINTER(_GUID), ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        get.restype = ctypes.c_int32
        free = ole.CoTaskMemFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
    except (AttributeError, OSError):
        return Path(_WINDOWS_PROGRAM_DATA_FALLBACK)
    output = ctypes.c_void_p()
    try:
        if get(ctypes.byref(folder), 0, None, ctypes.byref(output)) != 0 or not output.value:
            return Path(_WINDOWS_PROGRAM_DATA_FALLBACK)
        return Path(ctypes.wstring_at(output.value))
    finally:
        if output.value:
            free(output)


# Enforced machine configuration read before the user config. An organization
# distributes this file through device management; keys it lists under 'locked'
# cannot be overridden from the user config (RFC 0008 section 10).
if os.name == "nt":
    DEFAULT_SYSTEM_CONFIG_PATH = _windows_program_data_folder() / "cocoaskills" / "config.json"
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


WorkspaceIsolationMode = Literal["ro_git_hooks", "clone_or_cow"]


@dataclass(frozen=True)
class SandboxProfileConfig:
    enabled: bool = False
    workspace_isolation: WorkspaceIsolationMode = "ro_git_hooks"
    allow_destructive_bypass_in_sandbox: bool = False
    explicit_fields: frozenset[str] | None = field(default=None, compare=False)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "enabled": self.enabled,
            "workspace_isolation": self.workspace_isolation,
            "allow_destructive_bypass_in_sandbox": self.allow_destructive_bypass_in_sandbox,
        }
        if self.explicit_fields is not None:
            return {k: v for k, v in data.items() if k in self.explicit_fields}
        return data


@dataclass(frozen=True)
class ProjectConfig:
    alias: str
    path: Path
    agents: list[str] = field(default_factory=list)
    project_alias: str | None = None
    checkout_alias: str | None = None
    default_profile: str | None = None
    default_harness: str | None = None
    gateway: str | None = None
    backend: str | None = None
    sandbox: SandboxProfileConfig | None = None


DEFAULT_ALLOWED_MODEL_FETCHERS: tuple[str, ...] = ("https", "huggingface", "local_file")


@dataclass(frozen=True)
class NetworkConfig:
    route: str | None = None
    gateway: str | None = None
    gateways: dict[str, dict[str, Any]] = field(default_factory=dict)
    # ``None`` means unrestricted (standard posture); an explicit empty tuple
    # admits nothing. Hardened posture defaults absent allowlists to ``()``.
    allowed_gateway_origins: tuple[str, ...] | None = None
    sensitive_egress: bool = False
    allow_local_models: bool | None = None
    allowed_model_fetchers: tuple[str, ...] = DEFAULT_ALLOWED_MODEL_FETCHERS
    allowed_model_hosts: tuple[str, ...] | None = None
    local_file_allowed_roots: tuple[str, ...] = ()
    allow_gateway_templates: bool | None = None
    gateway_aliases: dict[str, str] = field(default_factory=dict)
    gateway_bindings: dict[str, Any] = field(default_factory=dict)
    internal_no_proxy_suffixes: tuple[str, ...] = ()
    # Non-serialized effective System Policy floors (never written to config.json).
    system_route_floor: str | None = None
    system_sensitive_egress_floor: bool = False
    chains: dict[str, GatewayChainConfig] = field(default_factory=dict)

    def is_empty(self) -> bool:
        return (
            self.route is None
            and self.gateway is None
            and not self.gateways
            and not self.chains
            and self.allowed_gateway_origins is None
            and not self.sensitive_egress
            and self.allow_local_models is None
            and self.allowed_model_fetchers == DEFAULT_ALLOWED_MODEL_FETCHERS
            and self.allowed_model_hosts is None
            and not self.local_file_allowed_roots
            and self.allow_gateway_templates is None
            and not self.gateway_aliases
            and not self.gateway_bindings
            and not self.internal_no_proxy_suffixes
        )


@dataclass(frozen=True)
class DefaultsConfig:
    harness: str | None = None

    def is_empty(self) -> bool:
        return self.harness is None


@dataclass(frozen=True)
class PermissionsConfig:
    allow_destructive_bypass: bool = False
    allow_destructive_bypass_in_sandbox: bool = False

    def is_empty(self) -> bool:
        return not self.allow_destructive_bypass and not self.allow_destructive_bypass_in_sandbox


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
    network: NetworkConfig = field(default_factory=NetworkConfig)
    catalogs: dict[str, dict[str, Any]] = field(default_factory=dict)
    defaults: DefaultsConfig = field(default_factory=DefaultsConfig)
    permissions: PermissionsConfig = field(default_factory=PermissionsConfig)
    environments_sandbox: dict[str, SandboxProfileConfig] = field(default_factory=dict)
    security_min_custody_tier: str | None = None
    sandbox_required_for_bypass: bool = False
    allow_slot_cloning: bool = True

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


def _default_system_config_installed() -> bool:
    try:
        DEFAULT_SYSTEM_CONFIG_PATH.lstat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ConfigError(
            f"system_config_untrusted: cannot inspect default system config {DEFAULT_SYSTEM_CONFIG_PATH}: {exc}"
        ) from exc
    return True


def is_system_config_test_mode() -> bool:
    """Return whether in-process or pytest owner-custody mode is enabled.

    Environment variables never bypass an installed ``DEFAULT_SYSTEM_CONFIG_PATH``;
    the pytest-runner fallback applies only while ``DEFAULT_SYSTEM_CONFIG_PATH`` is
    absent. Only the explicit in-process hook ``set_system_config_test_mode(True)``
    overrides strict custody when a default system config is present.
    """
    if _SYSTEM_CONFIG_TEST_MODE_OVERRIDE is not None:
        return _SYSTEM_CONFIG_TEST_MODE_OVERRIDE
    if os.environ.get(SYSTEM_CONFIG_STRICT_CUSTODY_ENV, "").strip().lower() in _TRUTHY_FLAG_VALUES:
        return False
    if _default_system_config_installed():
        return False
    # Only an imported test runner enables owner custody; ambient environment
    # variables (for example PYTEST_CURRENT_TEST) are never trusted.
    return "pytest" in sys.modules


def set_system_config_test_mode(enabled: bool | None) -> bool | None:
    """Explicit in-process test-mode hook for system-config custody verification; returns previous override."""
    global _SYSTEM_CONFIG_TEST_MODE_OVERRIDE
    previous = _SYSTEM_CONFIG_TEST_MODE_OVERRIDE
    _SYSTEM_CONFIG_TEST_MODE_OVERRIDE = enabled
    return previous


def _system_config_owner_ok(allow_owner_custody: bool | None) -> bool:
    """Resolve whether current-user custody is acceptable for the system config.

    Whenever an installed default system config exists at
    ``DEFAULT_SYSTEM_CONFIG_PATH``, ``CSK_SYSTEM_CONFIG`` overrides are refused
    unconditionally; only the explicit in-process hook
    ``set_system_config_test_mode(True)`` or ``allow_owner_custody=True``
    permits redirecting it in tests.
    """
    explicit_inprocess_override = (
        allow_owner_custody is True or _SYSTEM_CONFIG_TEST_MODE_OVERRIDE is True
    )
    default_installed = _default_system_config_installed()
    if os.environ.get("CSK_SYSTEM_CONFIG") and default_installed and not explicit_inprocess_override:
        raise ConfigError(
            "system_config_untrusted: CSK_SYSTEM_CONFIG override is refused while system policy is installed"
        )
    if allow_owner_custody is not None:
        return allow_owner_custody
    if default_installed and not explicit_inprocess_override:
        return False
    return is_system_config_test_mode()


def _check_posix_system_file_custody(info: os.stat_result, path: Path, owner_ok: bool) -> None:
    if sys.platform == "win32":
        return
    allowed_uids = {0, os.geteuid()} if owner_ok else {0}
    if info.st_uid not in allowed_uids:
        raise ConfigError(f"system_config_untrusted: System config must be owned by root: {path}")
    if info.st_mode & 0o002:
        raise ConfigError(f"system_config_untrusted: System config must not be world-writable: {path}")
    trusted_gids = _TRUSTED_ADMIN_GIDS | ({os.getegid()} if owner_ok else set())
    if (info.st_mode & 0o020) and info.st_gid not in trusted_gids:
        raise ConfigError(
            f"system_config_untrusted: System config must not be writable by untrusted group: {path}"
        )


def _check_posix_system_dir_custody(info: os.stat_result, directory: Path, owner_ok: bool) -> None:
    if sys.platform == "win32":
        return
    if not owner_ok and info.st_uid != 0:
        raise ConfigError(
            f"system_config_untrusted: System config directory must be owned by root: {directory}"
        )
    # A sticky world-writable ancestor (for example a test runner's temp root)
    # is tolerated only in owner-custody test mode.
    if info.st_mode & 0o002 and not (owner_ok and info.st_mode & stat.S_ISVTX):
        raise ConfigError(
            f"system_config_untrusted: System config directory must not be world-writable: {directory}"
        )
    trusted_gids = _TRUSTED_ADMIN_GIDS | ({os.getegid()} if owner_ok else set())
    if (info.st_mode & 0o020) and info.st_gid not in trusted_gids:
        raise ConfigError(
            f"system_config_untrusted: System config directory must not be group-writable: {directory}"
        )


_MAX_SYMLINK_HOPS = 40


def _verify_posix_system_config_ancestors(directory: Path, owner_ok: bool) -> None:
    """Walk every ancestor from ``/`` hop-by-hop, rejecting untrusted links or writable directories.

    Multi-hop symlinked ancestors (for example ``/etc`` -> ``/private/etc`` or chained
    links) are resolved one hop at a time up to ``_MAX_SYMLINK_HOPS``: every intermediate
    symlink must be owned by root (unless ``owner_ok``), every intermediate and resolved
    directory must satisfy root/non-writable custody, and the leaf directory itself must
    never be a symlink.
    """
    if sys.platform == "win32":
        return
    # Anchor relative paths to os.getcwd() WITHOUT os.path.abspath()/normpath() so
    # ``symlink/..`` is never collapsed lexically before kernel symlink traversal.
    raw_dir = os.fspath(directory)
    if not raw_dir.startswith("/"):
        cwd = os.getcwd()
        raw_dir = f"{cwd}/{raw_dir}" if raw_dir else cwd

    cur = Path("/")
    try:
        root_info = os.lstat(cur)
    except OSError as exc:
        raise ConfigError(
            f"system_config_untrusted: cannot inspect system config ancestor {cur}: {exc}"
        ) from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise ConfigError(f"system_config_untrusted: System config ancestor must be a directory: {cur}")
    _check_posix_system_dir_custody(root_info, cur, owner_ok)

    remaining = [part for part in raw_dir.split("/") if part and part != "."]
    hops = 0
    while remaining:
        part = remaining.pop(0)
        if not part or part == ".":
            continue
        if part == "..":
            cur = cur.parent
            try:
                parent_walk_info = os.lstat(cur)
            except OSError as exc:
                raise ConfigError(
                    f"system_config_untrusted: cannot inspect system config ancestor {cur}: {exc}"
                ) from exc
            if stat.S_ISLNK(parent_walk_info.st_mode) or not stat.S_ISDIR(parent_walk_info.st_mode):
                raise ConfigError(f"system_config_untrusted: System config ancestor must be a directory: {cur}")
            _check_posix_system_dir_custody(parent_walk_info, cur, owner_ok)
            continue
        cand = cur / part
        try:
            info = os.lstat(cand)
        except OSError as exc:
            raise ConfigError(
                f"system_config_untrusted: cannot inspect system config ancestor {cand}: {exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            if not any(p not in {"", "."} for p in remaining):
                raise ConfigError(
                    f"system_config_untrusted: System config directory must not be a symlink: {cand}"
                )
            if not owner_ok and info.st_uid != 0:
                raise ConfigError(
                    f"system_config_untrusted: System config ancestor link must be owned by root: {cand}"
                )
            hops += 1
            if hops > _MAX_SYMLINK_HOPS:
                raise ConfigError(
                    f"system_config_untrusted: too many symlink hops inspecting system config directory: {directory}"
                )
            try:
                target = os.readlink(cand)
            except OSError as exc:
                raise ConfigError(
                    f"system_config_untrusted: cannot read system config ancestor link {cand}: {exc}"
                ) from exc
            target_parts = [p for p in target.split("/") if p]
            if target.startswith("/"):
                cur = Path("/")
            remaining = target_parts + remaining
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise ConfigError(
                f"system_config_untrusted: System config ancestor must be a directory: {cand}"
            )
        _check_posix_system_dir_custody(info, cand, owner_ok)
        cur = cand

    try:
        cur_info = os.lstat(cur)
        dir_info = os.lstat(directory)
    except OSError as exc:
        raise ConfigError(
            f"system_config_untrusted: cannot verify system config directory {directory}: {exc}"
        ) from exc
    if stat.S_ISLNK(dir_info.st_mode) or not stat.S_ISDIR(dir_info.st_mode):
        raise ConfigError(
            f"system_config_untrusted: System config directory must be a real non-symlink directory: {directory}"
        )
    if not os.path.samestat(cur_info, dir_info):
        raise ConfigError(
            f"system_config_untrusted: System config directory diverged during ancestor verification: {directory}"
        )
    _check_posix_system_dir_custody(dir_info, directory, owner_ok)


# Windows custody: owners and principals allowed to hold write access.
_WINDOWS_TRUSTED_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-18",  # LocalSystem
        "S-1-5-32-544",  # BUILTIN\Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",  # TrustedInstaller
    }
)
_WINDOWS_WRITE_MASK = (
    0x00000002  # FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x00000004  # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x00000010  # FILE_WRITE_EA
    | 0x00000040  # FILE_DELETE_CHILD
    | 0x00000100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x02000000  # MAXIMUM_ALLOWED
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)


def _windows_owner_and_writers(path: Path) -> tuple[str, tuple[str, ...]]:
    """Return ``(owner_sid, sids_with_write_access)`` for ``path`` via its security descriptor.

    Raises ``ConfigError`` when the descriptor cannot be read, the DACL is NULL,
    or an allow ACE uses a layout this verifier does not understand.
    """
    import ctypes
    from ctypes import wintypes

    class _ACL(ctypes.Structure):
        _fields_ = [
            ("AclRevision", ctypes.c_ubyte),
            ("Sbz1", ctypes.c_ubyte),
            ("AclSize", ctypes.c_ushort),
            ("AceCount", ctypes.c_ushort),
            ("Sbz2", ctypes.c_ushort),
        ]

    class _ACE_HEADER(ctypes.Structure):
        _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", ctypes.c_ushort)]

    dll = getattr(ctypes, "WinDLL")
    advapi32 = dll("advapi32.dll", use_last_error=True)
    kernel32 = dll("kernel32.dll", use_last_error=True)
    get_info = advapi32.GetNamedSecurityInfoW
    get_info.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    get_info.restype = wintypes.DWORD
    to_string = advapi32.ConvertSidToStringSidW
    to_string.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    to_string.restype = wintypes.BOOL
    get_ace = advapi32.GetAce
    get_ace.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    get_ace.restype = wintypes.BOOL
    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p

    def sid_string(sid: int) -> str:
        out = ctypes.c_void_p()
        if not to_string(ctypes.c_void_p(sid), ctypes.byref(out)) or not out.value:
            raise ConfigError(f"system_config_untrusted: cannot decode security identifier for {path}")
        try:
            return ctypes.wstring_at(out.value)
        finally:
            local_free(out)

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    se_file_object = 1
    owner_and_dacl = 0x00000001 | 0x00000004
    status = get_info(
        str(path), se_file_object, owner_and_dacl,
        ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor),
    )
    if status != 0:
        raise ConfigError(f"system_config_untrusted: cannot read security descriptor for {path} (error {status})")
    try:
        if not owner.value:
            raise ConfigError(f"system_config_untrusted: System config has no owner: {path}")
        owner_sid = sid_string(owner.value)
        if not dacl.value:
            raise ConfigError(f"system_config_untrusted: System config has a NULL DACL (everyone may write): {path}")
        acl = _ACL.from_address(dacl.value)
        writers: list[str] = []
        for index in range(acl.AceCount):
            ace_ptr = ctypes.c_void_p()
            if not get_ace(ctypes.c_void_p(dacl.value), index, ctypes.byref(ace_ptr)) or not ace_ptr.value:
                raise ConfigError(f"system_config_untrusted: cannot read DACL entry {index} for {path}")
            header = _ACE_HEADER.from_address(ace_ptr.value)
            if header.AceFlags & 0x08:  # INHERIT_ONLY_ACE never applies to this object
                continue
            if header.AceType in (0x01, 0x0A, 0x06, 0x0C):  # deny ACE variants
                continue
            if header.AceType not in (0x00, 0x09):  # allow / allow-callback share one layout
                raise ConfigError(
                    f"system_config_untrusted: unsupported DACL entry type {header.AceType} on {path}"
                )
            mask = ctypes.c_uint32.from_address(ace_ptr.value + 4).value
            if mask & _WINDOWS_WRITE_MASK:
                writers.append(sid_string(ace_ptr.value + 8))
        return owner_sid, tuple(writers)
    finally:
        if descriptor.value:
            local_free(descriptor)


def _verify_windows_system_config_acl(target: Path, label: str) -> None:
    owner_sid, writers = _windows_owner_and_writers(target)
    if owner_sid not in _WINDOWS_TRUSTED_SIDS:
        raise ConfigError(
            f"system_config_untrusted: System config {label} must be owned by Administrators or SYSTEM: {target}"
        )
    untrusted = sorted(set(writers) - _WINDOWS_TRUSTED_SIDS)
    if untrusted:
        raise ConfigError(
            f"system_config_untrusted: System config {label} is writable by a non-administrative principal: {target}"
        )


def verify_system_config_custody(
    path: Path,
    *,
    allow_owner_custody: bool | None = None,
) -> bool:
    """Verify root/owner custody and symlink safety on a system config path.

    Whenever an installed default system config exists at
    ``DEFAULT_SYSTEM_CONFIG_PATH``, ``CSK_SYSTEM_CONFIG`` overrides are refused
    unconditionally (no environment variable can bypass it); only the explicit
    in-process hook ``set_system_config_test_mode(True)`` or
    ``allow_owner_custody=True`` permits redirecting it in tests.
    In strict custody mode, an existing system config must be a regular
    non-symlink file owned by root whose every ancestor directory up to ``/``
    is root-owned, not a user-owned link, and free of world or untrusted-group
    write bits. On Windows the file and its directory must be owned by
    Administrators/SYSTEM and must not grant write access to any other
    principal. Returns whether owner custody (test mode) was in effect.
    """
    owner_ok = _system_config_owner_ok(allow_owner_custody)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return owner_ok
    except OSError as exc:
        raise ConfigError(f"Cannot inspect system config {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0)):
        raise ConfigError(f"system_config_untrusted: System config must not be a symlink: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(f"system_config_untrusted: System config must be a regular file: {path}")
    try:
        parent_info = path.parent.lstat()
    except OSError as exc:
        raise ConfigError(f"Cannot inspect system config directory {path.parent}: {exc}") from exc
    if stat.S_ISLNK(parent_info.st_mode) or bool(getattr(parent_info, "st_reparse_tag", 0)):
        raise ConfigError(
            f"system_config_untrusted: System config directory must not be a symlink: {path.parent}"
        )
    if not stat.S_ISDIR(parent_info.st_mode):
        raise ConfigError(f"system_config_untrusted: System config parent must be a directory: {path.parent}")
    if os.name == "posix":
        _check_posix_system_file_custody(info, path, owner_ok)
        _check_posix_system_dir_custody(parent_info, path.parent, owner_ok)
        _verify_posix_system_config_ancestors(path.parent, owner_ok)
    elif os.name == "nt" and not owner_ok:
        _verify_windows_system_config_acl(path, "file")
        _verify_windows_system_config_acl(path.parent, "directory")
    return owner_ok


def read_system_config_bytes(path: Path, *, allow_owner_custody: bool | None = None) -> bytes:
    """Read the system config through a verified ``O_NOFOLLOW`` descriptor.

    Path-level custody is verified first; the opened descriptor is then
    re-verified with ``fstat`` (same inode as the inspected path, regular file,
    trusted owner and mode) so a swap between inspection and open is refused.
    Raises ``FileNotFoundError`` when the file is absent and ``OSError`` with
    ``ELOOP`` when the final component is a link.
    """
    owner_ok = verify_system_config_custody(path, allow_owner_custody=allow_owner_custody)
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode) or bool(getattr(before, "st_reparse_tag", 0)):
        raise OSError(errno.ELOOP, "linked system config refused", str(path))
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not os.path.samestat(before, opened):
            raise ConfigError(f"system_config_untrusted: System config changed during custody verification: {path}")
        if not stat.S_ISREG(opened.st_mode):
            raise ConfigError(f"system_config_untrusted: System config must be a regular file: {path}")
        if os.name == "posix":
            _check_posix_system_file_custody(opened, path, owner_ok)
        maximum = protocol_json.MAX_INPUT_BYTES
        if opened.st_size > maximum:
            raise ConfigError(f"system_config_invalid: System config exceeds maximum size: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > maximum:
                raise ConfigError(f"system_config_invalid: System config exceeds maximum size: {path}")
            chunks.append(chunk)
        data = b"".join(chunks)
        # The shared bounded reader (O_NOFOLLOW + samestat) remains the single
        # read seam; it must return exactly the bytes of the verified descriptor.
        read_fn = protocol_json.read_bytes
        if "follow_symlinks" in inspect.signature(read_fn).parameters:
            seam = read_fn(path, follow_symlinks=False)
        else:
            seam = read_fn(path)
        if seam != data:
            raise ConfigError(f"system_config_untrusted: System config changed during read: {path}")
        return data
    finally:
        os.close(fd)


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


def _read_config_bytes(path: Path, label: str) -> bytes:
    if label == "system":
        return read_system_config_bytes(path)
    return protocol_json.read_bytes(path)


def _read_config_object(path: Path, label: str) -> dict[str, Any] | None:
    try:
        data = protocol_json.loads(_read_config_bytes(path, label))
    except FileNotFoundError:
        if config_file_missing(path):
            return None
        raise ConfigError(f"{label.capitalize()} config changed during read: {path}")
    except protocol_json.ProtocolJSONError as exc:
        raise MalformedConfig(f"Malformed JSON in {label} config {path}: invalid JSON document") from exc
    except OSError as exc:
        if label == "system" and exc.errno == errno.ELOOP:
            raise ConfigError(f"system_config_untrusted: Cannot read {label} config {path}: {exc}") from exc
        raise ConfigError(f"Cannot read {label} config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{label.capitalize()} config must be a JSON object: {path}")
    return data


def _with_system_config(
    user_data: dict[str, Any], *, quiet: bool, locked_keys: set[str] | None = None
) -> dict[str, Any]:
    raw_user_net = user_data.get("network")
    if isinstance(raw_user_net, dict):
        if "system_route_floor" in raw_user_net:
            raise ConfigError(
                "network_config_invalid: network.system_route_floor is system-only and cannot be set in user config"
            )
        if "system_sensitive_egress_floor" in raw_user_net:
            raise ConfigError(
                "network_config_invalid: network.system_sensitive_egress_floor is system-only and cannot be set in user config"
            )
    path = system_config_path()
    verify_system_config_custody(path)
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
    if type(schema) is int and schema in (2, 3, 4):
        from .agent_config import merge_system
        return merge_system(system_data, user_data, system_path, quiet)
    if type(schema) is int and schema > max(SUPPORTED_SYSTEM_SCHEMA_VERSIONS):
        raise ConfigError(
            f"System config {system_path} uses unsupported schema_version {schema}; "
            "this system policy requires a newer csk (downgrading is refused)"
        )
    if not isinstance(schema, int) or isinstance(schema, bool) or schema != SCHEMA_VERSION:
        raise ConfigError(f"System config {system_path} requires schema_version 1, 2, 3, or 4")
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
    if schema not in SUPPORTED_CONFIG_SCHEMA_VERSIONS:
        if schema > LATEST_SCHEMA_VERSION:
            raise ConfigError(
                f"Unsupported config schema_version {schema}; this config requires a newer csk "
                "(downgrading csk is not supported)"
            )
        raise ConfigError(
            f"Unsupported config schema_version {schema}; this config requires a newer csk"
        )
    if schema == 1 and "security_posture" in data:
        raise ConfigError(_posture_field_error(f"Global config {path}"))
    if schema < 10:
        for field_name in sorted(_SCHEMA_10_TOP_FIELDS):
            if field_name in data:
                raise ConfigError(
                    f"Global config {path} field {field_name!r} requires configuration schema 10 or later "
                    f"(got schema_version {schema}); upgrade schema_version to 10 before setting this field."
                )
        projects_pre = data.get("projects")
        if isinstance(projects_pre, dict):
            for alias, raw_proj in projects_pre.items():
                if isinstance(raw_proj, dict):
                    for pf in sorted(_SCHEMA_10_PROJECT_FIELDS):
                        if pf in raw_proj:
                            raise ConfigError(
                                f"Global config {path} field 'projects.{alias}.{pf}' requires configuration schema 10 or later "
                                f"(got schema_version {schema})."
                            )
    if schema < 11:
        for field_name in sorted(_SCHEMA_11_TOP_FIELDS):
            if field_name in data:
                raise ConfigError(
                    f"Global config {path} field {field_name!r} requires configuration schema 11 or later "
                    f"(got schema_version {schema}); upgrade schema_version to 11 before setting this field."
                )
        net_pre_11 = data.get("network")
        if isinstance(net_pre_11, dict) and "chains" in net_pre_11:
            raise ConfigError(
                f"Global config {path} field 'network.chains' requires configuration schema 11 or later "
                f"(got schema_version {schema})."
            )
        perms_pre_11 = data.get("permissions")
        if isinstance(perms_pre_11, dict) and "allow_destructive_bypass_in_sandbox" in perms_pre_11:
            raise ConfigError(
                f"Global config {path} field 'permissions.allow_destructive_bypass_in_sandbox' requires configuration schema 11 or later "
                f"(got schema_version {schema})."
            )
        envs_pre_11 = data.get("environments")
        if isinstance(envs_pre_11, dict):
            if "sandbox" in envs_pre_11:
                raise ConfigError(
                    f"Global config {path} field 'environments.sandbox' requires configuration schema 11 or later "
                    f"(got schema_version {schema})."
                )
            if "allow_slot_cloning" in envs_pre_11:
                raise ConfigError(
                    f"Global config {path} field 'environments.allow_slot_cloning' requires configuration schema 11 or later "
                    f"(got schema_version {schema})."
                )
            env_perms_pre_11 = envs_pre_11.get("permissions")
            if isinstance(env_perms_pre_11, dict) and "sandboxed_bypass" in env_perms_pre_11.values():
                raise ConfigError(
                    f"Global config {path} field 'environments.permissions' value 'sandboxed_bypass' requires configuration schema 11 or later "
                    f"(got schema_version {schema})."
                )
        projects_pre_11 = data.get("projects")
        if isinstance(projects_pre_11, dict):
            for alias, raw_proj in projects_pre_11.items():
                if isinstance(raw_proj, dict):
                    for pf in sorted(_SCHEMA_11_PROJECT_FIELDS):
                        if pf in raw_proj:
                            raise ConfigError(
                                f"Global config {path} field 'projects.{alias}.{pf}' requires configuration schema 11 or later "
                                f"(got schema_version {schema})."
                            )
    allowed = set(MANAGER_KEYS)
    if schema >= 2:
        allowed.update(("environments", "security_posture"))
    if schema >= 9:
        allowed.add("extensions")
    if schema >= 10:
        allowed.update(_SCHEMA_10_TOP_FIELDS)
    if schema >= 11:
        allowed.update(_SCHEMA_11_TOP_FIELDS)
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
        if schema >= 9:
            from .agent_machine_claude import declaration
            extensions = data.get("extensions", {})
            if not isinstance(extensions, dict):
                raise ConfigError("claude_env_invalid: extensions.claude_env")
            if "claude_env" in extensions:
                declaration(extensions["claude_env"])
            changed.add("extensions")
        if schema >= 10:
            changed.update(_SCHEMA_10_TOP_FIELDS)
        if schema >= 11:
            changed.update(_SCHEMA_11_TOP_FIELDS)
        wire_payload = {k: v for k, v in data.items() if k in changed}
        if schema >= 10 and isinstance(wire_payload.get("network"), dict) and (
            "system_route_floor" in wire_payload["network"]
            or "system_sensitive_egress_floor" in wire_payload["network"]
        ):
            wire_net = dict(wire_payload["network"])
            wire_net.pop("system_route_floor", None)
            wire_net.pop("system_sensitive_egress_floor", None)
            wire_payload["network"] = wire_net
        if schema >= 11 and data.get("security_posture") == "hardened":
            raw_perms = data.get("permissions")
            if isinstance(raw_perms, dict) and raw_perms.get("allow_destructive_bypass_in_sandbox") is True:
                raise ConfigError(
                    "destructive_bypass_forbidden_in_hardened: permissions.allow_destructive_bypass_in_sandbox=true "
                    "is forbidden in hardened posture"
                )
            raw_envs = data.get("environments")
            if isinstance(raw_envs, dict) and isinstance(raw_envs.get("sandbox"), dict):
                for prof_name, sb_entry in raw_envs["sandbox"].items():
                    if isinstance(sb_entry, dict) and sb_entry.get("allow_destructive_bypass_in_sandbox") is True:
                        raise ConfigError(
                            f"destructive_bypass_forbidden_in_hardened: environments.sandbox.{prof_name}."
                            "allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
                        )
            raw_projs = data.get("projects")
            if isinstance(raw_projs, dict):
                for alias, proj_entry in raw_projs.items():
                    if (
                        isinstance(proj_entry, dict)
                        and isinstance(proj_entry.get("sandbox"), dict)
                        and proj_entry["sandbox"].get("allow_destructive_bypass_in_sandbox") is True
                    ):
                        raise ConfigError(
                            f"destructive_bypass_forbidden_in_hardened: projects.{alias}.sandbox."
                            "allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
                        )
        validate_wire(f"manager-config-v{schema}", wire_payload)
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
    network = _parse_network_config(data.get("network"), schema=schema) if schema >= 10 else NetworkConfig()
    if posture == "hardened":
        # Hardened posture is fail-closed: an absent allowlist admits nothing.
        hardened_defaults: dict[str, Any] = {}
        if network.allowed_gateway_origins is None:
            hardened_defaults["allowed_gateway_origins"] = ()
        if network.allowed_model_hosts is None:
            hardened_defaults["allowed_model_hosts"] = ()
        if hardened_defaults:
            network = dataclasses.replace(network, **hardened_defaults)
    catalogs = _parse_catalogs_config(data.get("catalogs")) if schema >= 10 else {}
    defaults = _parse_defaults_config(data.get("defaults")) if schema >= 10 else DefaultsConfig()
    permissions = (
        _parse_permissions_config(data.get("permissions"), schema=schema, posture=posture)
        if schema >= 10
        else PermissionsConfig()
    )
    security_min_custody_tier = _parse_security_min_custody_tier(data.get("security")) if schema >= 11 else None
    sandbox_required_for_bypass = _parse_sandbox_required_for_bypass(data.get("sandbox")) if schema >= 11 else False

    if "projects" not in data:
        raise ConfigError("Global config requires field 'projects'")
    projects_raw = data.get("projects")
    if not isinstance(projects_raw, dict):
        raise ConfigError("Global config field 'projects' must be an object")

    projects: dict[str, ProjectConfig] = {}
    project_allowed = {"path", "agents", "project_alias", "checkout_alias"}
    if schema >= 10:
        project_allowed |= _SCHEMA_10_PROJECT_FIELDS
    if schema >= 11:
        project_allowed |= _SCHEMA_11_PROJECT_FIELDS
    for alias, raw in projects_raw.items():
        if not isinstance(alias, str) or not identifiers.is_valid_identifier(alias):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}': "
                f"Project alias {alias!r} must be a portable identifier"
            )
        if not isinstance(raw, dict):
            raise ConfigError(f"Global config {path} key 'projects.{alias}': Project {alias!r} config must be an object")
        if schema < 10:
            for pf in sorted(_SCHEMA_10_PROJECT_FIELDS):
                if pf in raw:
                    raise ConfigError(
                        f"Global config {path} field 'projects.{alias}.{pf}' requires configuration schema 10 or later "
                        f"(got schema_version {schema})."
                    )
        _reject_unknown_fields(
            raw,
            project_allowed,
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
        default_profile = raw.get("default_profile")
        if default_profile is not None and (
            not isinstance(default_profile, str) or not identifiers.is_valid_identifier(default_profile)
        ):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}.default_profile': must be a portable identifier when present"
            )
        default_harness = raw.get("default_harness")
        if default_harness is not None and (
            not isinstance(default_harness, str) or default_harness not in _CANONICAL_HARNESS_IDS
        ):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}.default_harness': must be a supported canonical harness ID"
            )
        project_gateway = raw.get("gateway")
        if project_gateway is not None and (
            not isinstance(project_gateway, str)
            or (project_gateway != "direct" and not identifiers.is_valid_identifier(project_gateway))
        ):
            raise ConfigError(
                f"Global config {path} key 'projects.{alias}.gateway': must be 'direct' or a portable identifier"
            )
        project_backend = raw.get("backend")
        if project_backend is not None:
            if (
                not isinstance(project_backend, str)
                or not project_backend.startswith("local:")
                or not identifiers.is_valid_identifier(project_backend.removeprefix("local:"))
            ):
                raise ConfigError(
                    f"Global config {path} key 'projects.{alias}.backend': must match 'local:<id>'"
                )
        if project_gateway is not None and project_backend is not None:
            raise ConfigError(
                f"network_route_conflict: projects.{alias} cannot set both 'gateway' and 'backend'"
            )
        if network.sensitive_egress and project_gateway == "direct":
            if network.system_sensitive_egress_floor:
                raise ConfigError(
                    f"policy_widening_forbidden: projects.{alias}.gateway='direct' violates system network.sensitive_egress=true"
                )
            raise ConfigError(
                f"network_route_conflict: projects.{alias}.gateway='direct' conflicts with network.sensitive_egress=true"
            )
        project_sandbox: SandboxProfileConfig | None = None
        if schema >= 11 and raw.get("sandbox") is not None:
            project_sandbox = _parse_sandbox_profile_config(
                raw["sandbox"],
                field_name=f"projects.{alias}.sandbox",
                posture=posture,
            )
        projects[alias] = ProjectConfig(
            alias=alias,
            path=Path(project_path).expanduser(),
            agents=list(agents),
            project_alias=project_alias,
            checkout_alias=checkout_alias,
            default_profile=default_profile,
            default_harness=default_harness,
            gateway=project_gateway,
            backend=project_backend,
            sandbox=project_sandbox,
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
    if isinstance(environments, dict):
        for env_map_key, env_err_code in (
            ("permissions", "environment_config_invalid"),
            ("sandbox", "sandbox_config_invalid"),
            ("isolation", "environment_config_invalid"),
            ("credential_store", "environment_config_invalid"),
            ("credential_source", "environment_config_invalid"),
        ):
            sub_map = environments.get(env_map_key)
            if isinstance(sub_map, dict):
                seen_folded: dict[str, str] = {}
                for k_name in sub_map:
                    if not isinstance(k_name, str):
                        continue
                    fk = k_name.casefold()
                    prev_k = seen_folded.get(fk)
                    if prev_k is not None and prev_k != k_name:
                        raise ConfigError(
                            f"{env_err_code}: environments.{env_map_key} has case-colliding profile keys "
                            f"{prev_k!r} and {k_name!r}"
                        )
                    seen_folded[fk] = k_name
    environments_sandbox = (
        _parse_environments_sandbox(environments.get("sandbox"), posture=posture)
        if schema >= 11 and isinstance(environments, dict)
        else {}
    )
    raw_allow_slot_cloning = (
        environments.get("allow_slot_cloning", True)
        if isinstance(environments, dict)
        else True
    )
    if not isinstance(raw_allow_slot_cloning, bool):
        raise ConfigError("Global config field 'environments.allow_slot_cloning' must be a boolean")
    allow_slot_cloning = raw_allow_slot_cloning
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
        network=network,
        catalogs=catalogs,
        defaults=defaults,
        permissions=permissions,
        environments_sandbox=environments_sandbox,
        security_min_custody_tier=security_min_custody_tier,
        sandbox_required_for_bypass=sandbox_required_for_bypass,
        allow_slot_cloning=allow_slot_cloning,
        experimental=experimental,
    )


def _serialize_config(config: GlobalConfig) -> dict[str, Any]:
    serialized_envs = dict(config.environments)
    if config.schema_version >= 11:
        if config.environments_sandbox and "sandbox" not in serialized_envs:
            serialized_envs["sandbox"] = {
                prof: sb.to_dict() for prof, sb in config.environments_sandbox.items()
            }
        if not config.allow_slot_cloning and "allow_slot_cloning" not in serialized_envs:
            serialized_envs["allow_slot_cloning"] = False
    data: dict[str, Any] = {
        "schema_version": config.schema_version,
        **({"extensions": config.extensions} if (config.schema_version == 9 or (config.schema_version >= 10 and config.extensions)) else {}),
        **({"security_posture": config.security_posture, "environments": serialized_envs} if config.schema_version >= 2 else {}),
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
                **(
                    {
                        **({"default_profile": project.default_profile} if project.default_profile is not None else {}),
                        **({"default_harness": project.default_harness} if project.default_harness is not None else {}),
                        **({"gateway": project.gateway} if project.gateway is not None else {}),
                        **({"backend": project.backend} if project.backend is not None else {}),
                        **(
                            {"sandbox": project.sandbox.to_dict()}
                            if config.schema_version >= 11 and project.sandbox is not None
                            else {}
                        ),
                    }
                    if config.schema_version >= 10
                    else {}
                ),
            }
            for alias, project in config.projects.items()
        },
    }
    if config.schema_version >= 10:
        serialized_network = _serialize_network_config(config.network)
        if serialized_network:
            data["network"] = serialized_network
        if config.catalogs:
            data["catalogs"] = {k: dict(v) for k, v in config.catalogs.items()}
        if not config.defaults.is_empty():
            data["defaults"] = {"harness": config.defaults.harness}
        if not config.permissions.is_empty():
            perms_out: dict[str, Any] = {}
            if config.permissions.allow_destructive_bypass:
                perms_out["allow_destructive_bypass"] = True
            if config.schema_version >= 11 and config.permissions.allow_destructive_bypass_in_sandbox:
                perms_out["allow_destructive_bypass_in_sandbox"] = True
            if perms_out:
                data["permissions"] = perms_out
    if config.schema_version >= 11:
        if config.security_min_custody_tier is not None:
            data["security"] = {"min_custody_tier": config.security_min_custody_tier}
        if config.sandbox_required_for_bypass:
            data["sandbox"] = {"required_for_bypass": True}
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


def _parse_unique_nonempty_str_list(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if (
        not _is_str_list(raw)
        or any(not item.strip() or len(item) > 4096 for item in raw)
        or len(set(raw)) != len(raw)
    ):
        raise ConfigError(f"Global config field '{field_name}' must be a list of unique non-empty strings")
    return tuple(raw)


def _parse_nullable_str_list(raw: Any, field_name: str) -> tuple[str, ...] | None:
    """Parse an allowlist where ``null``/absent is unrestricted and ``[]`` admits nothing."""
    if raw is None:
        return None
    return _parse_unique_nonempty_str_list(raw, field_name)


def effective_allow_destructive_bypass(cfg: GlobalConfig) -> bool:
    """Return the machine destructive-bypass ceiling (``false_wins``, default ``False``).

    ``cfg`` must be the merged effective configuration: a System Policy
    ``permissions.allow_destructive_bypass: false`` (locked or not) has already
    forced the value to ``False`` during the merge.
    """
    return cfg.permissions.allow_destructive_bypass is True


def effective_allow_destructive_bypass_in_sandbox(
    cfg: GlobalConfig,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> bool:
    """Return effective destructive-bypass-in-sandbox opt-in (``false_wins`` + unconditional ``False`` in ``hardened``)."""
    if cfg.security_posture == "hardened":
        return False
    if cfg.permissions.allow_destructive_bypass_in_sandbox is not True:
        return False
    from . import agent_config as _agent_config

    sandbox_globally_locked = "environments.sandbox" in _agent_config.system_locks()
    if profile is not None:
        root_profile = profile.split("@", 1)[0]
        sb_prof = cfg.environments_sandbox.get(root_profile)
        if sb_prof is None:
            folded = root_profile.casefold()
            for prof_key, prof_val in cfg.environments_sandbox.items():
                if prof_key.casefold() == folded:
                    sb_prof = prof_val
                    break
        if sb_prof is None:
            if sandbox_globally_locked:
                return False
        elif sb_prof.allow_destructive_bypass_in_sandbox is not True:
            return False
    elif sandbox_globally_locked:
        return False
    if project_id is not None and project_id in cfg.projects:
        sb_proj = cfg.projects[project_id].sandbox
        if sb_proj is not None:
            proj_explicit = (
                sb_proj.explicit_fields is None
                or "allow_destructive_bypass_in_sandbox" in sb_proj.explicit_fields
            )
            if proj_explicit and sb_proj.allow_destructive_bypass_in_sandbox is not True:
                return False
    return True


def require_allow_destructive_bypass_in_sandbox(
    cfg: GlobalConfig,
    *,
    profile: str | None = None,
    project_id: str | None = None,
) -> None:
    """Refuse an explicit destructive-bypass-in-sandbox request when disallowed by posture or policy."""
    if cfg.security_posture == "hardened":
        raise ConfigError(
            "destructive_bypass_forbidden_in_hardened: allow_destructive_bypass_in_sandbox is unconditionally forbidden in hardened posture"
        )
    if not effective_allow_destructive_bypass_in_sandbox(cfg, profile=profile, project_id=project_id):
        raise ConfigError(
            "policy_widening_forbidden: allow_destructive_bypass_in_sandbox is not granted across all policy layers"
        )


_BARE_ROOT_PATH_RE = re.compile(r"^(?:[\\/]+|[A-Za-z]:[\\/]*)$")


def is_bare_filesystem_root(raw_root: str) -> bool:
    """Return True if ``raw_root`` denotes a bare filesystem, drive, or UNC root (e.g. ``/``, ``C:\\``, ``\\\\server\\share``)."""
    stripped = raw_root.strip()
    if not stripped:
        return True
    if _BARE_ROOT_PATH_RE.fullmatch(stripped):
        return True
    if stripped.startswith(("\\\\?\\", "//?/", "\\\\.\\", "//./")):
        rest = stripped[4:]
        if not rest or _BARE_ROOT_PATH_RE.fullmatch(rest):
            return True
    win_norm = PureWindowsPath(ntpath.normpath(stripped))
    if win_norm == win_norm.parent:
        return True
    expanded = Path(stripped).expanduser()
    if expanded == expanded.parent:
        return True
    if expanded.is_absolute():
        norm = Path(os.path.normpath(os.fspath(expanded)))
        if norm == norm.parent:
            return True
    return False


def is_absolute_allowed_root(raw_root: str) -> bool:
    """Return True iff ``raw_root`` is an absolute path after ``~`` expansion without CWD resolution."""
    if not raw_root or not raw_root.strip():
        return False
    return Path(raw_root).expanduser().is_absolute()


def _parse_network_config(raw: Any, *, schema: int = 10) -> NetworkConfig:
    if raw is None:
        return NetworkConfig()
    if not isinstance(raw, dict):
        raise ConfigError("network_config_invalid: Global config field 'network' must be an object")
    if schema < 11 and "chains" in raw:
        raise ConfigError(
            f"Global config field 'network.chains' requires configuration schema 11 or later (got schema_version {schema})."
        )
    allowed_network_fields = {
        "route",
        "gateway",
        "gateways",
        "allowed_gateway_origins",
        "sensitive_egress",
        "allow_local_models",
        "allowed_model_fetchers",
        "allowed_model_hosts",
        "local_file_allowed_roots",
        "allow_gateway_templates",
        "gateway_aliases",
        "gateway_bindings",
        "internal_no_proxy_suffixes",
        "system_route_floor",
        "system_sensitive_egress_floor",
    }
    if schema >= 11:
        allowed_network_fields.add("chains")
    _reject_unknown_fields(raw, allowed_network_fields, "network")
    route = raw.get("route")
    if route is not None and (not isinstance(route, str) or route not in {"direct", "gateway", "proxy", "auto"}):
        raise ConfigError("network_config_invalid: network.route must be 'direct', 'gateway', 'proxy', 'auto', or null")
    system_route_floor = raw.get("system_route_floor")
    if system_route_floor is not None and (
        not isinstance(system_route_floor, str)
        or system_route_floor not in {"direct", "gateway", "proxy", "auto"}
    ):
        raise ConfigError(
            "network_config_invalid: network.system_route_floor must be 'direct', 'gateway', 'proxy', 'auto', or null"
        )
    system_sensitive_egress_floor = raw.get("system_sensitive_egress_floor", False)
    if not isinstance(system_sensitive_egress_floor, bool):
        raise ConfigError(
            "network_config_invalid: network.system_sensitive_egress_floor must be a boolean"
        )
    gateway = raw.get("gateway")
    if gateway is not None and (not isinstance(gateway, str) or not identifiers.is_valid_identifier(gateway)):
        raise ConfigError("network_config_invalid: network.gateway must be a portable identifier or null")
    gateways_raw = raw.get("gateways", {})
    if not isinstance(gateways_raw, dict):
        raise ConfigError("network_config_invalid: network.gateways must be an object")
    gateways: dict[str, dict[str, Any]] = {}
    for gw_name, gw_obj in gateways_raw.items():
        if not isinstance(gw_name, str) or not identifiers.is_valid_identifier(gw_name):
            raise ConfigError(f"network_config_invalid: network.gateways key {gw_name!r} must be a portable identifier")
        if not isinstance(gw_obj, dict):
            raise ConfigError(f"network_config_invalid: network.gateways.{gw_name} must be an object")
        gateways[gw_name] = dict(gw_obj)
    allowed_origins = _parse_nullable_str_list(raw.get("allowed_gateway_origins"), "network.allowed_gateway_origins")
    sensitive_egress = raw.get("sensitive_egress", False)
    if not isinstance(sensitive_egress, bool):
        raise ConfigError("network_config_invalid: network.sensitive_egress must be a boolean")
    if sensitive_egress and route == "direct":
        raise ConfigError("network_route_conflict: network.route='direct' conflicts with network.sensitive_egress=true")
    allow_local_models = raw.get("allow_local_models")
    if allow_local_models is not None and not isinstance(allow_local_models, bool):
        raise ConfigError("network_config_invalid: network.allow_local_models must be a boolean or null")
    raw_fetchers = raw.get("allowed_model_fetchers")
    allowed_fetchers = (
        DEFAULT_ALLOWED_MODEL_FETCHERS
        if raw_fetchers is None
        else _parse_unique_nonempty_str_list(raw_fetchers, "network.allowed_model_fetchers")
    )
    allowed_hosts = _parse_nullable_str_list(raw.get("allowed_model_hosts"), "network.allowed_model_hosts")
    local_roots = _parse_unique_nonempty_str_list(raw.get("local_file_allowed_roots"), "network.local_file_allowed_roots")
    for root_entry in local_roots:
        if is_bare_filesystem_root(root_entry):
            raise ConfigError(
                f"network_config_invalid: network.local_file_allowed_roots entry {root_entry!r} "
                "must not be a filesystem or drive root"
            )
        if not is_absolute_allowed_root(root_entry):
            raise ConfigError(
                f"network_config_invalid: network.local_file_allowed_roots entry {root_entry!r} "
                "must be an absolute path"
            )
    allow_templates = raw.get("allow_gateway_templates")
    if allow_templates is not None and not isinstance(allow_templates, bool):
        raise ConfigError("network_config_invalid: network.allow_gateway_templates must be a boolean or null")
    aliases_raw = raw.get("gateway_aliases", {})
    if not isinstance(aliases_raw, dict):
        raise ConfigError("network_config_invalid: network.gateway_aliases must be an object")
    gateway_aliases: dict[str, str] = {}
    for al_key, al_val in aliases_raw.items():
        if (
            not isinstance(al_key, str)
            or not identifiers.is_valid_identifier(al_key)
            or not isinstance(al_val, str)
            or not identifiers.is_valid_identifier(al_val)
        ):
            raise ConfigError("network_config_invalid: network.gateway_aliases entries must map portable identifiers")
        gateway_aliases[al_key] = al_val
    bindings_raw = raw.get("gateway_bindings", {})
    if not isinstance(bindings_raw, dict):
        raise ConfigError("network_config_invalid: network.gateway_bindings must be an object")
    seen_bindings_folded: dict[str, str] = {}
    for bind_k in bindings_raw:
        if isinstance(bind_k, str):
            fb = bind_k.casefold()
            prev_b = seen_bindings_folded.get(fb)
            if prev_b is not None and prev_b != bind_k:
                raise ConfigError(
                    f"network_config_invalid: network.gateway_bindings has case-colliding keys {prev_b!r} and {bind_k!r}"
                )
            seen_bindings_folded[fb] = bind_k
    internal_no_proxy_suffixes = _parse_unique_nonempty_str_list(
        raw.get("internal_no_proxy_suffixes"),
        "network.internal_no_proxy_suffixes",
    )
    chains: dict[str, GatewayChainConfig] = {}
    chains_raw = raw.get("chains")
    if chains_raw is not None:
        if not isinstance(chains_raw, dict):
            raise ConfigError("gateway_chain_invalid: network.chains must be an object")
        from .gateway_config import GatewayConfigError, parse_gateway_chain_config

        reserved_gw_names: set[str] = {k.lower() for k in gateways} | {k.lower() for k in gateway_aliases}
        for gw_obj in gateways.values():
            inline_aliases = gw_obj.get("aliases")
            if isinstance(inline_aliases, list):
                for item in inline_aliases:
                    if isinstance(item, str) and item:
                        reserved_gw_names.add(item.lower())
        seen_chain_lower: dict[str, str] = {}
        for chain_name, chain_obj in chains_raw.items():
            if not isinstance(chain_name, str):
                raise ConfigError("gateway_chain_invalid: network.chains keys must be strings")
            try:
                parsed_chain = parse_gateway_chain_config(chain_name, chain_obj)
            except GatewayConfigError as exc:
                raise ConfigError(str(exc)) from exc
            cid_lower = parsed_chain.id.lower()
            if cid_lower in reserved_gw_names:
                raise ConfigError(
                    f"gateway_chain_invalid: network.chains.{parsed_chain.id} collides with a gateway ID or alias"
                )
            if cid_lower in seen_chain_lower:
                raise ConfigError(
                    f"gateway_chain_invalid: network.chains.{parsed_chain.id} collides case-insensitively with "
                    f"network.chains.{seen_chain_lower[cid_lower]}"
                )
            seen_chain_lower[cid_lower] = parsed_chain.id
            chains[parsed_chain.id] = parsed_chain
    return NetworkConfig(
        route=route,
        gateway=gateway,
        gateways=gateways,
        allowed_gateway_origins=allowed_origins,
        sensitive_egress=sensitive_egress,
        allow_local_models=allow_local_models,
        allowed_model_fetchers=allowed_fetchers,
        allowed_model_hosts=allowed_hosts,
        local_file_allowed_roots=local_roots,
        allow_gateway_templates=allow_templates,
        gateway_aliases=gateway_aliases,
        gateway_bindings=dict(bindings_raw),
        internal_no_proxy_suffixes=internal_no_proxy_suffixes,
        system_route_floor=system_route_floor,
        system_sensitive_egress_floor=system_sensitive_egress_floor,
        chains=chains,
    )


def _serialize_network_config(network: NetworkConfig) -> dict[str, Any]:
    data: dict[str, Any] = {}
    if network.route is not None:
        data["route"] = network.route
    if network.gateway is not None:
        data["gateway"] = network.gateway
    if network.gateways:
        data["gateways"] = {k: dict(v) for k, v in network.gateways.items()}
    if network.chains:
        data["chains"] = {k: v.to_dict() for k, v in network.chains.items()}
    if network.allowed_gateway_origins is not None:
        data["allowed_gateway_origins"] = list(network.allowed_gateway_origins)
    if network.sensitive_egress:
        data["sensitive_egress"] = True
    if network.allow_local_models is not None:
        data["allow_local_models"] = network.allow_local_models
    if network.allowed_model_fetchers != DEFAULT_ALLOWED_MODEL_FETCHERS:
        data["allowed_model_fetchers"] = list(network.allowed_model_fetchers)
    if network.allowed_model_hosts is not None:
        data["allowed_model_hosts"] = list(network.allowed_model_hosts)
    if network.local_file_allowed_roots:
        data["local_file_allowed_roots"] = list(network.local_file_allowed_roots)
    if network.allow_gateway_templates is not None:
        data["allow_gateway_templates"] = network.allow_gateway_templates
    if network.gateway_aliases:
        data["gateway_aliases"] = dict(network.gateway_aliases)
    if network.gateway_bindings:
        data["gateway_bindings"] = dict(network.gateway_bindings)
    if network.internal_no_proxy_suffixes:
        data["internal_no_proxy_suffixes"] = list(network.internal_no_proxy_suffixes)
    return data


def _parse_catalogs_config(raw: Any) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError("catalog_config_invalid: Global config field 'catalogs' must be an object")
    parsed: dict[str, dict[str, Any]] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not identifiers.is_valid_identifier(name):
            raise ConfigError(f"catalog_config_invalid: catalog name {name!r} must be a portable identifier")
        if not isinstance(entry, dict):
            raise ConfigError(f"catalog_config_invalid: catalogs.{name} must be an object")
        parsed[name] = dict(entry)
    return parsed


def _parse_defaults_config(raw: Any) -> DefaultsConfig:
    if raw is None:
        return DefaultsConfig()
    if not isinstance(raw, dict):
        raise ConfigError("defaults_config_invalid: Global config field 'defaults' must be an object")
    _reject_unknown_fields(raw, {"harness"}, "defaults")
    harness = raw.get("harness")
    if harness is not None and (not isinstance(harness, str) or harness not in _CANONICAL_HARNESS_IDS):
        raise ConfigError(
            "defaults_config_invalid: defaults.harness must be a supported canonical harness ID or null"
        )
    return DefaultsConfig(harness=harness)


def _parse_permissions_config(
    raw: Any,
    *,
    schema: int = 10,
    posture: str = "permissive",
) -> PermissionsConfig:
    if raw is None:
        return PermissionsConfig()
    if not isinstance(raw, dict):
        raise ConfigError("permissions_config_invalid: Global config field 'permissions' must be an object")
    if schema < 11 and "allow_destructive_bypass_in_sandbox" in raw:
        raise ConfigError(
            "Global config field 'permissions.allow_destructive_bypass_in_sandbox' requires configuration schema 11 or later"
        )
    allowed_fields = {"allow_destructive_bypass"}
    if schema >= 11:
        allowed_fields.add("allow_destructive_bypass_in_sandbox")
    _reject_unknown_fields(raw, allowed_fields, "permissions")
    adb = raw.get("allow_destructive_bypass", False)
    if not isinstance(adb, bool):
        raise ConfigError(
            "permissions_config_invalid: permissions.allow_destructive_bypass must be an explicit boolean"
        )
    adb_sandbox = raw.get("allow_destructive_bypass_in_sandbox", False)
    if not isinstance(adb_sandbox, bool):
        raise ConfigError(
            "permissions_config_invalid: permissions.allow_destructive_bypass_in_sandbox must be an explicit boolean"
        )
    if posture == "hardened" and adb_sandbox is True:
        raise ConfigError(
            "destructive_bypass_forbidden_in_hardened: permissions.allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
        )
    return PermissionsConfig(
        allow_destructive_bypass=adb,
        allow_destructive_bypass_in_sandbox=False if posture == "hardened" else adb_sandbox,
    )


def _parse_sandbox_profile_config(
    raw: Any,
    *,
    field_name: str,
    posture: str = "permissive",
) -> SandboxProfileConfig:
    if not isinstance(raw, dict):
        raise ConfigError(f"sandbox_config_invalid: Global config field '{field_name}' must be an object")
    _reject_unknown_fields(
        raw,
        {"enabled", "workspace_isolation", "allow_destructive_bypass_in_sandbox"},
        field_name,
    )
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError(f"sandbox_config_invalid: {field_name}.enabled must be a boolean")
    ws_iso_raw = raw.get("workspace_isolation", "ro_git_hooks")
    if ws_iso_raw not in _WORKSPACE_ISOLATION_MODES:
        raise ConfigError(
            f"sandbox_config_invalid: {field_name}.workspace_isolation must be 'ro_git_hooks' or 'clone_or_cow'"
        )
    ws_iso: WorkspaceIsolationMode = "clone_or_cow" if ws_iso_raw == "clone_or_cow" else "ro_git_hooks"
    adb_sandbox = raw.get("allow_destructive_bypass_in_sandbox", False)
    if not isinstance(adb_sandbox, bool):
        raise ConfigError(
            f"sandbox_config_invalid: {field_name}.allow_destructive_bypass_in_sandbox must be a boolean"
        )
    if posture == "hardened" and adb_sandbox is True:
        raise ConfigError(
            f"destructive_bypass_forbidden_in_hardened: {field_name}.allow_destructive_bypass_in_sandbox=true is forbidden in hardened posture"
        )
    return SandboxProfileConfig(
        enabled=enabled,
        workspace_isolation=ws_iso,
        allow_destructive_bypass_in_sandbox=False if posture == "hardened" else adb_sandbox,
        explicit_fields=frozenset(raw.keys()),
    )


def _parse_environments_sandbox(
    raw: Any,
    *,
    posture: str = "permissive",
) -> dict[str, SandboxProfileConfig]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError("sandbox_config_invalid: environments.sandbox must be an object")
    parsed: dict[str, SandboxProfileConfig] = {}
    for prof_name, entry in raw.items():
        if not isinstance(prof_name, str) or not identifiers.is_valid_identifier(prof_name):
            raise ConfigError(
                f"sandbox_config_invalid: environments.sandbox key {prof_name!r} must be a portable identifier"
            )
        parsed[prof_name] = _parse_sandbox_profile_config(
            entry,
            field_name=f"environments.sandbox.{prof_name}",
            posture=posture,
        )
    return parsed


def _parse_security_min_custody_tier(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ConfigError("security_config_invalid: Global config field 'security' must be an object")
    _reject_unknown_fields(raw, {"min_custody_tier"}, "security")
    tier = raw.get("min_custody_tier")
    if tier is not None and (not isinstance(tier, str) or tier not in _CUSTODY_TIERS):
        raise ConfigError(
            "security_config_invalid: security.min_custody_tier must be one of "
            "'tier1_same_uid_scripting', 'tier2_app_bound_keychain', 'tier3_hardware_non_exportable', or null"
        )
    return tier


def _parse_sandbox_required_for_bypass(raw: Any) -> bool:
    if raw is None:
        return False
    if not isinstance(raw, dict):
        raise ConfigError("sandbox_config_invalid: Global config field 'sandbox' must be an object")
    _reject_unknown_fields(raw, {"required_for_bypass"}, "sandbox")
    req = raw.get("required_for_bypass", False)
    if not isinstance(req, bool):
        raise ConfigError("sandbox_config_invalid: sandbox.required_for_bypass must be a boolean")
    return req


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
        if sys.platform != "win32":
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
