"""Managed Desktop GUI station hosts (claude-desktop, codex-desktop, opencode-desktop).

Supports direct host operation and qualified managed gateway operation via
a fenced ``gateway_sidecar`` (:p1 reverse-proxy + OS-API loopback peer-UID-verified
:p2 CONNECT relay using dedicated ``gui_connect_allowed_hosts[]``).

Containment honesty:
  Managed desktop GUI routing uses cooperative OS-API loopback peer-UID checking
  (``tier1-cooperative-loopback-uid``), is refused in ``hardened`` posture, and
  NEVER claims TLS-equivalent isolation between local same-UID processes.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
import contextlib
from dataclasses import dataclass
import datetime
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

from . import (
    agent_env,
    config,
    gateway_config,
    gateway_connect,
    gateway_proxy,
    gateway_sidecar,
    mcp_authenticode,
    mcp_windows_folders,
    model_backend,
    protocol_json,
    transactions,
)
from .agent_env_adapters import wire
from .agent_profiles import load_profile
from .locking import ManagerHomeLock
from .station_control import mail_descriptor
from .station_gui_observer import (
    DarwinObserver,
    GuiProcessAudit,
    ProcessIdentity,
    _call_has_home,
    default_observer,
    singleton,
    verify_live_gui_binding,
    verify_utility_children,
)
from .station_store import Record, StationError, name, private, require

_ORIG_DARWIN_OBSERVER = DarwinObserver
_ORIG_DEFAULT_OBSERVER = default_observer

# Backward-compatible Claude Desktop constants.
APP = Path("/Applications/Claude.app")
TEAM = "Q6L2SF6YDW"
BUNDLE = "com.anthropic.claudefordesktop"
CAP_ORDER = ("deliver:native", "deliver:server", "deliver:mcp-push", "deliver:turn-boundary", "notify-human")

# Qualified Desktop GUI builds admitted under an active managed gateway.
QUALIFIED_CLAUDE_DESKTOP_VERSIONS: frozenset[str] = frozenset({"0.9.3", "1.0.0"})
QUALIFIED_CODEX_DESKTOP_VERSIONS: frozenset[str] = frozenset({"0.1.0", "1.0.0"})
QUALIFIED_GUI_HOST_VERSIONS: Mapping[str, frozenset[str]] = {
    "claude_code": QUALIFIED_CLAUDE_DESKTOP_VERSIONS,
    "codex_cli": QUALIFIED_CODEX_DESKTOP_VERSIONS,
    "opencode": model_backend.QUALIFIED_OPENCODE_GATEWAY_VERSIONS,
}

_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_GUI_VERSION_PROBE_TIMEOUT = 5.0
_GUI_VERSION_PROBE_MAX_BYTES = 4096

# Honest Tier 1 containment framing (never claims TLS-equivalent loopback TCP).
TIER1_CONTAINMENT_LABEL = "tier1-cooperative-loopback-uid"
TIER1_CONTAINMENT_NOTE = (
    "Cooperative OS-API loopback peer-UID verification; same-UID local processes "
    "share the loopback trust boundary (not TLS-equivalent isolation)."
)

# Loopback-callback-safe Chromium proxy bypass entries (NEVER includes '<-loopback>').
LOOPBACK_PROXY_BYPASS_ENTRIES: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]")

_CODEX_GUI_RECEIPT_FILENAME = "codex-gui-provider-pin.json"
_CODEX_GUI_BASELINE_FILENAME = "codex-config.toml.direct-baseline"

_MANAGED_GUI_ENV_RESERVED: frozenset[str] = frozenset(
    {
        *model_backend.ALL_12_PROXY_ENV_VARS,
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "CODEX_CA_CERTIFICATE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_USE_ENV_PROXY",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "CODEX_ELECTRON_USER_DATA_PATH",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "OPENCODE_CONFIG_CONTENT",
        "OPENCODE_EXPERIMENTAL_WEBSOCKETS",
        "CSK_GATEWAY_CAP",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_CUSTOM_HEADERS",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
        "CHATGPT_BASE_URL",
        "SHELL",
        "ZDOTDIR",
        "BASH_ENV",
        "ENV",
    }
)


@dataclass(frozen=True)
class GuiHostSpec:
    """Static descriptor for one managed Desktop GUI host."""

    env_id: str
    host_id: str
    data_subdir: str
    home_env_var: str
    config_files: tuple[str, ...]
    forbidden_direct_override_keys: tuple[str, ...]
    forbidden_gateway_override_keys: tuple[str, ...]
    darwin_app: Path
    darwin_exe_rel: str
    darwin_team: str
    darwin_bundle: str
    linux_candidates: tuple[Path, ...]
    windows_candidates: tuple[Path, ...]
    windows_publishers: tuple[str, ...] = ()


GUI_HOSTS: dict[str, GuiHostSpec] = {
    "claude_code": GuiHostSpec(
        env_id="claude_code",
        host_id="claude-desktop",
        data_subdir="claude_desktop",
        home_env_var="CLAUDE_CONFIG_DIR",
        config_files=("claude_desktop_config.json",),
        forbidden_direct_override_keys=("CLAUDE_CONFIG_DIR",),
        forbidden_gateway_override_keys=(
            "CLAUDE_CONFIG_DIR",
            "ANTHROPIC_BASE_URL",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "NODE_EXTRA_CA_CERTS",
        ),
        darwin_app=APP,
        darwin_exe_rel="Contents/MacOS/Claude",
        darwin_team=TEAM,
        darwin_bundle=BUNDLE,
        linux_candidates=(
            Path("/usr/bin/claude-desktop"),
            Path("/opt/Claude/claude-desktop"),
        ),
        windows_candidates=(Path("Claude.exe"),),
        windows_publishers=("Anthropic PBC", "Anthropic, PBC"),
    ),
    "codex_cli": GuiHostSpec(
        env_id="codex_cli",
        host_id="codex-desktop",
        data_subdir="codex_desktop",
        home_env_var="CODEX_HOME",
        config_files=("codex_desktop_config.json", "config.json"),
        forbidden_direct_override_keys=("CODEX_HOME", "CODEX_ELECTRON_USER_DATA_PATH"),
        forbidden_gateway_override_keys=(
            "CODEX_HOME",
            "CODEX_ELECTRON_USER_DATA_PATH",
            "OPENAI_BASE_URL",
            "OPENAI_API_BASE",
            "CHATGPT_BASE_URL",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
        ),
        darwin_app=Path("/Applications/Codex.app"),
        darwin_exe_rel="Contents/MacOS/Codex",
        darwin_team="2DC432GLL2",
        darwin_bundle="com.openai.codex",
        linux_candidates=(
            Path("/usr/bin/codex-desktop"),
            Path("/opt/Codex/codex-desktop"),
        ),
        windows_candidates=(Path("Codex.exe"),),
        windows_publishers=("OpenAI, L.L.C.", "OpenAI, Inc.", "OpenAI OpCo, LLC"),
    ),
    "opencode": GuiHostSpec(
        env_id="opencode",
        host_id="opencode-desktop",
        data_subdir="opencode_desktop",
        home_env_var="XDG_CONFIG_HOME",
        config_files=("opencode_desktop_config.json", "config.json"),
        forbidden_direct_override_keys=("XDG_CONFIG_HOME", "XDG_DATA_HOME"),
        forbidden_gateway_override_keys=(
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "OPENCODE_CONFIG_CONTENT",
            "OPENCODE_EXPERIMENTAL_WEBSOCKETS",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
        ),
        darwin_app=Path("/Applications/OpenCode.app"),
        darwin_exe_rel="Contents/MacOS/OpenCode",
        darwin_team="S7L3X98J4B",
        darwin_bundle="ai.opencode.desktop",
        linux_candidates=(
            Path("/usr/bin/opencode-desktop"),
            Path("/opt/OpenCode/opencode-desktop"),
        ),
        windows_candidates=(Path("OpenCode.exe"),),
        windows_publishers=("Anomaly Innovations, Inc.", "SST", "OpenCode"),
    ),
}


@dataclass(frozen=True)
class GuiGatewayQualification:
    """Fail-closed qualification verdict for a managed Desktop GUI gateway."""

    host_id: str
    env_id: str
    gateway_id: str
    containment_tier: str
    gui_connect_allowed_hosts: tuple[str, ...]
    connect_broker_url: str
    zone_header: str
    zone_value: str
    require_zone_echo: bool
    peer_uid_api: str
    nss_ca_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_id": self.host_id,
            "env_id": self.env_id,
            "gateway_id": self.gateway_id,
            "containment_tier": self.containment_tier,
            "containment_note": TIER1_CONTAINMENT_NOTE,
            "gui_connect_allowed_hosts": list(self.gui_connect_allowed_hosts),
            "connect_broker_url": self.connect_broker_url,
            "zone_header": self.zone_header,
            "zone_value": self.zone_value,
            "require_zone_echo": self.require_zone_echo,
            "peer_uid_api": self.peer_uid_api,
            "nss_ca_hint": self.nss_ca_hint,
        }


def linux_nss_ca_hint(
    ca_bundle_path: str | Path | None,
    *,
    platform: str | None = None,
) -> str | None:
    """Return non-secret Linux Chromium/Electron NSS CA import guidance when applicable."""
    plat = sys.platform if platform is None else platform
    if not plat.startswith("linux") or ca_bundle_path is None:
        return None
    raw = str(ca_bundle_path).strip()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    return (
        "Chromium/Electron on Linux reads custom CAs from NSS (~/.pki/nssdb); "
        "import the corporate CA with: "
        f'certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "csk-gateway-ca" -i {shlex.quote(raw)}'
    )


def build_chromium_proxy_args(
    connect_port: int,
    *,
    internal_no_proxy_suffixes: Sequence[str] = (),
) -> list[str]:
    """Build loopback-callback-safe Chromium proxy flags without ``<-loopback>`` break."""
    require(type(connect_port) is int and 1 <= connect_port <= 65535, "gateway_session_required")
    bypass_entries: list[str] = list(LOOPBACK_PROXY_BYPASS_ENTRIES)
    for idx, suffix in enumerate(internal_no_proxy_suffixes):
        try:
            validated = gateway_config.validate_psl_host_rule(
                suffix,
                context=f"gui.proxy_bypass_list[{idx}]",
                allow_wildcard_star=False,
            )
        except gateway_config.GatewayConfigError as exc:
            raise StationError(exc.code) from exc
        if validated not in bypass_entries:
            bypass_entries.append(validated)
    bypass = ";".join(bypass_entries)
    require("<-loopback>" not in bypass, "gateway_config_invalid")
    return [
        f"--proxy-server=http://127.0.0.1:{connect_port}",
        f"--proxy-bypass-list={bypass}",
    ]


def probe_loopback_peer_uid_support(
    *,
    platform: str | None = None,
    peer_uid_probe: Callable[[], str] | None = None,
) -> str:
    """Verify OS-API loopback peer-UID inspection is available and functional (fail-closed)."""
    if peer_uid_probe is not None:
        try:
            api = peer_uid_probe()
        except (gateway_connect.BrowserProxyUnsupportedError, OSError, StationError) as exc:
            raise StationError("gateway_gui_unsupported") from exc
        require(isinstance(api, str) and bool(api), "gateway_gui_unsupported")
        return api

    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        api_name = "darwin-pcblist_n"
    elif plat.startswith("linux"):
        api_name = "linux-netlink-sock-diag"
    elif plat == "win32":
        api_name = "win32-GetExtendedTcpTable"
    else:
        raise StationError("gateway_gui_unsupported")

    # When probing the live host platform, run an ephemeral 127.0.0.1 loopback
    # self-check through gateway_connect.is_loopback_peer_same_user.
    if platform is None or platform == sys.platform:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli_sock: socket.socket | None = None
        acc_sock: socket.socket | None = None
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            local_port = int(srv.getsockname()[1])
            cli_sock = socket.create_connection(("127.0.0.1", local_port), timeout=2.0)
            acc_sock, _ = srv.accept()
            peer_port = int(cli_sock.getsockname()[1])
            same_user = gateway_connect.is_loopback_peer_same_user(peer_port, local_port)
        except (gateway_connect.BrowserProxyUnsupportedError, OSError) as exc:
            raise StationError("gateway_gui_unsupported") from exc
        finally:
            for sock in (acc_sock, cli_sock, srv):
                if sock is not None:
                    with contextlib.suppress(OSError):
                        sock.close()
        require(same_user is True, "gateway_gui_unsupported")
    return api_name


def ensure_unslotted_gui_profile(
    profile: str | None = None,
    *,
    slot_tag: str | None = None,
    record: Mapping[str, Any] | None = None,
    fragment: Mapping[str, Any] | None = None,
) -> None:
    """Explicitly refuse slotted profile references on Desktop GUI stations (fail-closed)."""
    if slot_tag is not None and str(slot_tag) != "":
        raise StationError("gui_profile_slot_unsupported")
    if isinstance(profile, str) and "@" in profile:
        raise StationError("gui_profile_slot_unsupported")
    if record is not None:
        rec_profile = record.get("profile")
        if isinstance(rec_profile, str) and "@" in rec_profile:
            raise StationError("gui_profile_slot_unsupported")
        rec_slot = record.get("slot_tag")
        if rec_slot is not None and str(rec_slot) != "":
            raise StationError("gui_profile_slot_unsupported")
        agent = record.get("agent")
        if isinstance(agent, Mapping):
            agent_slot = agent.get("slot_tag")
            if agent_slot is not None and str(agent_slot) != "":
                raise StationError("gui_profile_slot_unsupported")
            agent_profile = agent.get("profile")
            if isinstance(agent_profile, str) and "@" in agent_profile:
                raise StationError("gui_profile_slot_unsupported")
    if fragment is not None:
        frag_slot = fragment.get("slot_tag")
        if frag_slot is not None and str(frag_slot) != "":
            raise StationError("gui_profile_slot_unsupported")
        frag_profile = fragment.get("profile")
        if isinstance(frag_profile, Mapping):
            frag_name = frag_profile.get("name")
            if isinstance(frag_name, str) and "@" in frag_name:
                raise StationError("gui_profile_slot_unsupported")
        frag_env = fragment.get("env")
        if isinstance(frag_env, Mapping):
            for env_val in frag_env.values():
                if isinstance(env_val, str) and (
                    "/environments/slots/" in env_val.replace("\\", "/")
                ):
                    raise StationError("gui_profile_slot_unsupported")
        frag_home = fragment.get("home")
        if isinstance(frag_home, Mapping):
            home_path = frag_home.get("path")
            if isinstance(home_path, str) and (
                "/environments/slots/" in home_path.replace("\\", "/")
            ):
                raise StationError("gui_profile_slot_unsupported")


def validate_gui_gateway_qualification(
    gateway: gateway_config.GatewayProfile,
    *,
    env_id: str,
    posture: str = "permissive",
    platform: str | None = None,
    peer_uid_probe: Callable[[], str] | None = None,
    profile: str | None = None,
    slot_tag: str | None = None,
) -> GuiGatewayQualification:
    """Validate all qualification criteria for a Desktop GUI gateway (fail-closed).

    Requires ALL of:
      1. Posture is NOT ``hardened`` (Tier 1 cooperative loopback ``peer_uid``
         containment is refused fail-closed under ``hardened`` posture).
      2. Supported GUI host (``claude_code``, ``codex_cli``, ``opencode``).
      3. ``connect_relay`` configured with non-empty dedicated
         ``gui_connect_allowed_hosts[]`` (strictly separate from CLI ``blocked_hosts[]``).
      4. Broker DLP/zone qualification: ``zone_header`` + ``zone_value`` +
         ``require_zone_echo=True``.
      5. Host-specific ``:p1`` provider prefix availability for ``codex_cli`` and
         ``opencode``.
      6. Valid posture unlisted-hosts policy.
      7. Functional OS-API loopback peer-UID inspection.

    Refuses deterministically fail-closed with ``StationError("gateway_gui_unsupported")``
    if any qualification requirement is missing.
    """
    ensure_unslotted_gui_profile(profile=profile, slot_tag=slot_tag)
    require(str(posture).strip().lower() != "hardened", "gateway_gui_unsupported")
    spec = GUI_HOSTS.get(env_id)
    require(spec is not None, "gateway_gui_unsupported")
    assert spec is not None

    relay = gateway.connect_relay
    require(relay is not None, "gateway_gui_unsupported")
    assert relay is not None
    require(bool(relay.gui_connect_allowed_hosts), "gateway_gui_unsupported")
    require(
        bool(relay.zone_header) and bool(relay.zone_value) and relay.require_zone_echo is True,
        "gateway_gui_unsupported",
    )
    assert relay.zone_header is not None and relay.zone_value is not None

    # Validate posture compatibility for unlisted_hosts.
    try:
        relay.effective_unlisted_hosts(posture=posture)
    except gateway_config.GatewayConfigError as exc:
        raise StationError(exc.code) from exc

    # Hosts using loopback :p1 inference routing require declared provider prefixes.
    if env_id == "codex_cli":
        require(
            bool(
                gateway.provider_prefixes.get("chatgpt_codex")
                or gateway.provider_prefixes.get("codex")
                or gateway.provider_prefixes.get("openai")
            ),
            "gateway_gui_unsupported",
        )
    elif env_id == "opencode":
        require(bool(gateway.provider_prefixes), "gateway_gui_unsupported")

    peer_uid_api = probe_loopback_peer_uid_support(
        platform=platform,
        peer_uid_probe=peer_uid_probe,
    )
    return GuiGatewayQualification(
        host_id=spec.host_id,
        env_id=env_id,
        gateway_id=gateway.id,
        containment_tier=TIER1_CONTAINMENT_LABEL,
        gui_connect_allowed_hosts=relay.gui_connect_allowed_hosts,
        connect_broker_url=relay.broker_url,
        zone_header=relay.zone_header,
        zone_value=relay.zone_value,
        require_zone_echo=relay.require_zone_echo,
        peer_uid_api=peer_uid_api,
        nss_ca_hint=linux_nss_ca_hint(gateway.ca_bundle_path, platform=platform),
    )


def _verify_gui_connect_relay_config(
    connect_cfg: gateway_connect.ConnectRelayConfig,
    *,
    expected_hosts: tuple[str, ...],
) -> None:
    """Self-check a GUI ``ConnectRelayConfig(auth_mode="peer_uid")`` before sidecar spawn."""
    require(connect_cfg.auth_mode == "peer_uid", "gateway_gui_unsupported")
    require(bool(expected_hosts) and connect_cfg.gui_connect_allowed_hosts == expected_hosts, "gateway_gui_unsupported")
    require(connect_cfg.active_allowed_hosts == expected_hosts, "gateway_gui_unsupported")
    require(not connect_cfg.run_allowed_hosts and not connect_cfg.login_allowed_hosts, "gateway_gui_unsupported")
    broker = connect_cfg.broker
    require(
        broker is not None
        and bool(broker.zone_header)
        and bool(broker.expected_zone)
        and broker.require_zone_echo is True,
        "gateway_gui_unsupported",
    )


def build_gui_sidecar_configs(
    profile: gateway_config.GatewayProfile,
    *,
    csk_home: Path,
    posture: str = "permissive",
    captured_proxy: str | None = None,
    peer_uid_probe: Callable[[], str] | None = None,
    slot_tag: str | None = None,
) -> tuple[gateway_proxy.ReverseProxyConfig, gateway_connect.ConnectRelayConfig]:
    """Build ``gateway_sidecar`` :p1 and GUI-mode peer-UID :p2 configs for a qualified gateway.

    Passes ``blocked_hosts=relay.blocked_hosts`` unmodified: in ``auth_mode="peer_uid"``,
    ``ConnectRelayServer`` evaluates ``gui_connect_allowed_hosts[]`` BEFORE ``blocked_hosts[]``
    so qualified GUI hosts tunnel through the broker while non-allowlisted hosts matching
    wildcard ``blocked_hosts[]`` rules still fail closed with ``403 gateway_host_blocked``.
    """
    ensure_unslotted_gui_profile(slot_tag=slot_tag)
    require(str(posture).strip().lower() != "hardened", "gateway_gui_unsupported")
    relay = profile.connect_relay
    require(relay is not None and bool(relay.gui_connect_allowed_hosts), "gateway_gui_unsupported")
    assert relay is not None
    require(
        bool(relay.zone_header) and bool(relay.zone_value) and relay.require_zone_echo is True,
        "gateway_gui_unsupported",
    )
    probe_loopback_peer_uid_support(peer_uid_probe=peer_uid_probe)

    epoch_file = csk_home / "state" / "gateways" / f"{profile.id}.epoch"
    proxy_cfg = gateway_proxy.ReverseProxyConfig.from_gateway_profile(
        profile,
        captured_proxy=captured_proxy,
        epoch_file=epoch_file,
    )
    broker_cfg = gateway_connect.ConnectBrokerConfig(
        broker_url=relay.broker_url,
        auth_username=relay.auth_username,
        zone_header=relay.zone_header,
        expected_zone=relay.zone_value,
        require_zone_echo=relay.require_zone_echo,
        ca_bundle_path=profile.ca_bundle_path,
    )
    effective_proxy = captured_proxy if captured_proxy is not None else profile.upstream_proxy
    try:
        unlisted = relay.effective_unlisted_hosts(posture=posture)
    except gateway_config.GatewayConfigError as exc:
        raise StationError(exc.code) from exc

    connect_cfg = gateway_connect.ConnectRelayConfig(
        broker=broker_cfg,
        blocked_hosts=relay.blocked_hosts,
        run_allowed_hosts=(),
        gui_connect_allowed_hosts=relay.gui_connect_allowed_hosts,
        unlisted_hosts=unlisted,
        auth_mode="peer_uid",
        captured_proxy=effective_proxy,
        ca_bundle_path=profile.ca_bundle_path,
        epoch_file=epoch_file,
    )
    _verify_gui_connect_relay_config(connect_cfg, expected_hosts=relay.gui_connect_allowed_hosts)
    return proxy_cfg, connect_cfg


def read_json(path: Path) -> Record:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    if sys.platform != "win32":
        require(
            not path.is_symlink()
            and path.is_file()
            and info.st_nlink == 1
            and info.st_uid == os.getuid()
            and not info.st_mode & 0o022,
            "gui_config_untrusted",
        )
    else:
        require(not path.is_symlink() and path.is_file(), "gui_config_untrusted")
    data = protocol_json.loads(protocol_json.read_bytes(path, follow_symlinks=False))
    require(isinstance(data, dict), "gui_config_untrusted")
    return dict(data)


def check_project(project: Path) -> None:
    require(not os.path.lexists(project / ".mcp.json"), "surface_project_widening")
    cfg = project / ".claude"
    require(not cfg.is_symlink(), "surface_project_widening")
    for leaf in ("settings.json", "settings.local.json"):
        data = read_json(cfg / leaf)
        require(
            all(isinstance(data.get(k, {}), dict) for k in ("enabledPlugins", "skillOverrides")),
            "surface_project_widening",
        )
        wider = (
            data.get("disableBundledSkills") is False
            or any(v != "off" for v in data.get("skillOverrides", {}).values())
            or any(v is True for v in data.get("enabledPlugins", {}).values())
            or any(
                k in data
                for k in ("allowedMcpServers", "enableAllProjectMcpServers", "enabledMcpjsonServers", "env")
            )
        )
        require(not wider, "surface_project_widening")


def _verify_linux_executable(candidate: Path) -> Path:
    if sys.platform == "win32":
        raise StationError("host_bundle_untrusted")
    try:
        info = candidate.lstat()
    except OSError as exc:
        raise StationError("host_bundle_untrusted") from exc
    require(
        candidate.is_absolute()
        and candidate.resolve() == candidate
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid in (0, os.getuid())
        and not (info.st_mode & 0o022)
        and os.access(candidate, os.X_OK),
        "host_bundle_untrusted",
    )
    return candidate


def _win_is_reparse_point(path: Path) -> bool:
    """Return True if ``path`` is a symlink or Windows reparse point (junction/mount)."""
    try:
        info = path.lstat()
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode) or path.is_symlink():
        return True
    if bool(getattr(info, "st_reparse_tag", 0)):
        return True
    attrs = int(getattr(info, "st_file_attributes", 0))
    return bool(attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT)


def _verify_windows_authenticode(
    candidate: Path,
    expected_publishers: Collection[str] | None = None,
) -> bool:
    """Verify Authenticode signature, cached CRL revocation, and pinned leaf Subject CN."""
    if isinstance(expected_publishers, (str, bytes)):
        raise TypeError(
            "expected_publishers must be a collection of publisher strings, not a bare str or bytes"
        )
    checked = mcp_authenticode.verify_windows(candidate, check_cached_revocation=True)
    if checked.signature != "valid" or not checked.publisher:
        return False
    if expected_publishers is not None:
        if not expected_publishers:
            return False
        return checked.publisher in expected_publishers
    return True


_ORIG_VERIFY_WINDOWS_AUTHENTICODE = _verify_windows_authenticode


def _call_windows_authenticode(
    candidate: Path,
    expected_publishers: tuple[str, ...],
) -> bool:
    if not expected_publishers:
        return False
    if _verify_windows_authenticode is _ORIG_VERIFY_WINDOWS_AUTHENTICODE:
        return _verify_windows_authenticode(candidate, expected_publishers)
    sig = inspect.signature(_verify_windows_authenticode)
    params = list(sig.parameters.values())
    accepts_second = (
        len(params) >= 2
        or any(p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD) for p in params)
    )
    if accepts_second:
        return bool(_verify_windows_authenticode(candidate, expected_publishers))
    return bool(_verify_windows_authenticode(candidate))


def _verify_windows_executable(
    candidate: Path,
    *,
    root: Path,
    user_writable_root: bool,
    expected_publishers: tuple[str, ...] = (),
) -> Path:
    """Verify a Windows Desktop GUI binary has zero reparse points and valid custody/Authenticode."""
    try:
        rel_parts = candidate.relative_to(root).parts
    except ValueError as exc:
        raise StationError("host_bundle_untrusted") from exc

    cur = root
    require(not _win_is_reparse_point(cur), "host_bundle_untrusted")
    for part in rel_parts:
        cur = cur / part
        require(not _win_is_reparse_point(cur), "host_bundle_untrusted")

    try:
        info = candidate.lstat()
    except OSError as exc:
        raise StationError("host_bundle_untrusted") from exc
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "host_bundle_untrusted")

    dacl_admin_only = False
    if not user_writable_root:
        try:
            file_owner, file_writers = config._windows_owner_and_writers(candidate)
            dir_owner, dir_writers = config._windows_owner_and_writers(candidate.parent)
            dacl_admin_only = (
                file_owner in config._WINDOWS_TRUSTED_SIDS
                and dir_owner in config._WINDOWS_TRUSTED_SIDS
                and not (set(file_writers) - config._WINDOWS_TRUSTED_SIDS)
                and not (set(dir_writers) - config._WINDOWS_TRUSTED_SIDS)
            )
        except (config.ConfigError, AttributeError, OSError):
            dacl_admin_only = False

    if user_writable_root or not dacl_admin_only:
        require(_call_windows_authenticode(candidate, expected_publishers), "host_bundle_untrusted")

    return candidate.resolve()


def _verify_darwin_app(app: Path, exe_rel: str, bundle: str, team: str) -> Path:
    require(app.resolve() == app and app.is_dir(), "host_bundle_untrusted")
    predicate = f'anchor apple generic and identifier "{bundle}" and certificate leaf[subject.OU] = "{team}"'
    result = subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", "-R=" + predicate, str(app)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=15,
    )
    exe = app / exe_rel
    require(
        result.returncode == 0 and exe.resolve() == exe and os.access(exe, os.X_OK),
        "host_bundle_untrusted",
    )
    return exe


def trusted_bundle(env_id: str = "claude_code") -> Path:
    """Resolve and verify the trusted native Desktop GUI application binary."""
    spec = GUI_HOSTS.get(env_id)
    require(spec is not None, "host_bundle_untrusted")
    assert spec is not None

    if sys.platform == "darwin":
        if env_id == "claude_code":
            return _verify_darwin_app(APP, spec.darwin_exe_rel, BUNDLE, TEAM)
        return _verify_darwin_app(spec.darwin_app, spec.darwin_exe_rel, spec.darwin_bundle, spec.darwin_team)

    if sys.platform.startswith("linux"):
        for candidate in spec.linux_candidates:
            if os.path.lexists(candidate):
                return _verify_linux_executable(candidate)
        raise StationError("host_bundle_untrusted")

    if sys.platform == "win32":
        known_roots: list[tuple[Path, bool]] = []
        for token, user_writable in (
            ("%PROGRAMFILES%", False),
            ("%PROGRAMFILES(X86)%", False),
            ("%LOCALAPPDATA%", True),
        ):
            try:
                resolved_root = mcp_windows_folders.windows_known_folder(token)
            except OSError:
                continue
            if resolved_root:
                known_roots.append((Path(resolved_root), user_writable))
        for base, user_writable in known_roots:
            for leaf in spec.windows_candidates:
                candidate = base / spec.host_id / leaf
                if os.path.lexists(candidate):
                    return _verify_windows_executable(
                        candidate,
                        root=base,
                        user_writable_root=user_writable,
                        expected_publishers=spec.windows_publishers,
                    )
        raise StationError("host_bundle_untrusted")

    raise StationError("host_bundle_untrusted")


def probe_gui_host_version(exe: Path, *, timeout: float = _GUI_VERSION_PROBE_TIMEOUT) -> str | None:
    """Discover the build version of a Desktop GUI binary without shell execution.

    Checks macOS bundle ``Contents/Info.plist`` and Electron ``package.json`` metadata
    before falling back to ``<exe> --version`` under a scrubbed environment.
    """
    # 1. macOS .app bundle Contents/Info.plist (avoids launching a GUI window).
    if exe.parent.name == "MacOS":
        info_plist = exe.parent.parent / "Info.plist"
        if os.path.lexists(info_plist) and not info_plist.is_symlink() and info_plist.is_file():
            with contextlib.suppress(OSError, ValueError, plistlib.InvalidFileException):
                plist_doc = plistlib.loads(info_plist.read_bytes())
                if isinstance(plist_doc, dict):
                    for key in ("CFBundleShortVersionString", "CFBundleVersion"):
                        val = plist_doc.get(key)
                        if isinstance(val, str) and val.strip():
                            return val.strip()

    # 2. Electron resources/app/package.json or sibling package.json.
    for pkg_candidate in (
        exe.parent / "resources" / "app" / "package.json",
        exe.parent / "package.json",
    ):
        if os.path.lexists(pkg_candidate) and not pkg_candidate.is_symlink() and pkg_candidate.is_file():
            with contextlib.suppress(OSError, ValueError, UnicodeDecodeError):
                pkg_doc = json.loads(pkg_candidate.read_text(encoding="utf-8"))
                if isinstance(pkg_doc, dict):
                    ver = pkg_doc.get("version")
                    if isinstance(ver, str) and ver.strip():
                        return ver.strip()

    # 3. Bounded --version subprocess probe under a minimal scrubbed environment.
    probe_env = _base_gui_env()
    probe_env["LANG"] = "C"
    try:
        proc = subprocess.run(
            [str(exe), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=probe_env,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    text = proc.stdout[:_GUI_VERSION_PROBE_MAX_BYTES].decode("utf-8", errors="replace").strip()
    return text or None


def verify_gui_host_build_qualification(
    env_id: str,
    exe: Path,
    *,
    harness_version: str | None = None,
    version_probe: Callable[[Path], str | None] | None = None,
) -> str:
    """Enforce per-build qualification for managed Desktop GUI hosts (fail-closed)."""
    qualified = QUALIFIED_GUI_HOST_VERSIONS.get(env_id)
    require(qualified is not None, "gateway_gui_unsupported")
    assert qualified is not None

    if harness_version is not None:
        raw: str | None = harness_version
    elif version_probe is not None:
        raw = version_probe(exe)
    else:
        raw = probe_gui_host_version(exe)

    parsed = model_backend.parse_semver_version(raw)
    require(parsed is not None and parsed in qualified, "gateway_harness_build_unqualified")
    assert parsed is not None
    return parsed


def trusted_host_bundle(env_id: str) -> Path:
    """Dispatch trusted bundle resolution (keeping zero-arg ``trusted_bundle()`` compat for Claude)."""
    if env_id == "claude_code":
        return trusted_bundle()
    return trusted_bundle(env_id)


def servers(
    rec: Record,
    path: Path,
    specs: Record,
    *,
    managed_env_keys: Collection[str] = (),
) -> tuple[Record, dict[str, str]]:
    selected: Record = {}
    variables: dict[str, str] = {}
    blocked = {k.upper() for k in managed_env_keys}
    for key, spec in specs.items():
        name(key)
        entry = {k: spec[k] for k in ("type", "args", "command", "url") if k in spec}
        entry["type"] = spec["transport"]
        names = spec.get("env_names", [])
        if names:
            require(entry["type"] == "stdio", "gui_http_secret_channel_unsupported")
            entry["env"] = {}
            for keyname in names:
                if blocked and (keyname in managed_env_keys or keyname.upper() in blocked):
                    raise StationError("network_route_conflict")
                require(bool(os.environ.get(keyname)), "mcp_env_reference_unset")
                variables[keyname] = os.environ[keyname]
                entry["env"][keyname] = "${" + keyname + "}"
        selected[key] = entry
    if rec["mail"]["plugin"] != "none":
        require("csk-mail" not in selected, "station_mail_mcp_conflict")
        selected["csk-mail"] = mail_descriptor(rec, path)
    return selected, variables


def project_surface(root: Path, home: Path, authority: Path, desired: Record, policy: Record) -> None:
    """Own individual MCP entries and added denies. Publish all documents in one manager transaction."""
    local = home / ".claude.json"
    settings = home / "settings.json"
    receipt = authority / "gui-projection.json"
    with ManagerHomeLock(root) as lock:
        previous = read_json(receipt)
        user = read_json(local)
        cfg = read_json(settings)
        before_user, before_config = wire(user), wire(cfg)
        entries = user.setdefault("mcpServers", {})
        require(isinstance(entries, dict), "gui_config_untrusted")
        for key, digest in previous.get("servers", {}).items():
            require(
                key in entries and hashlib.sha256(wire(entries[key])).hexdigest() == digest,
                "gui_projection_drift",
            )
            del entries[key]
        require(not set(entries).intersection(desired), "gui_projection_conflict")
        entries.update(desired)
        owned: Record = {"servers": {k: hashlib.sha256(wire(v)).hexdigest() for k, v in desired.items()}}
        if not desired and not entries:
            user.pop("mcpServers", None)
        deny = list(dict.fromkeys([*policy["tools"], *("mcp__" + s for s in policy["servers"])]))
        for key, new, old in (
            ("permissions", deny, "tools"),
            ("deniedMcpServers", [{"serverName": n} for n in policy["servers"]], "servers_denied"),
        ):
            if not new and not previous.get(old):
                continue
            target = (
                cfg.setdefault(key, {}).setdefault("deny", [])
                if key == "permissions"
                else cfg.setdefault(key, [])
            )
            require(isinstance(target, list), "gui_config_untrusted")
            for item in previous.get(old, []):
                require(item in target, "gui_projection_drift")
                target.remove(item)
            added = [x for x in new if x not in target]
            target.extend(added)
            owned[old] = added
        changes: dict[Path, agent_env.Payload] = {}
        if wire(user) != before_user:
            changes[local] = wire(user)
        if wire(cfg) != before_config:
            changes[settings] = wire(cfg)
        if previous != owned:
            changes[receipt] = wire(owned)
        agent_env._publish(root, lock, changes)


# ---------------------------------------------------------------------------
# Codex Desktop helpers: login-shell proxy pin & WAL config.toml projection
# ---------------------------------------------------------------------------


def _write_private_file(dest: Path, payload: bytes, *, mode: int = 0o600) -> None:
    if os.path.lexists(dest) and dest.is_symlink():
        raise StationError("gui_config_untrusted")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        if sys.platform != "win32":
            os.fchmod(fd, mode)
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
    with contextlib.suppress(OSError):
        transactions._sync_directory(dest.parent)


def _toml_escape_string(value: str) -> str:
    # JSON escapes U+0000..U+001F, '"' and '\\'; TOML 1.0 basic strings also
    # forbid unescaped U+007F (DEL), so escape it as \u007f.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.fullmatch(key):
        return key
    return _toml_escape_string(key)


def _format_toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "-inf" if value < 0 else "inf"
        return repr(value)
    if isinstance(value, str):
        return _toml_escape_string(value)
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_format_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [f"{_toml_key(str(k))} = {_format_toml_value(v)}" for k, v in value.items()]
        return "{ " + ", ".join(items) + " }"
    raise StationError("gui_config_untrusted")


def _dump_toml_document(doc: Mapping[str, Any]) -> bytes:
    """Serialize a TOML mapping deterministically (tables emitted after scalar keys)."""
    lines: list[str] = []

    def _emit_table(prefix: tuple[str, ...], table: Mapping[str, Any]) -> None:
        scalars: list[tuple[str, Any]] = []
        subtables: list[tuple[str, Mapping[str, Any]]] = []
        for k, v in table.items():
            if isinstance(v, Mapping):
                # Keep env_http_headers as an inline table for clarity and Codex compatibility.
                if k == "env_http_headers":
                    scalars.append((k, dict(v)))
                else:
                    subtables.append((k, v))
            else:
                scalars.append((k, v))
        if prefix:
            header = ".".join(_toml_key(part) for part in prefix)
            if lines:
                lines.append("")
            lines.append(f"[{header}]")
        for k, v in scalars:
            lines.append(f"{_toml_key(k)} = {_format_toml_value(v)}")
        for k, sub in subtables:
            _emit_table((*prefix, k), sub)

    _emit_table((), doc)
    rendered = ("\n".join(lines) + "\n").encode("utf-8")
    try:
        tomllib.loads(rendered.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise StationError("gui_config_untrusted") from exc
    return rendered


def reconcile_codex_gui_provider_state(home: Path, authority: Path) -> bool:
    """Restore baseline ``CODEX_HOME/config.toml`` if a prior Codex Desktop gateway session crashed."""
    receipt_path = authority / _CODEX_GUI_RECEIPT_FILENAME
    backup_path = authority / _CODEX_GUI_BASELINE_FILENAME
    config_path = home / "config.toml"
    if not os.path.lexists(receipt_path):
        return False
    receipt = read_json(receipt_path)
    if receipt.get("kind") != "codex-gui-provider-pin/1":
        raise StationError("gui_config_untrusted")
    baseline_exists = receipt.get("baseline_exists")
    require(type(baseline_exists) is bool, "gui_config_untrusted")
    if os.path.lexists(config_path) and config_path.is_symlink():
        raise StationError("gui_config_untrusted")
    if baseline_exists:
        try:
            backup_info = backup_path.lstat()
        except OSError as exc:
            raise StationError("gui_config_untrusted") from exc
        if sys.platform != "win32":
            require(
                not backup_path.is_symlink()
                and stat.S_ISREG(backup_info.st_mode)
                and backup_info.st_nlink == 1
                and backup_info.st_uid == os.getuid()
                and not (backup_info.st_mode & 0o022),
                "gui_config_untrusted",
            )
        else:
            require(
                not backup_path.is_symlink() and stat.S_ISREG(backup_info.st_mode),
                "gui_config_untrusted",
            )
        baseline_bytes = protocol_json.read_bytes(backup_path, follow_symlinks=False)
        expected_sha = receipt.get("baseline_sha256")
        require(isinstance(expected_sha, str) and bool(expected_sha), "gui_config_untrusted")
        require(
            hashlib.sha256(baseline_bytes).hexdigest() == expected_sha,
            "gui_config_untrusted",
        )
        _write_private_file(config_path, baseline_bytes, mode=0o600)
    else:
        if os.path.lexists(config_path):
            config_path.unlink(missing_ok=True)
    receipt_path.unlink(missing_ok=True)
    backup_path.unlink(missing_ok=True)
    return True


def _write_codex_gui_provider_config(
    root: Path,
    home: Path,
    authority: Path,
    *,
    gateway: gateway_config.GatewayProfile,
    proxy_base_url: str,
    mapped_codex: Mapping[str, Mapping[str, Any]],
) -> Callable[[], None]:
    """Atomically write ``0600`` ``CODEX_HOME/config.toml`` pinning loopback ``:p1`` provider.

    Never writes capability or OAuth secrets to disk: references ``CSK_GATEWAY_CAP``
    strictly by environment variable name via ``env_http_headers``.
    """
    prefix = (
        gateway.provider_prefixes.get("chatgpt_codex")
        or gateway.provider_prefixes.get("codex")
        or gateway.provider_prefixes.get("openai")
    )
    require(bool(prefix), "gateway_gui_unsupported")
    assert prefix is not None

    with ManagerHomeLock(root):
        reconcile_codex_gui_provider_state(home, authority)

        config_path = home / "config.toml"
        receipt_path = authority / _CODEX_GUI_RECEIPT_FILENAME
        backup_path = authority / _CODEX_GUI_BASELINE_FILENAME

        baseline_exists = os.path.lexists(config_path)
        baseline_sha: str | None = None
        existing_doc: dict[str, Any] = {}
        if baseline_exists:
            require(not config_path.is_symlink() and config_path.is_file(), "gui_config_untrusted")
            baseline_bytes = protocol_json.read_bytes(config_path, follow_symlinks=False)
            baseline_sha = hashlib.sha256(baseline_bytes).hexdigest()
            try:
                parsed = tomllib.loads(baseline_bytes.decode("utf-8"))
            except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
                raise StationError("gui_config_untrusted") from exc
            existing_doc = dict(parsed)
            _write_private_file(backup_path, baseline_bytes, mode=0o600)
        else:
            backup_path.unlink(missing_ok=True)

        # Strip direct/foreign provider definitions, OSS provider, profile overrides,
        # and base URLs so pre-existing keys cannot bypass csk_gateway.
        updated_doc: dict[str, Any] = {
            k: v
            for k, v in existing_doc.items()
            if k
            not in (
                "model_provider",
                "model_providers",
                "oss_provider",
                "openai_base_url",
                "openai_api_base",
                "chatgpt_base_url",
                "profile",
                "profiles",
            )
        }
        features = dict(updated_doc.get("features", {})) if isinstance(updated_doc.get("features"), dict) else {}
        features["enable_request_compression"] = False
        updated_doc["features"] = features

        providers_table: dict[str, Any] = {
            "csk_gateway": {
                "name": "ManagedGateway",
                "base_url": f"{proxy_base_url}{prefix}",
                "wire_api": "responses",
                "requires_openai_auth": True,
                "env_http_headers": {gateway.capability_header: model_backend.CSK_GATEWAY_CAP_ENV},
            }
        }
        for prov_id, entry in sorted(mapped_codex.items()):
            env_name = str(entry["env_name"])
            prov_name = "ManagedGateway" if prov_id.lower() == "openai" else f"ManagedGateway-{prov_id}"
            providers_table[prov_id] = {
                "name": prov_name,
                "base_url": str(entry["endpoint"]),
                "wire_api": "responses",
                "requires_openai_auth": False,
                "env_key": env_name,
                "env_http_headers": {gateway.capability_header: model_backend.CSK_GATEWAY_CAP_ENV},
            }

        updated_doc["model_provider"] = "csk_gateway"
        updated_doc["model_providers"] = providers_table
        rendered = _dump_toml_document(updated_doc)

        # WAL order: persist receipt BEFORE replacing config.toml.
        receipt = {
            "kind": "codex-gui-provider-pin/1",
            "baseline_exists": baseline_exists,
            "baseline_sha256": baseline_sha,
            "active_sha256": hashlib.sha256(rendered).hexdigest(),
        }
        _write_private_file(receipt_path, wire(receipt), mode=0o600)
        _write_private_file(config_path, rendered, mode=0o600)

    def _restore() -> None:
        with ManagerHomeLock(root):
            reconcile_codex_gui_provider_state(home, authority)

    return _restore


def prepare_codex_login_shell_pin(
    session_dir: Path,
    *,
    proxy_url: str,
    no_proxy: str,
    ca_env: Mapping[str, str],
    codex_home: Path,
    user_data_dir: Path,
    real_shell: str | None = None,
) -> tuple[dict[str, str], Path, Callable[[], None]]:
    """Build a private ``0700`` login-shell proxy pin for Codex Desktop.

    Neutralizes user login-shell startup scripts (``~/.zshrc``, ``~/.bashrc``,
    ``~/.profile``) that would otherwise override or unset ``HTTPS_PROXY`` /
    ``NO_PROXY`` / ``CODEX_HOME`` / ``CODEX_ELECTRON_USER_DATA_PATH`` when
    Codex Desktop scrapes the user's login shell environment.

    Contains ZERO secrets (never writes capability tokens or OAuth grants).
    """
    require(not session_dir.is_symlink(), "gui_config_untrusted")
    session_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(session_dir, 0o700)

    pin_dir = Path(tempfile.mkdtemp(prefix="codex-shell-pin-", dir=session_dir))
    if os.name == "posix":
        os.chmod(pin_dir, 0o700)

    def _cleanup() -> None:
        shutil.rmtree(pin_dir, ignore_errors=True)

    # Always pin non-secret managed proxy, CA, and Codex directory variables.
    pinned_exports: dict[str, str] = {
        "HTTP_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "https_proxy": proxy_url,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
        "CODEX_HOME": str(codex_home),
        "CODEX_ELECTRON_USER_DATA_PATH": str(user_data_dir),
    }
    for key in (
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "CODEX_CA_CERTIFICATE",
        "NODE_EXTRA_CA_CERTS",
    ):
        val = ca_env.get(key)
        if val:
            pinned_exports[key] = val

    scrub_keys = (
        "ALL_PROXY",
        "all_proxy",
        "FTP_PROXY",
        "ftp_proxy",
        "SOCKS_PROXY",
        "socks_proxy",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
        "CHATGPT_BASE_URL",
    )

    if os.name != "posix":
        return {}, pin_dir, _cleanup

    pin_env_path = pin_dir / "pin.env"
    zdotdir = pin_dir / "zdotdir"
    zdotdir.mkdir(mode=0o700)

    pinned_exports["ENV"] = str(pin_env_path)
    pinned_exports["BASH_ENV"] = str(pin_env_path)
    pinned_exports["ZDOTDIR"] = str(zdotdir)

    env_lines = ["# Managed Codex Desktop login-shell proxy pin (non-secret)"]
    for sk in scrub_keys:
        env_lines.append(f"unset {sk}")
    for ek, ev in sorted(pinned_exports.items()):
        env_lines.append(f"export {ek}={shlex.quote(ev)}")
    _write_private_file(pin_env_path, ("\n".join(env_lines) + "\n").encode("utf-8"), mode=0o600)

    z_hook = f'. {shlex.quote(str(pin_env_path))}\n'.encode("utf-8")
    for rc_name in (".zshenv", ".zprofile", ".zshrc", ".zlogin"):
        _write_private_file(zdotdir / rc_name, z_hook, mode=0o600)

    wrapper_path = pin_dir / "csk-login-shell"
    wrapper_script = (
        "#!/bin/sh\n"
        f". {shlex.quote(str(pin_env_path))}\n"
        'n="$#"\n'
        'idx=0\n'
        'parsing=1\n'
        'while [ "$idx" -lt "$n" ]; do\n'
        '  a="$1"; shift\n'
        '  idx=$((idx + 1))\n'
        '  if [ "$parsing" -eq 0 ]; then\n'
        '    set -- "$@" "$a"\n'
        '    continue\n'
        '  fi\n'
        '  case "$a" in\n'
        '    --)\n'
        '      parsing=0\n'
        '      set -- "$@" "$a"\n'
        '      ;;\n'
        '    --login|--interactive)\n'
        '      ;;\n'
        '    --rcfile=*|--init-file=*)\n'
        '      ;;\n'
        '    --rcfile|--init-file)\n'
        '      if [ "$idx" -lt "$n" ]; then\n'
        '        shift\n'
        '        idx=$((idx + 1))\n'
        '      fi\n'
        '      ;;\n'
        '    --?*)\n'
        '      set -- "$@" "$a"\n'
        '      ;;\n'
        '    -)\n'
        '      parsing=0\n'
        '      set -- "$@" "$a"\n'
        '      ;;\n'
        '    +)\n'
        '      ;;\n'
        '    -?*|+?*)\n'
        '      case "$a" in\n'
        '        -?*) prefix="-"; rest="${a#-}" ;;\n'
        '        +?*) prefix="+"; rest="${a#+}" ;;\n'
        '      esac\n'
        '      cleaned=""\n'
        '      while [ -n "$rest" ]; do\n'
        '        tail="${rest#?}"\n'
        '        ch="${rest%"$tail"}"\n'
        '        case "$ch" in\n'
        '          l|i) ;;\n'
        '          o)\n'
        '            if [ "$idx" -lt "$n" ]; then\n'
        '              optname="$1"; shift\n'
        '              idx=$((idx + 1))\n'
        '              case "$optname" in\n'
        '                login|interactive) ;;\n'
        '                *)\n'
        '                  if [ -n "$cleaned" ]; then\n'
        '                    set -- "$@" "${prefix}${cleaned}"\n'
        '                    cleaned=""\n'
        '                  fi\n'
        '                  set -- "$@" "${prefix}o" "$optname"\n'
        '                  ;;\n'
        '              esac\n'
        '            else\n'
        '              cleaned="${cleaned}o"\n'
        '            fi\n'
        '            ;;\n'
        '          O)\n'
        '            if [ "$idx" -lt "$n" ]; then\n'
        '              optname="$1"; shift\n'
        '              idx=$((idx + 1))\n'
        '              case "$optname" in\n'
        '                login_shell) ;;\n'
        '                *)\n'
        '                  if [ -n "$cleaned" ]; then\n'
        '                    set -- "$@" "${prefix}${cleaned}"\n'
        '                    cleaned=""\n'
        '                  fi\n'
        '                  set -- "$@" "${prefix}O" "$optname"\n'
        '                  ;;\n'
        '              esac\n'
        '            else\n'
        '              cleaned="${cleaned}O"\n'
        '            fi\n'
        '            ;;\n'
        '          *) cleaned="${cleaned}${ch}" ;;\n'
        '        esac\n'
        '        rest="$tail"\n'
        '      done\n'
        '      if [ -n "$cleaned" ]; then\n'
        '        set -- "$@" "${prefix}${cleaned}"\n'
        '      fi\n'
        '      ;;\n'
        '    *)\n'
        '      parsing=0\n'
        '      set -- "$@" "$a"\n'
        '      ;;\n'
        '  esac\n'
        'done\n'
        f"export ENV={shlex.quote(str(pin_env_path))} "
        f"BASH_ENV={shlex.quote(str(pin_env_path))} "
        f"ZDOTDIR={shlex.quote(str(zdotdir))}\n"
        'exec /bin/sh "$@"\n'
    )
    del real_shell
    _write_private_file(wrapper_path, wrapper_script.encode("utf-8"), mode=0o700)

    env_updates = {
        "SHELL": str(wrapper_path),
        "ZDOTDIR": str(zdotdir),
        "BASH_ENV": str(pin_env_path),
        "ENV": str(pin_env_path),
    }
    return env_updates, pin_dir, _cleanup


def _base_gui_env() -> dict[str, str]:
    """Allowlist minimal clean desktop host env vars, never inheriting ambient proxy/route/CA vars."""
    allow = ["HOME", "USER", "LOGNAME", "LANG", "TMPDIR", "PATH"]
    if sys.platform.startswith("linux"):
        allow.extend(["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"])
    elif sys.platform == "win32":
        allow.extend(["SYSTEMROOT", "COMSPEC", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"])
    return {k: os.environ[k] for k in allow if k in os.environ}


def _build_gui_peer_uid_proxy_env(
    connect_port: int,
    *,
    internal_no_proxy_suffixes: Sequence[str] = (),
    node_use_env_proxy: bool = True,
) -> dict[str, str]:
    """Build unauthenticated loopback :p2 proxy env (OS-API peer-UID verified, zero creds)."""
    require(type(connect_port) is int and 1 <= connect_port <= 65535, "gateway_session_required")
    proxy_url = f"http://127.0.0.1:{connect_port}"
    no_proxy = gateway_config.build_no_proxy_value(internal_no_proxy_suffixes)
    env_out: dict[str, str] = {key: "" for key in model_backend.ALL_12_PROXY_ENV_VARS}
    env_out["HTTP_PROXY"] = proxy_url
    env_out["http_proxy"] = proxy_url
    env_out["HTTPS_PROXY"] = proxy_url
    env_out["https_proxy"] = proxy_url
    env_out["NO_PROXY"] = no_proxy
    env_out["no_proxy"] = no_proxy
    if node_use_env_proxy:
        env_out["NODE_USE_ENV_PROXY"] = "1"
    return env_out


def _verify_userdata_configs(
    data_dir: Path,
    spec: GuiHostSpec,
    *,
    gateway_active: bool,
) -> None:
    """Verify desktop host config files inside ``userData`` contain no rogue home/proxy/CA overrides.

    Checks all forbidden keys case-insensitively across JSON keys and string values
    (while allowing benign structural ``"env"`` container objects whose own keys do
    not collide with any managed env variable).
    """
    if gateway_active:
        forbidden_env_keys = frozenset(
            k.lower() for k in (*spec.forbidden_gateway_override_keys, *_MANAGED_GUI_ENV_RESERVED)
        )
    else:
        forbidden_env_keys = frozenset(k.lower() for k in spec.forbidden_direct_override_keys)
    # Structural container key "env" and benign UI/path token "shell" are excluded
    # from unrestricted substring checks outside env/environment maps, while "ENV"
    # and "SHELL" INSIDE an env/environment mapping remain blocked by forbidden_env_keys.
    forbidden_any_tokens = frozenset(k for k in forbidden_env_keys if k not in ("env", "shell"))

    def _walk(node: Any, *, in_env_map: bool = False) -> None:
        if isinstance(node, dict):
            for raw_k, val in node.items():
                kl = str(raw_k).lower()
                if in_env_map:
                    require(kl not in forbidden_env_keys, "host_config_override_present")
                else:
                    require(kl not in forbidden_any_tokens, "host_config_override_present")
                for tok in forbidden_any_tokens:
                    require(tok not in kl, "host_config_override_present")
                _walk(val, in_env_map=(kl in ("env", "environment") and isinstance(val, dict)))
        elif isinstance(node, list):
            for item in node:
                _walk(item, in_env_map=False)
        elif isinstance(node, str):
            vl = node.lower()
            for tok in forbidden_any_tokens:
                require(tok not in vl, "host_config_override_present")

    for filename in spec.config_files:
        doc = read_json(data_dir / filename)
        if not doc:
            continue
        _walk(doc, in_env_map=False)


class GUI:
    """Managed Desktop GUI station runtime (claude-desktop, codex-desktop, opencode-desktop)."""

    def __init__(
        self,
        rec: Record,
        fragment: Record,
        path: Path,
        fd: int,
        *,
        slot_tag: str | None = None,
        gateway_session: gateway_sidecar.GatewaySession | None = None,
        expected_chain_digest: str | None = None,
        auto_acquire_gateway: bool = False,
        harness_version: str | None = None,
        opencode_version_probe: Callable[[str], str | None] | None = None,
        gui_version_probe: Callable[[Path], str | None] | None = None,
        peer_uid_probe: Callable[[], str] | None = None,
        require_utility_child: bool = False,
    ):
        ensure_unslotted_gui_profile(
            profile=rec.get("profile") if isinstance(rec, Mapping) else None,
            slot_tag=slot_tag,
            record=rec,
            fragment=fragment,
        )
        env_id = str(rec["agent"]["env_id"])
        # Gate Windows GUI stations cleanly until Windows station IPC and home-lease
        # support lands (station_host AF_UNIX + POSIX home leases are POSIX-only).
        platform_ok = sys.platform == "darwin" or sys.platform.startswith("linux")
        require(env_id in GUI_HOSTS and platform_ok, "gui_host_platform_unsupported")
        require(not fragment.get("system_prompt"), "gui_system_prompt_channel_unsupported")
        if env_id == "opencode":
            require(not rec["agent"].get("effort"), "gui_model_selection_unsupported")
        else:
            require(
                not any(rec["agent"][k] for k in ("model", "effort")),
                "gui_model_selection_unsupported",
            )

        self.env_id = env_id
        self.host_spec = GUI_HOSTS[env_id]
        self.rec, self.fragment, self.path, self.fd = rec, fragment, path, fd
        root = path.parent.parent
        self.home = agent_env.managed_home(root, env_id, rec["profile"])
        self.expected_home_env_value = self.home.parent if env_id == "opencode" else self.home
        require(
            fragment["env"].get(self.host_spec.home_env_var) == str(self.expected_home_env_value),
            "gui_home_mismatch",
        )
        self.authority = agent_env._state(root, rec["profile"], env_id)
        self.data = root / "hosts" / self.host_spec.data_subdir / rec["profile"]
        self.guard = self.authority / "gui-holder"
        self.child: subprocess.Popen[bytes] | None = None
        self.reserved = False
        self.bound = False
        self.fresh_home = False
        self.observer: Any = None
        self.observed: ProcessIdentity | None = None

        # Managed gateway & live verification state
        self.gateway_session: gateway_sidecar.GatewaySession | None = gateway_session
        self._expected_chain_digest: str | None = expected_chain_digest
        self._auto_acquire_gateway = auto_acquire_gateway
        self._gateway_lease: Any = None
        self._gateway_revoke_cb: Callable[[], Any] | None = None
        self._gateway_profile: gateway_config.GatewayProfile | None = None
        self._qualification: GuiGatewayQualification | None = None
        self._nss_ca_hint: str | None = None
        self._cleanup_callbacks: list[Callable[[], None]] = []
        self._required_live_env: dict[str, str] = {}
        self._required_live_argv: tuple[str, ...] = ()
        self._expected_exe: str | None = None
        self._isolated_xdg_data_home: Path | None = None
        self._relaunch_violation: str | None = None
        self._harness_version = harness_version
        self._opencode_version_probe = opencode_version_probe
        self._gui_version_probe = gui_version_probe
        self._verified_host_version: str | None = None
        self._peer_uid_probe = peer_uid_probe
        self._require_utility_child = require_utility_child
        self._verified_utility_pids: tuple[int, ...] = ()
        self._launch_argv: list[str] = []
        self._shell_pin_dir: Path | None = None

    @property
    def host_id(self) -> str:
        return self.host_spec.host_id

    @property
    def containment_tier(self) -> str:
        if getattr(self, "_qualification", None) is not None:
            return TIER1_CONTAINMENT_LABEL
        return "direct"

    def attach_gateway_revoke(self, callback: Callable[[], Any]) -> None:
        """Attach an immediate sidecar revocation callback for fail-closed relaunch defense."""
        self._gateway_revoke_cb = callback

    def gui_metadata(self) -> dict[str, Any]:
        """Return strictly non-secret GUI runtime metadata (honest Tier 1 label & CA hint)."""
        qual = getattr(self, "_qualification", None)
        gw = getattr(self, "_gateway_profile", None)
        sess = getattr(self, "gateway_session", None)
        active = qual is not None
        return {
            "host_id": self.host_spec.host_id if hasattr(self, "host_spec") else "claude-desktop",
            "env_id": getattr(self, "env_id", "claude_code"),
            "route": "gateway" if active else "direct",
            "containment_tier": TIER1_CONTAINMENT_LABEL if active else "direct",
            "containment_note": (
                TIER1_CONTAINMENT_NOTE
                if active
                else "Direct host execution without managed gateway containment."
            ),
            "gateway_id": (gw.id if gw is not None else (sess.gateway_id if sess is not None else None)) if active else None,
            "proxy_port": sess.proxy_port if (active and sess is not None) else None,
            "connect_port": sess.connect_port if (active and sess is not None) else None,
            "connect_auth_mode": sess.connect_auth_mode if (active and sess is not None) else None,
            "gui_connect_allowed_hosts": (
                list(qual.gui_connect_allowed_hosts) if qual is not None else []
            ),
            "peer_uid_api": qual.peer_uid_api if qual is not None else None,
            "nss_ca_hint": getattr(self, "_nss_ca_hint", None),
            "user_data_dir": str(self.data) if hasattr(self, "data") else None,
            "bound": bool(getattr(self, "bound", False)),
            "relaunch_violation": getattr(self, "_relaunch_violation", None),
            "verified_host_version": getattr(self, "_verified_host_version", None),
            "verified_utility_pids": list(getattr(self, "_verified_utility_pids", ())),
        }

    def _revoke_gateway_fail_closed(self) -> None:
        cb = getattr(self, "_gateway_revoke_cb", None)
        if callable(cb):
            with contextlib.suppress(Exception):
                cb()
        lease = getattr(self, "_gateway_lease", None)
        if lease is not None:
            with contextlib.suppress(Exception):
                lease.client.revoke(lease.session.session_id)

    def _run_cleanup_callbacks(self) -> None:
        callbacks = getattr(self, "_cleanup_callbacks", None)
        if not callbacks:
            return
        from .station_runtime import run_station_cleanup

        run_station_cleanup(callbacks)

    def _release_owned_gateway_lease(self) -> None:
        lease = getattr(self, "_gateway_lease", None)
        if lease is not None:
            self._gateway_lease = None
            with contextlib.suppress(Exception):
                lease.release()

    def _make_observer(self) -> Any:
        # Route via default_observer so cross-OS tests patching default_observer work on
        # both macOS and Linux, while preserving legacy DarwinObserver patches on macOS.
        if (
            default_observer is _ORIG_DEFAULT_OBSERVER
            and sys.platform == "darwin"
            and DarwinObserver is not _ORIG_DARWIN_OBSERVER
        ):
            return DarwinObserver(self.authority)
        return default_observer(self.authority)

    def verify_utility_processes(self, *, require_at_least_one: bool = False) -> tuple[int, ...]:
        """Verify spawned OpenCode Desktop utility/server child processes inherit managed env/proxy."""
        if self.child is None or self.observer is None:
            return ()
        req_env: dict[str, str] = {}
        if self._isolated_xdg_data_home is not None:
            req_env["XDG_DATA_HOME"] = str(self._isolated_xdg_data_home)
        req_env.update(self._required_live_env)
        verified = verify_utility_children(
            self.observer,
            self.child.pid,
            required_env=req_env,
            expected_home=self.expected_home_env_value,
            home_env_var=self.host_spec.home_env_var,
            require_at_least_one=require_at_least_one,
            raise_on_failure=True,
        )
        self._verified_utility_pids = verified
        return verified

    def verify_live_binding(self) -> GuiProcessAudit:
        """Verify live singleton process has not exited or relaunched unrouted."""
        if not self.bound or self.observer is None or self._expected_exe is None:
            return GuiProcessAudit(ok=True, reason=None, live_pid=None, identity=None)
        gateway_active = self._qualification is not None or self.gateway_session is not None
        try:
            audit = verify_live_gui_binding(
                self.observer,
                data_dir=self.data,
                expected_exe=self._expected_exe,
                expected_home=self.expected_home_env_value,
                home_env_var=self.host_spec.home_env_var,
                expected_identity=self.observed,
                required_env=self._required_live_env if self._qualification is not None else None,
                required_argv=self._required_live_argv if self._qualification is not None else (),
                raise_on_failure=True,
            )
            if not audit.ok and gateway_active:
                raise StationError(audit.reason or "gateway_gui_relaunch_unrouted")
            if (
                self.env_id == "opencode"
                and self._qualification is not None
                and audit.ok
                and self.child is not None
            ):
                utility_pids = self.verify_utility_processes(
                    require_at_least_one=self._require_utility_child
                )
                return GuiProcessAudit(
                    ok=True,
                    reason=None,
                    live_pid=audit.live_pid,
                    identity=audit.identity,
                    utility_pids=utility_pids,
                )
            return audit
        except StationError as exc:
            self._relaunch_violation = str(exc)
            self._revoke_gateway_fail_closed()
            raise

    def start(self) -> None:
        from . import agent_config, agent_run, station_runtime

        root = self.path.parent.parent
        cfg_file = config.config_path()
        effective = config.load_config(
            cfg_file if cfg_file.parent == root else root / "config.json",
            quiet=True,
        )
        raw_prof = self.fragment.get("profile", {}).get("name") or self.rec.get("profile")
        root_prof = agent_config.root_profile_name(raw_prof) if isinstance(raw_prof, str) else None
        station_project_id = station_runtime.resolve_station_project_id(root, self.rec)
        if station_runtime._station_requires_tier2_sandbox(
            effective,
            root_profile=root_prof,
            project_id=station_project_id,
        ):
            raise StationError("containment_unavailable")
        try:
            route = station_runtime.resolve_station_network_route(root, self.rec)
        except gateway_config.GatewayConfigError as exc:
            raise StationError(exc.code) from exc

        gateway_active = route.route == "gateway"
        gw_profile: gateway_config.GatewayProfile | None = None
        qualification: GuiGatewayQualification | None = None

        if gateway_active:
            require(route.chain is None and len(route.chain_gateways) <= 1, "gateway_gui_unsupported")
            if self.gateway_session is None and not self._auto_acquire_gateway:
                raise StationError("gateway_session_required")
            require(route.gateway is not None, "gateway_gui_unsupported")
            assert route.gateway is not None
            gw_profile = route.gateway
            if self.gateway_session is not None and self.gateway_session.gateway_id != gw_profile.id:
                raise StationError("network_route_conflict")
            qualification = validate_gui_gateway_qualification(
                gw_profile,
                env_id=self.env_id,
                posture=route.posture,
                peer_uid_probe=self._peer_uid_probe,
            )
            acquired_lease_here = False
            try:
                if self.gateway_session is None:
                    self._gateway_lease = station_runtime.StationGatewayLease.acquire(
                        root,
                        self.rec,
                        holder_pid=os.getpid(),
                        expected_chain_digest=self._expected_chain_digest,
                    )
                    require(self._gateway_lease is not None, "gateway_session_required")
                    acquired_lease_here = True
                    self.gateway_session = self._gateway_lease.session
                eff_chain_digest = (
                    self._expected_chain_digest
                    if self._expected_chain_digest is not None
                    else (self._gateway_lease.chain_digest_sha256 if self._gateway_lease is not None else None)
                )
                if eff_chain_digest is not None:
                    from . import gateway_chain as _gateway_chain

                    verify_hops = route.chain_gateways or (gw_profile,)
                    try:
                        _gateway_chain.verify_chain_digest(eff_chain_digest, verify_hops)
                    except _gateway_chain.GatewayChainError as exc:
                        raise StationError(exc.code) from exc
                require(self.gateway_session.gateway_id == gw_profile.id, "network_route_conflict")
                require(
                    self.gateway_session.connect_port is not None
                    and 1 <= self.gateway_session.connect_port <= 65535
                    and self.gateway_session.connect_auth_mode == "peer_uid"
                    and self.gateway_session.connect_cap is None,
                    "gateway_gui_unsupported",
                )
                if self.env_id in ("codex_cli", "opencode"):
                    require(
                        1 <= self.gateway_session.proxy_port <= 65535 and bool(self.gateway_session.proxy_cap),
                        "gateway_session_required",
                    )
            except BaseException:
                if acquired_lease_here and self._gateway_lease is not None:
                    with contextlib.suppress(Exception):
                        self._gateway_lease.release()
                    self._gateway_lease = None
                    self.gateway_session = None
                raise
            self._gateway_profile = gw_profile
            self._qualification = qualification
            self._nss_ca_hint = qualification.nss_ca_hint
        else:
            if self.gateway_session is not None:
                raise StationError("network_route_conflict")
            if self._expected_chain_digest is not None:
                raise StationError("launch_digest_mismatch")
            # Direct mode preserves strict hardened refusal.
            require(effective.security_posture != "hardened", "host_env_unbounded")

        try:
            exe = trusted_host_bundle(self.env_id)
            self._expected_exe = str(exe)

            if gateway_active and self.env_id in ("claude_code", "codex_cli"):
                self._verified_host_version = verify_gui_host_build_qualification(
                    self.env_id,
                    exe,
                    harness_version=self._harness_version,
                    version_probe=self._gui_version_probe,
                )

            if self.env_id == "claude_code":
                check_project(Path(self.rec["project"]))

            profile = load_profile(root, self.rec["profile"], self.env_id)
            from .agent_run import _defaults

            defaults = _defaults(root, self.env_id)
            if self.env_id == "claude_code":
                require(
                    not profile["models"].get("claude_code")
                    and not profile["providers"].get("claude_code")
                    and not defaults.get("model")
                    and not defaults.get("effort"),
                    "gui_model_selection_unsupported",
                )
            elif not gateway_active:
                require(
                    not profile["models"].get(self.env_id)
                    and not profile["providers"].get(self.env_id)
                    and not defaults.get("model")
                    and not defaults.get("effort"),
                    "gui_model_selection_unsupported",
                )
            else:
                if self.env_id == "codex_cli":
                    require(
                        not profile["models"].get("codex_cli")
                        and not defaults.get("model")
                        and not defaults.get("effort"),
                        "gui_model_selection_unsupported",
                    )

            desired: Record = {}
            passed: dict[str, str] = {}
            if self.env_id == "claude_code":
                desired, passed = servers(
                    self.rec,
                    self.path,
                    profile["mcp"],
                    managed_env_keys=_MANAGED_GUI_ENV_RESERVED if gateway_active else (),
                )

            # Pre-create & verify private userData directory (0700, symlink-safe).
            new_data = not os.path.lexists(self.data)
            agent_env._directory(root, self.data, create=True)
            if os.name == "posix":
                private(self.data, directory=True)
            _verify_userdata_configs(self.data, self.host_spec, gateway_active=gateway_active)

            self.observer = self._make_observer()
            require(singleton(self.data) is None, "host_instance_running")
            if not (new_data and self.fresh_home):
                require(self.observer.empty(self.home), "host_instance_running")

            # Prepare launch argv and env per host.
            cmd: list[str] = [str(exe), "--user-data-dir=" + str(self.data)]
            env = _base_gui_env()
            env[self.host_spec.home_env_var] = str(self.expected_home_env_value)
            if self.env_id == "claude_code":
                env.update(passed)
            elif self.env_id == "codex_cli":
                env["CODEX_ELECTRON_USER_DATA_PATH"] = str(self.data)
                if not gateway_active:
                    with ManagerHomeLock(root):
                        reconcile_codex_gui_provider_state(self.home, self.authority)
            elif self.env_id == "opencode" and self.rec["mail"]["plugin"] != "none":
                station_runtime.apply_mail(self.rec, self.path, cmd, env)

            required_live_env: dict[str, str] = {}
            required_live_argv: list[str] = []

            if gateway_active:
                assert gw_profile is not None and qualification is not None and self.gateway_session is not None
                connect_port = self.gateway_session.connect_port
                assert connect_port is not None
                route_suffixes = tuple(route.internal_no_proxy_suffixes)
                relay_suffixes = (
                    gw_profile.connect_relay.internal_no_proxy_suffixes
                    if gw_profile.connect_relay is not None
                    else ()
                )
                merged_suffixes: list[str] = []
                seen_suffixes: set[str] = set()
                for item in (*route_suffixes, *relay_suffixes):
                    suffix = str(item).strip()
                    if suffix and suffix.lower() not in seen_suffixes:
                        seen_suffixes.add(suffix.lower())
                        merged_suffixes.append(suffix)
                internal_suffixes = tuple(merged_suffixes)
                chromium_proxy_args = build_chromium_proxy_args(
                    connect_port,
                    internal_no_proxy_suffixes=internal_suffixes,
                )
                proxy_env = _build_gui_peer_uid_proxy_env(
                    connect_port,
                    internal_no_proxy_suffixes=internal_suffixes,
                    node_use_env_proxy=(self.env_id in ("claude_code", "opencode")),
                )

                session_dir = Path(tempfile.mkdtemp(prefix=f"csk-gui-{self.host_spec.host_id}-"))
                if os.name == "posix":
                    os.chmod(session_dir, 0o700)

                def _rm_session_dir(target: Path = session_dir) -> None:
                    shutil.rmtree(target, ignore_errors=True)

                self._cleanup_callbacks.append(_rm_session_dir)

                if self.env_id == "claude_code":
                    ca_env, _, ca_cleanup = model_backend.export_combined_ca_env(
                        gw_profile.ca_bundle_path,
                        session_dir=session_dir,
                    )
                    if ca_cleanup is not None:
                        self._cleanup_callbacks.append(ca_cleanup)
                    env.update(ca_env)
                    env.update(proxy_env)
                    cmd.extend(chromium_proxy_args)
                    required_live_env.update(
                        {
                            "HTTPS_PROXY": proxy_env["HTTPS_PROXY"],
                            "HTTP_PROXY": proxy_env["HTTP_PROXY"],
                            "NO_PROXY": proxy_env["NO_PROXY"],
                        }
                    )
                    required_live_argv.extend(chromium_proxy_args)

                elif self.env_id == "codex_cli":
                    proxy_base_url = f"http://127.0.0.1:{self.gateway_session.proxy_port}"
                    try:
                        mapped_all = model_backend.map_profile_providers_for_gateway(
                            gw_profile,
                            profile.get("providers"),
                            local_proxy_base_url=proxy_base_url,
                        )
                    except gateway_config.GatewayConfigError as exc:
                        raise StationError(exc.code) from exc
                    codex_restore = _write_codex_gui_provider_config(
                        root,
                        self.home,
                        self.authority,
                        gateway=gw_profile,
                        proxy_base_url=proxy_base_url,
                        mapped_codex=mapped_all.get("codex_cli", {}),
                    )
                    self._cleanup_callbacks.append(codex_restore)

                    ca_env, _, ca_cleanup = model_backend.export_combined_ca_env(
                        gw_profile.ca_bundle_path,
                        session_dir=session_dir,
                    )
                    if ca_cleanup is not None:
                        self._cleanup_callbacks.append(ca_cleanup)
                    env.update(ca_env)
                    env.update(proxy_env)
                    env[model_backend.CSK_GATEWAY_CAP_ENV] = self.gateway_session.proxy_cap
                    env["CODEX_ELECTRON_USER_DATA_PATH"] = str(self.data)

                    shell_env, pin_dir, shell_cleanup = prepare_codex_login_shell_pin(
                        session_dir,
                        proxy_url=proxy_env["HTTPS_PROXY"],
                        no_proxy=proxy_env["NO_PROXY"],
                        ca_env=ca_env,
                        codex_home=self.home,
                        user_data_dir=self.data,
                        real_shell=os.environ.get("SHELL"),
                    )
                    self._shell_pin_dir = pin_dir
                    self._cleanup_callbacks.append(shell_cleanup)
                    env.update(shell_env)
                    cmd.extend(chromium_proxy_args)
                    required_live_env.update(
                        {
                            "HTTPS_PROXY": proxy_env["HTTPS_PROXY"],
                            "HTTP_PROXY": proxy_env["HTTP_PROXY"],
                            "NO_PROXY": proxy_env["NO_PROXY"],
                            "CODEX_ELECTRON_USER_DATA_PATH": str(self.data),
                        }
                    )
                    required_live_argv.extend(chromium_proxy_args)

                elif self.env_id == "opencode":
                    # Bind OpenCode via model_backend.bind_model_backend (len(cmd) == 1 env routing
                    # + merged OPENCODE_CONFIG_CONTENT + isolated XDG_DATA_HOME + repo gate + 1.18.30 check).
                    oc_binding = model_backend.GatewaySessionBinding(
                        gateway=gw_profile,
                        proxy_port=self.gateway_session.proxy_port,
                        proxy_cap=self.gateway_session.proxy_cap,
                        capability_header=self.gateway_session.capability_header,
                        connect_port=None,  # GUI :p2 uses peer_uid without <cap2>; overlaid below.
                        connect_cap=None,
                        posture=route.posture,
                        session_dir=session_dir,
                        offline=False,
                        internal_no_proxy_suffixes=internal_suffixes,
                        swap_mode=(
                            "brokered_placeholder"
                            if self.gateway_session.swap_mode == "brokered_placeholder"
                            else "passthrough"
                        ),
                        placeholders=dict(self.gateway_session.placeholders),
                        placeholder_wire_headers=dict(self.gateway_session.placeholder_wire_headers),
                    )
                    try:
                        adapted = model_backend.bind_model_backend(
                            "opencode",
                            [str(exe)],
                            env,
                            gateway_binding=oc_binding,
                            home=self.home,
                            state_dir=self.authority,
                            project_dir=Path(self.rec["project"]),
                            profile_providers=profile.get("providers"),
                            selected_model=self.rec["agent"].get("model"),
                            harness_version=self._harness_version,
                            opencode_version_probe=self._opencode_version_probe,
                        )
                    except (model_backend.ModelBackendError, gateway_config.GatewayConfigError) as exc:
                        raise StationError(exc.code) from exc
                    require(len(adapted.argv) == 1, "gateway_config_invalid")
                    self._cleanup_callbacks.extend(adapted.cleanup_callbacks)
                    env = dict(adapted.env)
                    env.update(proxy_env)
                    self._isolated_xdg_data_home = Path(env["XDG_DATA_HOME"])
                    cmd.extend(chromium_proxy_args)
                    required_live_env.update(
                        {
                            "HTTPS_PROXY": proxy_env["HTTPS_PROXY"],
                            "HTTP_PROXY": proxy_env["HTTP_PROXY"],
                            "NO_PROXY": proxy_env["NO_PROXY"],
                            "XDG_DATA_HOME": env["XDG_DATA_HOME"],
                            "OPENCODE_CONFIG_CONTENT": env["OPENCODE_CONFIG_CONTENT"],
                        }
                    )
                    required_live_argv.extend(chromium_proxy_args)

            self._required_live_env = required_live_env
            self._required_live_argv = tuple(required_live_argv)
            self._launch_argv = list(cmd)

            # Atomically reserve authority/gui-holder (prepared) before projection and spawn.
            require(
                not self.guard.parent.is_symlink() and not self.guard.is_symlink(),
                "gui_config_untrusted",
            )
            guard_payload: dict[str, Any] = {
                "kind": "gui-host",
                "host_id": self.host_spec.host_id,
                "station": self.rec["id"],
                "phase": "prepared",
                "containment_tier": self.containment_tier,
            }
            guard_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(
                os.open(self.guard, guard_flags, 0o600),
                "wb",
            ) as f:
                self.reserved = True
                f.write(wire(guard_payload))
                f.flush()
                os.fsync(f.fileno())

            if self.env_id == "claude_code":
                policy = self.rec.get("gui_surface", {"tools": [], "servers": []})
                project_surface(root, self.home, self.authority, desired, policy)

            popen_kwargs: dict[str, Any] = {
                "env": env,
                "cwd": self.rec["project"],
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
                if self.fd >= 0:
                    popen_kwargs["pass_fds"] = (self.fd,)

            self.child = subprocess.Popen(cmd, **popen_kwargs)

            for _ in range(60):
                if self.child.poll() is not None:
                    break
                if singleton(self.data) == self.child.pid:
                    ident = self.observer.identity(self.child.pid)
                    if (
                        ident
                        and ident[-1] == str(exe)
                        and _call_has_home(
                            self.observer,
                            self.child.pid,
                            self.expected_home_env_value,
                            self.host_spec.home_env_var,
                        )
                    ):
                        # Under active gateway, confirm live process actually holds managed proxy env/argv.
                        if gateway_active:
                            has_env_vars_fn = getattr(self.observer, "has_env_vars", None)
                            if callable(has_env_vars_fn) and self._required_live_env:
                                if not has_env_vars_fn(self.child.pid, self._required_live_env):
                                    raise StationError("gateway_gui_relaunch_unrouted")
                            has_argv_fn = getattr(self.observer, "has_argv_flag", None)
                            if callable(has_argv_fn) and self._required_live_argv:
                                for req_arg in self._required_live_argv:
                                    if not has_argv_fn(self.child.pid, req_arg):
                                        raise StationError("gateway_gui_relaunch_unrouted")
                            if self.env_id == "opencode":
                                child_fn = getattr(self.observer, "child_pids", None)
                                live_children = child_fn(self.child.pid) if callable(child_fn) else []
                                if self._require_utility_child and not live_children:
                                    time.sleep(0.1)
                                    continue
                                if live_children or self._require_utility_child:
                                    self.verify_utility_processes(
                                        require_at_least_one=self._require_utility_child
                                    )

                        # The reservation remains present across the atomic prepared-to-bound change.
                        bound_payload: dict[str, Any] = {
                            "kind": "gui-host",
                            "host_id": self.host_spec.host_id,
                            "station": self.rec["id"],
                            "phase": "bound",
                            "containment_tier": self.containment_tier,
                            "pid": ident[0],
                            "uid": ident[1],
                            "boot_id": ident[2],
                            "start_time": {"sec": str(ident[3]), "usec": ident[4]},
                        }
                        with ManagerHomeLock(root) as lock:
                            agent_env._publish(root, lock, {self.guard: wire(bound_payload)})
                        self.observed = ident
                        self.bound = True
                        return
                time.sleep(0.1)
            raise StationError("host_launch_unverified")
        except BaseException:
            if self.child is not None and self.child.poll() is None:
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    if sys.platform != "win32":
                        try:
                            os.killpg(self.child.pid, signal.SIGTERM)
                        except OSError:
                            self.child.terminate()
                    else:
                        self.child.terminate()
                    self.child.wait(timeout=5)
            child_dead = self.child is None or self.child.poll() is not None
            if child_dead:
                with contextlib.suppress(Exception):
                    self._run_cleanup_callbacks()
                self._release_owned_gateway_lease()
                if self.reserved:
                    with contextlib.suppress(OSError):
                        self.guard.unlink(missing_ok=True)
                    self.reserved = False
            else:
                self._revoke_gateway_fail_closed()
            raise

    def status(self) -> str:
        # App liveness never implies session readiness; however, under an active
        # managed gateway we actively verify that the singleton has not exited or
        # relaunched unrouted after an auto-update.
        if getattr(self, "bound", False) and (
            getattr(self, "_qualification", None) is not None
            or getattr(self, "gateway_session", None) is not None
        ):
            self.verify_live_binding()
        return "parked"

    def capabilities(self) -> list[str]:
        return ["notify-human"]

    def notify_pending(self, count: int) -> None:
        if sys.platform == "darwin":
            subprocess.run(
                [
                    "/usr/bin/osascript",
                    "-e",
                    f'display notification "{count} queued messages" with title "CocoaSkills station {self.rec["id"]}"',
                ],
                stderr=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
        elif sys.platform.startswith("linux"):
            notifier = shutil.which("notify-send", path=os.defpath)
            if notifier:
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    subprocess.run(
                        [notifier, f"CocoaSkills station {self.rec['id']}", f"{count} queued messages"],
                        stderr=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        check=False,
                        timeout=5,
                    )

    def deliver(self, text: str, mode: str, session: str | None) -> None:
        raise StationError("gui_delivery_stub")

    def stop(self) -> bool:
        if not getattr(self, "reserved", False):
            with contextlib.suppress(Exception):
                self._run_cleanup_callbacks()
            self._release_owned_gateway_lease()
            return True
        try:
            if self.child and self.child.poll() is None:
                if sys.platform != "win32":
                    try:
                        os.killpg(self.child.pid, signal.SIGTERM)
                    except OSError:
                        self.child.terminate()
                else:
                    self.child.terminate()
                try:
                    self.child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._revoke_gateway_fail_closed()
                    return False
            if self.child:
                if self.observed and self.observer.identity(self.child.pid) == self.observed:
                    self._revoke_gateway_fail_closed()
                    return False
                lock = singleton(self.data)
                if lock and self.observer.identity(lock) is not None:
                    self._revoke_gateway_fail_closed()
                    return False
                if not self.observer.empty(self.home):
                    self._revoke_gateway_fail_closed()
                    return False
        except Exception:
            self._revoke_gateway_fail_closed()
            raise
        self.guard.unlink()
        self.reserved = False
        self.bound = False
        with contextlib.suppress(Exception):
            self._run_cleanup_callbacks()
        self._release_owned_gateway_lease()
        return True


def open_runtime(
    record: Record,
    fragment: Record,
    station_dir: Path,
    *,
    lease_fd: int,
    gateway_session: gateway_sidecar.GatewaySession | None = None,
    expected_chain_digest: str | None = None,
    slot_tag: str | None = None,
) -> GUI:
    ensure_unslotted_gui_profile(
        profile=record.get("profile") if isinstance(record, Mapping) else None,
        slot_tag=slot_tag,
        record=record,
        fragment=fragment,
    )
    return GUI(
        record,
        fragment,
        station_dir,
        lease_fd,
        slot_tag=slot_tag,
        gateway_session=gateway_session,
        expected_chain_digest=expected_chain_digest,
    )
