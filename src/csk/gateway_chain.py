"""Ordered composable proxy chains (1..4 hops) with tail-to-head acquire and cascade teardown.

Security and lifecycle invariants:
  - Chain length is strictly bounded to 1..4 hops (``gateway_chain_invalid``).
  - Acyclic across canonical gateway IDs AND aliases (``gateway_chain_cycle``).
  - At most ONE hop may enable ``connect_relay`` (``gateway_chain_invalid``).
  - Only ``driver == "policy-proxy"`` may omit ``url``; the final egress hop ``hop_k``
    must NEVER be a ``policy-proxy`` or lack an upstream URL (``gateway_chain_invalid``).
  - Minimum custody tier (``security.min_custody_tier``) is enforced across all hops.
  - Canonical RFC 8785 JCS ``chain_digest_sha256`` pins ordered hop identities and
    profiles at plan time and is re-derived and verified before spawn
    (``launch_digest_mismatch`` / ``reason_code="gateway_chain_binding_mismatch"``).
  - Tail-to-head ``acquire`` (``hop_k -> hop_0``) binds private ``0700`` short-path
    (<= 96 UTF-8 bytes) UDS listeners on POSIX (or loopback HTTP on Windows) and
    delivers ``cap_{i+1}`` strictly via private OS secret-channel FDs (never argv or
    control JSON).
  - Zero cross-hop secret visibility: ``hop_i`` never receives secrets held by ``hop_{i+1}``.
  - Head-to-tail ``release`` (``hop_0 -> hop_k``) and atomic cascade rollback/watchdog:
    any hop failure, unexpected exit, or ``.epoch`` revocation tears down ALL hops
    and terminates all active streams (``gateway_chain_broken``).
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
import contextlib
from dataclasses import dataclass, field
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import sys
import tempfile
import threading
from typing import TYPE_CHECKING, Any, Literal
import uuid

if TYPE_CHECKING:
    import httpx

from . import (
    gateway_auth,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    model_backend,
)
from .gateway_config import (
    GatewayChainConfig,
    GatewayConfigError,
    GatewayProfile,
    enforce_min_custody_tier,
    resolve_gateway_reference,
)
from .gateway_keychain import (
    CUSTODY_TIER_TIER1_SAME_UID,
    _ensure_private_dir,
    jcs_canonicalize,
)
from .gateway_proxy import (
    EpochPin,
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
    SwapMode,
    TokenProvider,
    UpstreamOverride,
)


MAX_CHAIN_HOPS = gateway_config.MAX_GATEWAY_CHAIN_HOPS
MAX_UDS_PATH_BYTES = 96
DEFAULT_CHAIN_WATCHDOG_INTERVAL = 0.1
DEFAULT_CHAIN_ACQUIRE_TIMEOUT = 15.0


class GatewayChainError(GatewayConfigError):
    """Typed refusal for gateway chain validation, digest pinning, or runtime failure."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        reason_code: str | None = None,
    ) -> None:
        super().__init__(code, detail)
        self.reason_code = reason_code or code


# ---------------------------------------------------------------------------
# Chain Validation & Canonical RFC 8785 JCS Digest Pinning
# ---------------------------------------------------------------------------


def _extract_chain_id_and_hops(chain_cfg: Any) -> tuple[str, tuple[str, ...]]:
    """Extract ``(chain_id, raw_hop_refs)`` from a ``GatewayChainConfig`` or mapping/object."""
    if isinstance(chain_cfg, GatewayChainConfig):
        return chain_cfg.id, tuple(chain_cfg.hops)
    if isinstance(chain_cfg, Mapping):
        raw_id = chain_cfg.get("id", "chain")
        chain_id = str(raw_id) if isinstance(raw_id, str) and raw_id else "chain"
        hops_raw = chain_cfg.get("hops")
    else:
        raw_id = getattr(chain_cfg, "id", "chain")
        chain_id = str(raw_id) if isinstance(raw_id, str) and raw_id else "chain"
        hops_raw = getattr(chain_cfg, "hops", None)

    if not isinstance(hops_raw, Sequence) or isinstance(hops_raw, (str, bytes)):
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: hops must be a sequence of 1 to {MAX_CHAIN_HOPS} gateway identifiers",
            reason_code="gateway_chain_invalid",
        )
    hops: list[str] = []
    for idx, item in enumerate(hops_raw):
        if not isinstance(item, str) or not item.strip():
            raise GatewayChainError(
                "gateway_chain_invalid",
                f"chain {chain_id!r}: hops[{idx}] must be a non-empty gateway identifier",
                reason_code="gateway_chain_invalid",
            )
        hops.append(item)
    return chain_id, tuple(hops)


def _connect_relay_enabled(profile: GatewayProfile) -> bool:
    relay = profile.connect_relay
    if relay is None:
        return False
    return bool(getattr(relay, "enabled", True))


def validate_gateway_chain(
    chain_cfg: GatewayChainConfig | Mapping[str, Any] | Any,
    gateways_by_id: Mapping[str, GatewayProfile],
    aliases: Mapping[str, str] | None = None,
    *,
    min_custody_tier: str | None = None,
) -> tuple[GatewayProfile, ...]:
    """Validate an ordered composable gateway chain and return resolved ``GatewayProfile`` hops.

    Enforces:
      - ``1 <= len(hops) <= 4`` (``gateway_chain_invalid``, exit 3);
      - Acyclic across canonical IDs and aliases (``gateway_chain_cycle``, exit 3);
      - At most ONE hop with ``connect_relay`` enabled (``gateway_chain_invalid``, exit 3);
      - Only ``driver == "policy-proxy"`` permits ``url is None``; final egress hop ``hop_k``
        MUST NOT be ``policy-proxy`` or lack ``url`` (``gateway_chain_invalid``, exit 3);
      - ``enforce_min_custody_tier`` across all hops (``custody_tier_insufficient``, exit 3).
    """
    chain_id, raw_hops = _extract_chain_id_and_hops(chain_cfg)
    if not (1 <= len(raw_hops) <= MAX_CHAIN_HOPS):
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: must contain between 1 and {MAX_CHAIN_HOPS} hops (got {len(raw_hops)})",
            reason_code="gateway_chain_invalid",
        )

    resolved: list[GatewayProfile] = []
    seen_canonical: set[str] = set()
    connect_relay_hops: list[str] = []
    chain_id_lower = chain_id.lower()

    for idx, hop_ref in enumerate(raw_hops):
        if hop_ref.lower() == chain_id_lower and hop_ref not in gateways_by_id:
            raise GatewayChainError(
                "gateway_chain_cycle",
                f"chain {chain_id!r}: hop[{idx}] {hop_ref!r} references chain itself",
                reason_code="gateway_chain_cycle",
            )
        profile = resolve_gateway_reference(hop_ref, gateways_by_id, aliases)
        canon_lower = profile.id.lower()
        if canon_lower in seen_canonical:
            raise GatewayChainError(
                "gateway_chain_cycle",
                f"chain {chain_id!r}: hop[{idx}] {hop_ref!r} resolves to duplicate gateway {profile.id!r}",
                reason_code="gateway_chain_cycle",
            )
        seen_canonical.add(canon_lower)

        if profile.url is None and profile.driver != "policy-proxy":
            raise GatewayChainError(
                "gateway_chain_invalid",
                f"chain {chain_id!r}: hop {profile.id!r} (driver={profile.driver!r}) requires an upstream URL",
                reason_code="gateway_chain_invalid",
            )
        if _connect_relay_enabled(profile):
            connect_relay_hops.append(profile.id)

        enforce_min_custody_tier(
            min_custody_tier,
            actual_tier=profile.custody_tier,
            context=f"chain.{chain_id}.hop.{profile.id}",
        )
        resolved.append(profile)

    if len(connect_relay_hops) > 1:
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: at most one hop may enable connect_relay (found {', '.join(connect_relay_hops)})",
            reason_code="gateway_chain_invalid",
        )

    egress_hop = resolved[-1]
    if egress_hop.driver == "policy-proxy" or egress_hop.url is None:
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: final egress hop {egress_hop.id!r} must not be a policy-proxy or lack an upstream URL",
            reason_code="gateway_chain_invalid",
        )

    return tuple(resolved)


def validate_resolved_hops(
    hops: Sequence[GatewayProfile],
    *,
    chain_id: str = "chain",
    min_custody_tier: str | None = None,
) -> tuple[GatewayProfile, ...]:
    """Validate an already-resolved sequence of ``GatewayProfile`` hops."""
    if not (1 <= len(hops) <= MAX_CHAIN_HOPS):
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: must contain between 1 and {MAX_CHAIN_HOPS} hops (got {len(hops)})",
            reason_code="gateway_chain_invalid",
        )
    seen_canonical: set[str] = set()
    connect_count = 0
    for idx, profile in enumerate(hops):
        canon_lower = profile.id.lower()
        if canon_lower in seen_canonical:
            raise GatewayChainError(
                "gateway_chain_cycle",
                f"chain {chain_id!r}: duplicate hop[{idx}] {profile.id!r}",
                reason_code="gateway_chain_cycle",
            )
        seen_canonical.add(canon_lower)
        if profile.url is None and profile.driver != "policy-proxy":
            raise GatewayChainError(
                "gateway_chain_invalid",
                f"chain {chain_id!r}: hop {profile.id!r} requires an upstream URL",
                reason_code="gateway_chain_invalid",
            )
        if _connect_relay_enabled(profile):
            connect_count += 1
        enforce_min_custody_tier(
            min_custody_tier,
            actual_tier=profile.custody_tier,
            context=f"chain.{chain_id}.hop.{profile.id}",
        )
    if connect_count > 1:
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: at most one hop may enable connect_relay",
            reason_code="gateway_chain_invalid",
        )
    egress = hops[-1]
    if egress.driver == "policy-proxy" or egress.url is None:
        raise GatewayChainError(
            "gateway_chain_invalid",
            f"chain {chain_id!r}: final egress hop {egress.id!r} must not be a policy-proxy or lack an upstream URL",
            reason_code="gateway_chain_invalid",
        )
    return tuple(hops)


def gateway_profile_digest_sha256(profile: GatewayProfile) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 hex digest of a single ``GatewayProfile``."""
    return hashlib.sha256(jcs_canonicalize(profile.to_dict())).hexdigest()


def compute_chain_digest_sha256(hops: Sequence[GatewayProfile]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 across ordered chain hops.

    Pins ``[(hop_index, gateway_id, gateway_profile_sha256, driver, auth_mode), ...]``
    so any live policy drift on any hop or hop ordering invalidates the launch plan.
    """
    if not hops:
        raise GatewayChainError(
            "gateway_chain_invalid",
            "cannot compute chain digest for an empty hop sequence",
            reason_code="gateway_chain_invalid",
        )
    rows = [
        [
            idx,
            hop.id,
            gateway_profile_digest_sha256(hop),
            hop.driver,
            hop.auth.mode,
        ]
        for idx, hop in enumerate(hops)
    ]
    return hashlib.sha256(jcs_canonicalize(rows)).hexdigest()


def verify_chain_digest(expected_digest: str, live_hops: Sequence[GatewayProfile]) -> None:
    """Re-derive live chain digest and fail closed (exit 5) on any drift.

    Raises ``GatewayChainError`` with ``code="launch_digest_mismatch"`` and
    ``reason_code="gateway_chain_binding_mismatch"`` whenever ``live_hops`` does
    not match ``expected_digest``.
    """
    if not isinstance(expected_digest, str) or not expected_digest.strip():
        raise GatewayChainError(
            "launch_digest_mismatch",
            "expected gateway chain digest is empty",
            reason_code="gateway_chain_binding_mismatch",
        )
    expected_norm = expected_digest.strip().lower().removeprefix("sha256:")
    live_digest = compute_chain_digest_sha256(live_hops)
    if not hmac.compare_digest(expected_norm, live_digest):
        raise GatewayChainError(
            "launch_digest_mismatch",
            f"gateway chain binding mismatch: expected sha256:{expected_norm}, live sha256:{live_digest}",
            reason_code="gateway_chain_binding_mismatch",
        )


# ---------------------------------------------------------------------------
# Private OS Secret-Channel & Short-Path UDS Helpers
# ---------------------------------------------------------------------------


def _allocate_short_uds_dir(csk_home: Path, tag: str) -> tuple[Path, bool]:
    """Allocate a private ``0700`` directory whose ``hN.sock`` paths stay <= 96 UTF-8 bytes.

    Prefers ``<csk_home>/run/gw-chains/<short>`` when it fits within ``MAX_UDS_PATH_BYTES``,
    falling back to a short ``0700`` temp directory under ``/tmp`` (or ``tempfile.gettempdir``)
    when ``csk_home`` itself is deeply nested.
    Returns ``(dir_path, created_dir)``.
    """
    token = secrets.token_hex(6)
    safe_tag = "".join(ch for ch in tag if ch.isalnum())[:6] or "ch"
    preferred_root = csk_home / "run" / "gw-chains"
    preferred_dir = preferred_root / f"{safe_tag}-{token}"
    sample_sock = preferred_dir / "h9.sock"
    if len(str(sample_sock).encode("utf-8")) <= MAX_UDS_PATH_BYTES:
        _ensure_private_dir(csk_home / "run", create=True, strict_0700=True)
        _ensure_private_dir(preferred_root, create=True, strict_0700=True)
        preferred_dir.mkdir(mode=0o700, exist_ok=False)
        _ensure_private_dir(preferred_dir, create=False, strict_0700=True)
        return preferred_dir, True

    candidate_roots: list[Path] = []
    if sys.platform != "win32":
        tmp_literal = Path("/tmp")
        if tmp_literal.is_dir():
            candidate_roots.append(Path(os.path.realpath(tmp_literal)))
    candidate_roots.append(Path(os.path.realpath(tempfile.gettempdir())))

    for root in candidate_roots:
        probe_dir = root / f"csk-c-{token}"
        if len(str(probe_dir / "h9.sock").encode("utf-8")) <= MAX_UDS_PATH_BYTES:
            created = Path(tempfile.mkdtemp(prefix="csk-c-", dir=str(root)))
            if sys.platform != "win32":
                os.chmod(created, 0o700)
            _ensure_private_dir(created, create=False, strict_0700=True)
            return created, True

    raise GatewayChainError(
        "gateway_chain_invalid",
        f"cannot allocate a private UDS directory within {MAX_UDS_PATH_BYTES} UTF-8 bytes",
        reason_code="gateway_chain_invalid",
    )


def _deliver_secret_via_os_channel(secret_value: str) -> str:
    """Transfer a hop capability across a private OS secret-channel FD / single-use pipe.

    Ensures inter-hop capabilities always traverse a private non-inheritable OS
    secret channel (POSIX read-only pipe FD with write-end closed, or Windows
    owner-DACL single-use named pipe) and are closed immediately after reading.
    """
    payload = json.dumps(
        {"cap": secret_value},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if sys.platform != "win32":
        fd = gateway_sidecar._create_secret_payload_fd(payload)
        doc = gateway_sidecar._read_secret_payload_fd(fd)
        return str(doc["cap"])
    pipe_name = gateway_sidecar._create_windows_secret_pipe(payload)
    doc = gateway_sidecar._read_windows_secret_pipe(pipe_name)
    return str(doc["cap"])


def _hop_effective_provider_prefixes(
    hop: GatewayProfile,
    *,
    egress: GatewayProfile,
    is_egress: bool,
) -> tuple[str, ...]:
    """Compute effective allowlisted path prefixes for a hop in the chain."""
    if hop.provider_prefixes:
        return tuple(hop.provider_prefixes.values())
    if not is_egress:
        if egress.provider_prefixes:
            return tuple(egress.provider_prefixes.values())
        return ("/",)
    return ()


def _hop_epoch_file(csk_home: Path, hop: GatewayProfile) -> Path:
    return csk_home / "state" / "gateways" / f"{hop.id}.epoch"


# ---------------------------------------------------------------------------
# Runtime Hop Records & Chain Session
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainHopRuntime:
    """Non-secret runtime inspection record for one hop in an acquired chain."""

    hop_index: int
    profile: GatewayProfile
    proxy_port: int
    proxy_url: str
    uds_path: Path | None
    capability_header: str
    connect_port: int | None
    swap_mode: str
    custody_tier: str
    sidecar_pid: int | None = None


@dataclass(frozen=True)
class GatewayChainSession:
    """Client-facing handle for an acquired composable gateway chain."""

    chain_id: str
    chain_digest_sha256: str
    session: gateway_sidecar.GatewaySession
    hops: tuple[ChainHopRuntime, ...]


@dataclass
class _AcquiredHopState:
    hop_index: int
    profile: GatewayProfile
    epoch_file: Path
    epoch_pin: EpochPin
    proxy_port: int
    proxy_url: str
    uds_path: Path | None
    capability_header: str
    proxy_cap: str = field(repr=False)
    connect_port: int | None = None
    connect_url: str | None = field(default=None, repr=False)
    connect_cap: str | None = field(default=None, repr=False)
    connect_auth_mode: str = "none"
    placeholders: dict[str, str] = field(default_factory=dict, repr=False)
    placeholder_wire_headers: dict[str, str] = field(default_factory=dict)
    swap_mode: str = "passthrough"
    custody_tier: str = CUSTODY_TIER_TIER1_SAME_UID
    # Sidecar mode handles
    sidecar_client: gateway_sidecar.GatewaySidecarClient | None = field(default=None, repr=False)
    sidecar_session: gateway_sidecar.GatewaySession | None = field(default=None, repr=False)
    # In-process mode handles
    proxy_server: ReverseProxyServer | None = field(default=None, repr=False)
    connect_server: gateway_connect.ConnectRelayServer | None = field(default=None, repr=False)
    token_provider: TokenProvider | None = field(default=None, repr=False)
    owns_provider: bool = False
    unsubscribe_revocation: Callable[[], None] | None = field(default=None, repr=False)

    def to_runtime(self) -> ChainHopRuntime:
        sidecar_pid = (
            self.sidecar_session.sidecar_pid
            if self.sidecar_session is not None
            else os.getpid()
        )
        return ChainHopRuntime(
            hop_index=self.hop_index,
            profile=self.profile,
            proxy_port=self.proxy_port,
            proxy_url=self.proxy_url,
            uds_path=self.uds_path,
            capability_header=self.capability_header,
            connect_port=self.connect_port,
            swap_mode=self.swap_mode,
            custody_tier=self.custody_tier,
            sidecar_pid=sidecar_pid,
        )


# ---------------------------------------------------------------------------
# GatewayChainSupervisor (Async Tail->Head Acquire, Head->Tail Release, Watchdog)
# ---------------------------------------------------------------------------


class GatewayChainSupervisor:
    """Supervises an ordered 1..4 hop proxy chain with atomic rollback and cascade teardown.

    - ``mode="sidecar"`` runs each hop in its own fenced ``gateway_sidecar`` subprocess
      with ``cap_{i+1}`` delivered strictly via private OS secret-channel FD.
    - ``mode="in_process"`` runs each hop as an isolated ``ReverseProxyServer`` inside
      the current event loop (used by the fenced ``shared_pool`` sidecar process and
      tests with injected transports/token providers), still enforcing tail-to-head UDS
      binding, OS secret-channel FD transfer of ``cap_{i+1}``, and zero cross-hop
      secret visibility.
    - ``mode="auto"`` selects ``"in_process"`` when in-process hooks (``token_providers``
      or ``httpx_transports``) are passed, and ``"sidecar"`` otherwise.
    """

    def __init__(
        self,
        *,
        chain_id: str,
        csk_home: Path,
        hops: Sequence[GatewayProfile],
        posture: str = "permissive",
        min_custody_tier: str | None = None,
        captured_proxy: str | None = None,
        expected_chain_digest: str | None = None,
        holder_pid: int | None = None,
        env_id: str | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
        mode: Literal["auto", "sidecar", "in_process"] = "auto",
        token_providers: Mapping[str, TokenProvider] | None = None,
        httpx_transports: Mapping[str, httpx.AsyncBaseTransport] | None = None,
        static_tokens: Mapping[str, str] | None = None,
        telemetry_metadata: Mapping[str, Any] | None = None,
        use_uds: bool | None = None,
        watchdog_interval: float = DEFAULT_CHAIN_WATCHDOG_INTERVAL,
        on_broken: Callable[[str], Any] | None = None,
        sidecar_liveness_interval: float = 0.25,
    ) -> None:
        self._chain_id = chain_id
        self._csk_home = csk_home
        self._hops = validate_resolved_hops(
            hops,
            chain_id=chain_id,
            min_custody_tier=min_custody_tier,
        )
        self._posture = posture
        self._min_custody_tier = min_custody_tier
        self._captured_proxy = captured_proxy
        self._expected_chain_digest = expected_chain_digest
        self._holder_pid = holder_pid if holder_pid is not None else os.getpid()
        self._env_id = env_id
        self._prefix_wire_headers = dict(prefix_wire_headers) if prefix_wire_headers else None
        self._token_providers = dict(token_providers) if token_providers else {}
        self._httpx_transports = dict(httpx_transports) if httpx_transports else {}
        self._static_tokens = dict(static_tokens) if static_tokens else {}
        self._telemetry_metadata = dict(telemetry_metadata) if telemetry_metadata else {}
        if mode == "auto":
            self._mode: Literal["sidecar", "in_process"] = (
                "in_process" if (self._token_providers or self._httpx_transports) else "sidecar"
            )
        else:
            self._mode = mode
        self._use_uds = (sys.platform != "win32") if use_uds is None else bool(use_uds)
        self._watchdog_interval = max(0.02, float(watchdog_interval))
        self._on_broken = on_broken
        self._sidecar_liveness_interval = max(0.05, float(sidecar_liveness_interval))

        self._chain_digest = compute_chain_digest_sha256(self._hops)
        self._acquired_by_idx: dict[int, _AcquiredHopState] = {}
        self._uds_dir: Path | None = None
        self._session: GatewayChainSession | None = None
        self._watchdog_task: asyncio.Task[None] | None = None
        self._broken_event = asyncio.Event()
        self._broken_reason: str | None = None
        self._released = False
        self._lock = asyncio.Lock()

    @property
    def chain_id(self) -> str:
        return self._chain_id

    @property
    def chain_digest_sha256(self) -> str:
        return self._chain_digest

    @property
    def hops(self) -> tuple[GatewayProfile, ...]:
        return self._hops

    @property
    def session(self) -> GatewayChainSession | None:
        return self._session

    @property
    def is_broken(self) -> bool:
        return self._broken_event.is_set()

    @property
    def broken_reason(self) -> str | None:
        return self._broken_reason

    @property
    def broken_event(self) -> asyncio.Event:
        return self._broken_event

    def _build_hop_proxy_config(
        self,
        hop_index: int,
        hop: GatewayProfile,
        *,
        upstream_override: UpstreamOverride | None,
        listen_uds_path: Path | None,
        session_id: str | None = None,
    ) -> ReverseProxyConfig:
        del session_id
        is_egress = hop_index == len(self._hops) - 1
        egress = self._hops[-1]
        epoch_file = _hop_epoch_file(self._csk_home, hop)
        eff_wire: Mapping[str, str] | None = None
        if hop.auth.swap_mode == "brokered_placeholder":
            if self._prefix_wire_headers is not None:
                eff_wire = self._prefix_wire_headers
            elif self._env_id is not None:
                derived = model_backend.expected_placeholder_wire_headers(self._env_id, hop)
                if derived:
                    eff_wire = derived

        meta = self._telemetry_metadata
        launch_id = str(meta["launch_id"]) if isinstance(meta.get("launch_id"), str) and meta.get("launch_id") else None
        raw_profile = meta.get("profile") if meta.get("profile") is not None else meta.get("profile_name")
        profile_name = str(raw_profile) if isinstance(raw_profile, str) and raw_profile else None
        raw_slot = meta.get("slot_tag")
        slot_tag = str(raw_slot) if isinstance(raw_slot, str) and raw_slot else None
        raw_harness = meta.get("harness") if meta.get("harness") is not None else meta.get("harness_name")
        harness_name = str(raw_harness) if isinstance(raw_harness, str) and raw_harness else self._env_id

        uds_only_hop = (
            hop_index > 0
            and listen_uds_path is not None
            and sys.platform != "win32"
        )
        proxy_cfg = ReverseProxyConfig.from_gateway_profile(
            hop,
            captured_proxy=(self._captured_proxy if is_egress else None),
            epoch_file=epoch_file,
            httpx_transport=self._httpx_transports.get(hop.id),
            upstream_override=upstream_override,
            listen_uds_path=listen_uds_path,
            uds_only=uds_only_hop,
            prefix_wire_headers=eff_wire,
            csk_home=self._csk_home,
            hop_index=hop_index,
            gateway_id=hop.id,
            launch_id=launch_id,
            profile_name=profile_name,
            slot_tag=slot_tag,
            harness_name=harness_name,
        )

        # Intermediate hops (e.g. policy-proxy) inherit downstream provider_prefixes
        # when they do not declare their own explicit subset.
        eff_prefixes = _hop_effective_provider_prefixes(hop, egress=egress, is_egress=is_egress)
        overrides: dict[str, Any] = {}
        if eff_prefixes and not proxy_cfg.provider_prefixes:
            overrides["provider_prefixes"] = eff_prefixes
        if not is_egress and upstream_override is not None:
            overrides["upstream_base_url"] = None

        if not overrides:
            return proxy_cfg

        base_fields: dict[str, Any] = {
            f.name: getattr(proxy_cfg, f.name)
            for f in proxy_cfg.__dataclass_fields__.values()
        }
        base_fields.update(overrides)
        return ReverseProxyConfig(**base_fields)

    async def _build_in_process_provider(
        self,
        hop: GatewayProfile,
        *,
        is_egress: bool,
    ) -> tuple[TokenProvider, bool]:
        """Build an isolated ``TokenProvider`` for a single hop (zero cross-hop sharing)."""
        if hop.id in self._token_providers:
            return self._token_providers[hop.id], False

        epoch_file = _hop_epoch_file(self._csk_home, hop)
        static_tok = self._static_tokens.get(hop.id)
        if static_tok is not None:
            return StaticTokenProvider(static_tok, epoch_file=epoch_file), True

        if hop.auth.mode == "none":
            return StaticTokenProvider("", epoch_file=epoch_file, allow_empty=True), True

        manager = gateway_auth.GatewayTokenManager(
            self._csk_home,
            hop,
            posture=self._posture,
            proxy_url=(self._captured_proxy if is_egress else None),
            min_custody_tier=self._min_custody_tier,
        )
        manager.start_revocation_watcher()
        return manager, True

    async def _acquire_single_hop_in_process(
        self,
        hop_index: int,
        hop: GatewayProfile,
        *,
        upstream_override: UpstreamOverride | None,
        listen_uds_path: Path | None,
        session_id: str,
    ) -> _AcquiredHopState:
        is_egress = hop_index == len(self._hops) - 1
        epoch_file = _hop_epoch_file(self._csk_home, hop)
        epoch_pin = EpochPin(epoch_file)
        if await asyncio.to_thread(epoch_pin.prime):
            raise GatewayChainError(
                "gateway_session_revoked",
                f"chain {self._chain_id!r}: hop {hop.id!r} custody epoch is already revoked",
                reason_code="gateway_session_revoked",
            )

        token_provider, owns_provider = await self._build_in_process_provider(
            hop,
            is_egress=is_egress,
        )
        proxy_cfg = self._build_hop_proxy_config(
            hop_index,
            hop,
            upstream_override=upstream_override,
            listen_uds_path=listen_uds_path,
            session_id=session_id,
        )
        try:
            await gateway_sidecar.verify_pre_spawn_auth(token_provider, proxy_cfg.auth_mode)
        except BaseException:
            if owns_provider:
                await gateway_sidecar._stop_provider_watcher(token_provider)
            raise

        proxy_server = ReverseProxyServer(proxy_cfg, token_provider)
        connect_server: gateway_connect.ConnectRelayServer | None = None
        if _connect_relay_enabled(hop):
            assert hop.connect_relay is not None
            connect_cfg = gateway_connect.ConnectRelayConfig.from_gateway_profile(
                hop,
                posture=self._posture,
                auth_mode="capability",
                captured_proxy=(self._captured_proxy if is_egress else None),
                epoch_file=epoch_file,
            )
            connect_server = gateway_connect.ConnectRelayServer(connect_cfg, token_provider)

        try:
            await proxy_server.start()
            if connect_server is not None:
                await connect_server.start()
        except BaseException:
            with contextlib.suppress(Exception):
                await proxy_server.stop()
            if connect_server is not None:
                with contextlib.suppress(Exception):
                    await connect_server.stop()
            if owns_provider:
                await gateway_sidecar._stop_provider_watcher(token_provider)
            raise

        loop = asyncio.get_running_loop()

        def _on_hop_provider_revoked() -> None:
            if not self._released and not self._broken_event.is_set():
                loop.call_soon_threadsafe(
                    lambda: asyncio.create_task(
                        self._cascade_break(f"hop {hop.id!r} credential revoked")
                    )
                )

        unsub = gateway_proxy._subscribe_revocation(token_provider, _on_hop_provider_revoked)

        return _AcquiredHopState(
            hop_index=hop_index,
            profile=hop,
            epoch_file=epoch_file,
            epoch_pin=epoch_pin,
            proxy_port=proxy_server.port,
            proxy_url=proxy_server.base_url,
            uds_path=proxy_server.uds_path,
            capability_header=proxy_server.capability_header,
            proxy_cap=proxy_server.capability,
            connect_port=connect_server.port if connect_server is not None else None,
            connect_url=connect_server.proxy_url if connect_server is not None else None,
            connect_cap=(
                connect_server.capability
                if connect_server is not None and connect_server.auth_mode == "capability"
                else None
            ),
            connect_auth_mode=(connect_server.auth_mode if connect_server is not None else "none"),
            placeholders=dict(proxy_server.placeholders),
            placeholder_wire_headers=dict(proxy_server.placeholder_wire_headers),
            swap_mode=proxy_server.swap_mode,
            custody_tier=str(getattr(token_provider, "custody_tier", hop.custody_tier)),
            proxy_server=proxy_server,
            connect_server=connect_server,
            token_provider=token_provider,
            owns_provider=owns_provider,
            unsubscribe_revocation=unsub,
        )

    async def _acquire_single_hop_sidecar(
        self,
        hop_index: int,
        hop: GatewayProfile,
        *,
        upstream_override: UpstreamOverride | None,
        listen_uds_path: Path | None,
        session_id: str,
    ) -> _AcquiredHopState:
        is_egress = hop_index == len(self._hops) - 1
        epoch_file = _hop_epoch_file(self._csk_home, hop)
        epoch_pin = EpochPin(epoch_file)
        if await asyncio.to_thread(epoch_pin.prime):
            raise GatewayChainError(
                "gateway_session_revoked",
                f"chain {self._chain_id!r}: hop {hop.id!r} custody epoch is already revoked",
                reason_code="gateway_session_revoked",
            )

        proxy_cfg = self._build_hop_proxy_config(
            hop_index,
            hop,
            upstream_override=upstream_override,
            listen_uds_path=listen_uds_path,
            session_id=session_id,
        )
        connect_cfg: gateway_connect.ConnectRelayConfig | None = None
        if _connect_relay_enabled(hop):
            assert hop.connect_relay is not None
            connect_cfg = gateway_connect.ConnectRelayConfig.from_gateway_profile(
                hop,
                posture=self._posture,
                auth_mode="capability",
                captured_proxy=(self._captured_proxy if is_egress else None),
                epoch_file=epoch_file,
            )

        client = gateway_sidecar.GatewaySidecarClient(
            liveness_interval=self._sidecar_liveness_interval,
        )
        try:
            sess = await asyncio.to_thread(
                client.acquire,
                gateway_id=hop.id,
                proxy_config=proxy_cfg,
                holder_pid=self._holder_pid,
                require_bind=False,
                connect_config=connect_cfg,
                csk_home=self._csk_home,
                static_token=self._static_tokens.get(hop.id),
            )
        except gateway_sidecar.GatewaySidecarError as exc:
            await asyncio.to_thread(client.close, shutdown=True)
            if exc.code in {
                "gateway_login_required",
                "gateway_session_revoked",
                "custody_tier_insufficient",
                "gateway_config_invalid",
                "policy_widening_forbidden",
            }:
                raise GatewayChainError(exc.code, str(exc), reason_code=exc.code) from exc
            raise GatewayChainError(
                "gateway_chain_broken",
                f"chain {self._chain_id!r}: hop {hop.id!r} failed to acquire ({exc.code})",
                reason_code="gateway_chain_broken",
            ) from exc
        except BaseException:
            await asyncio.to_thread(client.close, shutdown=True)
            raise

        return _AcquiredHopState(
            hop_index=hop_index,
            profile=hop,
            epoch_file=epoch_file,
            epoch_pin=epoch_pin,
            proxy_port=sess.proxy_port,
            proxy_url=sess.proxy_url,
            uds_path=sess.uds_path,
            capability_header=sess.capability_header,
            proxy_cap=sess.proxy_cap,
            connect_port=sess.connect_port,
            connect_url=sess.connect_url,
            connect_cap=sess.connect_cap,
            connect_auth_mode=sess.connect_auth_mode,
            placeholders=dict(sess.placeholders),
            placeholder_wire_headers=dict(sess.placeholder_wire_headers),
            swap_mode=sess.swap_mode,
            custody_tier=sess.custody_tier,
            sidecar_client=client,
            sidecar_session=sess,
        )

    async def acquire(self) -> GatewayChainSession:
        """Acquire hops tail->head (``hop_k`` down to ``hop_0``) with atomic rollback on error."""
        async with self._lock:
            if self._session is not None and not self._released:
                return self._session

            # Re-verify pinned digest against live hops before binding any socket.
            if self._expected_chain_digest is not None:
                verify_chain_digest(self._expected_chain_digest, self._hops)

            self._released = False
            self._broken_event.clear()
            self._broken_reason = None

            if self._use_uds and len(self._hops) > 1 and sys.platform != "win32":
                uds_dir, _ = _allocate_short_uds_dir(self._csk_home, self._chain_id)
                self._uds_dir = uds_dir

            chain_session_id = "gw-chain-" + uuid.uuid4().hex
            last_idx = len(self._hops) - 1

            try:
                # Tail -> Head acquire: hop_k (egress) first, down to hop_0 (agent-facing).
                for idx in range(last_idx, -1, -1):
                    hop = self._hops[idx]
                    listen_uds: Path | None = None
                    if idx > 0 and self._use_uds and self._uds_dir is not None:
                        listen_uds = self._uds_dir / f"h{idx}.sock"

                    upstream_override: UpstreamOverride | None = None
                    if idx < last_idx:
                        downstream = self._acquired_by_idx[idx + 1]
                        if self._mode == "sidecar":
                            # GatewaySidecarClient.acquire transfers cap_secret exclusively
                            # via SCM_RIGHTS FD (POSIX) / owner-DACL single-use pipe (Windows).
                            delivered_cap = downstream.proxy_cap
                        else:
                            # Even in-process transfers pass cap_{i+1} through an OS secret channel.
                            delivered_cap = await asyncio.to_thread(
                                _deliver_secret_via_os_channel, downstream.proxy_cap
                            )
                        if downstream.uds_path is not None:
                            upstream_override = UpstreamOverride(
                                transport="uds",
                                endpoint=str(downstream.uds_path),
                                host_header="localhost",
                                cap_header_name=downstream.capability_header,
                                cap_secret=delivered_cap,
                            )
                        else:
                            upstream_override = UpstreamOverride(
                                transport="loopback_http",
                                endpoint=downstream.proxy_url,
                                host_header=f"127.0.0.1:{downstream.proxy_port}",
                                cap_header_name=downstream.capability_header,
                                cap_secret=delivered_cap,
                            )

                    if self._mode == "sidecar":
                        hop_state = await self._acquire_single_hop_sidecar(
                            idx,
                            hop,
                            upstream_override=upstream_override,
                            listen_uds_path=listen_uds,
                            session_id=chain_session_id,
                        )
                    else:
                        hop_state = await self._acquire_single_hop_in_process(
                            idx,
                            hop,
                            upstream_override=upstream_override,
                            listen_uds_path=listen_uds,
                            session_id=chain_session_id,
                        )
                    self._acquired_by_idx[idx] = hop_state
            except BaseException:
                # Atomic cascade rollback of all already-acquired hops.
                await self._teardown_hops_locked()
                raise

            ordered_states = [self._acquired_by_idx[i] for i in range(len(self._hops))]
            head = ordered_states[0]

            # Aggregate brokered placeholders (from whichever hop swaps placeholders, usually egress)
            # and the single optional connect_relay across the chain.
            merged_placeholders: dict[str, str] = {}
            merged_wire_headers: dict[str, str] = {}
            effective_swap_mode: SwapMode = "passthrough"
            connect_port: int | None = None
            connect_url: str | None = None
            connect_cap: str | None = None
            connect_auth_mode = "none"

            for st in ordered_states:
                if st.swap_mode == "brokered_placeholder":
                    effective_swap_mode = "brokered_placeholder"
                    merged_placeholders.update(st.placeholders)
                    merged_wire_headers.update(st.placeholder_wire_headers)
                if st.connect_port is not None:
                    connect_port = st.connect_port
                    connect_url = st.connect_url
                    connect_cap = st.connect_cap
                    connect_auth_mode = st.connect_auth_mode

            client_session = gateway_sidecar.GatewaySession(
                session_id=chain_session_id,
                gateway_id=self._chain_id,
                idempotency_token=uuid.uuid4().hex,
                holder_pid=self._holder_pid,
                proxy_port=head.proxy_port,
                proxy_url=head.proxy_url,
                capability_header=head.capability_header,
                proxy_cap=head.proxy_cap,
                connect_port=connect_port,
                connect_url=connect_url,
                connect_cap=connect_cap,
                connect_auth_mode=connect_auth_mode,
                sidecar_pid=(
                    head.sidecar_session.sidecar_pid
                    if head.sidecar_session is not None
                    else os.getpid()
                ),
                state="bound",
                placeholders=merged_placeholders,
                placeholder_wire_headers=merged_wire_headers,
                custody_tier=head.custody_tier,
                uds_path=head.uds_path,
                swap_mode=effective_swap_mode,
            )
            self._session = GatewayChainSession(
                chain_id=self._chain_id,
                chain_digest_sha256=self._chain_digest,
                session=client_session,
                hops=tuple(st.to_runtime() for st in ordered_states),
            )
            self._watchdog_task = asyncio.create_task(self._watch_chain_loop())
            return self._session

    async def _revoke_single_hop_immediate(self, hop_state: _AcquiredHopState) -> None:
        if hop_state.proxy_server is not None:
            with contextlib.suppress(Exception):
                hop_state.proxy_server.revoke()
        if hop_state.connect_server is not None:
            with contextlib.suppress(Exception):
                hop_state.connect_server.revoke()
        if hop_state.sidecar_client is not None and hop_state.sidecar_session is not None:
            proc = getattr(hop_state.sidecar_client, "_proc", None)
            if proc is not None and proc.poll() is None:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(
                        hop_state.sidecar_client.revoke,
                        hop_state.sidecar_session.session_id,
                    )

    async def _stop_single_hop(self, hop_state: _AcquiredHopState) -> None:
        if hop_state.unsubscribe_revocation is not None:
            with contextlib.suppress(Exception):
                hop_state.unsubscribe_revocation()
            hop_state.unsubscribe_revocation = None

        if hop_state.proxy_server is not None:
            with contextlib.suppress(Exception):
                await hop_state.proxy_server.stop()
            hop_state.proxy_server = None

        if hop_state.connect_server is not None:
            with contextlib.suppress(Exception):
                await hop_state.connect_server.stop()
            hop_state.connect_server = None

        if hop_state.owns_provider and hop_state.token_provider is not None:
            await gateway_sidecar._stop_provider_watcher(hop_state.token_provider)
            hop_state.token_provider = None

        if hop_state.sidecar_client is not None:
            client = hop_state.sidecar_client
            sess = hop_state.sidecar_session
            hop_state.sidecar_client = None
            hop_state.sidecar_session = None
            if sess is not None:
                proc = getattr(client, "_proc", None)
                if proc is not None and proc.poll() is None:
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(client.release, sess.session_id)
            with contextlib.suppress(Exception):
                await asyncio.to_thread(client.close, shutdown=True)

    async def _teardown_hops_locked(self) -> None:
        """Head->tail release (``hop_0 -> hop_k``) and UDS directory cleanup."""
        indices = sorted(self._acquired_by_idx.keys())
        states = [self._acquired_by_idx.pop(i) for i in indices]
        # First revoke all hops immediately to sever live streams across the whole chain.
        for st in states:
            await self._revoke_single_hop_immediate(st)
        # Then tear down strictly head -> tail (hop_0 -> hop_k).
        for st in states:
            await self._stop_single_hop(st)
        uds_dir = self._uds_dir
        self._uds_dir = None
        if uds_dir is not None:
            with contextlib.suppress(OSError):
                shutil.rmtree(uds_dir, ignore_errors=True)

    async def _cascade_break(self, detail: str) -> None:
        """Immediately revoke and tear down ALL hops when any hop fails or revokes."""
        notify: Callable[[str], Any] | None = None
        async with self._lock:
            if self._broken_event.is_set() and not self._acquired_by_idx:
                return
            self._broken_reason = f"gateway_chain_broken: {detail}"
            self._broken_event.set()
            self._released = True
            await self._teardown_hops_locked()
            notify = self._on_broken

        if notify is not None:
            with contextlib.suppress(Exception):
                res = notify(self._broken_reason or "gateway_chain_broken")
                if inspect.isawaitable(res):
                    await res

    async def _watch_chain_loop(self) -> None:
        """Watchdog checking every hop's liveness, revocation, and ``.epoch`` file."""
        while not self._released and not self._broken_event.is_set():
            await asyncio.sleep(self._watchdog_interval)
            if self._released or self._broken_event.is_set():
                return

            async with self._lock:
                snapshot = [self._acquired_by_idx[i] for i in sorted(self._acquired_by_idx)]

            for st in snapshot:
                # 1. Check .epoch tombstone/bump on every hop.
                revoked, _advanced = await asyncio.to_thread(st.epoch_pin.check_status)
                if revoked:
                    await self._cascade_break(f"hop {st.profile.id!r} epoch revoked")
                    return

                # 2. Check in-process proxy/connect revocation.
                if st.proxy_server is not None and st.proxy_server.revoked:
                    await self._cascade_break(f"hop {st.profile.id!r} proxy revoked")
                    return
                if st.connect_server is not None and st.connect_server.revoked:
                    await self._cascade_break(f"hop {st.profile.id!r} connect relay revoked")
                    return

                # 3. Check sidecar process liveness and in-memory revocation state.
                if st.sidecar_client is not None:
                    proc = getattr(st.sidecar_client, "_proc", None)
                    if proc is None or proc.poll() is not None:
                        await self._cascade_break(f"hop {st.profile.id!r} sidecar exited unexpectedly")
                        return
                    if st.sidecar_session is not None:
                        try:
                            inspected = await asyncio.to_thread(
                                st.sidecar_client.inspect,
                                st.sidecar_session.session_id,
                            )
                        except Exception:
                            await self._cascade_break(f"hop {st.profile.id!r} sidecar inspection failed")
                            return
                        sess_info = inspected.get("session") if isinstance(inspected, Mapping) else None
                        if (
                            not isinstance(sess_info, Mapping)
                            or sess_info.get("revoked") is True
                            or sess_info.get("state") == "released"
                        ):
                            await self._cascade_break(f"hop {st.profile.id!r} sidecar session revoked")
                            return

    async def revoke_all(self, *, reason: str = "manual_revoke") -> None:
        """Immediately revoke all hops and tear down the chain."""
        await self._cascade_break(reason)

    async def release(self) -> None:
        """Idempotently stop watchdog and release hops head->tail (``hop_0 -> hop_k``)."""
        self._released = True
        task = self._watchdog_task
        self._watchdog_task = None
        current = asyncio.current_task()
        if task is not None and task is not current and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        async with self._lock:
            await self._teardown_hops_locked()
            self._session = None

    # ------------------------------------------------------------------
    # Multi-session helpers for fenced shared_pool chains (in-process mode)
    # ------------------------------------------------------------------

    def register_pool_session(
        self,
        session_id: str,
        *,
        prefix_wire_headers: Mapping[str, str] | None = None,
        telemetry_metadata: Mapping[str, Any] | None = None,
    ) -> tuple[str, dict[str, str], dict[str, str], str]:
        """Register an isolated per-session capability across all in-process hops.

        Returns ``(head_cap, placeholders, placeholder_wire_headers, effective_swap_mode)``.
        Tail-to-head registration maps each session's ``cap_i`` on ``hop_j`` to its
        dedicated ``cap_{i, j+1}`` on ``hop_{j+1}`` (transferred via OS secret channel)
        when supported by ``ReverseProxyServer.register_session``.
        """
        if self._broken_event.is_set() or self._released or not self._acquired_by_idx:
            raise GatewayChainError(
                "gateway_chain_broken",
                f"chain {self._chain_id!r} is not active",
                reason_code="gateway_chain_broken",
            )
        if self._mode != "in_process":
            raise GatewayChainError(
                "gateway_chain_invalid",
                "register_pool_session requires in_process chain supervision",
                reason_code="gateway_chain_invalid",
            )

        last_idx = len(self._hops) - 1
        meta = dict(telemetry_metadata) if telemetry_metadata else {}
        launch_id = str(meta["launch_id"]) if isinstance(meta.get("launch_id"), str) and meta.get("launch_id") else None
        raw_profile = meta.get("profile") if meta.get("profile") is not None else meta.get("profile_name")
        profile_name = str(raw_profile) if isinstance(raw_profile, str) and raw_profile else None
        raw_slot = meta.get("slot_tag")
        slot_tag = str(raw_slot) if isinstance(raw_slot, str) and raw_slot else None
        raw_harness = meta.get("harness") if meta.get("harness") is not None else meta.get("harness_name")
        harness_name = str(raw_harness) if isinstance(raw_harness, str) and raw_harness else self._env_id

        merged_placeholders: dict[str, str] = {}
        merged_wire_headers: dict[str, str] = {}
        effective_swap_mode = "passthrough"
        downstream_cap: str | None = None

        registered_indices: list[int] = []
        try:
            for idx in range(last_idx, -1, -1):
                st = self._acquired_by_idx[idx]
                assert st.proxy_server is not None
                up_cap: str | None = (
                    _deliver_secret_via_os_channel(downstream_cap)
                    if (idx < last_idx and downstream_cap is not None)
                    else None
                )
                entry = st.proxy_server.register_session(
                    session_id,
                    prefix_wire_headers=(
                        prefix_wire_headers
                        if (st.swap_mode == "brokered_placeholder" and prefix_wire_headers)
                        else None
                    ),
                    upstream_cap_secret=up_cap,
                    hop_index=idx,
                    gateway_id=st.profile.id,
                    launch_id=launch_id,
                    profile_name=profile_name,
                    slot_tag=slot_tag,
                    harness_name=harness_name,
                )
                registered_indices.append(idx)
                downstream_cap = entry.cap
                if st.swap_mode == "brokered_placeholder":
                    effective_swap_mode = "brokered_placeholder"
                    merged_placeholders.update(entry.placeholders)
                    merged_wire_headers.update(entry.expected_wire_headers)
        except BaseException:
            for r_idx in registered_indices:
                r_st = self._acquired_by_idx.get(r_idx)
                if r_st is not None and r_st.proxy_server is not None:
                    with contextlib.suppress(Exception):
                        r_st.proxy_server.revoke_session(session_id)
            raise

        assert downstream_cap is not None
        return downstream_cap, merged_placeholders, merged_wire_headers, effective_swap_mode

    def register_pool_connect_session(self, session_id: str) -> tuple[str | None, str | None]:
        """Mint an isolated per-session ``:p2`` CONNECT capability if any hop runs a connect relay."""
        if self._broken_event.is_set() or self._released or not self._acquired_by_idx:
            raise GatewayChainError(
                "gateway_chain_broken",
                f"chain {self._chain_id!r} is not active",
                reason_code="gateway_chain_broken",
            )
        for idx in sorted(self._acquired_by_idx):
            st = self._acquired_by_idx[idx]
            if st.connect_server is not None:
                if st.connect_server.auth_mode == "capability":
                    cap_val = st.connect_server.register_session(session_id)
                    return cap_val, f"http://cap:{cap_val}@127.0.0.1:{st.connect_server.port}"
                return None, st.connect_server.proxy_url
        return None, None

    def revoke_pool_session(self, session_id: str) -> bool:
        """Revoke ONLY ``session_id`` head->tail across both ``:p1`` and ``:p2`` without disturbing siblings."""
        revoked_any = False
        for idx in sorted(self._acquired_by_idx):
            st = self._acquired_by_idx[idx]
            if st.proxy_server is not None:
                if st.proxy_server.revoke_session(session_id):
                    revoked_any = True
            if st.connect_server is not None:
                if st.connect_server.revoke_session(session_id):
                    revoked_any = True
        return revoked_any

    async def __aenter__(self) -> GatewayChainSession:
        return await self.acquire()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        await self.release()


# ---------------------------------------------------------------------------
# Synchronous Thread-Backed Wrapper (for agent_run.py / station_runtime.py)
# ---------------------------------------------------------------------------


class SyncGatewayChainSupervisor:
    """Synchronous context manager running ``GatewayChainSupervisor`` on a private event loop."""

    def __init__(
        self,
        *,
        chain_id: str,
        csk_home: Path,
        hops: Sequence[GatewayProfile],
        posture: str = "permissive",
        min_custody_tier: str | None = None,
        captured_proxy: str | None = None,
        expected_chain_digest: str | None = None,
        holder_pid: int | None = None,
        env_id: str | None = None,
        prefix_wire_headers: Mapping[str, str] | None = None,
        mode: Literal["auto", "sidecar", "in_process"] = "auto",
        static_tokens: Mapping[str, str] | None = None,
        telemetry_metadata: Mapping[str, Any] | None = None,
        use_uds: bool | None = None,
        watchdog_interval: float = DEFAULT_CHAIN_WATCHDOG_INTERVAL,
    ) -> None:
        self._kwargs: dict[str, Any] = {
            "chain_id": chain_id,
            "csk_home": csk_home,
            "hops": tuple(hops),
            "posture": posture,
            "min_custody_tier": min_custody_tier,
            "captured_proxy": captured_proxy,
            "expected_chain_digest": expected_chain_digest,
            "holder_pid": holder_pid,
            "env_id": env_id,
            "prefix_wire_headers": prefix_wire_headers,
            "mode": mode,
            "static_tokens": static_tokens,
            "telemetry_metadata": telemetry_metadata,
            "use_uds": use_uds,
            "watchdog_interval": watchdog_interval,
        }
        self._chain_id = chain_id
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._chain_session: GatewayChainSession | None = None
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
        sup = GatewayChainSupervisor(**self._kwargs)
        try:
            self._chain_session = await sup.acquire()
            self._ready.set()
            wait_stop = asyncio.create_task(stop_event.wait())
            wait_broken = asyncio.create_task(sup.broken_event.wait())
            done, pending = await asyncio.wait(
                {wait_stop, wait_broken},
                return_when=asyncio.FIRST_COMPLETED,
            )
            del done
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        except BaseException as exc:
            if not self._ready.is_set():
                self._startup_error = exc
                self._ready.set()
        finally:
            with contextlib.suppress(Exception):
                await sup.release()

    def start(self, *, timeout: float = DEFAULT_CHAIN_ACQUIRE_TIMEOUT) -> gateway_sidecar.GatewaySession:
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f"csk-gw-chain-{self._chain_id}",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            self.stop()
            raise GatewayChainError(
                "gateway_chain_broken",
                f"timed out starting gateway chain {self._chain_id!r}",
                reason_code="gateway_chain_broken",
            )
        if self._startup_error is not None:
            err = self._startup_error
            self.stop()
            raise err
        assert self._chain_session is not None
        return self._chain_session.session

    def stop(self, *, timeout: float = 10.0) -> None:
        loop = self._loop
        stop_ev = self._stop_event
        if loop is not None and stop_ev is not None and not loop.is_closed():
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(stop_ev.set)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
        self._chain_session = None

    def __enter__(self) -> gateway_sidecar.GatewaySession:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.stop()
