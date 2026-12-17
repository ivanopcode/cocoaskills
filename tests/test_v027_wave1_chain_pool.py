"""End-to-end and adversarial tests for composable gateway chains, fenced shared_pool sidecars, CLI, and runtime wiring."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Coroutine
from datetime import datetime, timedelta, timezone
import functools
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
from typing import Any

import h11
import httpx
import pytest

from csk import (
    agent_env,
    agent_profiles,
    agent_run,
    cli,
    config as csk_config,
    exit_codes,
    gateway_chain,
    gateway_config,
    gateway_keychain,
    gateway_ledger,
    gateway_pool,
    gateway_proxy,
    station_runtime,
)
from csk.gateway_chain import (
    MAX_UDS_PATH_BYTES,
    GatewayChainError,
    GatewayChainSupervisor,
    compute_chain_digest_sha256,
    validate_gateway_chain,
    verify_chain_digest,
)
from csk.gateway_config import (
    ConnectRelayConfig,
    GatewayAuthConfig,
    GatewayChainConfig,
    GatewayConfigError,
    GatewayProfile,
    GatewayRpmPolicy,
    GatewayTelemetrySink,
)
from csk.gateway_keychain import CUSTODY_TIER_TIER1_SAME_UID, GatewayCredentialStore
from csk.gateway_ledger import GatewayUsageLedger, GatewayUsageRecord, query_usage
from csk.gateway_pool import (
    GatewayPoolClient,
    GatewayPoolError,
    GatewayPoolServer,
    pool_lock_path,
    pool_status,
    start_pool,
    stop_pool,
)
from csk.gateway_proxy import StaticTokenProvider


def _async_test(fn: Callable[..., Coroutine[Any, Any, Any]]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapper


class _RawHTTPUpstream:
    """Minimal raw h11 HTTP/1.1 upstream server for live reverse-proxy and SSE tests."""

    def __init__(
        self,
        handler: Callable[
            [h11.Request, bytes, asyncio.StreamWriter, h11.Connection],
            Awaitable[None],
        ],
    ) -> None:
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._accept, "127.0.0.1", 0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._on_client(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def stop(self) -> None:
        for task in list(self._tasks):
            if not task.done():
                task.cancel()
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            self._tasks.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def __aenter__(self) -> _RawHTTPUpstream:
        await self.start()
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.stop()

    async def _on_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        conn = h11.Connection(h11.SERVER)
        req: h11.Request | None = None
        body = bytearray()
        try:
            while True:
                ev = conn.next_event()
                if isinstance(ev, h11.Request):
                    req = ev
                elif isinstance(ev, h11.Data):
                    body.extend(ev.data)
                elif isinstance(ev, h11.EndOfMessage):
                    break
                elif ev is h11.NEED_DATA:
                    chunk = await reader.read(65_536)
                    if not chunk:
                        return
                    conn.receive_data(chunk)
                else:
                    return
            if req is not None:
                await self._handler(req, bytes(body), writer, conn)
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def _raw_tcp_http(port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=10.0)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _decode_chunked(rest)
    else:
        body = rest
    return status, headers, body


def _decode_chunked(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        rn = raw.find(b"\r\n", pos)
        if rn == -1:
            break
        size_hex = raw[pos:rn].split(b";", 1)[0].strip()
        if not size_hex:
            break
        size = int(size_hex, 16)
        pos = rn + 2
        if size == 0:
            break
        out.extend(raw[pos : pos + size])
        pos += size + 2
    return bytes(out)


async def _read_until_contains(
    reader: asyncio.StreamReader,
    marker: bytes,
    *,
    timeout: float = 5.0,
) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while marker not in buf:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _write_epoch_file(
    csk_home: Path,
    gateway_id: str,
    *,
    epoch: int,
    login_generation: int,
    revoked: bool,
    slot_key: str = "a" * 64,
) -> Path:
    state_dir = csk_home / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    ep_dir = state_dir / "gateways"
    ep_dir.mkdir(mode=0o700, exist_ok=True)
    if os.name == "posix":
        os.chmod(state_dir, 0o700)
        os.chmod(ep_dir, 0o700)
    ep_path = ep_dir / f"{gateway_id}.epoch"
    payload = {
        "schema_version": 1,
        "gateway_id": gateway_id,
        "slot_key": slot_key,
        "epoch": epoch,
        "login_generation": login_generation,
        "revoked": revoked,
        "updated_at": "2026-12-14T00:00:00Z",
        "logged_in_at": "2026-12-14T00:00:00Z",
        "expires_at": None,
        "storage_tier": "test",
    }
    ep_path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(ep_path, 0o600)
    return ep_path


def _make_static_egress_profile(
    gw_id: str = "egress-gw",
    *,
    url: str = "https://gateway.corp.example",
    lifecycle: str = "per_session",
    swap_mode: str = "brokered_placeholder",
    aliases: tuple[str, ...] = (),
    connect_relay: ConnectRelayConfig | None = None,
) -> GatewayProfile:
    return GatewayProfile(
        id=gw_id,
        url=url,
        aliases=aliases,
        driver="static-secret-gateway",
        lifecycle="shared_pool" if lifecycle == "shared_pool" else "per_session",
        auth=GatewayAuthConfig(
            mode="static_secret",
            swap_mode="brokered_placeholder" if swap_mode == "brokered_placeholder" else "passthrough",
            inject_header="x-api-key" if swap_mode == "brokered_placeholder" else "x-gateway-token",
            inject_prefix="" if swap_mode == "brokered_placeholder" else "Bearer ",
        ),
        provider_prefixes={"anthropic": "/anthropic", "openai": "/openai"},
        connect_relay=connect_relay,
    )


def _make_policy_proxy_profile(
    gw_id: str = "policy-hop",
    *,
    rpm: int = 60,
    on_limit: str = "refuse_429",
    ledger_enabled: bool = True,
    ledger_path: str | None = None,
    lifecycle: str = "per_session",
    connect_relay: ConnectRelayConfig | None = None,
) -> GatewayProfile:
    return GatewayProfile(
        id=gw_id,
        url=None,
        driver="policy-proxy",
        lifecycle="shared_pool" if lifecycle == "shared_pool" else "per_session",
        auth=GatewayAuthConfig(mode="none"),
        rpm_policy=GatewayRpmPolicy(
            default_rpm=rpm,
            tz="UTC",
            on_limit="queue" if on_limit == "queue" else "refuse_429",
            max_queue_wait_ms=100,
        ),
        telemetry_sink=GatewayTelemetrySink(enabled=ledger_enabled, path=ledger_path),
        connect_relay=connect_relay,
    )


# ---------------------------------------------------------------------------
# 1. Validation Refusals & Canonical Chain Digest Pinning
# ---------------------------------------------------------------------------


def test_validate_gateway_chain_refusals_and_exit_codes() -> None:
    egress_a = _make_static_egress_profile("gw-a", aliases=("alias-a",))
    egress_b = _make_static_egress_profile("gw-b")
    egress_c = _make_static_egress_profile("gw-c")
    egress_d = _make_static_egress_profile("gw-d")
    egress_e = _make_static_egress_profile("gw-e")
    pol = _make_policy_proxy_profile("pol-only")
    relay_cfg = ConnectRelayConfig(
        broker_url="https://broker.corp.example",
        zone_header="X-Zone",
        zone_value="corp-prod",
        require_zone_echo=True,
    )
    rel_1 = _make_static_egress_profile("rel-1", connect_relay=relay_cfg)
    rel_2 = _make_static_egress_profile("rel-2", connect_relay=relay_cfg)

    gateways = {
        g.id: g
        for g in (egress_a, egress_b, egress_c, egress_d, egress_e, pol, rel_1, rel_2)
    }
    aliases = {"top-alias-a": "gw-a"}

    # 0 hops -> gateway_chain_invalid (exit 3)
    with pytest.raises(GatewayConfigError) as exc_zero:
        validate_gateway_chain({"id": "c-empty", "hops": []}, gateways, aliases)
    assert exc_zero.value.code == "gateway_chain_invalid"
    assert exit_codes.classify_exception(exc_zero.value)[0] == exit_codes.EXIT_POLICY

    # 5 hops -> gateway_chain_invalid (exit 3)
    with pytest.raises(GatewayConfigError) as exc_five:
        validate_gateway_chain(
            {"id": "c-five", "hops": ["gw-a", "gw-b", "gw-c", "gw-d", "gw-e"]},
            gateways,
            aliases,
        )
    assert exc_five.value.code == "gateway_chain_invalid"
    assert exit_codes.classify_exception(exc_five.value)[0] == exit_codes.EXIT_POLICY

    # Cycle across canonical ID and profile alias -> gateway_chain_cycle (exit 3)
    with pytest.raises(GatewayConfigError) as exc_cycle_prof:
        validate_gateway_chain(
            GatewayChainConfig(id="c-cyc-1", hops=("gw-a", "alias-a")),
            gateways,
            aliases,
        )
    assert exc_cycle_prof.value.code == "gateway_chain_cycle"
    assert exit_codes.classify_exception(exc_cycle_prof.value)[0] == exit_codes.EXIT_POLICY

    # Cycle across canonical ID and top-level gateway_aliases -> gateway_chain_cycle (exit 3)
    with pytest.raises(GatewayConfigError) as exc_cycle_top:
        validate_gateway_chain(
            GatewayChainConfig(id="c-cyc-2", hops=("top-alias-a", "gw-a")),
            gateways,
            aliases,
        )
    assert exc_cycle_top.value.code == "gateway_chain_cycle"

    # 2 CONNECT relay hops -> gateway_chain_invalid (exit 3)
    with pytest.raises(GatewayConfigError) as exc_two_conn:
        validate_gateway_chain(
            GatewayChainConfig(id="c-conn", hops=("rel-1", "rel-2")),
            gateways,
            aliases,
        )
    assert exc_two_conn.value.code == "gateway_chain_invalid"

    # Standalone policy-proxy -> gateway_chain_invalid (exit 3)
    with pytest.raises(GatewayConfigError) as exc_standalone:
        validate_gateway_chain(
            GatewayChainConfig(id="c-pol", hops=("pol-only",)),
            gateways,
            aliases,
        )
    assert exc_standalone.value.code == "gateway_chain_invalid"

    # Egress policy-proxy (hop_k has url=None) -> gateway_chain_invalid (exit 3)
    with pytest.raises(GatewayConfigError) as exc_egress_pol:
        validate_gateway_chain(
            GatewayChainConfig(id="c-egress-pol", hops=("gw-a", "pol-only")),
            gateways,
            aliases,
        )
    assert exc_egress_pol.value.code == "gateway_chain_invalid"

    # min_custody_tier enforcement across hops -> custody_tier_insufficient (exit 3)
    with pytest.raises(GatewayConfigError) as exc_tier:
        validate_gateway_chain(
            GatewayChainConfig(id="c-tier", hops=("pol-only", "gw-a")),
            gateways,
            aliases,
            min_custody_tier="tier2_app_bound_keychain",
        )
    assert exc_tier.value.code == "custody_tier_insufficient"
    assert exit_codes.classify_exception(exc_tier.value)[0] == exit_codes.EXIT_POLICY

    # Valid 2-hop chain succeeds
    resolved = validate_gateway_chain(
        GatewayChainConfig(id="c-valid", hops=("pol-only", "gw-a")),
        gateways,
        aliases,
        min_custody_tier=CUSTODY_TIER_TIER1_SAME_UID,
    )
    assert [h.id for h in resolved] == ["pol-only", "gw-a"]


def test_chain_digest_pinning_and_live_tampering_refusal() -> None:
    hop0 = _make_policy_proxy_profile("pol-0", rpm=30)
    hop1 = _make_static_egress_profile("egress-1", url="https://gw.corp.example")
    digest = compute_chain_digest_sha256((hop0, hop1))
    assert len(digest) == 64

    # Exact match succeeds (both raw hex and sha256:-prefixed)
    verify_chain_digest(digest, (hop0, hop1))
    verify_chain_digest(f"sha256:{digest}", (hop0, hop1))

    # Live policy drift (RPM change on hop 0) -> launch_digest_mismatch (exit 5)
    hop0_tampered = _make_policy_proxy_profile("pol-0", rpm=999)
    with pytest.raises(GatewayChainError) as exc_drift:
        verify_chain_digest(digest, (hop0_tampered, hop1))
    assert exc_drift.value.code == "launch_digest_mismatch"
    assert exc_drift.value.reason_code == "gateway_chain_binding_mismatch"
    assert exit_codes.classify_exception(exc_drift.value)[0] == exit_codes.EXIT_DRIFT

    # Live URL drift on hop 1 -> launch_digest_mismatch (exit 5)
    hop1_tampered = _make_static_egress_profile("egress-1", url="https://evil.corp.example")
    with pytest.raises(GatewayChainError) as exc_url:
        verify_chain_digest(digest, (hop0, hop1_tampered))
    assert exc_url.value.code == "launch_digest_mismatch"
    assert exc_url.value.reason_code == "gateway_chain_binding_mismatch"


# ---------------------------------------------------------------------------
# 2. Live 2-Hop Chain Over UDS (Policy-Proxy [RPM+Ledger] -> Static-Secret [Brokered Placeholder])
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX UDS chain test is POSIX-only")
@_async_test
async def test_live_two_hop_chain_uds_zero_cross_hop_secret_rpm_and_ledger(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    real_secret = "sk-live-egress-real-secret-999111"
    secret_prompt_text = "SUPER_CONFIDENTIAL_PROMPT_TEXT_NEVER_LOGGED_12345"
    seen_upstream_headers: list[dict[str, str]] = []

    async def upstream_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        seen_upstream_headers.append(hdrs)
        payload = json.dumps(
            {
                "id": "msg_01",
                "model": "claude-sonnet-4-6",
                "content": [{"type": "text", "text": f"echo {real_secret} done"}],
                "usage": {
                    "input_tokens": 120,
                    "output_tokens": 45,
                    "cache_read_input_tokens": 30,
                    "cache_creation_input_tokens": 10,
                },
            }
        ).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=payload)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        hop0 = _make_policy_proxy_profile("pol-0", rpm=2, on_limit="refuse_429", ledger_enabled=True)
        hop1 = _make_static_egress_profile("egress-1", url=upstream.base_url)

        sup = GatewayChainSupervisor(
            chain_id="corp-chain",
            csk_home=csk_home,
            hops=(hop0, hop1),
            mode="in_process",
            token_providers={"egress-1": StaticTokenProvider(real_secret)},
            telemetry_metadata={
                "launch_id": "launch-chain-01",
                "profile": "dev-prof",
                "slot_tag": "slot-a",
                "harness": "claude_code",
            },
            use_uds=True,
        )

        async with sup as chain_sess:
            # Verify Hop 1 bound a private 0700 short-path UDS <= 96B and Hop 0 forwards over UDS Host: localhost.
            assert len(chain_sess.hops) == 2
            hop0_rt, hop1_rt = chain_sess.hops
            assert hop0_rt.uds_path is None
            assert hop1_rt.uds_path is not None
            assert len(str(hop1_rt.uds_path).encode("utf-8")) <= MAX_UDS_PATH_BYTES
            sock_stat = hop1_rt.uds_path.lstat()
            assert stat.S_ISSOCK(sock_stat.st_mode)
            assert (sock_stat.st_mode & 0o077) == 0

            # Zero cross-hop secret visibility: hop 0 proxy & token provider hold ZERO egress secrets!
            hop0_state = sup._acquired_by_idx[0]
            assert hop0_state.proxy_server is not None
            assert hop0_state.token_provider is not None
            hop0_secrets = hop0_state.token_provider.get_all_active_secrets()  # type: ignore[attr-defined]
            assert real_secret not in hop0_secrets
            assert hop0_secrets == ()
            assert hop0_state.proxy_server._config.upstream_override is not None
            assert hop0_state.proxy_server._config.upstream_override.transport == "uds"
            assert hop0_state.proxy_server._config.upstream_override.host_header == "localhost"
            assert hop0_state.proxy_server._config.upstream_override.cap_secret != real_secret

            # Client receives Hop 0's cap + Hop 1's prefix-bound placeholder.
            sess = chain_sess.session
            assert sess.gateway_id == "corp-chain"
            assert sess.swap_mode == "brokered_placeholder"
            anth_ph = sess.placeholders["/anthropic"]
            assert anth_ph.startswith("csk-ph-")
            assert anth_ph != real_secret

            req_payload = json.dumps(
                {
                    "model": "claude-sonnet-4-6",
                    "messages": [{"role": "user", "content": secret_prompt_text}],
                }
            ).encode("utf-8")

            raw_req = (
                f"POST /anthropic/v1/messages HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{sess.proxy_port}\r\n"
                f"X-Csk-Cap: {sess.proxy_cap}\r\n"
                f"X-Api-Key: {anth_ph}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(req_payload)}\r\n\r\n"
            ).encode("ascii") + req_payload

            # Requests 1 & 2 succeed end-to-end through Hop 0 -> UDS Hop 1 -> Upstream!
            st1, _, body1 = await _raw_tcp_http(sess.proxy_port, raw_req)
            assert st1 == 200
            assert real_secret.encode("utf-8") not in body1
            assert b"[REDACTED]" in body1
            assert len(seen_upstream_headers) == 1
            assert seen_upstream_headers[0]["x-api-key"] == real_secret
            assert "x-csk-cap" not in seen_upstream_headers[0]

            st2, _, _ = await _raw_tcp_http(sess.proxy_port, raw_req)
            assert st2 == 200

            # Request 3 exceeds Hop 0's rpm=2 (refuse_429) -> 429 before reaching Hop 1!
            st3, hdrs3, _ = await _raw_tcp_http(sess.proxy_port, raw_req)
            assert st3 == 429
            assert "retry-after" in hdrs3
            assert len(seen_upstream_headers) == 2

    # Verify UDS socket cleaned up on head->tail release.
    assert not hop1_rt.uds_path.exists()

    # Verify metadata-only ledger written with 0 prompt bytes and 0 secrets!
    ledger_path = csk_home / "telemetry" / "gateway-usage.jsonl"
    assert ledger_path.is_file()
    assert (ledger_path.lstat().st_mode & 0o077) == 0
    raw_ledger = ledger_path.read_text(encoding="utf-8")
    assert secret_prompt_text not in raw_ledger
    assert real_secret not in raw_ledger
    assert anth_ph not in raw_ledger
    records = [json.loads(line) for line in raw_ledger.splitlines() if line.strip()]
    assert len(records) == 3
    ok_recs = [r for r in records if r["http_status"] == 200]
    rl_recs = [r for r in records if r["http_status"] == 429]
    assert len(ok_recs) == 2
    assert len(rl_recs) == 1
    assert ok_recs[0]["model"] == "claude-sonnet-4-6"
    assert ok_recs[0]["input_tokens"] == 120
    assert ok_recs[0]["output_tokens"] == 45
    assert ok_recs[0]["cache_read_tokens"] == 30
    assert ok_recs[0]["cache_write_tokens"] == 10
    assert ok_recs[0]["gateway_id"] == "pol-0"
    assert ok_recs[0]["hop_index"] == 0
    assert ok_recs[0]["profile"] == "dev-prof"
    assert ok_recs[0]["slot_tag"] == "slot-a"
    assert ok_recs[0]["harness"] == "claude_code"
    assert ok_recs[0]["launch_id"] == "launch-chain-01"
    assert rl_recs[0]["rate_limited"] is True


# ---------------------------------------------------------------------------
# 3. Subprocess Sidecar 2-Hop Chain, Unexpected Hop Crash & .epoch Cascade Teardown
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX UDS + SCM_RIGHTS subprocess chain test is POSIX-only")
@_async_test
async def test_sidecar_chain_fd_cap_delivery_and_unexpected_hop_exit_cascade(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    real_secret = "sk-sidecar-chain-secret-888222"

    async def upstream_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        payload = json.dumps({"seen_key": hdrs.get("x-api-key", ""), "usage": {"input_tokens": 5, "output_tokens": 3}}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=payload)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        hop0 = _make_policy_proxy_profile("pol-sub", rpm=60, ledger_enabled=True)
        hop1 = _make_static_egress_profile("eg-sub", url=upstream.base_url)
        # Note: GatewayProfile validates https:// on parse_gateway_profile, while direct dataclass
        # construction allows local http://127.0.0.1 upstream for isolated subprocess chain testing.
        sup = GatewayChainSupervisor(
            chain_id="sub-chain",
            csk_home=csk_home,
            hops=(hop0, hop1),
            mode="sidecar",
            static_tokens={"eg-sub": real_secret},
            use_uds=True,
            watchdog_interval=0.05,
        )
        chain_sess = await sup.acquire()
        try:
            sess = chain_sess.session
            hop0_state = sup._acquired_by_idx[0]
            hop1_state = sup._acquired_by_idx[1]
            assert hop0_state.sidecar_client is not None
            assert hop1_state.sidecar_client is not None
            assert hop0_state.sidecar_session is not None
            assert hop1_state.sidecar_session is not None
            # Different isolated sidecar OS processes for hop 0 and hop 1!
            assert hop0_state.sidecar_session.sidecar_pid != hop1_state.sidecar_session.sidecar_pid
            # Zero secrets in argv or control JSON responses!
            assert real_secret not in " ".join(hop0_state.sidecar_client.argv)
            assert real_secret not in " ".join(hop1_state.sidecar_client.argv)
            assert hop1_state.proxy_cap not in " ".join(hop0_state.sidecar_client.argv)
            assert hop0_state.sidecar_client.last_raw_response_line is not None
            assert hop0_state.proxy_cap not in hop0_state.sidecar_client.last_raw_response_line.decode("utf-8")

            # Live request through both sidecar subprocesses works!
            anth_ph = sess.placeholders["/anthropic"]
            st, _, body = await _raw_tcp_http(
                sess.proxy_port,
                (
                    f"GET /anthropic/v1/models HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{sess.proxy_port}\r\n"
                    f"X-Csk-Cap: {sess.proxy_cap}\r\n"
                    f"X-Api-Key: {anth_ph}\r\n\r\n"
                ).encode("ascii"),
            )
            assert st == 200
            assert real_secret.encode("utf-8") not in body
            assert b"[REDACTED]" in body

            # Kill hop 1 sidecar unexpectedly -> watchdog MUST cascade-teardown hop 0!
            hop0_pid = hop0_state.sidecar_session.sidecar_pid
            hop1_pid = hop1_state.sidecar_session.sidecar_pid
            os.kill(hop1_pid, signal.SIGKILL)

            await asyncio.wait_for(sup.broken_event.wait(), timeout=5.0)
            assert sup.is_broken is True
            assert sup.broken_reason is not None and "gateway_chain_broken" in sup.broken_reason

            # Verify hop 0 sidecar was torn down too!
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    os.kill(hop0_pid, 0)
                except ProcessLookupError:
                    break
                await asyncio.sleep(0.05)
            else:
                pytest.fail(f"hop 0 sidecar pid {hop0_pid} survived hop 1 crash")
        finally:
            await sup.release()


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX UDS chain test is POSIX-only")
@_async_test
async def test_chain_atomic_rollback_on_partial_acquire_and_epoch_cascade_teardown(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    real_secret = "sk-epoch-cascade-secret-444"

    # Part A: Atomic rollback when hop 0 fails during acquire (pre-revoked .epoch on hop 0)
    _write_epoch_file(csk_home, "pol-bad", epoch=1, login_generation=0, revoked=True)
    _write_epoch_file(csk_home, "eg-ok", epoch=1, login_generation=1, revoked=False)
    hop0_bad = _make_policy_proxy_profile("pol-bad", ledger_enabled=False)
    hop1_ok = _make_static_egress_profile("eg-ok", url="https://gw.corp.example")

    sup_rollback = GatewayChainSupervisor(
        chain_id="rollback-chain",
        csk_home=csk_home,
        hops=(hop0_bad, hop1_ok),
        mode="in_process",
        token_providers={"eg-ok": StaticTokenProvider(real_secret)},
        httpx_transports={"eg-ok": httpx.MockTransport(lambda _r: httpx.Response(200, text="ok"))},
        use_uds=True,
    )
    with pytest.raises(GatewayChainError) as exc_rb:
        await sup_rollback.acquire()
    assert exc_rb.value.code == "gateway_session_revoked"
    # Hop 1 (which acquired first in tail->head order) was rolled back cleanly!
    assert sup_rollback._acquired_by_idx == {}
    assert sup_rollback._uds_dir is None

    # Part B: Live .epoch bump on hop 1 immediately cascades teardown & kills active SSE stream across ALL hops!
    _write_epoch_file(csk_home, "pol-live", epoch=1, login_generation=1, revoked=False)
    _write_epoch_file(csk_home, "eg-live", epoch=1, login_generation=1, revoked=False)
    stream_started = asyncio.Event()

    async def sse_upstream(
        _req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"text/event-stream"),
                        (b"transfer-encoding", b"chunked"),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=b"data: {\"chunk\":1}\n\n")))
        await writer.drain()
        stream_started.set()
        await asyncio.sleep(30.0)

    async with _RawHTTPUpstream(sse_upstream) as upstream:
        hop0_live = _make_policy_proxy_profile("pol-live", ledger_enabled=False)
        hop1_live = _make_static_egress_profile("eg-live", url=upstream.base_url)
        sup_live = GatewayChainSupervisor(
            chain_id="epoch-chain",
            csk_home=csk_home,
            hops=(hop0_live, hop1_live),
            mode="in_process",
            token_providers={"eg-live": StaticTokenProvider(real_secret, epoch_file=csk_home / "state" / "gateways" / "eg-live.epoch", initial_epoch=1)},
            use_uds=True,
            watchdog_interval=0.05,
        )
        chain_sess = await sup_live.acquire()
        try:
            sess = chain_sess.session
            anth_ph = sess.placeholders["/anthropic"]
            reader, writer = await asyncio.open_connection("127.0.0.1", sess.proxy_port)
            try:
                writer.write(
                    (
                        f"GET /anthropic/v1/stream HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{sess.proxy_port}\r\n"
                        f"X-Csk-Cap: {sess.proxy_cap}\r\n"
                        f"X-Api-Key: {anth_ph}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()
                await asyncio.wait_for(stream_started.wait(), timeout=5.0)
                first_bytes = await _read_until_contains(reader, b"chunk", timeout=5.0)
                assert b"chunk" in first_bytes

                # Bump .epoch tombstone on hop 1 -> cascade MUST sever the SSE stream and tear down ALL hops!
                _write_epoch_file(csk_home, "eg-live", epoch=2, login_generation=1, revoked=True)
                await asyncio.wait_for(sup_live.broken_event.wait(), timeout=5.0)
                assert sup_live.is_broken is True
                assert sup_live.broken_reason is not None and "gateway_chain_broken" in sup_live.broken_reason

                # Client SSE connection must observe immediate EOF (truncated stream, no 30s hang)!
                rest = await asyncio.wait_for(reader.read(), timeout=5.0)
                assert b"0\r\n\r\n" not in rest
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        finally:
            await sup_live.release()


# ---------------------------------------------------------------------------
# 4. Fenced shared_pool Sidecar (Multi-Session Isolation, Watchdogs, Stop, .epoch)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX + SO_PEERCRED + SCM_RIGHTS pool test is POSIX-only")
@_async_test
async def test_fenced_shared_pool_multi_session_fd_isolation_release_stop_and_epoch(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    real_secret = "sk-pool-real-secret-777333"
    _write_epoch_file(csk_home, "pool-pol", epoch=1, login_generation=1, revoked=False)
    _write_epoch_file(csk_home, "pool-eg", epoch=1, login_generation=1, revoked=False)

    async def pool_upstream_handler(
        req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        assert hdrs.get("x-api-key") == real_secret
        payload = json.dumps(
            {
                "model": "claude-sonnet-4-6",
                "ok": True,
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }
        ).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=payload)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    async with _RawHTTPUpstream(pool_upstream_handler) as upstream:
        hop0 = _make_policy_proxy_profile("pool-pol", rpm=100, ledger_enabled=True, lifecycle="shared_pool")
        hop1 = _make_static_egress_profile("pool-eg", url=upstream.base_url, lifecycle="shared_pool")

        pool_srv = GatewayPoolServer(
            csk_home=csk_home,
            pool_id="corp-pool-chain",
            hops=(hop0, hop1),
            token_providers={
                "pool-eg": StaticTokenProvider(
                    real_secret,
                    epoch_file=csk_home / "state" / "gateways" / "pool-eg.epoch",
                    initial_epoch=1,
                )
            },
            liveness_interval=0.05,
            watchdog_interval=0.05,
        )
        status_init = await pool_srv.start()
        try:
            assert status_init["running"] is True
            assert status_init["active_holder_count"] == 0
            ctrl_sock = Path(pool_srv.control_endpoint)
            assert stat.S_ISSOCK(ctrl_sock.lstat().st_mode)
            assert (ctrl_sock.lstat().st_mode & 0o077) == 0

            # Client 1 and Client 2 acquire distinct per-session cap_i + placeholders strictly via SCM_RIGHTS FD!
            client1 = GatewayPoolClient(ctrl_sock)
            client2 = GatewayPoolClient(ctrl_sock)

            sess1 = await asyncio.to_thread(
                client1.acquire_and_bind,
                holder_pid=os.getpid(),
                session_metadata={"launch_id": "L1", "profile": "prof-1", "slot_tag": "slot-1", "harness": "claude_code"},
            )
            assert client1.last_raw_response_line is not None
            # Also check Acquire wire had zero secrets by doing explicit Acquire + Bind check on client2!
            acq2 = await asyncio.to_thread(
                client2.acquire,
                require_bind=True,
                session_metadata={"launch_id": "L2", "profile": "prof-2", "slot_tag": "slot-2", "harness": "codex_cli"},
            )
            assert client2.last_raw_response_line is not None
            wire2 = client2.last_raw_response_line.decode("utf-8")
            for sec in (acq2.proxy_cap, real_secret, *acq2.placeholders.values()):
                assert sec not in wire2
            sess2 = await asyncio.to_thread(
                client2.bind,
                acq2.session_id,
                os.getpid(),
                session_metadata={"launch_id": "L2", "profile": "prof-2", "slot_tag": "slot-2", "harness": "codex_cli"},
            )

            # Distinct caps and distinct prefix-bound placeholders across concurrent sessions!
            assert sess1.session_id != sess2.session_id
            assert sess1.proxy_cap != sess2.proxy_cap
            assert sess1.placeholders["/anthropic"] != sess2.placeholders["/anthropic"]

            # Cross-session placeholder reuse MUST fail closed (403)!
            cross_req = (
                f"POST /anthropic/v1/messages HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{sess1.proxy_port}\r\n"
                f"X-Csk-Cap: {sess1.proxy_cap}\r\n"
                f"X-Api-Key: {sess2.placeholders['/anthropic']}\r\n"
                f"Content-Length: 2\r\n\r\n{{}}"
            ).encode("ascii")
            st_cross, _, _ = await _raw_tcp_http(sess1.proxy_port, cross_req)
            assert st_cross == 403

            # Both sessions succeed with their own (cap_i, placeholder_i)!
            def _make_req(s: Any) -> bytes:
                body = json.dumps({"model": "claude-sonnet-4-6"}).encode("utf-8")
                return (
                    f"POST /anthropic/v1/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{s.proxy_port}\r\n"
                    f"X-Csk-Cap: {s.proxy_cap}\r\n"
                    f"X-Api-Key: {s.placeholders['/anthropic']}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n\r\n"
                ).encode("ascii") + body

            st1, _, _ = await _raw_tcp_http(sess1.proxy_port, _make_req(sess1))
            st2, _, _ = await _raw_tcp_http(sess2.proxy_port, _make_req(sess2))
            assert st1 == 200
            assert st2 == 200

            # Status reports 2 active holders + chain_digest_sha256.
            st_doc = await asyncio.to_thread(client1.status)
            assert st_doc["active_holder_count"] == 2
            assert set(st_doc["session_ids"]) == {sess1.session_id, sess2.session_id}
            assert st_doc["chain_digest_sha256"] == pool_srv.chain_digest_sha256

            # Spawn a short-lived child process as Session 3 -> dead holder PID watchdog cleans ONLY Session 3!
            sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                client3 = GatewayPoolClient(ctrl_sock)
                sess3 = await asyncio.to_thread(
                    client3.acquire_and_bind,
                    holder_pid=sleeper.pid,
                    session_metadata={"profile": "prof-3"},
                )
                st3_alive, _, _ = await _raw_tcp_http(sess3.proxy_port, _make_req(sess3))
                assert st3_alive == 200
            finally:
                sleeper.terminate()
                sleeper.wait(timeout=5)

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                cur_st = await asyncio.to_thread(client1.status)
                if sess3.session_id not in cur_st["session_ids"]:
                    break
                await asyncio.sleep(0.05)
            else:
                pytest.fail("dead holder session 3 was not reaped by incarnation watchdog")

            st3_dead, _, _ = await _raw_tcp_http(sess3.proxy_port, _make_req(sess3))
            assert st3_dead == 403
            # Sibling sessions 1 & 2 STILL work!
            st1_still, _, _ = await _raw_tcp_http(sess1.proxy_port, _make_req(sess1))
            assert st1_still == 200

            # Release(session_1) revokes ONLY cap_1 while session_2 keeps working!
            released = await asyncio.to_thread(client1.release, sess1.session_id)
            assert released is True
            st1_after, _, _ = await _raw_tcp_http(sess1.proxy_port, _make_req(sess1))
            assert st1_after == 403
            st2_after, _, _ = await _raw_tcp_http(sess2.proxy_port, _make_req(sess2))
            assert st2_after == 200

            # Stop(force=False) refuses lease_conflict / gateway_pool_holders_active while session_2 is live!
            with pytest.raises(GatewayPoolError) as exc_stop:
                await asyncio.to_thread(client1.stop, force=False)
            assert exc_stop.value.code == "lease_conflict"
            assert exc_stop.value.reason_code == "gateway_pool_holders_active"
            assert exit_codes.classify_exception(exc_stop.value)[0] == exit_codes.EXIT_LOCK

            # Verify ledger captured per-session profile/slot metadata accurately!
            usage_by_profile = query_usage(csk_home / "telemetry" / "gateway-usage.jsonl", group_by="profile")
            prof_keys = {g["key"]: g["requests"] for g in usage_by_profile["groups"]}
            assert prof_keys.get("prof-1", 0) >= 2
            assert prof_keys.get("prof-2", 0) >= 2
            assert prof_keys.get("prof-3", 0) >= 1

            # Stop(force=True) revokes all active sessions and shuts down cleanly!
            stop_res = await asyncio.to_thread(client1.stop, force=True)
            assert stop_res["stopped"] is True
            assert stop_res["revoked_sessions"] == 1
            await asyncio.wait_for(pool_srv.shutdown_event.wait(), timeout=5.0)
        finally:
            await pool_srv.stop()


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX pool test is POSIX-only")
@_async_test
async def test_shared_pool_epoch_bump_revokes_all_sessions_instantly(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    real_secret = "sk-pool-epoch-all-999"
    _write_epoch_file(csk_home, "ep-gw", epoch=1, login_generation=1, revoked=False)

    stream_events = [asyncio.Event(), asyncio.Event()]
    stream_counter = 0

    async def sse_handler(
        _req: h11.Request, _body: bytes, writer: asyncio.StreamWriter, conn: h11.Connection
    ) -> None:
        nonlocal stream_counter
        idx = stream_counter
        stream_counter += 1
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"text/event-stream"),
                        (b"transfer-encoding", b"chunked"),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=f"data: {{\"s\":{idx}}}\n\n".encode("ascii"))))
        await writer.drain()
        if idx < len(stream_events):
            stream_events[idx].set()
        await asyncio.sleep(30.0)

    async with _RawHTTPUpstream(sse_handler) as upstream:
        gw = _make_static_egress_profile("ep-gw", url=upstream.base_url, lifecycle="shared_pool")
        pool_srv = GatewayPoolServer(
            csk_home=csk_home,
            pool_id="ep-gw",
            hops=(gw,),
            token_providers={
                "ep-gw": StaticTokenProvider(
                    real_secret,
                    epoch_file=csk_home / "state" / "gateways" / "ep-gw.epoch",
                    initial_epoch=1,
                )
            },
            liveness_interval=0.05,
            watchdog_interval=0.05,
        )
        await pool_srv.start()
        try:
            ctrl = Path(pool_srv.control_endpoint)
            c1, c2 = GatewayPoolClient(ctrl), GatewayPoolClient(ctrl)
            s1 = await asyncio.to_thread(c1.acquire_and_bind, holder_pid=os.getpid())
            s2 = await asyncio.to_thread(c2.acquire_and_bind, holder_pid=os.getpid())

            r1, w1 = await asyncio.open_connection("127.0.0.1", s1.proxy_port)
            r2, w2 = await asyncio.open_connection("127.0.0.1", s2.proxy_port)
            try:
                for w, s in ((w1, s1), (w2, s2)):
                    w.write(
                        (
                            f"GET /anthropic/v1/stream HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{s.proxy_port}\r\n"
                            f"X-Csk-Cap: {s.proxy_cap}\r\n"
                            f"X-Api-Key: {s.placeholders['/anthropic']}\r\n\r\n"
                        ).encode("ascii")
                    )
                    await w.drain()
                await asyncio.wait_for(stream_events[0].wait(), timeout=5.0)
                await asyncio.wait_for(stream_events[1].wait(), timeout=5.0)
                assert b"data:" in await _read_until_contains(r1, b"data:", timeout=5.0)
                assert b"data:" in await _read_until_contains(r2, b"data:", timeout=5.0)

                # Single .epoch bump revokes ALL active sessions & terminates ALL live streams immediately!
                _write_epoch_file(csk_home, "ep-gw", epoch=2, login_generation=1, revoked=True)
                await asyncio.wait_for(pool_srv.shutdown_event.wait(), timeout=5.0)

                tail1 = await asyncio.wait_for(r1.read(), timeout=5.0)
                tail2 = await asyncio.wait_for(r2.read(), timeout=5.0)
                assert b"0\r\n\r\n" not in tail1
                assert b"0\r\n\r\n" not in tail2
            finally:
                for w in (w1, w2):
                    w.close()
                    try:
                        await w.wait_closed()
                    except Exception:
                        pass
        finally:
            await pool_srv.stop()


# ---------------------------------------------------------------------------
# 5. CLI Tests (`csk gateway start|stop|status|usage`) & Runtime Wiring
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX background pool CLI lifecycle test")
def test_cli_gateway_start_status_stop_and_force(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)
    cfg_path = csk_home / "config.json"
    cfg_doc = {
        "schema_version": 11,
        "skills_root": str(tmp_path / "skills"),
        "projects": {},
        "network": {
            "gateways": {
                "pol": {
                    "driver": "policy-proxy",
                    "url": None,
                    "auth": {"mode": "none"},
                    "lifecycle": "shared_pool",
                    "telemetry_sink": {"enabled": True},
                },
                "corp": {
                    "driver": "managed-gateway",
                    "url": "https://gateway.corp.example",
                    "auth": {"mode": "none"},
                    "lifecycle": "shared_pool",
                    "provider_prefixes": {"anthropic": "/anthropic"},
                },
            },
            "chains": {
                "corp-chain": {
                    "hops": ["pol", "corp"],
                    "description": "Policy proxy fronting corp gateway",
                }
            },
        },
    }
    cfg_path.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))

    try:
        # Offline status BEFORE start: strictly read-only (no lock/run/state created!)
        assert cli.main(["gateway", "status", "corp-chain", "--json"]) == 0
        st_before = json.loads(capsys.readouterr().out)
        assert st_before["pool"]["running"] is False
        assert not (csk_home / "locks").exists()

        # Start pool daemon via CLI
        assert cli.main(["gateway", "start", "corp-chain", "--json"]) == 0
        started = json.loads(capsys.readouterr().out)
        assert started["running"] is True
        assert started["started"] is True
        assert started["pool_id"] == "corp-chain"
        assert pool_lock_path(csk_home, "corp-chain").is_file()

        # Second start is idempotent
        assert cli.main(["gateway", "start", "corp-chain", "--json"]) == 0
        started2 = json.loads(capsys.readouterr().out)
        assert started2["running"] is True
        assert started2["already_running"] is True
        assert started2["pid"] == started["pid"]

        # Status shows running pool state for chain and in global status
        assert cli.main(["gateway", "status", "corp-chain", "--json"]) == 0
        st_live = json.loads(capsys.readouterr().out)
        assert st_live["pool"]["running"] is True
        assert st_live["pool"]["pid"] == started["pid"]
        assert st_live["chain"]["hops"] == ["pol", "corp"]

        assert cli.main(["gateway", "status", "--json"]) == 0
        st_all = json.loads(capsys.readouterr().out)
        assert any(c["id"] == "corp-chain" and c["pool"]["running"] for c in st_all.get("chains", []))

        # Acquire a live holder on the running background pool -> `csk gateway stop` refuses exit 4!
        ctrl_ep = started["endpoints"]["control_socket"]
        pool_client = GatewayPoolClient(ctrl_ep)
        held_sess = pool_client.acquire_and_bind(holder_pid=os.getpid())
        assert held_sess.proxy_cap

        rc_refused = cli.main(["gateway", "stop", "corp-chain"])
        refused_out = capsys.readouterr()
        assert rc_refused == exit_codes.EXIT_LOCK
        assert "gateway_pool_holders_active" in refused_out.err

        # `csk gateway stop --force` succeeds (exit 0) and revokes the active session!
        assert cli.main(["gateway", "stop", "corp-chain", "--force", "--json"]) == 0
        stopped = json.loads(capsys.readouterr().out)
        assert stopped["stopped"] is True
        assert stopped["revoked_sessions"] == 1

        # Pool is now stopped
        assert pool_status(csk_home, "corp-chain")["running"] is False
    finally:
        stop_pool(csk_home, "corp-chain", force=True)


def test_cli_gateway_usage_aggregations_and_since_filters(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)
    cfg_path = csk_home / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 11,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {
                    "gateways": {
                        "corp": {
                            "url": "https://gateway.corp.example",
                            "auth": {"mode": "none"},
                            "telemetry_sink": {"enabled": True},
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))

    ledger_path = csk_home / "telemetry" / "gateway-usage.jsonl"
    ledger = GatewayUsageLedger(ledger_path, csk_home=csk_home)
    now = datetime.now(timezone.utc)
    recent_ts = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    old_ts = (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    ledger.append(
        GatewayUsageRecord(
            ts_utc=recent_ts,
            session_id="s1",
            launch_id="l1",
            profile="work",
            slot_tag="slot-alpha",
            harness="claude_code",
            gateway_id="corp",
            hop_index=0,
            model="claude-sonnet-4-6",
            http_status=200,
            input_tokens=100,
            output_tokens=50,
            cache_read_tokens=20,
            cache_write_tokens=10,
            latency_ms=42,
        )
    )
    ledger.append(
        GatewayUsageRecord(
            ts_utc=recent_ts,
            session_id="s2",
            launch_id="l2",
            profile="personal",
            slot_tag="slot-beta",
            harness="codex_cli",
            gateway_id="corp",
            hop_index=0,
            model="gpt-5.4",
            http_status=429,
            latency_ms=5,
            rate_limited=True,
            refusal_code="gateway_rpm_limit_exceeded",
        )
    )
    ledger.append(
        GatewayUsageRecord(
            ts_utc=old_ts,
            session_id="s3",
            launch_id="l3",
            profile="work",
            slot_tag="slot-alpha",
            harness="claude_code",
            gateway_id="corp",
            hop_index=0,
            model="claude-opus-4-6",
            http_status=200,
            input_tokens=500,
            output_tokens=250,
            latency_ms=80,
        )
    )

    # Group by model with --since 24h excludes the 10-day-old record
    assert cli.main(["gateway", "usage", "--since", "24h", "--by", "model", "--json"]) == 0
    rep_24h = json.loads(capsys.readouterr().out)
    assert rep_24h["totals"]["requests"] == 2
    assert rep_24h["totals"]["input_tokens"] == 100
    assert rep_24h["totals"]["output_tokens"] == 50
    assert rep_24h["totals"]["rate_limited"] == 1
    assert {g["key"] for g in rep_24h["groups"]} == {"claude-sonnet-4-6", "gpt-5.4"}

    # Group by profile without --since includes all 3 records
    assert cli.main(["gateway", "usage", "--by", "profile", "--json"]) == 0
    rep_prof = json.loads(capsys.readouterr().out)
    assert rep_prof["totals"]["requests"] == 3
    by_prof = {g["key"]: g for g in rep_prof["groups"]}
    assert by_prof["work"]["input_tokens"] == 600
    assert by_prof["personal"]["rate_limited"] == 1

    # Group by slot and gateway + human-readable text mode
    assert cli.main(["gateway", "usage", "--by", "slot", "--json"]) == 0
    rep_slot = json.loads(capsys.readouterr().out)
    assert {g["key"] for g in rep_slot["groups"]} == {"slot-alpha", "slot-beta"}

    assert cli.main(["gateway", "usage", "--by", "gateway"]) == 0
    text_out = capsys.readouterr().out
    assert "corp:" in text_out
    assert "Total: requests=3" in text_out


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only managed profile install and agent_env resolution")
def test_agent_run_plan_pins_chain_digest_and_refuses_live_tampering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)
    skills_root = tmp_path / "skills"
    skills_root.mkdir()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    claude_bin = fake_bin / ("claude.cmd" if sys.platform == "win32" else "claude")
    claude_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(claude_bin, 0o755)
    monkeypatch.setenv("PATH", str(fake_bin) + os.pathsep + os.environ.get("PATH", ""))

    cfg_path = csk_home / "config.json"
    base_cfg: dict[str, Any] = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
        "network": {
            "route": "gateway",
            "gateway": "corp-chain",
            "gateways": {
                "pol": {
                    "driver": "policy-proxy",
                    "url": None,
                    "auth": {"mode": "none"},
                    "rpm_policy": {"default_rpm": 30, "tz": "UTC"},
                },
                "egress": {
                    "driver": "static-secret-gateway",
                    "url": "https://gateway.corp.example",
                    "auth": {"mode": "static_secret", "swap_mode": "brokered_placeholder", "inject_header": "x-api-key", "inject_prefix": ""},
                    "provider_prefixes": {"anthropic": "/anthropic"},
                },
            },
            "chains": {
                "corp-chain": {
                    "hops": ["pol", "egress"],
                }
            },
        },
    }
    cfg_path.write_text(json.dumps(base_cfg, indent=2), encoding="utf-8")
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))

    # Install a minimal local profile & materialize environment fragment
    user_home = tmp_path / "user-home"
    user_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(user_home))
    prof_src = tmp_path / "prof-src"
    prof_src.mkdir(mode=0o700)
    ctx_path = prof_src / "agent-context.json"
    ctx_path.write_text(
        json.dumps({"schema_version": 1, "name": "dev", "version": "1.0.0"}),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(csk_home, 0o700)
        os.chmod(prof_src, 0o700)
        os.chmod(ctx_path, 0o600)
    assert cli.main(["profile", "install", str(prof_src)]) == cli.EXIT_OK
    fragment = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=True)

    planned = agent_run.plan(csk_home, fragment, offline=True)
    assert planned.chain_digest_sha256 is not None
    assert planned.route.chain_id == "corp-chain"
    assert planned.symbolic_gateway is not None
    assert planned.symbolic_gateway["chain_digest_sha256"] == planned.chain_digest_sha256
    assert planned.symbolic_gateway["hops"] == ["pol", "egress"]

    # Tamper hop 0 RPM policy in config.json after plan time -> live launch_plan MUST fail closed (exit 5)!
    base_cfg["network"]["gateways"]["pol"]["rpm_policy"]["default_rpm"] = 999
    cfg_path.write_text(json.dumps(base_cfg, indent=2), encoding="utf-8")

    with pytest.raises(GatewayChainError) as exc_tamper:
        agent_run.launch_plan(
            csk_home,
            fragment,
            offline=False,
            expected_chain_digest=planned.chain_digest_sha256,
        )
    assert exc_tamper.value.code == "launch_digest_mismatch"
    assert exc_tamper.value.reason_code == "gateway_chain_binding_mismatch"
    assert exit_codes.classify_exception(exc_tamper.value)[0] == exit_codes.EXIT_DRIFT


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX station pool wiring test")
def test_station_gateway_lease_acquires_and_releases_shared_pool_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home = tmp_path / "home"
    csk_home.mkdir(mode=0o700)
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    cfg_path = csk_home / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 11,
                "skills_root": str(tmp_path / "skills"),
                "projects": {},
                "network": {
                    "route": "gateway",
                    "gateway": "st-chain",
                    "gateways": {
                        "st-pol": {
                            "driver": "policy-proxy",
                            "url": None,
                            "auth": {"mode": "none"},
                            "lifecycle": "shared_pool",
                        },
                        "st-eg": {
                            "driver": "managed-gateway",
                            "url": "https://gateway.corp.example",
                            "auth": {"mode": "none"},
                            "lifecycle": "shared_pool",
                            "provider_prefixes": {"anthropic": "/anthropic"},
                        },
                    },
                    "chains": {
                        "st-chain": {"hops": ["st-pol", "st-eg"]},
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(tmp_path / "absent-system.json"))

    record = {
        "id": "demo-station",
        "project": str(proj_dir),
        "runtime": "live",
        "agent": {"env_id": "claude_code"},
    }
    try:
        lease = station_runtime.StationGatewayLease.acquire(csk_home, record)
        assert lease is not None
        assert lease.client is not None
        assert lease.session.gateway_id == "st-chain"
        assert lease.chain_digest_sha256 is not None
        st_during = pool_status(csk_home, "st-chain")
        assert st_during["running"] is True
        assert st_during["active_holder_count"] == 1

        # Station host revokes via lease.client.revoke(session_id) before lease.release()
        assert lease.client.revoke(lease.session.session_id) == 1
        assert lease.client.revoke(lease.session.session_id) == 0
        st_revoked = pool_status(csk_home, "st-chain")
        assert st_revoked["running"] is True
        assert st_revoked["active_holder_count"] == 0

        # Subsequent release() is idempotent
        lease.release()
        st_after = pool_status(csk_home, "st-chain")
        assert st_after["running"] is True
        assert st_after["active_holder_count"] == 0

        # Non-pooled per-session chain also exposes a revoke-capable client
        cfg_path.write_text(
            json.dumps(
                {
                    "schema_version": 11,
                    "skills_root": str(tmp_path / "skills"),
                    "projects": {},
                    "network": {
                        "route": "gateway",
                        "gateway": "st-chain-ephemeral",
                        "gateways": {
                            "st-pol-ep": {
                                "driver": "policy-proxy",
                                "url": None,
                                "auth": {"mode": "none"},
                                "lifecycle": "per_session",
                            },
                            "st-eg-ep": {
                                "driver": "managed-gateway",
                                "url": "https://gateway.corp.example",
                                "auth": {"mode": "none"},
                                "lifecycle": "per_session",
                                "provider_prefixes": {"anthropic": "/anthropic"},
                            },
                        },
                        "chains": {
                            "st-chain-ephemeral": {"hops": ["st-pol-ep", "st-eg-ep"]},
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        ep_lease = station_runtime.StationGatewayLease.acquire(csk_home, record)
        assert ep_lease is not None
        assert ep_lease.client is not None
        assert ep_lease.session.gateway_id == "st-chain-ephemeral"
        assert ep_lease.client.revoke(ep_lease.session.session_id) == 1
        assert ep_lease.client.revoke(ep_lease.session.session_id) == 0
        ep_lease.release()
    finally:
        stop_pool(csk_home, "st-chain", force=True)
