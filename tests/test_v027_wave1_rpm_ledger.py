"""Deterministic tests for declarative RPM token-bucket limiting, metadata-only
JSONL usage ledger, streaming token extraction, and policy-proxy UDS forwarding.
"""
from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timedelta, timezone
import functools
import heapq
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any

import h11
import pytest

from csk import gateway_config, gateway_ledger, gateway_proxy
from csk.gateway_config import (
    GatewayProfile,
    GatewayRpmPolicy,
    GatewayRpmWindow,
    GatewayTelemetrySink,
)
from csk.gateway_ledger import (
    DEFAULT_LEDGER_REL_PATH,
    LEDGER_RECORD_FIELDS,
    MAX_MODEL_EXTRACT_BYTES,
    GatewayLedgerError,
    GatewayUsageLedger,
    GatewayUsageRecord,
    UsageStreamInspector,
    extract_request_model,
    parse_since_utc,
    query_usage,
    resolve_ledger_path,
)
from csk.gateway_proxy import (
    GatewayRpmLimiter,
    ReverseProxyConfig,
    ReverseProxyServer,
    StaticTokenProvider,
    UpstreamOverride,
)


def _async_test(fn: Any) -> Any:
    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapped


class _MockHTTPUpstream:
    """Minimal raw HTTP/1.1 upstream built on h11 for deterministic proxy tests."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.received_count = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _MockHTTPUpstream:
        self._server = await asyncio.start_server(self._on_conn, host="127.0.0.1", port=0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h11.Connection(h11.SERVER)
        req: h11.Request | None = None
        body = bytearray()
        try:
            while True:
                event = conn.next_event()
                if isinstance(event, h11.Request):
                    req = event
                elif isinstance(event, h11.Data):
                    body.extend(event.data)
                elif isinstance(event, h11.EndOfMessage):
                    break
                elif event is h11.NEED_DATA:
                    chunk = await reader.read(65_536)
                    if not chunk:
                        return
                    conn.receive_data(chunk)
                else:
                    return
            assert req is not None
            self.received_count += 1
            await self._handler(req, bytes(body), writer, conn)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()


async def _raw_tcp_http(port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw_resp = await asyncio.wait_for(reader.read(), timeout=10.0)
        head, _, rest = raw_resp.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        status = int(lines[0].split(b" ", 2)[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            k, _, v = line.partition(b":")
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
        if headers.get("transfer-encoding", "").lower() == "chunked":
            decoded = bytearray()
            pos = 0
            while pos < len(rest):
                crlf = rest.find(b"\r\n", pos)
                if crlf == -1:
                    break
                sz = int(rest[pos:crlf].split(b";", 1)[0].strip(), 16)
                pos = crlf + 2
                if sz == 0:
                    break
                decoded.extend(rest[pos : pos + sz])
                pos += sz + 2
            return status, headers, bytes(decoded)
        return status, headers, rest
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()


def _build_post_request(
    port: int,
    path: str,
    cap: str,
    body: bytes,
    *,
    extra_headers: list[tuple[str, str]] | None = None,
) -> bytes:
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        f"X-Csk-Cap: {cap}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    for k, v in extra_headers or ():
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def _send_json_response(
    writer: asyncio.StreamWriter,
    conn: h11.Connection,
    payload: dict[str, Any],
    *,
    status: int = 200,
) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    writer.write(
        conn.send(
            h11.Response(
                status_code=status,
                headers=[
                    (b"Content-Type", b"application/json"),
                    (b"Content-Length", str(len(raw)).encode("ascii")),
                    (b"Connection", b"close"),
                ],
            )
        )
    )
    writer.write(conn.send(h11.Data(data=raw)))
    writer.write(conn.send(h11.EndOfMessage()))


# ---------------------------------------------------------------------------
# 1. RPM Policy Windows (IANA tz + Midnight Wrap), Per-Model Precedence,
#    refuse_429, Queue FIFO Wait, Timeout, and Revocation Close
# ---------------------------------------------------------------------------


@_async_test
async def test_rpm_iana_tz_overnight_window_and_precedence() -> None:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo("America/New_York")
        has_ny_tz = True
    except ZoneInfoNotFoundError:
        has_ny_tz = False

    tz_name = "America/New_York" if has_ny_tz else "UTC"
    policy = GatewayRpmPolicy(
        default_rpm=20,
        tz=tz_name,
        windows=(
            GatewayRpmWindow(name="overnight-burst", start="23:00", end="07:00", rpm=100),
            GatewayRpmWindow(name="peak-hours", start="09:00", end="17:00", rpm=10),
        ),
        per_model_rpm={"claude-opus-4": 5},
        on_limit="refuse_429",
    )

    current_wall = [
        datetime(2026, 7, 15, 2, 59, tzinfo=timezone.utc)
        if has_ny_tz
        else datetime(2026, 7, 15, 22, 59, tzinfo=timezone.utc)
    ]
    current_mono = [1000.0]

    limiter = GatewayRpmLimiter(
        policy,
        wall_clock=lambda: current_wall[0],
        monotonic_clock=lambda: current_mono[0],
    )

    if has_ny_tz:
        # 22:59 EDT -> default_rpm (20)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 20)
        # 23:00 EDT (03:00 UTC) -> overnight-burst (100)
        current_wall[0] = datetime(2026, 7, 15, 3, 0, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 100)
        # 00:15 EDT (04:15 UTC) -> overnight-burst (100)
        current_wall[0] = datetime(2026, 7, 15, 4, 15, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 100)
        # 06:59 EDT (10:59 UTC) -> overnight-burst (100)
        current_wall[0] = datetime(2026, 7, 15, 10, 59, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 100)
        # 07:00 EDT (11:00 UTC) -> end is exclusive -> default_rpm (20)
        current_wall[0] = datetime(2026, 7, 15, 11, 0, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 20)
        # 12:30 EDT (16:30 UTC) -> peak-hours (10)
        current_wall[0] = datetime(2026, 7, 15, 16, 30, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 10)
        # Winter EST (UTC-5): 2026-01-15T14:00Z == 09:00 EST -> peak-hours (10)
        current_wall[0] = datetime(2026, 1, 15, 14, 0, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 10)
        # 2026-01-15T13:59Z == 08:59 EST -> default_rpm (20)
        current_wall[0] = datetime(2026, 1, 15, 13, 59, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 20)
        # Precedence: per_model_rpm overrides BOTH active window and default_rpm!
        current_wall[0] = datetime(2026, 7, 15, 4, 0, tzinfo=timezone.utc)  # 00:00 EDT (window=100)
    else:
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 20)
        current_wall[0] = datetime(2026, 7, 15, 23, 0, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 100)
        current_wall[0] = datetime(2026, 7, 15, 0, 15, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 100)
        current_wall[0] = datetime(2026, 7, 15, 7, 0, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 20)
        current_wall[0] = datetime(2026, 7, 15, 12, 30, tzinfo=timezone.utc)
        assert limiter.resolve_limit(model="claude-sonnet-4-5") == ("__global__", 10)
        current_wall[0] = datetime(2026, 7, 15, 0, 0, tzinfo=timezone.utc)
    assert limiter.resolve_limit(model="claude-opus-4") == ("model:claude-opus-4", 5)

    # Exhaust per-model bucket (5 tokens) -> 6th refuses immediately with Retry-After=12
    for _ in range(5):
        res = await limiter.acquire(model="claude-opus-4")
        assert res.allowed is True
    refused = await limiter.acquire(model="claude-opus-4")
    assert refused.allowed is False
    assert refused.reason == "rpm_refused"
    assert refused.retry_after_seconds == 12
    assert refused.waited_ms == 0

    # Global bucket remains completely independent of claude-opus-4's bucket!
    other = await limiter.acquire(model="claude-sonnet-4-5")
    assert other.allowed is True
    assert other.bucket_key == "__global__"

    # Advance monotonic clock by 12s -> 1 token refills for claude-opus-4 (5/60 * 12 == 1.0)
    current_mono[0] += 12.0
    refilled = await limiter.acquire(model="claude-opus-4")
    assert refilled.allowed is True


class _VirtualClock:
    """Deterministic virtual monotonic clock + sleep scheduler for async RPM tests."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start
        self._waiters: list[tuple[float, int, asyncio.Future[None]]] = []
        self._seq = 0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, dt: float) -> None:
        if dt <= 0:
            await asyncio.sleep(0)
            return
        fut: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._seq += 1
        heapq.heappush(self._waiters, (self.now + dt, self._seq, fut))
        await fut

    def advance_next(self) -> bool:
        while self._waiters:
            wake_at, _, fut = heapq.heappop(self._waiters)
            if fut.done():
                continue
            self.now = max(self.now, wake_at)
            fut.set_result(None)
            return True
        return False


@_async_test
async def test_rpm_queue_fifo_success_timeout_and_close_on_revoke() -> None:
    # 600 RPM = 10 req/s (100ms per token), burst_capacity=1 so subsequent requests queue cleanly.
    policy_ok = GatewayRpmPolicy(
        default_rpm=600,
        tz="UTC",
        on_limit="queue",
        max_queue_wait_ms=1000,
    )
    vclock = _VirtualClock(start=100.0)

    limiter = GatewayRpmLimiter(
        policy_ok,
        wall_clock=lambda: datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc),
        monotonic_clock=vclock.monotonic,
        sleep=vclock.sleep,
        burst_capacity=1,
    )

    first = await limiter.acquire()
    assert first.allowed is True
    assert first.waited_ms == 0

    # Launch 3 concurrent queued waiters and verify strict FIFO completion order & exact wait timings.
    completion_order: list[int] = []

    async def _queued_caller(idx: int) -> gateway_proxy.RpmAcquireResult:
        res = await limiter.acquire()
        completion_order.append(idx)
        return res

    async def _settle() -> None:
        for _ in range(20):
            await asyncio.sleep(0)

    t0 = asyncio.create_task(_queued_caller(0))
    await _settle()
    t1 = asyncio.create_task(_queued_caller(1))
    await _settle()
    t2 = asyncio.create_task(_queued_caller(2))
    await _settle()

    for _ in range(10):
        if t0.done() and t1.done() and t2.done():
            break
        vclock.advance_next()
        await _settle()

    results = await asyncio.gather(t0, t1, t2)
    assert all(r.allowed for r in results)
    assert completion_order == [0, 1, 2]
    assert [r.waited_ms for r in results] == [100, 200, 300]

    # Queue timeout when max_queue_wait_ms is shorter than 1 token refill (2 RPM -> 30s per token).
    policy_timeout = GatewayRpmPolicy(
        default_rpm=2,
        tz="UTC",
        on_limit="queue",
        max_queue_wait_ms=250,
    )
    vclock_t = _VirtualClock(start=50.0)
    lim_timeout = GatewayRpmLimiter(
        policy_timeout,
        monotonic_clock=vclock_t.monotonic,
        sleep=vclock_t.sleep,
        burst_capacity=1,
    )
    assert (await lim_timeout.acquire()).allowed is True
    timeout_task = asyncio.create_task(lim_timeout.acquire())
    await _settle()
    assert vclock_t.advance_next() is True
    await _settle()
    timed_out = await asyncio.wait_for(timeout_task, timeout=1.0)
    assert timed_out.allowed is False
    assert timed_out.reason == "rpm_queue_timeout"
    assert timed_out.retry_after_seconds >= 29
    assert timed_out.waited_ms == 250

    # Queue close on revoke wakes waiting caller immediately with rpm_closed.
    policy_revoke = GatewayRpmPolicy(
        default_rpm=1,
        tz="UTC",
        on_limit="queue",
        max_queue_wait_ms=30_000,
    )
    lim_revoke = GatewayRpmLimiter(policy_revoke, burst_capacity=1)
    assert (await lim_revoke.acquire()).allowed is True
    waiter_task = asyncio.create_task(lim_revoke.acquire())
    await asyncio.sleep(0.02)
    lim_revoke.close()
    revoked_res = await asyncio.wait_for(waiter_task, timeout=1.0)
    assert revoked_res.allowed is False
    assert revoked_res.reason == "rpm_closed"
    assert revoked_res.retry_after_seconds >= 1


@_async_test
async def test_live_proxy_rpm_refuse_queue_timeout_queue_success_and_revoke(tmp_path: Path) -> None:
    async def _handler(
        req: h11.Request,
        body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        del req, body
        _send_json_response(
            writer,
            conn,
            {"id": "msg_ok", "usage": {"input_tokens": 11, "output_tokens": 7}},
        )

    async with _MockHTTPUpstream(_handler) as upstream:
        # 1. refuse_429 + per_model_rpm + ledger recording
        ledger_path = tmp_path / "telemetry" / "rpm-test.jsonl"
        ledger = GatewayUsageLedger(ledger_path, csk_home=tmp_path)
        policy = GatewayRpmPolicy(
            default_rpm=10,
            tz="UTC",
            per_model_rpm={"claude-opus-4": 1},
            on_limit="refuse_429",
        )
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic",),
            auth_mode="none",
            rpm_policy=policy,
            ledger=ledger,
            gateway_id="gw-rpm",
            profile_name="work",
            slot_tag="slot-a",
            harness_name="claude_code",
            launch_id="launch-001",
        )
        async with ReverseProxyServer(cfg) as proxy:
            opus_body = json.dumps({"model": "claude-opus-4", "messages": [{"role": "user", "content": "hi"}]}).encode()
            haiku_body = json.dumps({"model": "claude-haiku-4", "messages": [{"role": "user", "content": "hi"}]}).encode()

            st1, _, _ = await _raw_tcp_http(
                proxy.port,
                _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, opus_body),
            )
            assert st1 == 200
            assert upstream.received_count == 1

            # Second claude-opus-4 request hits immediate 429 + Retry-After, 0 bytes forwarded upstream!
            st2, hdr2, b2 = await _raw_tcp_http(
                proxy.port,
                _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, opus_body),
            )
            assert st2 == 429
            assert int(hdr2["retry-after"]) >= 1
            assert json.loads(b2)["error"] == "gateway_rpm_limited"
            assert upstream.received_count == 1

            # Different model uses global bucket and succeeds immediately!
            st3, _, _ = await _raw_tcp_http(
                proxy.port,
                _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, haiku_body),
            )
            assert st3 == 200
            assert upstream.received_count == 2

        lines = [json.loads(ln) for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == 3
        assert lines[1]["http_status"] == 429
        assert lines[1]["rate_limited"] is True
        assert lines[1]["refusal_code"] == "gateway_rpm_limited"
        assert lines[1]["model"] == "claude-opus-4"
        assert lines[1]["gateway_id"] == "gw-rpm"
        assert lines[1]["profile"] == "work"
        assert lines[1]["slot_tag"] == "slot-a"
        assert lines[1]["harness"] == "claude_code"
        assert lines[1]["launch_id"] == "launch-001"

        # 2. Live queue wait timeout -> 429 + Retry-After
        q_timeout_policy = GatewayRpmPolicy(
            default_rpm=1,
            tz="UTC",
            on_limit="queue",
            max_queue_wait_ms=100,
        )
        cfg_q_timeout = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic",),
            auth_mode="none",
            rpm_policy=q_timeout_policy,
        )
        async with ReverseProxyServer(cfg_q_timeout) as proxy:
            body = b'{"model":"gpt-4o"}'
            st_ok, _, _ = await _raw_tcp_http(
                proxy.port,
                _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, body),
            )
            assert st_ok == 200
            st_429, hdr_429, _ = await _raw_tcp_http(
                proxy.port,
                _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, body),
            )
            assert st_429 == 429
            assert int(hdr_429["retry-after"]) >= 1

        # 3. Live queue wait success over real asyncio.sleep (1200 RPM = 50ms/token, burst=1)
        q_ok_policy = GatewayRpmPolicy(
            default_rpm=1200,
            tz="UTC",
            on_limit="queue",
            max_queue_wait_ms=2000,
        )
        cfg_q_ok = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic",),
            auth_mode="none",
            rpm_policy=q_ok_policy,
        )
        fast_limiter = GatewayRpmLimiter(q_ok_policy, burst_capacity=1)
        async with ReverseProxyServer(cfg_q_ok, rpm_limiter=fast_limiter) as proxy:
            body = b'{"model":"gpt-4o"}'
            r1, r2 = await asyncio.gather(
                _raw_tcp_http(proxy.port, _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, body)),
                _raw_tcp_http(proxy.port, _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, body)),
            )
            assert r1[0] == 200
            assert r2[0] == 200

        # 4. Live queue closed on proxy.revoke() -> immediate 401 gateway_session_revoked
        q_rev_policy = GatewayRpmPolicy(
            default_rpm=1,
            tz="UTC",
            on_limit="queue",
            max_queue_wait_ms=30_000,
        )
        cfg_q_rev = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic",),
            auth_mode="none",
            rpm_policy=q_rev_policy,
        )
        async with ReverseProxyServer(cfg_q_rev) as proxy:
            body = b'{"model":"gpt-4o"}'
            st_ok, _, _ = await _raw_tcp_http(
                proxy.port,
                _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, body),
            )
            assert st_ok == 200
            queued_task = asyncio.create_task(
                _raw_tcp_http(
                    proxy.port,
                    _build_post_request(proxy.port, "/anthropic/v1/messages", proxy.capability, body),
                )
            )
            await asyncio.sleep(0.05)
            proxy.revoke()
            st_rev, _hdr_rev, b_rev = await asyncio.wait_for(queued_task, timeout=2.0)
            assert st_rev == 401
            assert json.loads(b_rev)["error"] == "gateway_session_revoked"


# ---------------------------------------------------------------------------
# 2. Request Model Extraction & Anthropic/OpenAI Non-Streaming + SSE Extraction
# ---------------------------------------------------------------------------


def test_extract_request_model_safety_and_bounds() -> None:
    assert extract_request_model(b'{"model":"claude-sonnet-4-5-20250929","messages":[{"role":"user","content":"secret"}]}') == "claude-sonnet-4-5-20250929"
    assert extract_request_model(b'{"messages":[{"role":"user","content":"hi"}],"model":"anthropic/claude-3.7-sonnet:thinking"}') == "anthropic/claude-3.7-sonnet:thinking"
    # Nested "model" inside messages only is ignored.
    assert extract_request_model(b'{"messages":[{"role":"user","model":"spoofed-model"}]}') is None
    # Unsafe / prompt-smuggling model values with spaces, newlines, or quotes are sanitized to None.
    assert extract_request_model(b'{"model":"gpt-4o\\ninjected line"}') is None
    assert extract_request_model(b'{"model":"ignore previous instructions secret=xyz"}') is None
    assert extract_request_model(b'{"model":"' + b"a" * 200 + b'"}') is None
    # Malformed, non-object, empty, and oversized bodies fail safely to None.
    assert extract_request_model(b"") is None
    assert extract_request_model(b"not json at all") is None
    assert extract_request_model(b'["model","gpt-4o"]') is None
    assert extract_request_model(b'{"model":123}') is None
    oversized = b'{"model":"gpt-4o","pad":"' + (b"x" * (MAX_MODEL_EXTRACT_BYTES + 16)) + b'"}'
    assert extract_request_model(oversized) is None


def test_usage_stream_inspector_anthropic_and_openai_chunk_splits() -> None:
    # 1. Anthropic non-streaming JSON with adversarial escaped usage inside text + nested tool input
    anthropic_json = json.dumps(
        {
            "id": "msg_01",
            "type": "message",
            "model": "claude-sonnet-4-5-20250929",
            "content": [
                {
                    "type": "text",
                    "text": 'Fake escaped "usage": {"input_tokens": 999999, "output_tokens": 999999}',
                },
                {
                    "type": "tool_use",
                    "name": "report",
                    "input": {"usage": {"input_tokens": 888888, "output_tokens": 888888}},
                },
            ],
            "usage": {
                "input_tokens": 120,
                "cache_creation_input_tokens": 45,
                "cache_read_input_tokens": 300,
                "output_tokens": 64,
            },
        }
    ).encode("utf-8")

    for chunk_sz in (1, 7, 31, len(anthropic_json)):
        insp = UsageStreamInspector(content_type="application/json; charset=utf-8")
        for i in range(0, len(anthropic_json), chunk_sz):
            insp.feed(anthropic_json[i : i + chunk_sz])
        snap = insp.finalize()
        assert snap.model == "claude-sonnet-4-5-20250929"
        assert snap.input_tokens == 120
        assert snap.output_tokens == 64
        assert snap.cache_read_tokens == 300
        assert snap.cache_write_tokens == 45

    # 2. Anthropic SSE (message_start + content deltas + message_delta) across 1-byte and 5-byte splits
    anthropic_sse = (
        "event: message_start\n"
        'data: {"type":"message_start","message":{"id":"msg_2","model":"claude-opus-4-1","usage":{"input_tokens":210,"cache_creation_input_tokens":80,"cache_read_input_tokens":500,"output_tokens":1}}}\n'
        "\n"
        "event: content_block_delta\n"
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Never buffer this secret text"}}\n'
        "\n"
        "event: message_delta\n"
        'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":92}}\n'
        "\n"
        "event: message_stop\n"
        'data: {"type":"message_stop"}\n\n'
    ).encode("utf-8")

    for chunk_sz in (1, 5, 19):
        insp = UsageStreamInspector(content_type="text/event-stream")
        for i in range(0, len(anthropic_sse), chunk_sz):
            insp.feed(anthropic_sse[i : i + chunk_sz])
        snap = insp.finalize()
        assert snap.model == "claude-opus-4-1"
        assert snap.input_tokens == 210
        assert snap.output_tokens == 92
        assert snap.cache_read_tokens == 500
        assert snap.cache_write_tokens == 80

    # 3. OpenAI Chat Completions non-streaming JSON (prompt_tokens / completion_tokens / cached_tokens)
    openai_chat_json = json.dumps(
        {
            "id": "chatcmpl-1",
            "model": "gpt-4o-mini",
            "choices": [{"message": {"role": "assistant", "content": "Hello world"}}],
            "usage": {
                "prompt_tokens": 180,
                "completion_tokens": 35,
                "total_tokens": 215,
                "prompt_tokens_details": {"cached_tokens": 128},
            },
        }
    ).encode("utf-8")
    insp_oai = UsageStreamInspector()  # auto-detect JSON
    for i in range(0, len(openai_chat_json), 3):
        insp_oai.feed(openai_chat_json[i : i + 3])
    snap_oai = insp_oai.finalize()
    assert snap_oai.model == "gpt-4o-mini"
    assert snap_oai.input_tokens == 180
    assert snap_oai.output_tokens == 35
    assert snap_oai.cache_read_tokens == 128
    assert snap_oai.cache_write_tokens is None

    # 4. OpenAI Chat Completions SSE (null usage chunks + final usage chunk + [DONE])
    openai_chat_sse = (
        'data: {"id":"chatcmpl-2","model":"gpt-4o","choices":[{"delta":{"content":"Hi"}}],"usage":null}\n\n'
        'data: {"id":"chatcmpl-2","model":"gpt-4o","choices":[],"usage":{"prompt_tokens":95,"completion_tokens":22,"prompt_tokens_details":{"cached_tokens":64}}}\n\n'
        "data: [DONE]\n\n"
    ).encode("utf-8")
    insp_oai_sse = UsageStreamInspector()  # auto-detect SSE
    for i in range(0, len(openai_chat_sse), 4):
        insp_oai_sse.feed(openai_chat_sse[i : i + 4])
    snap_oai_sse = insp_oai_sse.finalize()
    assert snap_oai_sse.model == "gpt-4o"
    assert snap_oai_sse.input_tokens == 95
    assert snap_oai_sse.output_tokens == 22
    assert snap_oai_sse.cache_read_tokens == 64

    # 5. OpenAI Responses API SSE (response.completed with input_tokens_details.cached_tokens)
    openai_resp_sse = (
        "event: response.output_text.delta\n"
        'data: {"type":"response.output_text.delta","delta":"streaming text"}\n\n'
        "event: response.completed\n"
        'data: {"type":"response.completed","response":{"id":"resp_1","model":"gpt-4.1","usage":{"input_tokens":340,"output_tokens":77,"input_tokens_details":{"cached_tokens":192}}}}\n\n'
    ).encode("utf-8")
    insp_resp = UsageStreamInspector(content_type="text/event-stream; charset=utf-8")
    for i in range(0, len(openai_resp_sse), 9):
        insp_resp.feed(openai_resp_sse[i : i + 9])
    snap_resp = insp_resp.finalize()
    assert snap_resp.model == "gpt-4.1"
    assert snap_resp.input_tokens == 340
    assert snap_resp.output_tokens == 77
    assert snap_resp.cache_read_tokens == 192

    # 6. Large completion text (256 KiB) NEVER buffered in scanner while still extracting trailing usage!
    large_text = "A" * (256 * 1024)
    large_json = (
        '{"model":"claude-sonnet-4-5","content":[{"type":"text","text":"'
        + large_text
        + '"}],"usage":{"input_tokens":5000,"output_tokens":4000}}'
    ).encode("ascii")
    insp_big = UsageStreamInspector(content_type="application/json")
    for i in range(0, len(large_json), 4096):
        insp_big.feed(large_json[i : i + 4096])
        assert len(insp_big._scanner._key_buf) <= 32
        assert len(insp_big._scanner._model_buf) <= 256
        assert len(insp_big._scanner._usage_buf) <= 8192
    snap_big = insp_big.finalize()
    assert snap_big.input_tokens == 5000
    assert snap_big.output_tokens == 4000


# ---------------------------------------------------------------------------
# 3. Ledger 0600 Mode, Symlink Refusal (O_NOFOLLOW), Path Escapes, & Live
#    Privacy Canary Assertion
# ---------------------------------------------------------------------------


def test_ledger_permissions_path_escapes_and_symlink_refusal(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)

    # Default resolution
    default_path = resolve_ledger_path(csk_home, None)
    assert default_path == csk_home / DEFAULT_LEDGER_REL_PATH

    # Custom relative path
    custom_sink = GatewayTelemetrySink(enabled=True, path="telemetry/custom-usage.jsonl")
    assert resolve_ledger_path(csk_home, custom_sink) == csk_home / "telemetry" / "custom-usage.jsonl"

    # Path escape attempts rejected via GatewayConfigError or GatewayLedgerError
    with pytest.raises(gateway_config.GatewayConfigError):
        GatewayTelemetrySink(enabled=True, path="../outside.jsonl")
    with pytest.raises(gateway_config.GatewayConfigError):
        GatewayTelemetrySink(enabled=True, path="/tmp/abs.jsonl")

    # Append creates 0700 parent dir and 0600 file on POSIX
    ledger = GatewayUsageLedger(default_path, csk_home=csk_home)
    rec = GatewayUsageRecord(
        ts_utc="2026-12-14T05:00:00.000Z",
        session_id="sess-1",
        launch_id="launch-1",
        profile="work",
        slot_tag="dev",
        harness="claude_code",
        gateway_id="corp-gw",
        hop_index=0,
        model="claude-sonnet-4-5",
        http_status=200,
        input_tokens=100,
        output_tokens=50,
        cache_read_tokens=20,
        cache_write_tokens=10,
        latency_ms=42,
        rate_limited=False,
        refusal_code=None,
    )
    ledger.append(rec)
    if sys.platform != "win32":
        assert stat.S_IMODE(default_path.parent.lstat().st_mode) == 0o700
        assert stat.S_IMODE(default_path.lstat().st_mode) == 0o600

    # Closed schema refusal on unexpected extra fields
    bad_doc = rec.to_dict()
    bad_doc["prompt"] = "must-not-exist"
    with pytest.raises(GatewayLedgerError) as exc_info:
        GatewayUsageRecord.from_dict(bad_doc)
    assert exc_info.value.code == "gateway_ledger_invalid_record"

    if sys.platform != "win32":
        # Symlink target file MUST be refused both in resolve_ledger_path, append (O_NOFOLLOW), and query_usage
        outside_target = tmp_path / "outside-target.jsonl"
        outside_target.write_text("", encoding="utf-8")
        sym_file = csk_home / "telemetry" / "sym.jsonl"
        sym_file.symlink_to(outside_target)

        sym_sink = GatewayTelemetrySink(enabled=True, path="telemetry/sym.jsonl")
        with pytest.raises(GatewayLedgerError) as e_res:
            resolve_ledger_path(csk_home, sym_sink)
        assert e_res.value.code == "gateway_ledger_unsafe_path"

        sym_ledger = GatewayUsageLedger(sym_file, csk_home=csk_home)
        with pytest.raises(GatewayLedgerError) as e_app:
            sym_ledger.append(rec)
        assert e_app.value.code == "gateway_ledger_unsafe_path"
        assert outside_target.read_text(encoding="utf-8") == ""

        with pytest.raises(GatewayLedgerError) as e_q:
            query_usage(sym_file)
        assert e_q.value.code == "gateway_ledger_unsafe_path"

        # Symlink parent directory MUST also be refused!
        outside_dir = tmp_path / "outside-dir"
        outside_dir.mkdir(mode=0o700)
        sym_dir = csk_home / "sym-telemetry"
        sym_dir.symlink_to(outside_dir)
        sym_dir_sink = GatewayTelemetrySink(enabled=True, path="sym-telemetry/usage.jsonl")
        with pytest.raises(GatewayLedgerError) as e_dir:
            resolve_ledger_path(csk_home, sym_dir_sink)
        assert e_dir.value.code == "gateway_ledger_unsafe_path"
        with pytest.raises(GatewayLedgerError) as e_dir_app:
            GatewayUsageLedger(sym_dir / "usage.jsonl", csk_home=csk_home).append(rec)
        assert e_dir_app.value.code == "gateway_ledger_unsafe_path"
        assert not (outside_dir / "usage.jsonl").exists()


@_async_test
async def test_live_proxy_privacy_canary_zero_leak_into_ledger(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    ledger_path = resolve_ledger_path(csk_home, GatewayTelemetrySink(enabled=True))
    ledger = GatewayUsageLedger(ledger_path, csk_home=csk_home)

    canary_prompt = "CANARY_PROMPT_BODY_991188"
    canary_completion = "CANARY_COMPLETION_BODY_776655"
    canary_sse_delta = "CANARY_SSE_TEXT_443322"
    canary_header = "CANARY_CUSTOM_HEADER_112233"
    canary_cookie = "CANARY_SESSION_COOKIE_554433"
    canary_query = "CANARY_QUERY_PARAM_667788"
    canary_secret = "sk-live-CANARY_UPSTREAM_SECRET_0099887766"

    async def _handler(
        req: h11.Request,
        body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        del body
        if b"/sse" in req.target:
            sse_bytes = (
                "event: message_start\n"
                'data: {"type":"message_start","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":33,"cache_read_input_tokens":12,"cache_creation_input_tokens":5,"output_tokens":1}}}\n\n'
                "event: content_block_delta\n"
                f'data: {{"type":"content_block_delta","delta":{{"type":"text_delta","text":"{canary_sse_delta}"}}}}\n\n'
                "event: message_delta\n"
                'data: {"type":"message_delta","usage":{"output_tokens":19}}\n\n'
            ).encode("utf-8")
            writer.write(
                conn.send(
                    h11.Response(
                        status_code=200,
                        headers=[
                            (b"Content-Type", b"text/event-stream"),
                            (b"Connection", b"close"),
                        ],
                    )
                )
            )
            writer.write(conn.send(h11.Data(data=sse_bytes)))
            writer.write(conn.send(h11.EndOfMessage()))
            return
        _send_json_response(
            writer,
            conn,
            {
                "id": "msg_privacy",
                "model": "claude-sonnet-4-5",
                "content": [{"type": "text", "text": canary_completion}],
                "usage": {"input_tokens": 77, "output_tokens": 23},
            },
        )

    async with _MockHTTPUpstream(_handler) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic",),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            auth_inject_header="x-api-key",
            auth_inject_prefix="",
            ledger=ledger,
            gateway_id="privacy-gw",
            profile_name="corp",
            slot_tag="alpha",
            harness_name="claude_code",
            launch_id="launch-priv-1",
        )
        provider = StaticTokenProvider(canary_secret)
        async with ReverseProxyServer(cfg, provider) as proxy:
            ph = proxy.placeholders["/anthropic"]
            req_json = json.dumps(
                {
                    "model": "claude-sonnet-4-5",
                    "messages": [{"role": "user", "content": canary_prompt}],
                }
            ).encode("utf-8")
            extra_hdrs = [
                ("x-api-key", ph),
                ("X-Custom-Trace", canary_header),
                ("Cookie", f"sid={canary_cookie}"),
            ]

            # 1. Non-streaming JSON request
            st1, _, b1 = await _raw_tcp_http(
                proxy.port,
                _build_post_request(
                    proxy.port,
                    f"/anthropic/v1/messages?trace={canary_query}",
                    proxy.capability,
                    req_json,
                    extra_headers=extra_hdrs,
                ),
            )
            assert st1 == 200
            assert canary_completion.encode() in b1

            # 2. Streaming SSE request
            st2, _, b2 = await _raw_tcp_http(
                proxy.port,
                _build_post_request(
                    proxy.port,
                    f"/anthropic/v1/sse?trace={canary_query}",
                    proxy.capability,
                    req_json,
                    extra_headers=extra_hdrs,
                ),
            )
            assert st2 == 200
            assert canary_sse_delta.encode() in b2

            # 3. Refused request (invalid cap -> 403)
            st3, _, _ = await _raw_tcp_http(
                proxy.port,
                _build_post_request(
                    proxy.port,
                    f"/anthropic/v1/messages?trace={canary_query}",
                    "bad-cap-value",
                    req_json,
                    extra_headers=extra_hdrs,
                ),
            )
            assert st3 == 403

            canaries = (
                canary_prompt,
                canary_completion,
                canary_sse_delta,
                canary_header,
                canary_cookie,
                canary_query,
                canary_secret,
                proxy.capability,
                ph,
            )

    raw_ledger_text = ledger_path.read_text(encoding="utf-8")
    for canary in canaries:
        assert canary not in raw_ledger_text

    records = [json.loads(line) for line in raw_ledger_text.splitlines() if line.strip()]
    assert len(records) == 3
    for rec in records:
        assert tuple(rec.keys()) == LEDGER_RECORD_FIELDS
        assert rec["schema_version"] == 1
        assert rec["gateway_id"] == "privacy-gw"
        assert rec["profile"] == "corp"
        assert rec["slot_tag"] == "alpha"
        assert rec["harness"] == "claude_code"
        assert rec["launch_id"] == "launch-priv-1"

    assert records[0]["http_status"] == 200
    assert records[0]["model"] == "claude-sonnet-4-5"
    assert records[0]["input_tokens"] == 77
    assert records[0]["output_tokens"] == 23

    assert records[1]["http_status"] == 200
    assert records[1]["model"] == "claude-sonnet-4-5"
    assert records[1]["input_tokens"] == 33
    assert records[1]["output_tokens"] == 19
    assert records[1]["cache_read_tokens"] == 12
    assert records[1]["cache_write_tokens"] == 5

    assert records[2]["http_status"] == 403
    assert records[2]["refusal_code"] == "gateway_cap_invalid"
    assert records[2]["input_tokens"] is None


# ---------------------------------------------------------------------------
# 4. policy-proxy Forwarding Over UDS (Host: localhost) + RPM + Ledger +
#    Per-Session Telemetry & Upstream Capability Isolation
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX UDS hop test is POSIX-only")
@_async_test
async def test_policy_proxy_uds_forwarding_with_rpm_ledger_and_per_session_meta(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700)
    uds_dir = Path("/tmp") / f"csk-pp-{os.getpid()}-{id(tmp_path) & 0xFFFF:x}"
    uds_dir.mkdir(mode=0o700, exist_ok=True)
    uds_path = uds_dir / "hop1.sock"

    real_upstream_secret = "sk-real-hop1-secret-never-seen-by-hop0"
    seen_upstream_headers: list[dict[str, str]] = []

    async def _handler(
        req: h11.Request,
        body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        del body
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        seen_upstream_headers.append(hdrs)
        _send_json_response(
            writer,
            conn,
            {
                "id": "msg_hop",
                "model": "claude-sonnet-4-5",
                "usage": {"input_tokens": 40, "output_tokens": 15},
            },
        )

    try:
        async with _MockHTTPUpstream(_handler) as upstream:
            # Hop 1: static-secret-gateway listening on UDS (Host: localhost) with brokered_placeholder
            hop1_cfg = ReverseProxyConfig(
                upstream_base_url=upstream.base_url,
                provider_prefixes=("/anthropic",),
                auth_mode="static_secret",
                swap_mode="brokered_placeholder",
                auth_inject_header="x-api-key",
                auth_inject_prefix="",
                listen_uds_path=uds_path,
                uds_expected_host="localhost",
                driver="static-secret-gateway",
                gateway_id="egress-static",
                hop_index=1,
            )
            async with ReverseProxyServer(hop1_cfg, StaticTokenProvider(real_upstream_secret)) as hop1:
                hop1_sess_b = hop1.register_session("sess-b")

                # Hop 0: policy-proxy with url=None, auth.mode="none", empty provider_prefixes,
                # UDS upstream_override, rpm_policy, and ledger built via from_gateway_profile!
                pp_profile: GatewayProfile = gateway_config.parse_gateway_profile(
                    "local-policy",
                    {
                        "driver": "policy-proxy",
                        "url": None,
                        "auth": {"mode": "none"},
                        "rpm_policy": {
                            "default_rpm": 2,
                            "tz": "UTC",
                            "on_limit": "refuse_429",
                        },
                        "telemetry_sink": {"enabled": True},
                    },
                )
                hop0_cfg = ReverseProxyConfig.from_gateway_profile(
                    pp_profile,
                    upstream_override=UpstreamOverride(
                        transport="uds",
                        endpoint=str(uds_path),
                        host_header="localhost",
                        cap_header_name="X-Csk-Cap",
                        cap_secret=hop1.capability,
                    ),
                    csk_home=csk_home,
                    hop_index=0,
                    launch_id="launch-default",
                    profile_name="root-prof",
                    harness_name="claude_code",
                )
                assert hop0_cfg.upstream_base_url is None
                assert hop0_cfg.driver == "policy-proxy"
                assert hop0_cfg.auth_mode == "none"
                assert hop0_cfg.ledger is not None

                # policy-proxy works cleanly with token_provider=None!
                async with ReverseProxyServer(hop0_cfg) as hop0:
                    # Register a distinct second session with its own upstream_cap_secret & telemetry tags
                    hop0_sess_b = hop0.register_session(
                        "sess-b",
                        upstream_cap_secret=hop1_sess_b.cap,
                        profile="team-prof",
                        slot_tag="slot-b",
                        harness="codex_cli",
                        launch_id="launch-b",
                    )

                    req_body = b'{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"ping"}]}'

                    # Session default -> Hop 0 -> Hop 1 default session (uses hop1.placeholders)
                    st1, _, _ = await _raw_tcp_http(
                        hop0.port,
                        _build_post_request(
                            hop0.port,
                            "/anthropic/v1/messages",
                            hop0.capability,
                            req_body,
                            extra_headers=[("x-api-key", hop1.placeholders["/anthropic"])],
                        ),
                    )
                    assert st1 == 200

                    # Session B -> Hop 0 -> Hop 1 session B (uses hop1_sess_b.placeholders & upstream_cap_secret!)
                    st2, _, _ = await _raw_tcp_http(
                        hop0.port,
                        _build_post_request(
                            hop0.port,
                            "/anthropic/v1/messages",
                            hop0_sess_b.cap,
                            req_body,
                            extra_headers=[("x-api-key", hop1_sess_b.placeholders["/anthropic"])],
                        ),
                    )
                    assert st2 == 200

                    # 3rd request hits Hop 0's default_rpm=2 -> 429 BEFORE reaching Hop 1 or upstream!
                    st3, hdr3, _ = await _raw_tcp_http(
                        hop0.port,
                        _build_post_request(
                            hop0.port,
                            "/anthropic/v1/messages",
                            hop0_sess_b.cap,
                            req_body,
                            extra_headers=[("x-api-key", hop1_sess_b.placeholders["/anthropic"])],
                        ),
                    )
                    assert st3 == 429
                    assert int(hdr3["retry-after"]) >= 1
                    assert upstream.received_count == 2

                # Upstream received ONLY the real secret from Hop 1 (and no X-Csk-Cap)
                assert len(seen_upstream_headers) == 2
                for hdrs in seen_upstream_headers:
                    assert hdrs.get("x-api-key") == real_upstream_secret
                    assert "x-csk-cap" not in hdrs

                # Ledger recorded all 3 requests with accurate per-session attribution & zero real secrets
                ledger_path = csk_home / DEFAULT_LEDGER_REL_PATH
                raw_text = ledger_path.read_text(encoding="utf-8")
                assert real_upstream_secret not in raw_text
                assert hop1.capability not in raw_text
                assert hop1_sess_b.cap not in raw_text

                recs = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
                assert len(recs) == 3
                assert recs[0]["profile"] == "root-prof"
                assert recs[0]["slot_tag"] is None
                assert recs[0]["harness"] == "claude_code"
                assert recs[0]["gateway_id"] == "local-policy"
                assert recs[0]["hop_index"] == 0
                assert recs[0]["input_tokens"] == 40
                assert recs[0]["output_tokens"] == 15

                assert recs[1]["session_id"] == "sess-b"
                assert recs[1]["profile"] == "team-prof"
                assert recs[1]["slot_tag"] == "slot-b"
                assert recs[1]["harness"] == "codex_cli"
                assert recs[1]["launch_id"] == "launch-b"
                assert recs[1]["http_status"] == 200

                assert recs[2]["session_id"] == "sess-b"
                assert recs[2]["http_status"] == 429
                assert recs[2]["rate_limited"] is True
                assert recs[2]["refusal_code"] == "gateway_rpm_limited"
    finally:
        with contextlib.suppress(OSError):
            uds_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            uds_dir.rmdir()


# ---------------------------------------------------------------------------
# 5. Usage Query Aggregation (--since & --by model|profile|slot|gateway)
# ---------------------------------------------------------------------------


def test_query_usage_since_filters_and_group_by_dimensions(tmp_path: Path) -> None:
    ledger_path = tmp_path / "telemetry" / "gateway-usage.jsonl"

    # Missing ledger file returns clean zeroed result
    empty = query_usage(ledger_path, since="24h", group_by="model")
    assert empty["totals"]["requests"] == 0
    assert empty["groups"] == []

    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    ledger = GatewayUsageLedger(ledger_path, csk_home=tmp_path)

    sample_records = [
        # 10 days ago (excluded by 7d and 24h)
        GatewayUsageRecord(
            ts_utc="2026-12-04T11:00:00.000Z",
            session_id="s-old",
            profile="personal",
            slot_tag=None,
            gateway_id="gw-a",
            model="claude-sonnet-4-5",
            http_status=200,
            input_tokens=1000,
            output_tokens=500,
            cache_read_tokens=200,
            cache_write_tokens=100,
            latency_ms=300,
        ),
        # 3 days ago (included by 7d and 2026-12-10, excluded by 24h)
        GatewayUsageRecord(
            ts_utc="2026-12-11T08:30:00.000Z",
            session_id="s-mid",
            profile="work",
            slot_tag="feat-1",
            gateway_id="gw-a",
            model="gpt-4o",
            http_status=200,
            input_tokens=400,
            output_tokens=120,
            cache_read_tokens=80,
            cache_write_tokens=None,
            latency_ms=150,
        ),
        # 2 hours ago (included by 24h, 7d, 2026-12-14)
        GatewayUsageRecord(
            ts_utc="2026-12-14T10:00:00.000Z",
            session_id="s-new-1",
            profile="work",
            slot_tag="feat-1",
            gateway_id="gw-b",
            model="claude-sonnet-4-5",
            http_status=200,
            input_tokens=250,
            output_tokens=75,
            cache_read_tokens=50,
            cache_write_tokens=25,
            latency_ms=90,
        ),
        # 1 hour ago, rate-limited 429
        GatewayUsageRecord(
            ts_utc="2026-12-14T11:00:00.000Z",
            session_id="s-new-2",
            profile="work",
            slot_tag="feat-2",
            gateway_id="gw-b",
            model="claude-sonnet-4-5",
            http_status=429,
            input_tokens=None,
            output_tokens=None,
            latency_ms=5,
            rate_limited=True,
            refusal_code="gateway_rpm_limited",
        ),
    ]
    for rec in sample_records:
        ledger.append(rec)

    # Append a malformed line to verify graceful skipping
    with open(ledger_path, "a", encoding="utf-8") as handle:
        handle.write("{corrupt-json-line\n")

    # --since 24h --by model
    q_24h = query_usage(ledger_path, since="24h", group_by="model", now_utc=now)
    assert q_24h["skipped_malformed_lines"] == 1
    assert q_24h["totals"] == {
        "requests": 2,
        "rate_limited": 1,
        "refused": 1,
        "input_tokens": 250,
        "output_tokens": 75,
        "cache_read_tokens": 50,
        "cache_write_tokens": 25,
    }
    assert q_24h["groups"] == [
        {
            "key": "claude-sonnet-4-5",
            "requests": 2,
            "rate_limited": 1,
            "refused": 1,
            "input_tokens": 250,
            "output_tokens": 75,
            "cache_read_tokens": 50,
            "cache_write_tokens": 25,
        }
    ]

    # --since 7d --by model
    q_7d = query_usage(ledger_path, since="7d", group_by="model", now_utc=now)
    assert q_7d["totals"]["requests"] == 3
    assert q_7d["totals"]["input_tokens"] == 650
    assert q_7d["totals"]["output_tokens"] == 195
    assert [g["key"] for g in q_7d["groups"]] == ["claude-sonnet-4-5", "gpt-4o"]

    # --since YYYY-MM-DD --by slot
    q_date_slot = query_usage(ledger_path, since="2026-12-11", group_by="slot", now_utc=now)
    assert [g["key"] for g in q_date_slot["groups"]] == ["feat-1", "feat-2"]
    assert q_date_slot["groups"][0]["requests"] == 2
    assert q_date_slot["groups"][0]["input_tokens"] == 650
    assert q_date_slot["groups"][1]["rate_limited"] == 1

    # All records --by profile
    q_prof = query_usage(ledger_path, since=None, group_by="profile", now_utc=now)
    assert [g["key"] for g in q_prof["groups"]] == ["personal", "work"]
    assert q_prof["groups"][0]["input_tokens"] == 1000
    assert q_prof["groups"][1]["requests"] == 3

    # Full ISO-8601 --since --by gateway
    q_iso_gw = query_usage(
        ledger_path,
        since="2026-12-11T08:30:00Z",
        group_by="gateway",
        now_utc=now,
    )
    assert [g["key"] for g in q_iso_gw["groups"]] == ["gw-a", "gw-b"]
    assert q_iso_gw["groups"][0]["requests"] == 1
    assert q_iso_gw["groups"][1]["requests"] == 2
    assert q_iso_gw["groups"][1]["rate_limited"] == 1

    # parse_since_utc relative units
    assert parse_since_utc("24h", now_utc=now) == now - timedelta(hours=24)
    assert parse_since_utc("7d", now_utc=now) == now - timedelta(days=7)
    assert parse_since_utc("2026-12-14", now_utc=now) == datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc)

    # Invalid group_by & invalid since raise typed GatewayLedgerError
    with pytest.raises(GatewayLedgerError) as e_gb:
        query_usage(ledger_path, group_by="invalid_dim")
    assert e_gb.value.code == "gateway_ledger_invalid_query"

    with pytest.raises(GatewayLedgerError) as e_since:
        query_usage(ledger_path, since="yesterday")
    assert e_since.value.code == "gateway_ledger_invalid_query"
