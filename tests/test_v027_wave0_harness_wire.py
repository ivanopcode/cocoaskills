"""Integration and security tests for brokered placeholder harness delivery,
custody tier enforcement, sandboxed_bypass / hardened destructive-bypass guards,
and standalone policy-proxy refusals.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any

import h11
import pytest

from csk import (
    agent_env,
    agent_run,
    cli,
    config,
    exit_codes,
    gateway_config,
    gateway_keychain,
    gateway_proxy,
    gateway_sidecar,
    launch_defaults,
    model_backend,
    station_runtime,
)


def _async_test(fn: Any) -> Any:
    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapped


class _RawHTTPUpstream:
    """Minimal raw HTTP/1.1 upstream server built on h11 for end-to-end proxy verification."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _RawHTTPUpstream:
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
            hdrs = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in req.headers.raw_items()
            }
            self.requests.append(
                (req.method.decode("ascii"), req.target.decode("ascii"), hdrs, bytes(body))
            )
            await self._handler(req, hdrs, bytes(body), writer, conn)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()


async def _raw_http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        if body:
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
        writer.write(raw)
        await writer.drain()
        chunks: list[bytes] = []
        while True:
            chunk = await reader.read(65_536)
            if not chunk:
                break
            chunks.append(chunk)
        full = b"".join(chunks)
        head, _, rest = full.partition(b"\r\n\r\n")
        head_lines = head.split(b"\r\n")
        status = int(head_lines[0].split(b" ")[1])
        resp_hdrs: dict[str, str] = {}
        for line in head_lines[1:]:
            hk, _, hv = line.partition(b":")
            resp_hdrs[hk.decode("latin-1").strip().lower()] = hv.decode("latin-1").strip()
        if resp_hdrs.get("transfer-encoding", "").lower() == "chunked":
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
            return status, resp_hdrs, bytes(decoded)
        return status, resp_hdrs, rest
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()


def _c_values(argv: list[str]) -> list[str]:
    out: list[str] = []
    for idx, tok in enumerate(argv):
        if tok == "-c" and idx + 1 < len(argv):
            out.append(argv[idx + 1])
    return out


def _brokered_gateway_profile(
    gateway_id: str = "brokered-gw",
    *,
    url: str = "https://gateway.corp.example",
    provider_prefixes: dict[str, str] | None = None,
    prefix_headers: dict[str, str] | None = None,
    prefix_inject_prefixes: dict[str, str] | None = None,
) -> gateway_config.GatewayProfile:
    raw_auth: dict[str, Any] = {
        "mode": "static_secret",
        "swap_mode": "brokered_placeholder",
        "inject_header": "Authorization",
        "inject_prefix": "Bearer ",
    }
    if prefix_headers is not None:
        raw_auth["prefix_headers"] = prefix_headers
    if prefix_inject_prefixes is not None:
        raw_auth["prefix_inject_prefixes"] = prefix_inject_prefixes
    raw: dict[str, Any] = {
        "driver": "static-secret-gateway",
        "url": url,
        "auth": raw_auth,
    }
    if provider_prefixes is not None:
        raw["provider_prefixes"] = provider_prefixes
    return gateway_config.parse_gateway_profile(gateway_id, raw)


def _setup_managed_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    config_doc: dict[str, Any],
    profile_name: str = "dev",
    harnesses: tuple[str, ...] = ("claude_code", "codex_cli", "pi", "opencode"),
    providers: dict[str, Any] | None = None,
    system_doc: dict[str, Any] | None = None,
) -> tuple[Path, Path, dict[str, Path]]:
    tmp_path.mkdir(parents=True, mode=0o700, exist_ok=True)
    home = tmp_path / "csk-home"
    home.mkdir(parents=True, mode=0o700, exist_ok=True)
    skills_root = tmp_path / "skills"
    skills_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    user_home = tmp_path / "user-home"
    user_home.mkdir(parents=True, mode=0o700, exist_ok=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, mode=0o755, exist_ok=True)

    exe_names = {
        "claude_code": "claude",
        "codex_cli": "codex",
        "pi": "pi",
        "opencode": "opencode",
    }
    exe_paths: dict[str, Path] = {}
    for h in harnesses:
        exe = bin_dir / exe_names[h]
        if h == "opencode":
            exe.write_text("#!/bin/sh\necho 1.18.30\n", encoding="utf-8")
        else:
            exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        exe.chmod(0o755)
        exe_paths[h] = exe

    cfg_path = home / "config.json"
    install_cfg = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
    }
    cfg_path.write_text(json.dumps(install_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)

    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    monkeypatch.delenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", raising=False)

    prof_src = tmp_path / f"profile-{profile_name}"
    prof_src.mkdir(mode=0o700, exist_ok=True)
    ctx: dict[str, Any] = {
        "schema_version": 1,
        "name": profile_name,
        "version": "1.0.0",
    }
    ctx_path = prof_src / "agent-context.json"
    ctx_path.write_text(json.dumps(ctx, indent=2) + "\n", encoding="utf-8")
    models_path: Path | None = None
    if providers is not None:
        models_path = prof_src / "agent-models.json"
        models_path.write_text(
            json.dumps({"schema_version": 1, "providers": providers}, indent=2) + "\n",
            encoding="utf-8",
        )
    if os.name == "posix":
        os.chmod(home, 0o700)
        os.chmod(prof_src, 0o700)
        os.chmod(ctx_path, 0o600)
        if models_path is not None:
            os.chmod(models_path, 0o600)
    assert cli.main(["profile", "install", str(prof_src)]) == cli.EXIT_OK
    for h in harnesses:
        agent_env.resolve_environment(home, h, profile_name, repair=True)

    full_cfg = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
        **config_doc,
    }
    cfg_path.write_text(json.dumps(full_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)

    if system_doc is not None:
        sys_dir = tmp_path / "sys-policy"
        sys_dir.mkdir(mode=0o700, exist_ok=True)
        sys_path = sys_dir / "system-config.json"
        sys_path.write_text(json.dumps(system_doc, indent=2) + "\n", encoding="utf-8")
        sys_path.chmod(0o600)
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))
        monkeypatch.setenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", "1")
    return home, cfg_path, exe_paths


# ---------------------------------------------------------------------------
# 1. Claude Code brokered_placeholder delivery + end-to-end ReverseProxyServer
# ---------------------------------------------------------------------------


@_async_test
async def test_claude_code_brokered_placeholder_end_to_end_and_env_scrubbing(
    tmp_path: Path,
) -> None:
    real_anthropic_secret = "sk-ant-real-secret-998877665544"
    real_openai_secret = "sk-openai-real-secret-11223344"

    async def upstream_handler(
        req: h11.Request,
        hdrs: dict[str, str],
        _body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        # Echo back a response attempting to leak the secret to verify KMP redaction too.
        resp_body = json.dumps(
            {
                "ok": True,
                "path": req.target.decode("ascii"),
                "saw_x_api_key": hdrs.get("x-api-key"),
                "leaked": real_anthropic_secret,
            }
        ).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(resp_body)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=resp_body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    gw = _brokered_gateway_profile(
        provider_prefixes={"anthropic": "/anthropic", "openai": "/openai"},
        prefix_headers={"/anthropic": "x-api-key", "/openai": "Authorization"},
        prefix_inject_prefixes={"/anthropic": "", "/openai": "Bearer "},
    )

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        wire_hdrs = model_backend.expected_placeholder_wire_headers("claude_code", gw)
        assert wire_hdrs == {"/anthropic": "authorization"}
        proxy_cfg = gateway_proxy.ReverseProxyConfig.from_gateway_profile(
            gw,
            prefix_wire_headers=wire_hdrs,
        )
        # Point upstream at local test HTTP server.
        proxy_cfg = gateway_proxy.ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=proxy_cfg.provider_prefixes,
            capability_header=proxy_cfg.capability_header,
            auth_mode="static_secret",
            auth_inject_header=proxy_cfg.auth_inject_header,
            auth_inject_prefix=proxy_cfg.auth_inject_prefix,
            swap_mode="brokered_placeholder",
            prefix_wire_headers=proxy_cfg.prefix_wire_headers,
            prefix_inject_headers=proxy_cfg.prefix_inject_headers,
        )
        provider = gateway_proxy.StaticTokenProvider(
            real_anthropic_secret,
            prefix_secrets={
                "/anthropic": real_anthropic_secret,
                "/openai": real_openai_secret,
            },
        )
        async with gateway_proxy.ReverseProxyServer(proxy_cfg, provider) as proxy:
            session = gateway_sidecar.GatewaySession(
                session_id="sess-claude",
                gateway_id=gw.id,
                idempotency_token="tok-claude",
                holder_pid=os.getpid(),
                proxy_port=proxy.port,
                proxy_url=proxy.base_url,
                capability_header=proxy.capability_header,
                proxy_cap=proxy.capability,
                connect_port=None,
                connect_url=None,
                connect_cap=None,
                connect_auth_mode="none",
                sidecar_pid=os.getpid(),
                state="bound",
                placeholders=proxy.placeholders,
                placeholder_wire_headers=proxy.placeholder_wire_headers,
                swap_mode=proxy.swap_mode,
            )
            binding = model_backend.GatewaySessionBinding.from_session(
                gw,
                session,
                session_dir=tmp_path / "session",
            )
            ambient_env = {
                "HOME": str(tmp_path),
                "ANTHROPIC_API_KEY": "sk-ant-ambient-MUST-BE-SCRUBBED",
                "ANTHROPIC_AUTH_TOKEN": "stale-ambient-token",
                "CLAUDE_CODE_OAUTH_TOKEN": "oauth-ambient-MUST-BE-SCRUBBED",
            }
            adapted = model_backend.bind_model_backend(
                "claude_code",
                ["/usr/bin/claude"],
                ambient_env,
                gateway_binding=binding,
            )
            try:
                assert adapted.env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
                assert adapted.env["ANTHROPIC_BASE_URL"] == f"{proxy.base_url}/anthropic"
                assert adapted.env["ANTHROPIC_CUSTOM_HEADERS"] == f"X-Csk-Cap: {proxy.capability}"
                assert adapted.env["ANTHROPIC_AUTH_TOKEN"] == proxy.placeholders["/anthropic"]
                assert adapted.env["ANTHROPIC_AUTH_TOKEN"].startswith("csk-ph-")
                assert "ANTHROPIC_API_KEY" not in adapted.env
                assert "CLAUDE_CODE_OAUTH_TOKEN" not in adapted.env
                assert "ANTHROPIC_API_KEY" in adapted.unset_env
                assert real_anthropic_secret not in json.dumps(adapted.env)
                assert adapted.settings_path is not None
                assert real_anthropic_secret not in adapted.settings_path.read_text(encoding="utf-8")

                # Simulate Claude Code's exact wire request from adapted env vars.
                cap_k, _, cap_v = adapted.env["ANTHROPIC_CUSTOM_HEADERS"].partition(":")
                st, _, body = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/anthropic/v1/messages",
                    {
                        cap_k.strip(): cap_v.strip(),
                        "Authorization": f"Bearer {adapted.env['ANTHROPIC_AUTH_TOKEN']}",
                        "Content-Type": "application/json",
                    },
                    b'{"model":"claude-sonnet-4-6"}',
                )
                assert st == 200
                # Real secret never echoed back (KMP redacted).
                assert real_anthropic_secret.encode("utf-8") not in body
                assert b"[REDACTED]" in body
                # Upstream saw ONLY real Anthropic secret and ZERO placeholders/cap headers.
                _, up_path, up_hdrs, _ = upstream.requests[-1]
                assert up_path == "/anthropic/v1/messages"
                assert up_hdrs.get("x-api-key") == real_anthropic_secret
                assert "authorization" not in up_hdrs
                assert "x-csk-cap" not in up_hdrs

                # Cross-prefix reuse (/openai placeholder on /anthropic) -> 403 Forbidden.
                st_cross, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/anthropic/v1/messages",
                    {
                        cap_k.strip(): cap_v.strip(),
                        "Authorization": f"Bearer {proxy.placeholders['/openai']}",
                    },
                    b"{}",
                )
                assert st_cross == 403
            finally:
                adapted.cleanup()


def test_claude_code_brokered_placeholder_root_fallback_and_missing_refusal(tmp_path: Path) -> None:
    gw_root = _brokered_gateway_profile(provider_prefixes={})
    ph_root = gateway_proxy.mint_brokered_placeholder()
    binding_ok = model_backend.GatewaySessionBinding(
        gateway=gw_root,
        proxy_port=43101,
        proxy_cap="a" * 64,
        swap_mode="brokered_placeholder",
        placeholders={"/": ph_root},
        placeholder_wire_headers={"/": "authorization"},
        session_dir=tmp_path / "sess-root",
    )
    adapted = model_backend.bind_model_backend(
        "claude_code",
        ["/usr/bin/claude"],
        {"ANTHROPIC_API_KEY": "sk-ant-ambient"},
        gateway_binding=binding_ok,
    )
    try:
        assert adapted.env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:43101"
        assert adapted.env["ANTHROPIC_AUTH_TOKEN"] == ph_root
        assert "ANTHROPIC_API_KEY" not in adapted.env
    finally:
        adapted.cleanup()

    # Live brokered_placeholder binding with missing placeholders fails closed.
    binding_missing = model_backend.GatewaySessionBinding(
        gateway=gw_root,
        proxy_port=43101,
        proxy_cap="a" * 64,
        swap_mode="brokered_placeholder",
        placeholders={},
        session_dir=tmp_path / "sess-missing",
    )
    with pytest.raises(model_backend.ModelBackendError) as exc_info:
        model_backend.bind_model_backend(
            "claude_code",
            ["/usr/bin/claude"],
            {},
            gateway_binding=binding_missing,
        )
    assert exc_info.value.code == "gateway_session_required"


# ---------------------------------------------------------------------------
# 2. Codex CLI brokered_placeholder delivery + end-to-end ReverseProxyServer
# ---------------------------------------------------------------------------


@_async_test
async def test_codex_cli_brokered_placeholder_end_to_end_and_env_scrubbing(
    tmp_path: Path,
) -> None:
    real_openai_secret = "sk-openai-real-secret-776655443322"
    real_anthropic_secret = "sk-ant-real-secret-11009988"

    async def upstream_handler(
        req: h11.Request,
        hdrs: dict[str, str],
        _body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        resp_body = json.dumps({"ok": True, "path": req.target.decode("ascii")}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(resp_body)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=resp_body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    gw = _brokered_gateway_profile(
        provider_prefixes={
            "openai": "/openai",
            "chatgpt_codex": "/chatgpt-codex",
            "anthropic": "/anthropic",
        },
        prefix_headers={"/openai": "Authorization", "/anthropic": "x-api-key"},
        prefix_inject_prefixes={"/openai": "Bearer ", "/anthropic": ""},
    )

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        wire_hdrs = model_backend.expected_placeholder_wire_headers("codex_cli", gw)
        proxy_cfg = gateway_proxy.ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/openai", "/chatgpt-codex", "/anthropic"),
            auth_mode="static_secret",
            auth_inject_header="Authorization",
            auth_inject_prefix="Bearer ",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=tuple(sorted(wire_hdrs.items())),
            prefix_inject_headers=(
                ("/anthropic", "x-api-key", ""),
                ("/openai", "Authorization", "Bearer "),
            ),
        )
        provider = gateway_proxy.StaticTokenProvider(
            real_openai_secret,
            prefix_secrets={"/openai": real_openai_secret, "/anthropic": real_anthropic_secret},
        )
        async with gateway_proxy.ReverseProxyServer(proxy_cfg, provider) as proxy:
            session = gateway_sidecar.GatewaySession(
                session_id="sess-codex",
                gateway_id=gw.id,
                idempotency_token="tok-codex",
                holder_pid=os.getpid(),
                proxy_port=proxy.port,
                proxy_url=proxy.base_url,
                capability_header=proxy.capability_header,
                proxy_cap=proxy.capability,
                connect_port=None,
                connect_url=None,
                connect_cap=None,
                connect_auth_mode="none",
                sidecar_pid=os.getpid(),
                state="bound",
                placeholders=proxy.placeholders,
                placeholder_wire_headers=proxy.placeholder_wire_headers,
                swap_mode=proxy.swap_mode,
            )
            binding = model_backend.GatewaySessionBinding.from_session(
                gw,
                session,
                auth_mode="subscription",
                session_dir=tmp_path / "sess-codex",
            )
            adapted = model_backend.bind_model_backend(
                "codex_cli",
                ["/usr/bin/codex"],
                {
                    "OPENAI_API_KEY": "sk-openai-ambient-MUST-BE-SCRUBBED",
                    "CODEX_API_KEY": "sk-codex-ambient-MUST-BE-SCRUBBED",
                },
                gateway_binding=binding,
                codex_help_probe=lambda _exe: "",
            )
            c_vals = _c_values(adapted.argv)
            assert 'model_provider="csk_gateway"' in c_vals
            assert f'model_providers.csk_gateway.base_url="{proxy.base_url}/openai"' in c_vals
            assert "model_providers.csk_gateway.requires_openai_auth=false" in c_vals
            assert 'model_providers.csk_gateway.env_key="CSK_GATEWAY_PLACEHOLDER_KEY"' in c_vals
            assert 'model_providers.csk_gateway.env_http_headers={"X-Csk-Cap"="CSK_GATEWAY_CAP"}' in c_vals
            assert adapted.env["CSK_GATEWAY_CAP"] == proxy.capability
            assert adapted.env["CSK_GATEWAY_PLACEHOLDER_KEY"] == proxy.placeholders["/openai"]
            assert "OPENAI_API_KEY" not in adapted.env
            assert "CODEX_API_KEY" not in adapted.env
            assert "OPENAI_API_KEY" in adapted.unset_env

            # Simulate Codex CLI's wire request using env_key + env_http_headers.
            st, _, _ = await _raw_http_request(
                proxy.port,
                "POST",
                "/openai/responses",
                {
                    "X-Csk-Cap": adapted.env["CSK_GATEWAY_CAP"],
                    "Authorization": f"Bearer {adapted.env['CSK_GATEWAY_PLACEHOLDER_KEY']}",
                    "Content-Type": "application/json",
                },
                b'{"model":"gpt-5.4"}',
            )
            assert st == 200
            _, up_path, up_hdrs, _ = upstream.requests[-1]
            assert up_path == "/openai/responses"
            assert up_hdrs.get("authorization") == f"Bearer {real_openai_secret}"
            assert "x-csk-cap" not in up_hdrs

            # Reusing /anthropic placeholder on /openai -> 403 Forbidden.
            st_bad, _, _ = await _raw_http_request(
                proxy.port,
                "POST",
                "/openai/responses",
                {
                    "X-Csk-Cap": adapted.env["CSK_GATEWAY_CAP"],
                    "Authorization": f"Bearer {proxy.placeholders['/anthropic']}",
                },
                b"{}",
            )
            assert st_bad == 403


def test_codex_cli_brokered_placeholder_fallbacks_and_mapped_provider(tmp_path: Path) -> None:
    # /codex fallback when /openai absent, /chatgpt_codex fallback, and / root fallback.
    for prefixes, expected_suffix, ph_key in (
        ({"codex": "/codex"}, "/codex", "/codex"),
        ({"chatgpt_codex": "/chatgpt-codex"}, "/chatgpt-codex", "/chatgpt-codex"),
        ({}, "", "/"),
    ):
        gw = _brokered_gateway_profile(provider_prefixes=prefixes)
        ph = gateway_proxy.mint_brokered_placeholder()
        binding = model_backend.GatewaySessionBinding(
            gateway=gw,
            proxy_port=43201,
            proxy_cap="b" * 64,
            swap_mode="brokered_placeholder",
            placeholders={ph_key: ph},
            session_dir=tmp_path / f"codex-{ph_key.strip('/') or 'root'}",
        )
        adapted = model_backend.bind_model_backend(
            "codex_cli",
            ["/usr/bin/codex"],
            {"OPENAI_API_KEY": "sk-ambient"},
            gateway_binding=binding,
            codex_help_probe=lambda _exe: "",
        )
        c_vals = _c_values(adapted.argv)
        assert f'model_providers.csk_gateway.base_url="http://127.0.0.1:43201{expected_suffix}"' in c_vals
        assert "model_providers.csk_gateway.requires_openai_auth=false" in c_vals
        assert 'model_providers.csk_gateway.env_key="CSK_GATEWAY_PLACEHOLDER_KEY"' in c_vals
        assert adapted.env["CSK_GATEWAY_PLACEHOLDER_KEY"] == ph
        assert "OPENAI_API_KEY" not in adapted.env

    # Mapped profile provider under brokered_placeholder: real env var scrubbed, placeholder bound.
    gw_or = _brokered_gateway_profile(provider_prefixes={"openrouter": "/openrouter"})
    ph_or = gateway_proxy.mint_brokered_placeholder()
    binding_or = model_backend.GatewaySessionBinding(
        gateway=gw_or,
        proxy_port=43202,
        proxy_cap="c" * 64,
        swap_mode="brokered_placeholder",
        placeholders={"/openrouter": ph_or},
        session_dir=tmp_path / "codex-or",
    )
    adapted_or = model_backend.bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex"],
        {"CORP_OR_KEY": "sk-or-real-MUST-BE-SCRUBBED"},
        gateway_binding=binding_or,
        profile_providers={
            "codex_cli": {
                "corp_or": {
                    "endpoint": "https://openrouter.ai/api/v1",
                    "env_name": "CORP_OR_KEY",
                    "models": ["openai/gpt-5.4"],
                }
            }
        },
        selected_provider="corp_or",
        codex_help_probe=lambda _exe: "",
    )
    c_vals_or = _c_values(adapted_or.argv)
    assert 'model_provider="corp_or"' in c_vals_or
    assert 'model_providers.corp_or.env_key="CSK_GATEWAY_PLACEHOLDER_KEY"' in c_vals_or
    assert adapted_or.env["CSK_GATEWAY_PLACEHOLDER_KEY"] == ph_or
    assert "CORP_OR_KEY" not in adapted_or.env


# ---------------------------------------------------------------------------
# 3. pi brokered_placeholder delivery + end-to-end ReverseProxyServer
# ---------------------------------------------------------------------------


@_async_test
async def test_pi_brokered_placeholder_models_json_end_to_end_and_scrubbing(
    tmp_path: Path,
) -> None:
    real_anthropic_secret = "sk-ant-pi-real-secret-554433"
    real_openai_secret = "sk-openai-pi-real-secret-998877"
    real_openrouter_secret = "sk-or-pi-real-secret-112233"

    async def upstream_handler(
        req: h11.Request,
        _hdrs: dict[str, str],
        _body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        resp_body = json.dumps({"ok": True, "path": req.target.decode("ascii")}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(resp_body)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=resp_body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    gw = _brokered_gateway_profile(
        provider_prefixes={
            "anthropic": "/anthropic",
            "openai": "/openai",
            "openrouter": "/openrouter",
        },
        prefix_headers={
            "/anthropic": "x-api-key",
            "/openai": "Authorization",
            "/openrouter": "Authorization",
        },
        prefix_inject_prefixes={
            "/anthropic": "",
            "/openai": "Bearer ",
            "/openrouter": "Bearer ",
        },
    )

    pi_home = tmp_path / "pi-home"
    pi_state = tmp_path / "pi-state"
    pi_home.mkdir(mode=0o700)
    pi_state.mkdir(mode=0o700)

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        wire_hdrs = model_backend.expected_placeholder_wire_headers("pi", gw)
        assert wire_hdrs == {
            "/anthropic": "x-api-key",
            "/openai": "authorization",
            "/openrouter": "authorization",
        }
        proxy_cfg = gateway_proxy.ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic", "/openai", "/openrouter"),
            auth_mode="static_secret",
            auth_inject_header="Authorization",
            auth_inject_prefix="Bearer ",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=tuple(sorted(wire_hdrs.items())),
            prefix_inject_headers=(
                ("/anthropic", "x-api-key", ""),
                ("/openai", "Authorization", "Bearer "),
                ("/openrouter", "Authorization", "Bearer "),
            ),
        )
        provider = gateway_proxy.StaticTokenProvider(
            real_openai_secret,
            prefix_secrets={
                "/anthropic": real_anthropic_secret,
                "/openai": real_openai_secret,
                "/openrouter": real_openrouter_secret,
            },
        )
        async with gateway_proxy.ReverseProxyServer(proxy_cfg, provider) as proxy:
            session = gateway_sidecar.GatewaySession(
                session_id="sess-pi",
                gateway_id=gw.id,
                idempotency_token="tok-pi",
                holder_pid=os.getpid(),
                proxy_port=proxy.port,
                proxy_url=proxy.base_url,
                capability_header=proxy.capability_header,
                proxy_cap=proxy.capability,
                connect_port=None,
                connect_url=None,
                connect_cap=None,
                connect_auth_mode="none",
                sidecar_pid=os.getpid(),
                state="bound",
                placeholders=proxy.placeholders,
                placeholder_wire_headers=proxy.placeholder_wire_headers,
                swap_mode=proxy.swap_mode,
            )
            binding = model_backend.GatewaySessionBinding.from_session(
                gw,
                session,
                session_dir=tmp_path / "sess-pi",
            )
            adapted = model_backend.bind_model_backend(
                "pi",
                ["/usr/bin/pi"],
                {
                    "ANTHROPIC_API_KEY": "sk-ant-ambient-MUST-SCRUB",
                    "OPENAI_API_KEY": "sk-openai-ambient-MUST-SCRUB",
                    "OPENROUTER_API_KEY": "sk-or-ambient-MUST-SCRUB",
                    "GEMINI_API_KEY": "sk-gem-ambient-MUST-SCRUB",
                },
                home=pi_home,
                state_dir=pi_state,
                gateway_binding=binding,
                pi_providers_probe=lambda _exe: (),
            )
            try:
                models_file = pi_home / "models.json"
                assert models_file.is_file()
                if os.name == "posix":
                    assert stat.S_IMODE(models_file.stat().st_mode) == 0o400
                raw_models_text = models_file.read_text(encoding="utf-8")
                for secret_val in (real_anthropic_secret, real_openai_secret, real_openrouter_secret):
                    assert secret_val not in raw_models_text
                    assert secret_val not in json.dumps(adapted.env)
                for amb in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "GEMINI_API_KEY"):
                    assert amb not in adapted.env

                models_doc = json.loads(raw_models_text)
                provs = models_doc["providers"]
                assert provs["anthropic"]["apiKey"] == proxy.placeholders["/anthropic"]
                assert provs["openai"]["apiKey"] == proxy.placeholders["/openai"]
                assert provs["openai-codex"]["apiKey"] == proxy.placeholders["/openai"]
                assert provs["openrouter"]["apiKey"] == proxy.placeholders["/openrouter"]
                assert provs["anthropic"]["apiKey"] != provs["openai"]["apiKey"]
                assert provs["google"]["disabled"] is True

                # End-to-end wire calls from models.json + CSK_GATEWAY_CAP.
                st_ant, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/anthropic/v1/messages",
                    {
                        "X-Csk-Cap": adapted.env["CSK_GATEWAY_CAP"],
                        "x-api-key": provs["anthropic"]["apiKey"],
                    },
                    b"{}",
                )
                assert st_ant == 200
                assert upstream.requests[-1][2].get("x-api-key") == real_anthropic_secret
                assert "authorization" not in upstream.requests[-1][2]

                st_oa, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/openai/responses",
                    {
                        "X-Csk-Cap": adapted.env["CSK_GATEWAY_CAP"],
                        "Authorization": f"Bearer {provs['openai']['apiKey']}",
                    },
                    b"{}",
                )
                assert st_oa == 200
                assert upstream.requests[-1][2].get("authorization") == f"Bearer {real_openai_secret}"

                # Cross-prefix reuse (anthropic apiKey sent to /openai) -> 403 Forbidden.
                st_cross, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/openai/responses",
                    {
                        "X-Csk-Cap": adapted.env["CSK_GATEWAY_CAP"],
                        "Authorization": f"Bearer {provs['anthropic']['apiKey']}",
                    },
                    b"{}",
                )
                assert st_cross == 403
            finally:
                adapted.cleanup()
            assert not (pi_home / "models.json").exists()


# ---------------------------------------------------------------------------
# 4. opencode brokered_placeholder delivery + end-to-end ReverseProxyServer
#    and FD secret-channel GatewaySidecarClient propagation
# ---------------------------------------------------------------------------


@_async_test
async def test_opencode_brokered_placeholder_config_content_end_to_end(
    tmp_path: Path,
) -> None:
    real_anthropic_secret = "sk-ant-oc-real-secret-443322"
    real_openai_secret = "sk-openai-oc-real-secret-887766"
    real_openrouter_secret = "sk-or-oc-real-secret-221100"

    async def upstream_handler(
        req: h11.Request,
        _hdrs: dict[str, str],
        _body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        resp_body = json.dumps({"ok": True, "path": req.target.decode("ascii")}).encode("utf-8")
        writer.write(
            conn.send(
                h11.Response(
                    status_code=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(resp_body)).encode("ascii")),
                    ],
                )
            )
        )
        writer.write(conn.send(h11.Data(data=resp_body)))
        writer.write(conn.send(h11.EndOfMessage()))
        await writer.drain()

    gw = _brokered_gateway_profile(
        provider_prefixes={
            "anthropic": "/anthropic",
            "openai": "/openai",
            "openrouter": "/openrouter",
            "custom": "/custom",
        },
        prefix_headers={
            "/anthropic": "x-api-key",
            "/openai": "Authorization",
            "/openrouter": "Authorization",
            "/custom": "Authorization",
        },
        prefix_inject_prefixes={
            "/anthropic": "",
            "/openai": "Bearer ",
            "/openrouter": "Bearer ",
            "/custom": "Bearer ",
        },
    )

    oc_home = tmp_path / "oc-home"
    oc_state = tmp_path / "oc-state"
    oc_proj = tmp_path / "oc-proj"
    for d in (oc_home, oc_state, oc_proj):
        d.mkdir(mode=0o700)

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        wire_hdrs = model_backend.expected_placeholder_wire_headers("opencode", gw)
        proxy_cfg = gateway_proxy.ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic", "/openai", "/openrouter", "/custom"),
            auth_mode="static_secret",
            auth_inject_header="Authorization",
            auth_inject_prefix="Bearer ",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=tuple(sorted(wire_hdrs.items())),
            prefix_inject_headers=(
                ("/anthropic", "x-api-key", ""),
                ("/openai", "Authorization", "Bearer "),
                ("/openrouter", "Authorization", "Bearer "),
                ("/custom", "Authorization", "Bearer "),
            ),
        )
        provider = gateway_proxy.StaticTokenProvider(
            real_openai_secret,
            prefix_secrets={
                "/anthropic": real_anthropic_secret,
                "/openai": real_openai_secret,
                "/openrouter": real_openrouter_secret,
                "/custom": "sk-custom-real-secret",
            },
        )
        async with gateway_proxy.ReverseProxyServer(proxy_cfg, provider) as proxy:
            session = gateway_sidecar.GatewaySession(
                session_id="sess-oc",
                gateway_id=gw.id,
                idempotency_token="tok-oc",
                holder_pid=os.getpid(),
                proxy_port=proxy.port,
                proxy_url=proxy.base_url,
                capability_header=proxy.capability_header,
                proxy_cap=proxy.capability,
                connect_port=None,
                connect_url=None,
                connect_cap=None,
                connect_auth_mode="none",
                sidecar_pid=os.getpid(),
                state="bound",
                placeholders=proxy.placeholders,
                placeholder_wire_headers=proxy.placeholder_wire_headers,
                swap_mode=proxy.swap_mode,
            )
            binding = model_backend.GatewaySessionBinding.from_session(
                gw,
                session,
                session_dir=tmp_path / "sess-oc",
            )
            adapted = model_backend.bind_model_backend(
                "opencode",
                ["/usr/bin/opencode"],
                {
                    "OPENAI_API_KEY": "sk-openai-ambient-MUST-SCRUB",
                    "ANTHROPIC_API_KEY": "sk-ant-ambient-MUST-SCRUB",
                    "OPENROUTER_API_KEY": "sk-or-ambient-MUST-SCRUB",
                },
                home=oc_home,
                state_dir=oc_state,
                project_dir=oc_proj,
                gateway_binding=binding,
                harness_version="1.18.30",
            )
            try:
                # Preserve strict len(argv) == 1 invariant for agent_opencode.py.
                assert adapted.argv == ["/usr/bin/opencode"]
                for amb in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"):
                    assert amb not in adapted.env
                oc_cfg = json.loads(adapted.env["OPENCODE_CONFIG_CONTENT"])
                oc_providers = oc_cfg["provider"]

                # Built-in anthropic & openai carry exact prefix-bound placeholders.
                assert oc_providers["anthropic"]["options"]["apiKey"] == proxy.placeholders["/anthropic"]
                assert oc_providers["openai"]["options"]["apiKey"] == proxy.placeholders["/openai"]

                # Non-OAuth prefixes (/openrouter and /custom) get DISTINCT opaque provider IDs & placeholders!
                id_map = adapted.metadata["opencode_provider_id_map"]
                or_gid = id_map["openrouter"]
                custom_gid = id_map["custom"]
                assert or_gid != custom_gid
                assert oc_providers[or_gid]["options"]["apiKey"] == proxy.placeholders["/openrouter"]
                assert oc_providers[custom_gid]["options"]["apiKey"] == proxy.placeholders["/custom"]
                assert oc_providers[or_gid]["options"]["apiKey"] != oc_providers[custom_gid]["options"]["apiKey"]

                # Zero real secrets anywhere in OPENCODE_CONFIG_CONTENT or env.
                dumped = json.dumps(adapted.env)
                for sec in (real_anthropic_secret, real_openai_secret, real_openrouter_secret):
                    assert sec not in dumped

                # End-to-end wire calls from OPENCODE_CONFIG_CONTENT through real ReverseProxyServer.
                ant_opts = oc_providers["anthropic"]["options"]
                st_ant, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/anthropic/v1/messages",
                    {
                        **ant_opts["headers"],
                        "x-api-key": ant_opts["apiKey"],
                    },
                    b"{}",
                )
                assert st_ant == 200
                assert upstream.requests[-1][2].get("x-api-key") == real_anthropic_secret

                oa_opts = oc_providers["openai"]["options"]
                st_oa, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/openai/responses",
                    {
                        **oa_opts["headers"],
                        "Authorization": f"Bearer {oa_opts['apiKey']}",
                    },
                    b"{}",
                )
                assert st_oa == 200
                assert upstream.requests[-1][2].get("authorization") == f"Bearer {real_openai_secret}"

                # Cross-prefix reuse (custom placeholder sent to /openrouter) -> 403 Forbidden.
                st_cross, _, _ = await _raw_http_request(
                    proxy.port,
                    "POST",
                    "/openrouter/chat/completions",
                    {
                        **oc_providers[or_gid]["options"]["headers"],
                        "Authorization": f"Bearer {oc_providers[custom_gid]['options']['apiKey']}",
                    },
                    b"{}",
                )
                assert st_cross == 403
            finally:
                adapted.cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes + SCM_RIGHTS sidecar test")
def test_agent_run_launch_plan_all_four_harnesses_and_fd_sidecar_propagation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify full agent_run.launch_plan() + _InProcessGatewaySupervisor + FD-channel sidecar wiring."""
    gw_dict = {
        "driver": "static-secret-gateway",
        "url": "https://brokered.corp.example",
        "auth": {
            "mode": "static_secret",
            "swap_mode": "brokered_placeholder",
            "inject_header": "Authorization",
            "inject_prefix": "Bearer ",
            "prefix_headers": {
                "/anthropic": "x-api-key",
                "/openai": "Authorization",
                "/openrouter": "Authorization",
            },
            "prefix_inject_prefixes": {
                "/anthropic": "",
                "/openai": "Bearer ",
                "/openrouter": "Bearer ",
            },
        },
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
            "openrouter": "/openrouter",
        },
    }
    home, _, _ = _setup_managed_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "network": {
                "route": "gateway",
                "gateway": "brokered",
                "gateways": {"brokered": gw_dict},
            }
        },
    )
    gw_profile = gateway_config.parse_gateway_profile("brokered", gw_dict)

    # Plant ambient vendor secrets that MUST remain strictly scrubbed in child env.
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-ambient-leak-test")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-ambient-leak-test")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-ambient-leak-test")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "ambient-auth-token-must-be-replaced")
    monkeypatch.setenv("CSK_GATEWAY_PLACEHOLDER_KEY", "ambient-ph-key-must-be-replaced")

    token_provider = gateway_proxy.StaticTokenProvider(
        "sk-real-default-secret",
        prefix_secrets={
            "/anthropic": "sk-real-ant-secret",
            "/openai": "sk-real-openai-secret",
            "/openrouter": "sk-real-or-secret",
        },
    )

    for ident in ("claude_code", "codex_cli", "pi", "opencode"):
        frag = agent_env.resolve_environment(home, ident, "dev", repair=True)
        cleanup: list[Any] = []
        with agent_run._InProcessGatewaySupervisor(
            home,
            gw_profile,
            posture="permissive",
            token_provider=token_provider,
            env_id=ident,
        ) as session:
            assert session.swap_mode == "brokered_placeholder"
            assert set(session.placeholders.keys()) == {"/anthropic", "/openai", "/openrouter"}
            if ident == "claude_code":
                assert session.placeholder_wire_headers["/anthropic"] == "authorization"
            argv, child_env = agent_run.launch_plan(
                home,
                frag,
                gateway_session=session,
                cleanup_callbacks=cleanup,
                cwd=tmp_path,
                codex_help_probe=lambda _exe: "",
                opencode_version_probe=lambda _exe: "1.18.30",
            )
            try:
                # Ambient vendor secrets NEVER appear in child_env!
                assert "ANTHROPIC_API_KEY" not in child_env
                assert "OPENAI_API_KEY" not in child_env
                assert "OPENROUTER_API_KEY" not in child_env
                for real_sec in ("sk-real-default-secret", "sk-real-ant-secret", "sk-real-openai-secret", "sk-real-or-secret"):
                    assert real_sec not in json.dumps(child_env)
                if ident == "claude_code":
                    assert child_env["ANTHROPIC_AUTH_TOKEN"] == session.placeholders["/anthropic"]
                    assert child_env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
                elif ident == "codex_cli":
                    assert child_env["CSK_GATEWAY_PLACEHOLDER_KEY"] == session.placeholders["/openai"]
                    assert "model_providers.csk_gateway.requires_openai_auth=false" in _c_values(argv)
                elif ident == "pi":
                    pi_models = json.loads((agent_env.managed_home(home, "pi", "dev") / "models.json").read_text())
                    assert pi_models["providers"]["anthropic"]["apiKey"] == session.placeholders["/anthropic"]
                    assert pi_models["providers"]["openai"]["apiKey"] == session.placeholders["/openai"]
                elif ident == "opencode":
                    oc_cfg = json.loads(child_env["OPENCODE_CONFIG_CONTENT"])
                    assert oc_cfg["provider"]["anthropic"]["options"]["apiKey"] == session.placeholders["/anthropic"]
                    assert oc_cfg["provider"]["openai"]["options"]["apiKey"] == session.placeholders["/openai"]
            finally:
                agent_run._run_cleanup_callbacks(cleanup)

    # Also verify real FD secret-channel GatewaySidecarClient propagation -> StationGatewayLease / launch_plan!
    with gateway_sidecar.GatewaySidecarClient() as client:
        sidecar_session = client.acquire_for_profile(
            gw_profile,
            csk_home=home,
            static_token="sk-sidecar-real-secret",
            prefix_wire_headers=model_backend.expected_placeholder_wire_headers("opencode", gw_profile),
        )
        assert sidecar_session.swap_mode == "brokered_placeholder"
        assert sidecar_session.placeholders["/anthropic"].startswith("csk-ph-")
        # Control wire JSON MUST NOT have serialized placeholders or proxy_cap in plaintext!
        assert client.last_raw_response_line is not None
        raw_line = client.last_raw_response_line.decode("utf-8")
        assert sidecar_session.proxy_cap not in raw_line
        assert sidecar_session.placeholders["/anthropic"] not in raw_line
        assert sidecar_session.placeholders["/openai"] not in raw_line

        frag_oc = agent_env.resolve_environment(home, "opencode", "dev", repair=True)
        cleanup_oc: list[Any] = []
        _, oc_env = agent_run.launch_plan(
            home,
            frag_oc,
            gateway_session=sidecar_session,
            cleanup_callbacks=cleanup_oc,
            cwd=tmp_path,
            opencode_version_probe=lambda _exe: "1.18.30",
        )
        try:
            oc_cfg = json.loads(oc_env["OPENCODE_CONFIG_CONTENT"])
            assert oc_cfg["provider"]["anthropic"]["options"]["apiKey"] == sidecar_session.placeholders["/anthropic"]
            assert oc_cfg["provider"]["openai"]["options"]["apiKey"] == sidecar_session.placeholders["/openai"]
            assert "ANTHROPIC_API_KEY" not in oc_env
            assert "OPENAI_API_KEY" not in oc_env
        finally:
            agent_run._run_cleanup_callbacks(cleanup_oc)


# ---------------------------------------------------------------------------
# 5. _scrub_child_env placeholder admission guard
# ---------------------------------------------------------------------------


def test_scrub_child_env_brokered_placeholder_admission_rules() -> None:
    raw_env = {
        "HOME": "/tmp/user",
        "ANTHROPIC_API_KEY": "sk-ant-ambient",
        "OPENAI_API_KEY": "sk-openai-ambient",
        "ANTHROPIC_AUTH_TOKEN": "sk-ambient-auth",
        "CSK_GATEWAY_PLACEHOLDER_KEY": "csk-ph-forged-from-parent",
    }
    ph_val = gateway_proxy.mint_brokered_placeholder()

    # Without brokered_placeholder=True, CSK_GATEWAY_PLACEHOLDER_KEY in core_launch_env is REFUSED.
    with pytest.raises(ValueError, match=r"^network_route_conflict$"):
        agent_run._scrub_child_env(
            raw_env,
            "codex_cli",
            isolation="isolated",
            has_providers=False,
            admitted=frozenset(),
            active_gateway=True,
            core_launch_env={"CSK_GATEWAY_PLACEHOLDER_KEY": ph_val},
            brokered_placeholder=False,
        )

    # With brokered_placeholder=True, Core-synthesized placeholder keys ARE admitted while vendor keys stay scrubbed.
    cleaned = agent_run._scrub_child_env(
        raw_env,
        "codex_cli",
        isolation="isolated",
        has_providers=False,
        admitted=frozenset(),
        active_gateway=True,
        core_launch_env={
            "CSK_GATEWAY_PLACEHOLDER_KEY": ph_val,
            "ANTHROPIC_AUTH_TOKEN": ph_val,
        },
        brokered_placeholder=True,
    )
    assert cleaned["CSK_GATEWAY_PLACEHOLDER_KEY"] == ph_val
    assert cleaned["ANTHROPIC_AUTH_TOKEN"] == ph_val
    assert "ANTHROPIC_API_KEY" not in cleaned
    assert "OPENAI_API_KEY" not in cleaned

    # Real vendor keys in core_launch_env are ALWAYS refused even with brokered_placeholder=True.
    for forbidden in (
        {"ANTHROPIC_API_KEY": "sk-ant-forbidden"},
        {"OPENAI_API_KEY": "sk-openai-forbidden"},
    ):
        with pytest.raises(ValueError, match=r"^network_route_conflict$"):
            agent_run._scrub_child_env(
                raw_env,
                "claude_code",
                isolation="isolated",
                has_providers=False,
                admitted=frozenset(),
                active_gateway=True,
                core_launch_env=forbidden,
                brokered_placeholder=True,
            )


# ---------------------------------------------------------------------------
# 6. security.min_custody_tier fail-closed refusal (exit 3)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_min_custody_tier_refusal_and_tier1_positive_control(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gw_dict = {
        "driver": "static-secret-gateway",
        "url": "https://custody.corp.example",
        "auth": {
            "mode": "static_secret",
            "swap_mode": "brokered_placeholder",
            "inject_header": "x-api-key",
            "inject_prefix": "",
        },
        "provider_prefixes": {"anthropic": "/anthropic"},
    }
    home, cfg_path, _ = _setup_managed_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "security": {"min_custody_tier": "tier2_app_bound_keychain"},
            "network": {
                "route": "gateway",
                "gateway": "corp",
                "gateways": {"corp": gw_dict},
            },
        },
        harnesses=("claude_code",),
    )

    # CLI csk run --check MUST fail closed with custody_tier_insufficient (exit 3).
    rc = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    assert rc == exit_codes.EXIT_POLICY
    err_out = capsys.readouterr().err
    assert "custody_tier_insufficient" in err_out

    # Direct agent_run.plan() and _InProcessGatewaySupervisor MUST also fail closed.
    frag = agent_env.resolve_environment(home, "claude_code", "dev", repair=True)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_plan:
        agent_run.plan(home, frag, offline=True)
    assert exc_plan.value.code == "custody_tier_insufficient"

    gw_prof = gateway_config.parse_gateway_profile("corp", gw_dict)
    sup = agent_run._InProcessGatewaySupervisor(
        home,
        gw_prof,
        min_custody_tier="tier2_app_bound_keychain",
        token_provider=gateway_proxy.StaticTokenProvider("sk-test"),
    )
    with pytest.raises(gateway_config.GatewayConfigError) as exc_sup:
        sup.start()
    assert exc_sup.value.code == "custody_tier_insufficient"

    # StationGatewayLease.acquire MUST refuse before spawning a sidecar!
    station_rec = {
        "id": "st-custody",
        "kind": "headless",
        "runtime": "headless",
        "profile": "dev",
        "project": str(tmp_path),
        "agent": {"env_id": "claude_code", "model": None, "effort": None},
    }
    with pytest.raises(gateway_config.GatewayConfigError) as exc_station:
        station_runtime.StationGatewayLease.acquire(home, station_rec)
    assert exc_station.value.code == "custody_tier_insufficient"

    # Positive control: tier1_same_uid_scripting permits the Tier-1 gateway.
    doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    doc["security"]["min_custody_tier"] = "tier1_same_uid_scripting"
    cfg_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    rc_ok = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check", "--json"])
    assert rc_ok == exit_codes.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["symbolic_binding"]["custody_tier"] == "tier1_same_uid_scripting"
    assert payload["symbolic_binding"]["swap_mode"] == "brokered_placeholder"


# ---------------------------------------------------------------------------
# 7. sandboxed_bypass fail-closed (exit 3) & monotone permission locks
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_sandboxed_bypass_fails_closed_without_tier2_and_honors_monotone_locks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home, _, _ = _setup_managed_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "environments": {
                "permissions": {"dev": "sandboxed_bypass"},
            },
        },
        harnesses=("claude_code",),
    )

    # Profile configured with sandboxed_bypass fails closed with sandbox_required_for_bypass (exit 3).
    rc = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    assert rc == exit_codes.EXIT_POLICY
    assert "sandbox_required_for_bypass" in capsys.readouterr().err

    # Explicit CLI --permissions sandboxed_bypass also fails closed (exit 3).
    rc_cli = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--permissions", "sandboxed_bypass", "--check"]
    )
    assert rc_cli == exit_codes.EXIT_POLICY
    assert "sandbox_required_for_bypass" in capsys.readouterr().err

    # Narrowing to --permissions native succeeds cleanly (exit 0).
    rc_native = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--permissions", "native", "--check"]
    )
    assert rc_native == exit_codes.EXIT_OK
    capsys.readouterr()

    # System Policy v4 locking environments.permissions.dev to sandboxed_bypass:
    # - yolo widens the floor -> policy_widening_forbidden (exit 3)
    # - default/sandboxed_bypass -> sandbox_required_for_bypass (exit 3)
    # - native narrows the floor -> exit 0
    home_locked, _, _ = _setup_managed_home(
        tmp_path / "sys-lock-case",
        monkeypatch,
        config_doc={
            "environments": {"permissions": {"dev": "sandboxed_bypass"}},
        },
        system_doc={
            "schema_version": 4,
            "locked": ["environments.permissions.dev"],
            "environments": {"permissions": {"dev": "sandboxed_bypass"}},
        },
        harnesses=("claude_code",),
    )
    rc_yolo = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--permissions", "yolo", "--check"]
    )
    assert rc_yolo == exit_codes.EXIT_POLICY
    assert "policy_widening_forbidden" in capsys.readouterr().err

    rc_sb = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    assert rc_sb == exit_codes.EXIT_POLICY
    assert "sandbox_required_for_bypass" in capsys.readouterr().err

    rc_narrow = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--permissions", "native", "--check"]
    )
    assert rc_narrow == exit_codes.EXIT_OK
    capsys.readouterr()

    # sandbox.required_for_bypass = true blocks --permissions yolo without Tier 2 sandbox.
    _setup_managed_home(
        tmp_path / "req-bypass-case",
        monkeypatch,
        config_doc={
            "sandbox": {"required_for_bypass": True},
        },
        harnesses=("claude_code",),
    )
    rc_req = cli.main(
        ["run", "--harness", "claude", "--profile", "dev", "--permissions", "yolo", "--check"]
    )
    assert rc_req == exit_codes.EXIT_POLICY
    assert "sandbox_required_for_bypass" in capsys.readouterr().err
    del home, home_locked


# ---------------------------------------------------------------------------
# 8. hardened posture ban on allow_destructive_bypass_in_sandbox (exit 3)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_hardened_posture_forbids_allow_destructive_bypass_in_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home, cfg_path, _ = _setup_managed_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "security_posture": "hardened",
        },
        harnesses=("claude_code",),
    )
    frag = agent_env.resolve_environment(home, "claude_code", "dev", repair=True)

    # Explicit request in hardened posture -> destructive_bypass_forbidden_in_hardened (exit 3).
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_hard:
        agent_run.plan(home, frag, allow_destructive_bypass_in_sandbox=True, offline=True)
    assert exc_hard.value.code == "destructive_bypass_forbidden_in_hardened"
    code_num, code_str = exit_codes.classify_exception(exc_hard.value)
    assert code_num == exit_codes.EXIT_POLICY
    assert code_str == "destructive_bypass_forbidden_in_hardened"

    # Config-level request in hardened posture -> CLI fails closed with exit 3.
    doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    doc["permissions"] = {"allow_destructive_bypass_in_sandbox": True}
    cfg_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    rc = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    assert rc == exit_codes.EXIT_POLICY
    assert "destructive_bypass_forbidden_in_hardened" in capsys.readouterr().err

    # Permissive posture without opt-in -> policy_widening_forbidden; with opt-in -> sandbox_required_for_bypass.
    home_perm, cfg_perm, _ = _setup_managed_home(
        tmp_path / "perm-case",
        monkeypatch,
        config_doc={"security_posture": "permissive"},
        harnesses=("claude_code",),
    )
    frag_perm = agent_env.resolve_environment(home_perm, "claude_code", "dev", repair=True)
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_no_opt:
        agent_run.plan(home_perm, frag_perm, allow_destructive_bypass_in_sandbox=True, offline=True)
    assert exc_no_opt.value.code == "policy_widening_forbidden"

    doc_perm = json.loads(cfg_perm.read_text(encoding="utf-8"))
    doc_perm["permissions"] = {"allow_destructive_bypass_in_sandbox": True}
    cfg_perm.write_text(json.dumps(doc_perm, indent=2) + "\n", encoding="utf-8")
    # Normal native check still succeeds when machine grants ceiling without requesting bypass.
    assert cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"]) == exit_codes.EXIT_OK
    capsys.readouterr()
    # Explicit destructive-bypass-in-sandbox request still requires Tier 2 sandbox.
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_sb:
        agent_run.plan(home_perm, frag_perm, allow_destructive_bypass_in_sandbox=True, offline=True)
    assert exc_sb.value.code == "sandbox_required_for_bypass"


# ---------------------------------------------------------------------------
# 9. Standalone driver == "policy-proxy" refusal (gateway_chain_invalid, exit 3)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_standalone_policy_proxy_refused_cleanly_at_route_and_launch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    policy_gw_dict: dict[str, Any] = {
        "driver": "policy-proxy",
        "url": None,
        "auth": {"mode": "none"},
    }
    home, _, _ = _setup_managed_home(
        tmp_path,
        monkeypatch,
        config_doc={
            "network": {
                "route": "gateway",
                "gateway": "only-policy",
                "gateways": {"only-policy": policy_gw_dict},
            }
        },
        harnesses=("claude_code",),
    )

    # 1. CLI csk run --check refuses standalone policy-proxy with gateway_chain_invalid (exit 3).
    rc = cli.main(["run", "--harness", "claude", "--profile", "dev", "--check"])
    assert rc == exit_codes.EXIT_POLICY
    assert "gateway_chain_invalid" in capsys.readouterr().err

    # 2. agent_run.plan() refuses standalone policy-proxy with gateway_chain_invalid.
    frag = agent_env.resolve_environment(home, "claude_code", "dev", repair=True)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_plan:
        agent_run.plan(home, frag, offline=True)
    assert exc_plan.value.code == "gateway_chain_invalid"

    # 3. Direct GatewaySessionBinding and _InProcessGatewaySupervisor also refuse standalone policy-proxy.
    policy_prof = gateway_config.parse_gateway_profile("only-policy", policy_gw_dict)
    with pytest.raises(model_backend.ModelBackendError) as exc_bind:
        model_backend.GatewaySessionBinding(
            gateway=policy_prof,
            proxy_port=43999,
            proxy_cap="d" * 64,
        )
    assert exc_bind.value.code == "gateway_chain_invalid"

    sup = agent_run._InProcessGatewaySupervisor(home, policy_prof)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_sup:
        sup.start()
    assert exc_sup.value.code == "gateway_chain_invalid"
