"""Batch 2 remediation regression tests: FIX-08, FIX-12, FIX-29, and FIX-30.

Covers:
- FIX-08: macOS ``proc_listchildpids()`` PID count semantics (not byte count) and
  explicit ``libproc``/``sysctl`` ctypes ABI declarations in ``station_gui_observer``.
- FIX-12: Mandatory pre-spawn revocation & access-token verification BEFORE binding
  listeners or spawning harnesses in ``agent_run._InProcessGatewaySupervisor`` and
  ``agent_login._LoginGatewayBridge``, plus ``_cached_secret`` wipe on stop.
- FIX-29: Short ``HARNESS_ALIASES`` (``claude``, ``codex``, ``agy``, etc.) in
  ``csk env login``.
- FIX-30: Explicit 64-bit Win32 ctypes ABI signatures across ``agent_run``,
  ``local_models``, and ``station_gui_observer`` (including ``INVALID_HANDLE_VALUE``
  handling), post-``Popen`` ``SetConsoleCtrlHandler(None, True)`` ordering,
  hardened fail-closed Windows Job Objects, non-main-thread refusal for
  ``_run_supervised_foreground``, Linux ``PR_SET_PDEATHSIG`` exec-shim fallback,
  ``VirtualQueryEx``-bounded ``ReadProcessMemory`` + 2-byte-aligned UTF-16LE
  double-NUL scan, and stable Windows kernel boot ID derivation.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import threading
import types
from typing import Any

import pytest

from csk import (
    agent_cli,
    agent_env_adapters,
    agent_login,
    agent_run,
    cli,
    config,
    gateway_auth,
    gateway_config,
    gateway_connect,
    gateway_keychain,
    gateway_proxy,
    local_models,
    station_gui_observer,
    station_store,
)


class _StubFunc:
    """Callable stub mimicking a ctypes function pointer with writable argtypes/restype."""

    def __init__(self, impl: Any = None) -> None:
        self._impl = impl
        self.argtypes: Any = None
        self.restype: Any = None
        self.calls: list[tuple[Any, ...]] = []

    def __call__(self, *args: Any) -> Any:
        self.calls.append(args)
        if self._impl is not None:
            return self._impl(*args)
        return 0


def _make_gateway_profile(
    *,
    auth_mode: str = "oauth_device",
    include_connect_relay: bool = True,
) -> gateway_config.GatewayProfile:
    auth_doc: dict[str, Any]
    if auth_mode == "none":
        auth_doc = {"mode": "none"}
    else:
        auth_doc = {
            "mode": "oauth_device",
            "issuer": "https://idp.corp.example",
            "client_id": "csk-test-client",
            "scopes": ["openid", "gateway"],
            "audience": "https://gateway.corp.example",
            "inject_header": "x-gateway-token",
            "inject_prefix": "Bearer ",
        }
    raw: dict[str, Any] = {
        "url": "https://gateway.corp.example",
        "provider_prefixes": {
            "anthropic": "/anthropic",
            "openai": "/openai",
        },
        "auth": auth_doc,
    }
    if include_connect_relay:
        raw["connect_relay"] = {
            "broker_url": "https://connect-broker.corp.example:443",
            "auth_username": "csk-relay",
            "zone_header": "X-Corp-Zone",
            "zone_value": "eng-prod",
            "require_zone_echo": True,
            "run_allowed_hosts": ["refresh.corp.example"],
            "login_allowed_hosts": ["idp.corp.example"],
            "blocked_hosts": ["api.openai.com", "api.anthropic.com"],
            "unlisted_hosts": "refuse",
        }
    return gateway_config.parse_gateway_profile("corp", raw, posture="permissive")


def _make_global_config(root: Path, *, posture: str = "permissive") -> config.GlobalConfig:
    return config.GlobalConfig(
        path=root / "config.json",
        skills_root=root / "skills",
        preferred_locale="en",
        default_agents=["claude"],
        adapter_mode="symlink",
        worktree_alias_pattern="{alias}-{branch}",
        projects={},
        security_posture=posture,
    )


def _seed_gateway_session(
    store: gateway_keychain.GatewayCredentialStore,
    gw: gateway_config.GatewayProfile,
    *,
    access_token: str,
) -> None:
    secret = gateway_keychain.GatewaySessionSecret(
        slot_key=gateway_keychain.slot_key_for_gateway(gw),
        gateway_id=gw.id,
        epoch=1,
        login_generation=1,
        access_token=access_token,
        refresh_token="refresh-tok",
        token_type="Bearer",
        expires_at=9_999_999_999.0,
        issued_at=1_700_000_000.0,
        subject="user@corp.example",
        issuer="https://idp.corp.example",
        audience="https://gateway.corp.example",
        granted_scopes=("openid", "gateway"),
    )
    store.commit_login(gw, secret)


# ---------------------------------------------------------------------------
# FIX-08: macOS proc_listchildpids() PID count & explicit libproc ABI
# ---------------------------------------------------------------------------


def test_fix08_darwin_proc_listchildpids_counts_pids_not_bytes_and_sets_abi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DarwinObserver.child_pids MUST treat proc_listchildpids return value as a PID
    count (NOT bytes // 4), allocate max(needed + 16, 64), clamp to min(got, count),
    and declare explicit libproc argtypes/restype."""
    my_uid = 501
    monkeypatch.setattr(os, "getuid", lambda: my_uid, raising=False)
    # The Darwin observer refuses to read a UID on Windows; the PID-count
    # handling under test is platform independent, so supply the UID directly.
    monkeypatch.setattr(station_gui_observer, "_posix_uid", lambda: my_uid)

    # Tree:
    #   100 -> [101, 102] (2 children: old got // 4 == 0 missed ALL!)
    #   101 -> [103]      (1 child: old got // 4 == 0 missed it!)
    #   102 -> [104, 105, 106, 107, 108, 999] (6 children, 999 is foreign UID)
    #   108 -> [200..309] (110 children: tests large allocation count = needed + 16 = 126
    #                      AND oversubscribed got > count clamp without IndexError!)
    large_batch = list(range(200, 310))  # 110 children
    tree: dict[int, list[int]] = {
        100: [101, 102],
        101: [103],
        102: [104, 105, 106, 107, 108, 999],
        108: large_batch,
    }
    alloc_sizes: dict[int, int] = {}

    def _fake_listchildpids(ppid: int, buf: Any, bufsize: int) -> int:
        kids = tree.get(ppid, [])
        if buf is None or bufsize == 0:
            return len(kids)
        alloc_sizes[ppid] = bufsize
        capacity = bufsize // ctypes.sizeof(ctypes.c_int32)
        for idx, cpid in enumerate(kids[:capacity]):
            buf[idx] = cpid
        # Simulate race on 108 where kernel reports got > capacity to verify min(got, count) clamp.
        if ppid == 108:
            return capacity + 25
        return len(kids)

    fake_lib = types.SimpleNamespace(
        proc_pidinfo=_StubFunc(),
        proc_pidpath=_StubFunc(),
        proc_listchildpids=_StubFunc(_fake_listchildpids),
    )
    fake_sys = types.SimpleNamespace(sysctl=_StubFunc())

    station_gui_observer._configure_darwin_libproc(fake_lib, fake_sys)
    assert fake_lib.proc_listchildpids.argtypes == [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    assert fake_lib.proc_listchildpids.restype is ctypes.c_int
    assert fake_lib.proc_pidinfo.argtypes == [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    assert fake_lib.proc_pidinfo.restype is ctypes.c_int
    assert fake_lib.proc_pidpath.argtypes == [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    assert fake_lib.proc_pidpath.restype is ctypes.c_int
    assert fake_sys.sysctl.restype is ctypes.c_int

    obs = station_gui_observer.DarwinObserver.__new__(station_gui_observer.DarwinObserver)
    obs.lib = fake_lib
    obs.sys = fake_sys
    obs.boot = "00000000-0000-0000-0000-000000000001"

    def _fake_identity(cpid: int) -> station_gui_observer.ProcessIdentity | None:
        if cpid == 999:
            return (999, my_uid + 1, obs.boot, 1, 0, "/usr/bin/other")
        return (cpid, my_uid, obs.boot, 1, 0, "/usr/bin/app")

    obs.identity = _fake_identity  # type: ignore[method-assign]

    got_children = obs.child_pids(100)
    expected = sorted([101, 102, 103, 104, 105, 106, 107, 108, *large_batch])
    assert got_children == expected
    assert 999 not in got_children  # Negative control: foreign UID excluded.

    # Verify exact buffer allocation formula: count = max(needed + 16, 64).
    assert alloc_sizes[100] == 64 * 4
    assert alloc_sizes[101] == 64 * 4
    assert alloc_sizes[102] == 64 * 4
    assert alloc_sizes[108] == (110 + 16) * 4

    # Negative control: leaf process with 0 children returns [].
    assert obs.child_pids(103) == []


# ---------------------------------------------------------------------------
# FIX-12: Mandatory pre-spawn auth & revocation in supervisor & login bridge
# ---------------------------------------------------------------------------


def test_fix12_inprocess_supervisor_refuses_missing_and_revoked_token_before_bind(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_InProcessGatewaySupervisor MUST run acheck_revoked() and get_access_token()
    BEFORE binding :p1/:p2 listeners, refusing gateway_login_required /
    gateway_session_revoked before spawn, and clearing _cached_secret on stop."""
    gw = _make_gateway_profile(auth_mode="oauth_device", include_connect_relay=True)
    bound_listeners: list[str] = []

    orig_proxy_start = gateway_proxy.ReverseProxyServer.start
    orig_connect_start = gateway_connect.ConnectRelayServer.start

    async def _spy_proxy_start(self: Any) -> Any:
        bound_listeners.append("proxy.start")
        return await orig_proxy_start(self)

    async def _spy_connect_start(self: Any) -> Any:
        bound_listeners.append("connect.start")
        return await orig_connect_start(self)

    monkeypatch.setattr(gateway_proxy.ReverseProxyServer, "start", _spy_proxy_start)
    monkeypatch.setattr(gateway_connect.ConnectRelayServer, "start", _spy_connect_start)

    # Ensure GatewayCredentialStore uses an isolated in-memory backend (never host keychain).
    mem_backend = gateway_keychain.InMemorySecretBackend()
    orig_store_init = gateway_keychain.GatewayCredentialStore.__init__

    def _mem_store_init(self: Any, csk_home: Path, **kwargs: Any) -> None:
        kwargs["backend"] = mem_backend
        orig_store_init(self, csk_home, **kwargs)

    monkeypatch.setattr(gateway_keychain.GatewayCredentialStore, "__init__", _mem_store_init)

    # 1. Negative control: unauthenticated gateway (no stored credential) -> gateway_login_required
    #    and ZERO listeners bound!
    home_unauth = tmp_path / "unauth"
    home_unauth.mkdir()
    sup_unauth = agent_run._InProcessGatewaySupervisor(home_unauth, gw)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_info:
        sup_unauth.start()
    assert exc_info.value.code == "gateway_login_required"
    assert bound_listeners == []

    # 2. Negative control: revoked .epoch file -> gateway_session_revoked and ZERO listeners bound!
    home_rev = tmp_path / "revoked"
    store_rev = gateway_keychain.GatewayCredentialStore(home_rev)
    _seed_gateway_session(store_rev, gw, access_token="tok-rev")
    store_rev.revoke_and_delete(gw)
    sup_rev = agent_run._InProcessGatewaySupervisor(home_rev, gw)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_rev:
        sup_rev.start()
    assert exc_rev.value.code == "gateway_session_revoked"
    assert bound_listeners == []

    # 3. Negative control: injected provider reporting revoked via acheck_revoked -> ZERO binds!
    class _OrderedProvider:
        def __init__(self, *, revoked: bool = False, fail_code: str | None = None) -> None:
            self.events: list[str] = []
            self._revoked = revoked
            self._fail_code = fail_code

        async def acheck_revoked(self) -> bool:
            self.events.append("acheck_revoked")
            return self._revoked

        async def get_access_token(self) -> str:
            self.events.append("get_access_token")
            if self._fail_code is not None:
                raise gateway_auth.GatewayAuthError(self._fail_code, "auth required")
            return "ordered-valid-token"

    rev_prov = _OrderedProvider(revoked=True)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_inj_rev:
        agent_run._InProcessGatewaySupervisor(home_unauth, gw, token_provider=rev_prov).start()
    assert exc_inj_rev.value.code == "gateway_session_revoked"
    assert rev_prov.events == ["acheck_revoked"]
    assert bound_listeners == []

    fail_prov = _OrderedProvider(fail_code="gateway_login_required")
    with pytest.raises(gateway_config.GatewayConfigError) as exc_inj_fail:
        agent_run._InProcessGatewaySupervisor(home_unauth, gw, token_provider=fail_prov).start()
    assert exc_inj_fail.value.code == "gateway_login_required"
    assert fail_prov.events == ["acheck_revoked", "get_access_token"]
    assert bound_listeners == []

    # 4. Positive control: valid stored credential passes pre-spawn check BEFORE binding,
    #    binds :p1 + :p2, caches secret during run, and wipes _cached_secret = None on stop!
    home_ok = tmp_path / "ok"
    store_ok = gateway_keychain.GatewayCredentialStore(home_ok)
    _seed_gateway_session(store_ok, gw, access_token="valid-corp-token-1234")
    created_managers: list[gateway_auth.GatewayTokenManager] = []
    orig_mgr_init = gateway_auth.GatewayTokenManager.__init__

    def _capture_mgr(self: Any, *args: Any, **kwargs: Any) -> None:
        orig_mgr_init(self, *args, **kwargs)
        created_managers.append(self)

    monkeypatch.setattr(gateway_auth.GatewayTokenManager, "__init__", _capture_mgr)

    sup_ok = agent_run._InProcessGatewaySupervisor(home_ok, gw)
    session = sup_ok.start()
    try:
        assert bound_listeners == ["proxy.start", "connect.start"]
        assert session.proxy_port > 0
        assert session.connect_port is not None and session.connect_port > 0
        assert len(created_managers) == 1
        assert created_managers[0]._cached_secret is not None
    finally:
        sup_ok.stop()
    assert created_managers[0]._cached_secret is None

    # 5. Positive control: auth.mode == "none" binds without requiring any login token.
    bound_listeners.clear()
    gw_none = _make_gateway_profile(auth_mode="none", include_connect_relay=False)
    sup_none = agent_run._InProcessGatewaySupervisor(home_unauth, gw_none)
    session_none = sup_none.start()
    try:
        assert session_none.proxy_port > 0
        assert bound_listeners == ["proxy.start"]
    finally:
        sup_none.stop()


def test_fix12_login_gateway_bridge_refuses_missing_and_revoked_token_before_bind_and_clears_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_LoginGatewayBridge MUST enforce acheck_revoked() and get_access_token()
    BEFORE binding :p2/:p2b listeners and clear GatewayTokenManager._cached_secret on close."""
    gw = _make_gateway_profile(auth_mode="oauth_device", include_connect_relay=True)
    bound_listeners: list[str] = []

    orig_p2_start = gateway_connect.ConnectRelayServer.start
    orig_p2b_start = gateway_connect.BrowserLoginConnectServer.start

    async def _spy_p2_start(self: Any) -> Any:
        bound_listeners.append("p2.start")
        return await orig_p2_start(self)

    async def _spy_p2b_start(self: Any) -> Any:
        bound_listeners.append("p2b.start")
        return await orig_p2b_start(self)

    monkeypatch.setattr(gateway_connect.ConnectRelayServer, "start", _spy_p2_start)
    monkeypatch.setattr(gateway_connect.BrowserLoginConnectServer, "start", _spy_p2b_start)

    mem_backend = gateway_keychain.InMemorySecretBackend()
    orig_store_init = gateway_keychain.GatewayCredentialStore.__init__

    def _mem_store_init(self: Any, csk_home: Path, **kwargs: Any) -> None:
        kwargs["backend"] = mem_backend
        orig_store_init(self, csk_home, **kwargs)

    monkeypatch.setattr(gateway_keychain.GatewayCredentialStore, "__init__", _mem_store_init)

    # 1. Negative control: unauthenticated gateway -> gateway_login_required BEFORE binding :p2/:p2b!
    home_unauth = tmp_path / "login-unauth"
    home_unauth.mkdir()
    bridge_unauth = agent_login._LoginGatewayBridge(
        root=home_unauth,
        cfg=_make_global_config(home_unauth),
        gateway=gw,
        strategy="posix_opener_shim",
        captured_proxy=None,
        peer_verifier=lambda _pp, _lp: True,
    )
    with pytest.raises(gateway_auth.GatewayAuthError) as exc_unauth:
        bridge_unauth.start()
    assert exc_unauth.value.code == "gateway_login_required"
    assert bound_listeners == []

    # 2. Negative control: revoked .epoch -> gateway_session_revoked BEFORE binding :p2/:p2b!
    home_rev = tmp_path / "login-rev"
    store_rev = gateway_keychain.GatewayCredentialStore(home_rev)
    _seed_gateway_session(store_rev, gw, access_token="tok-login-rev")
    store_rev.revoke_and_delete(gw)
    bridge_rev = agent_login._LoginGatewayBridge(
        root=home_rev,
        cfg=_make_global_config(home_rev),
        gateway=gw,
        strategy="device_auth",
        captured_proxy=None,
    )
    with pytest.raises(gateway_auth.GatewayAuthError) as exc_rev:
        bridge_rev.start()
    assert exc_rev.value.code == "gateway_session_revoked"
    assert bound_listeners == []

    # 3. Positive control: stored credential verifies upfront, binds :p2 + :p2b,
    #    and wipes _cached_secret = None when bridge.close() runs!
    home_ok = tmp_path / "login-ok"
    store_ok = gateway_keychain.GatewayCredentialStore(home_ok)
    _seed_gateway_session(store_ok, gw, access_token="tok-login-ok-9999")
    bridge_ok = agent_login._LoginGatewayBridge(
        root=home_ok,
        cfg=_make_global_config(home_ok),
        gateway=gw,
        strategy="posix_opener_shim",
        captured_proxy=None,
        peer_verifier=lambda _pp, _lp: True,
    )
    bridge_ok.start()
    try:
        assert bound_listeners == ["p2.start", "p2b.start"]
        assert bridge_ok.p2_port > 0
        assert bridge_ok.p2b_port is not None and bridge_ok.p2b_port > 0
        assert isinstance(bridge_ok._token_provider, gateway_auth.GatewayTokenManager)
        assert bridge_ok._token_provider._cached_secret is not None
    finally:
        bridge_ok.close()
    assert isinstance(bridge_ok._token_provider, gateway_auth.GatewayTokenManager)
    assert bridge_ok._token_provider._cached_secret is None

    # 4. Positive control: auth.mode == "none" starts cleanly without requiring a token.
    bound_listeners.clear()
    gw_none = _make_gateway_profile(auth_mode="none", include_connect_relay=True)
    bridge_none = agent_login._LoginGatewayBridge(
        root=home_unauth,
        cfg=_make_global_config(home_unauth),
        gateway=gw_none,
        strategy="device_auth",
        captured_proxy=None,
    )
    bridge_none.start()
    try:
        assert bound_listeners == ["p2.start"]
        assert bridge_none.p2_port > 0
    finally:
        bridge_none.close()


# ---------------------------------------------------------------------------
# FIX-29: Short HARNESS_ALIASES in `csk env login`
# ---------------------------------------------------------------------------


def test_fix29_env_login_accepts_short_harness_aliases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`csk env login` MUST accept all short HARNESS_ALIASES (claude, codex, agy, ...)
    via resolve_harness_id while still rejecting unknown harness names."""
    parser = agent_cli.command_parser("env")
    for alias in sorted(agent_env_adapters.HARNESS_ALIASES):
        parsed = parser.parse_args(["login", alias])
        assert parsed.env_id == alias
        assert agent_env_adapters.resolve_harness_id(parsed.env_id) in agent_env_adapters.ADAPTERS

    # Negative control: unknown harness name fails argparse with EXIT_USAGE.
    rc_bad = cli.main(["env", "login", "unknown-harness-xyz"])
    assert rc_bad == cli.EXIT_USAGE
    capsys.readouterr()

    # Non-interactive refusal works with short aliases ("claude", "codex", "agy") instead of argparse error.
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    for alias in ("claude", "codex", "agy"):
        rc_ni = cli.main(["env", "login", alias])
        assert rc_ni == cli.EXIT_USAGE
        assert "environment_login_interactive_required" in capsys.readouterr().err

    # Direct dispatch via short alias "agy" resolves to "antigravity" -> environment_login_unsupported
    # (not argparse invalid choice).
    home_root = tmp_path / "csk-home"
    home_root.mkdir()
    monkeypatch.setenv("COCOASKILLS_CONFIG", str(home_root / "config.json"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    for env_k in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CSK_HEADLESS"):
        monkeypatch.delenv(env_k, raising=False)

    rc_agy = cli.main(["env", "login", "agy"])
    assert rc_agy == cli.EXIT_USAGE
    assert "environment_login_unsupported" in capsys.readouterr().err

    # Positive control: `csk env login codex` dispatches to `_direct_login` with canonical `codex_cli`!
    dispatched: list[tuple[str, str | None]] = []

    def _fake_direct_login(root: Path, cfg: Any, env_id: str, profile: str | None) -> int:
        del root, cfg
        dispatched.append((env_id, profile))
        return 0

    monkeypatch.setattr(agent_login, "_direct_login", _fake_direct_login)
    assert cli.main(["env", "login", "codex", "--profile", "dev"]) == 0
    assert cli.main(["env", "login", "claude", "--profile", "dev"]) == 0
    assert dispatched == [("codex_cli", "dev"), ("claude_code", "dev")]

    # Direct programmatic call with short alias also resolves cleanly.
    dispatched.clear()
    assert agent_login.login(home_root, "claude", "dev") == 0
    assert dispatched == [("claude_code", "dev")]


# ---------------------------------------------------------------------------
# FIX-30: Win64 ctypes ABI, INVALID_HANDLE_VALUE, Job Objects, Ctrl-C ordering,
#         non-main-thread refusal, Linux exec-shim, bounded PEB read, Win boot ID
# ---------------------------------------------------------------------------


def test_fix30_win64_ctypes_abi_declarations_and_invalid_handle_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ALL Win32 ctypes calls across agent_run, local_models, and station_gui_observer
    MUST declare explicit 64-bit argtypes/restype and reject 64-bit INVALID_HANDLE_VALUE."""
    invalid_handle = ctypes.c_void_p(-1).value
    high_64bit_handle = 0x00000123_456789AB

    # 1. agent_run Win32 Job Object & SetConsoleCtrlHandler ABI declarations.
    job_k32 = types.SimpleNamespace(
        CreateJobObjectW=_StubFunc(lambda _a, _n: high_64bit_handle),
        SetInformationJobObject=_StubFunc(lambda _h, _c, _p, _s: 1),
        AssignProcessToJobObject=_StubFunc(lambda _j, _p: 1),
        CloseHandle=_StubFunc(lambda _h: 1),
        SetConsoleCtrlHandler=_StubFunc(lambda _h, _a: 1),
    )
    with agent_run._WindowsJobObject(kernel32=job_k32) as job:
        assert job.handle == high_64bit_handle
        assert job.assign(0x00000234_56789ABC) is True
        assert job.assign(invalid_handle) is False
    assert agent_run._windows_set_ctrl_c_ignore(True, kernel32=job_k32) is True

    assert job_k32.CreateJobObjectW.argtypes == [ctypes.c_void_p, wintypes.LPCWSTR]
    assert job_k32.CreateJobObjectW.restype is wintypes.HANDLE
    assert job_k32.SetInformationJobObject.argtypes == [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    assert job_k32.SetInformationJobObject.restype is wintypes.BOOL
    assert job_k32.AssignProcessToJobObject.argtypes == [wintypes.HANDLE, wintypes.HANDLE]
    assert job_k32.AssignProcessToJobObject.restype is wintypes.BOOL
    assert job_k32.CloseHandle.argtypes == [wintypes.HANDLE]
    assert job_k32.CloseHandle.restype is wintypes.BOOL
    assert job_k32.SetConsoleCtrlHandler.argtypes == [ctypes.c_void_p, wintypes.BOOL]
    assert job_k32.SetConsoleCtrlHandler.restype is wintypes.BOOL
    # Verify 64-bit handle survived intact without 32-bit truncation.
    assert job_k32.AssignProcessToJobObject.calls[0] == (high_64bit_handle, 0x00000234_56789ABC)
    assert job_k32.CloseHandle.calls[0] == (high_64bit_handle,)

    # Negative control: CreateJobObjectW returning 64-bit INVALID_HANDLE_VALUE raises OSError.
    bad_job_k32 = types.SimpleNamespace(
        CreateJobObjectW=_StubFunc(lambda _a, _n: invalid_handle),
        SetInformationJobObject=_StubFunc(lambda *_a: 1),
        AssignProcessToJobObject=_StubFunc(lambda *_a: 1),
        CloseHandle=_StubFunc(lambda *_a: 1),
        SetConsoleCtrlHandler=_StubFunc(lambda *_a: 1),
    )
    with pytest.raises(OSError, match="CreateJobObjectW failed"):
        agent_run._WindowsJobObject(kernel32=bad_job_k32).create()

    # 2. local_models Win32 incarnation ABI declarations + 64-bit handle & INVALID_HANDLE_VALUE.
    def _lm_nt_query(_cls: int, buf_ptr: Any, buf_len: int, _ret: Any) -> int:
        info = ctypes.cast(buf_ptr, ctypes.POINTER(local_models._WinSystemTimeOfDayInfo)).contents
        info.BootTime = 133700000000000000
        return 0

    def _lm_exit_code(_h: Any, ptr: Any) -> int:
        ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 259
        return 1

    def _lm_times(_h: Any, creation: Any, *_rest: Any) -> int:
        ctypes.cast(creation, ctypes.POINTER(ctypes.c_uint64)).contents.value = 133700000050000000
        return 1

    lm_k32 = types.SimpleNamespace(
        OpenProcess=_StubFunc(lambda _acc, _inh, _pid: high_64bit_handle),
        GetExitCodeProcess=_StubFunc(_lm_exit_code),
        GetProcessTimes=_StubFunc(_lm_times),
        CloseHandle=_StubFunc(lambda _h: 1),
        GetTickCount64=_StubFunc(lambda: 60_000),
    )
    lm_ntdll = types.SimpleNamespace(NtQuerySystemInformation=_StubFunc(_lm_nt_query))
    lm_windll = types.SimpleNamespace(kernel32=lm_k32, ntdll=lm_ntdll)

    monkeypatch.setattr(local_models.sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "windll", lm_windll, raising=False)
    inc = local_models._windows_process_incarnation(4321)
    assert inc is not None
    assert inc["pid"] == 4321
    assert inc["boot_id"] != "windows-local"
    assert inc["start_time"] == {"kind": "win32-filetime", "creation": "133700000050000000"}
    assert lm_k32.OpenProcess.restype is wintypes.HANDLE
    assert lm_k32.OpenProcess.argtypes == [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    assert lm_k32.GetExitCodeProcess.restype is wintypes.BOOL
    assert lm_k32.GetProcessTimes.restype is wintypes.BOOL
    assert lm_k32.CloseHandle.restype is wintypes.BOOL
    assert lm_k32.GetTickCount64.restype is ctypes.c_uint64
    assert lm_ntdll.NtQuerySystemInformation.restype is ctypes.c_int32
    assert lm_k32.CloseHandle.calls[-1] == (high_64bit_handle,)

    # Negative control: OpenProcess returning 64-bit INVALID_HANDLE_VALUE returns None.
    lm_k32.OpenProcess = _StubFunc(lambda _a, _i, _p: invalid_handle)
    assert local_models._windows_process_incarnation(4321) is None

    # 3. station_gui_observer Win32 ABI declarations across all 17 functions + INVALID_HANDLE_VALUE.
    obs_k32 = types.SimpleNamespace(
        GetTickCount64=_StubFunc(lambda: 120_000),
        GetCurrentProcess=_StubFunc(lambda: invalid_handle),
        OpenProcess=_StubFunc(lambda _a, _i, _p: invalid_handle),
        CloseHandle=_StubFunc(lambda _h: 1),
        GetExitCodeProcess=_StubFunc(),
        GetProcessTimes=_StubFunc(),
        QueryFullProcessImageNameW=_StubFunc(),
        ReadProcessMemory=_StubFunc(),
        VirtualQueryEx=_StubFunc(),
        CreateToolhelp32Snapshot=_StubFunc(lambda _f, _p: invalid_handle),
        Process32FirstW=_StubFunc(),
        Process32NextW=_StubFunc(),
    )
    obs_advapi = types.SimpleNamespace(
        OpenProcessToken=_StubFunc(),
        GetTokenInformation=_StubFunc(),
        GetLengthSid=_StubFunc(),
    )
    obs_ntdll = types.SimpleNamespace(
        NtQueryInformationProcess=_StubFunc(),
        NtQuerySystemInformation=_StubFunc(_lm_nt_query),
    )
    obs_windll = types.SimpleNamespace(kernel32=obs_k32, advapi32=obs_advapi, ntdll=obs_ntdll)
    station_gui_observer._configure_win32_observer_apis(obs_windll)

    assert obs_k32.GetTickCount64.restype is ctypes.c_uint64
    assert obs_k32.GetCurrentProcess.restype is wintypes.HANDLE
    assert obs_k32.OpenProcess.restype is wintypes.HANDLE
    assert obs_k32.CloseHandle.restype is wintypes.BOOL
    assert obs_k32.GetExitCodeProcess.restype is wintypes.BOOL
    assert obs_k32.GetProcessTimes.restype is wintypes.BOOL
    assert obs_k32.QueryFullProcessImageNameW.restype is wintypes.BOOL
    assert obs_k32.ReadProcessMemory.restype is wintypes.BOOL
    assert obs_k32.VirtualQueryEx.restype is ctypes.c_size_t
    assert obs_k32.CreateToolhelp32Snapshot.restype is wintypes.HANDLE
    assert obs_k32.Process32FirstW.restype is wintypes.BOOL
    assert obs_k32.Process32NextW.restype is wintypes.BOOL
    assert obs_advapi.OpenProcessToken.restype is wintypes.BOOL
    assert obs_advapi.GetTokenInformation.restype is wintypes.BOOL
    assert obs_advapi.GetLengthSid.restype is wintypes.DWORD
    assert obs_ntdll.NtQueryInformationProcess.restype is ctypes.c_int32
    assert obs_ntdll.NtQuerySystemInformation.restype is ctypes.c_int32

    obs = station_gui_observer.WindowsObserver.__new__(station_gui_observer.WindowsObserver)
    obs._windll = obs_windll
    obs.boot = "boot-test"
    # INVALID_HANDLE_VALUE from OpenProcess -> None; from CreateToolhelp32Snapshot -> StationError.
    assert obs.identity(555) is None
    with pytest.raises(station_store.StationError, match=r"^gui_process_observation_unknown$"):
        obs.child_pids(555)


def test_fix30_windows_ctrl_c_after_popen_and_job_hardened_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On Windows, SetConsoleCtrlHandler(None, True) MUST be installed strictly AFTER
    Popen (preventing IGNORE_CTRL_C inheritance), and Job Object create/assign failures
    MUST fail closed with gateway_pdeathsig_unavailable in hardened posture."""
    monkeypatch.setattr(agent_run.sys, "platform", "win32")

    def _run_scenario(
        *,
        posture: str,
        create_result: Any = 0x100000001,
        create_exc: Exception | None = None,
        assign_result: bool = True,
        assign_exc: Exception | None = None,
    ) -> tuple[int | None, list[str], BaseException | None]:
        events: list[str] = []
        cleaned: list[str] = []

        class _FakeJob:
            def __init__(self) -> None:
                self.handle: Any = None

            def create(self) -> Any:
                events.append("job.create")
                if create_exc is not None:
                    raise create_exc
                self.handle = create_result
                return create_result

            def assign(self, child_handle: Any) -> bool:
                events.append(f"job.assign({child_handle})")
                if assign_exc is not None:
                    raise assign_exc
                return assign_result

            def close(self) -> None:
                events.append("job.close")
                self.handle = None

        class _FakeProc:
            def __init__(self, argv: Any, **kwargs: Any) -> None:
                del argv, kwargs
                events.append("Popen")
                self.pid = 4242
                self._handle = 0x200000002
                self._running = True

            def poll(self) -> int | None:
                return None if self._running else 0

            def wait(self, timeout: float | None = None) -> int:
                del timeout
                events.append("child.wait")
                self._running = False
                return 0

            def terminate(self) -> None:
                events.append("child.terminate")
                self._running = False

            def kill(self) -> None:
                events.append("child.kill")
                self._running = False

        def _fake_ctrl_c(ignore: bool, *, kernel32: Any = None) -> bool:
            del kernel32
            events.append(f"ctrl_c({ignore})")
            return True

        monkeypatch.setattr(agent_run, "_WindowsJobObject", _FakeJob)
        monkeypatch.setattr(agent_run, "_windows_set_ctrl_c_ignore", _fake_ctrl_c)
        monkeypatch.setattr(subprocess, "Popen", _FakeProc)

        try:
            rc = agent_run._run_supervised_foreground(
                ["codex.exe", "--version"],
                {"PATH": "C:\\Windows\\System32"},
                posture=posture,
                cleanup_callbacks=[lambda: cleaned.append("cleaned")],
            )
            assert cleaned == ["cleaned"]
            return rc, events, None
        except BaseException as exc:
            assert cleaned == ["cleaned"]
            return None, events, exc

    # 1. Positive control (hardened): exact ordering Popen BEFORE ctrl_c(True), job assigned, restored!
    rc_ok, ev_ok, err_ok = _run_scenario(posture="hardened")
    assert err_ok is None and rc_ok == 0
    assert ev_ok.index("job.create") < ev_ok.index("Popen")
    assert ev_ok.index("Popen") < ev_ok.index("ctrl_c(True)")
    assert ev_ok.index(f"job.assign({0x200000002})") < ev_ok.index("ctrl_c(True)")
    assert ev_ok.index("ctrl_c(True)") < ev_ok.index("child.wait")
    assert ev_ok.index("child.wait") < ev_ok.index("job.close")
    assert ev_ok.index("job.close") < ev_ok.index("ctrl_c(False)")

    # 2. Negative control: Job Object create() OSError in hardened -> fail closed BEFORE Popen!
    _, ev_c_err, err_c = _run_scenario(posture="hardened", create_exc=OSError("access denied"))
    assert isinstance(err_c, gateway_config.GatewayConfigError)
    assert err_c.code == "gateway_pdeathsig_unavailable"
    assert "Popen" not in ev_c_err
    assert "ctrl_c(True)" not in ev_c_err

    # 3. Negative control: Job Object create() returns None in hardened -> fail closed BEFORE Popen!
    _, ev_c_none, err_c_none = _run_scenario(posture="hardened", create_result=None)
    assert isinstance(err_c_none, gateway_config.GatewayConfigError)
    assert err_c_none.code == "gateway_pdeathsig_unavailable"
    assert "Popen" not in ev_c_none

    # 4. Negative control: Job Object assign() returns False in hardened -> terminate child + fail closed!
    _, ev_a_fail, err_a = _run_scenario(posture="hardened", assign_result=False)
    assert isinstance(err_a, gateway_config.GatewayConfigError)
    assert err_a.code == "gateway_pdeathsig_unavailable"
    assert "Popen" in ev_a_fail
    assert "child.terminate" in ev_a_fail
    assert "job.close" in ev_a_fail

    # 5. Negative control: Job Object assign() raises OSError in hardened -> terminate child + fail closed!
    _, ev_a_exc, err_a_exc = _run_scenario(posture="hardened", assign_exc=OSError("nested job denied"))
    assert isinstance(err_a_exc, gateway_config.GatewayConfigError)
    assert err_a_exc.code == "gateway_pdeathsig_unavailable"
    assert "child.terminate" in ev_a_exc

    # 6. Positive control (permissive): Job Object create failure degrades gracefully,
    #    and ctrl_c(True) STILL runs strictly AFTER Popen!
    rc_perm, ev_perm, err_perm = _run_scenario(posture="permissive", create_exc=OSError("unavailable"))
    assert err_perm is None and rc_perm == 0
    assert ev_perm.index("Popen") < ev_perm.index("ctrl_c(True)")


def test_fix30_refuse_non_main_thread_run_supervised_foreground(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_run_supervised_foreground MUST refuse calls from non-main threads without
    spawning a child process, while still running cleanup callbacks."""
    spawned: list[Any] = []
    orig_popen = subprocess.Popen

    def _forbid_popen(*args: Any, **kwargs: Any) -> Any:
        spawned.append((args, kwargs))
        return orig_popen(*args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", _forbid_popen)

    errors: list[BaseException] = []
    cleaned: list[str] = []

    def _worker() -> None:
        try:
            agent_run._run_supervised_foreground(
                [sys.executable, "-c", "pass"],
                os.environ,
                cleanup_callbacks=[lambda: cleaned.append("done")],
            )
        except BaseException as exc:
            errors.append(exc)

    t = threading.Thread(target=_worker)
    t.start()
    t.join(timeout=5.0)
    assert not t.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0], ValueError)
    assert str(errors[0]) == "environment_foreground_main_thread_required"
    assert spawned == []
    assert cleaned == ["done"]

    # Positive control: main-thread call succeeds and returns child's exact exit code.
    monkeypatch.setattr(subprocess, "Popen", orig_popen)
    main_cleaned: list[str] = []
    rc = agent_run._run_supervised_foreground(
        [sys.executable, "-c", "import sys; sys.exit(7)"],
        os.environ,
        use_pdeathsig=False,
        cleanup_callbacks=[lambda: main_cleaned.append("ok")],
    )
    assert rc == 7
    assert main_cleaned == ["ok"]


def test_fix30_linux_pdeathsig_exec_shim_fallback_and_hardened_fail_closed() -> None:
    """On minimal Linux without setpriv, standard/permissive posture MUST wrap via
    the PR_SET_PDEATHSIG exec-shim while hardened fails closed gateway_pdeathsig_unavailable."""
    # 1. Standard/permissive without setpriv uses the isolated python exec-shim.
    for posture in ("standard", "permissive"):
        wrapped = agent_run._wrap_linux_pdeathsig(
            ["/usr/bin/claude", "--verbose"],
            posture=posture,
            setpriv_path=None,
            platform_name="linux",
        )
        assert wrapped[0] == sys.executable
        assert wrapped[1:3] == ["-I", "-c"]
        assert "prctl" in wrapped[3]
        assert "os.execvp" in wrapped[3]
        assert wrapped[4] == str(os.getpid())
        assert wrapped[5:] == ["/usr/bin/claude", "--verbose"]

    # 2. Hardened without setpriv fails closed gateway_pdeathsig_unavailable.
    with pytest.raises(gateway_config.GatewayConfigError) as exc_hard:
        agent_run._wrap_linux_pdeathsig(
            ["/usr/bin/claude"],
            posture="hardened",
            setpriv_path=None,
            platform_name="linux",
        )
    assert exc_hard.value.code == "gateway_pdeathsig_unavailable"

    # 3. Hardened with setpriv uses setpriv directly.
    assert agent_run._wrap_linux_pdeathsig(
        ["/usr/bin/claude", "--model", "opus"],
        posture="hardened",
        setpriv_path="/usr/bin/setpriv",
        platform_name="linux",
    ) == ["/usr/bin/setpriv", "--pdeathsig", "SIGTERM", "--", "/usr/bin/claude", "--model", "opus"]

    # 4. Degraded fallback when neither setpriv nor shim python exists in standard/permissive.
    assert agent_run._wrap_linux_pdeathsig(
        ["/usr/bin/claude"],
        posture="standard",
        setpriv_path=None,
        exec_shim_python=None,
        platform_name="linux",
    ) == ["/usr/bin/claude"]

    # 5. Live Linux kernel verification: exec-shim actually configures PR_GET_PDEATHSIG == SIGTERM
    #    in the exec'd child and preserves inherited pass_fds + argv starting with '-'.
    if sys.platform.startswith("linux"):
        r_fd, w_fd = os.pipe()
        try:
            os.write(w_fd, b"lease-ok")
            os.close(w_fd)
            w_fd = -1
            os.set_inheritable(r_fd, True)
            probe_code = (
                "import ctypes,json,os,sys;"
                "libc=ctypes.CDLL(None);"
                "sig=ctypes.c_int(0);"
                "libc.prctl(2,ctypes.byref(sig),0,0,0);"
                "data=os.read(int(sys.argv[1]),16).decode();"
                "print(json.dumps({'pdeathsig':sig.value,'fd_data':data,'args':sys.argv[2:]}))"
            )
            shim_argv = agent_run._wrap_linux_pdeathsig(
                [sys.executable, "-c", probe_code, str(r_fd), "-x", "--flag=1"],
                posture="standard",
                setpriv_path=None,
                platform_name="linux",
            )
            res = subprocess.run(
                shim_argv,
                pass_fds=(r_fd,),
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            payload = json.loads(res.stdout.strip())
            assert payload["pdeathsig"] == int(signal.SIGTERM)
            assert payload["fd_data"] == "lease-ok"
            assert payload["args"] == ["-x", "--flag=1"]
        finally:
            if w_fd >= 0:
                os.close(w_fd)
            os.close(r_fd)


def test_fix30_windows_peb_virtualqueryex_bounded_read_and_aligned_utf16_double_nul() -> None:
    """WindowsObserver._read_peb_strings MUST bound ReadProcessMemory via VirtualQueryEx
    (never crossing unmapped page boundaries) and scan strictly on 2-byte UTF-16LE
    boundaries (never falsely truncating on odd-aligned 00 00 00 00)."""
    # 1. Direct unit tests for 2-byte-aligned UTF-16LE double-NUL scanner.
    assert station_gui_observer._find_utf16_double_nul(b"\x00\x00") == 0
    # "A\x00\u0100=1\x00TAIL=ok\x00\x00":
    #   'A' = 41 00, NUL = 00 00, '\u0100' = 00 01 -> bytes 1..5 are 00 00 00 00 (ODD offset 1!)
    tricky = "A\x00\u0100=1\x00TAIL=ok\x00\x00".encode("utf-16-le")
    assert tricky[1:5] == b"\x00\x00\x00\x00"  # Confirm odd-aligned false double-NUL exists!
    term = station_gui_observer._find_utf16_double_nul(tricky)
    assert term is not None and term % 2 == 0
    assert tricky[:term].decode("utf-16-le").split("\x00") == ["A", "\u0100=1", "TAIL=ok"]

    # Immediate double-NUL right after ASCII 'A': 41 00 00 00 00 00 -> odd at 1, real even at 2!
    tight = "A\x00\x00".encode("utf-16-le")
    assert station_gui_observer._find_utf16_double_nul(tight) == 2

    # 2. Full synthetic 64-bit PEB + VirtualQueryEx + ReadProcessMemory test.
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        pytest.skip("Synthetic 64-bit PEB layout test requires 64-bit host Python")

    # Build a synthetic remote address space with distinct VM regions:
    #   PEB @ 0x100000 (size 0x1000) -> ProcessParameters @ 0x110000
    #   ProcessParameters @ 0x110000 (size 0x1000) -> cmd @ 0x120000, env @ 0x200000
    #   CommandLine @ 0x120000 (size 0x1000)
    #   Env Region 1 @ 0x200000 (size 0x1000 = 4096B, committed)
    #   Env Region 2 @ 0x201000 (size 0x1000 = 4096B, committed)
    #   UNMAPPED @ 0x202000 (MEM_FREE — any ReadProcessMemory crossing here FAILS!)
    peb_addr = 0x100000
    params_addr = 0x110000
    cmd_addr = 0x120000
    env_addr = 0x200000

    cmdline_str = '"C:\\Program Files\\Claude\\Claude.exe" --proxy-server=http://127.0.0.1:4321'
    cmd_bytes = cmdline_str.encode("utf-16-le")

    # Construct an env block whose first page ends with odd-aligned 00 00 00 00 + padding
    # so CLAUDE_CONFIG_DIR lands in Region 2, right before unmapped 0x202000!
    pad_val = "P" * 2020  # 4040 bytes UTF-16LE -> pushes subsequent vars into Region 2!
    env_text = (
        f"A\x00\u0100=1\x00PAD={pad_val}\x00"
        f"CLAUDE_CONFIG_DIR=C:\\Users\\demo\\csk-home\x00\x00"
    )
    env_bytes = env_text.encode("utf-16-le")
    assert 4096 < len(env_bytes) < 8192

    peb_mem = bytearray(0x1000)
    struct.pack_into("<Q", peb_mem, 0x20, params_addr)

    params_mem = bytearray(0x1000)
    struct.pack_into("<H", params_mem, 0x70, len(cmd_bytes))
    struct.pack_into("<Q", params_mem, 0x78, cmd_addr)
    struct.pack_into("<Q", params_mem, 0x80, env_addr)

    cmd_mem = bytearray(0x1000)
    cmd_mem[: len(cmd_bytes)] = cmd_bytes

    env_reg1 = bytearray(0x1000)
    env_reg1[:] = env_bytes[:0x1000]
    env_reg2 = bytearray(0x1000)
    tail_len = len(env_bytes) - 0x1000
    env_reg2[:tail_len] = env_bytes[0x1000:]

    regions: list[tuple[int, bytearray, int, int]] = [
        (peb_addr, peb_mem, station_gui_observer._WIN_MEM_COMMIT, 0x04),
        (params_addr, params_mem, station_gui_observer._WIN_MEM_COMMIT, 0x04),
        (cmd_addr, cmd_mem, station_gui_observer._WIN_MEM_COMMIT, 0x04),
        (env_addr, env_reg1, station_gui_observer._WIN_MEM_COMMIT, 0x04),
        (env_addr + 0x1000, env_reg2, station_gui_observer._WIN_MEM_COMMIT, 0x04),
    ]
    rpm_requests: list[tuple[int, int]] = []

    def _find_region(addr: int) -> tuple[int, bytearray, int, int] | None:
        for base, mem, state, prot in regions:
            if base <= addr < base + len(mem):
                return base, mem, state, prot
        return None

    def _fake_virtual_query_ex(_h: Any, addr_ptr: Any, mbi_ptr: Any, mbi_len: int) -> int:
        addr = addr_ptr.value if isinstance(addr_ptr, ctypes.c_void_p) else int(addr_ptr or 0)
        mbi = ctypes.cast(mbi_ptr, ctypes.POINTER(station_gui_observer._WinMemoryBasicInformation)).contents
        reg = _find_region(addr)
        if reg is None:
            mbi.BaseAddress = addr & ~0xFFF
            mbi.RegionSize = 0x1000
            mbi.State = 0x10000  # MEM_FREE
            mbi.Protect = 0x01  # PAGE_NOACCESS
            return mbi_len
        base, mem, state, prot = reg
        mbi.BaseAddress = base
        mbi.AllocationBase = base
        mbi.AllocationProtect = prot
        mbi.RegionSize = len(mem)
        mbi.State = state
        mbi.Protect = prot
        mbi.Type = 0x20000
        return mbi_len

    def _fake_read_process_memory(_h: Any, base_ptr: Any, dst_buf: Any, size: int, read_out: Any) -> int:
        addr = base_ptr.value if isinstance(base_ptr, ctypes.c_void_p) else int(base_ptr or 0)
        rpm_requests.append((addr, int(size)))
        reg = _find_region(addr)
        if reg is None:
            return 0
        base, mem, state, prot = reg
        # Real Windows ReadProcessMemory FAILS if requested span crosses past committed region end!
        if state != station_gui_observer._WIN_MEM_COMMIT or (prot & 0x101):
            return 0
        off = addr - base
        if off + int(size) > len(mem):
            return 0
        src = bytes(mem[off : off + int(size)])
        ctypes.memmove(dst_buf, src, len(src))
        ctypes.cast(read_out, ctypes.POINTER(ctypes.c_size_t)).contents.value = len(src)
        return 1

    def _fake_nt_query_proc(_h: Any, _cls: int, pbi_ptr: Any, _len: int, _ret: Any) -> int:
        arr = ctypes.cast(pbi_ptr, ctypes.POINTER(ctypes.c_void_p * 6)).contents
        arr[1] = peb_addr
        return 0

    sid_blob = ctypes.create_string_buffer(b"\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00")
    sid_addr = ctypes.addressof(sid_blob)

    def _fake_open_tok(_h: Any, _acc: int, tok_out: Any) -> int:
        ctypes.cast(tok_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x777700000001
        return 1

    def _fake_get_tok_info(_tok: Any, _cls: int, buf: Any, buf_len: int, needed_out: Any) -> int:
        ctypes.cast(needed_out, ctypes.POINTER(ctypes.c_uint32)).contents.value = 16
        if buf is None or buf_len == 0:
            return 0
        ctypes.memmove(buf, struct.pack("<QQ", sid_addr, 0), 16)
        return 1

    fake_windll = types.SimpleNamespace(
        kernel32=types.SimpleNamespace(
            GetCurrentProcess=_StubFunc(lambda: ctypes.c_void_p(-1).value),
            OpenProcess=_StubFunc(lambda _a, _i, _p: 0x00000111_22223333),
            CloseHandle=_StubFunc(lambda _h: 1),
            ReadProcessMemory=_StubFunc(_fake_read_process_memory),
            VirtualQueryEx=_StubFunc(_fake_virtual_query_ex),
        ),
        advapi32=types.SimpleNamespace(
            OpenProcessToken=_StubFunc(_fake_open_tok),
            GetTokenInformation=_StubFunc(_fake_get_tok_info),
            GetLengthSid=_StubFunc(lambda _s: len(sid_blob.raw)),
        ),
        ntdll=types.SimpleNamespace(
            NtQueryInformationProcess=_StubFunc(_fake_nt_query_proc),
        ),
    )

    obs = station_gui_observer.WindowsObserver.__new__(station_gui_observer.WindowsObserver)
    obs._windll = fake_windll
    obs.boot = "boot-peb-test"

    # Positive controls: reads env across BOTH 4 KiB pages without overreading 0x202000,
    # survives odd-aligned 00 00 00 00, and verifies exact env + argv!
    assert obs.has_env_vars(888, {"CLAUDE_CONFIG_DIR": "C:\\Users\\demo\\csk-home"}) is True
    assert obs.has_env_vars(888, {"CLAUDE_CONFIG_DIR": "C:\\Users\\other\\wrong"}) is False
    assert obs.has_argv_flag(888, "--proxy-server=http://127.0.0.1:4321") is True
    assert obs.has_argv_flag(888, "--proxy-server=http://127.0.0.1:43219") is False

    # Verify every ReadProcessMemory on the env block was strictly <= 4096 bytes (bounded by VirtualQueryEx)!
    env_reads = [(a, sz) for a, sz in rpm_requests if a >= env_addr]
    assert env_reads
    assert all(sz <= 4096 for _, sz in env_reads), env_reads

    # Negative control: PAGE_GUARD env region fails closed with StationError!
    regions[3] = (env_addr, env_reg1, station_gui_observer._WIN_MEM_COMMIT, 0x104)  # PAGE_GUARD | RW
    with pytest.raises(station_store.StationError, match=r"^gui_process_observation_unknown$"):
        obs._read_peb_strings(888)


def test_fix30_windows_boot_id_stable_across_minutes_and_changes_on_reboot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows boot ID MUST stay stable across advancing minutes in the same boot
    session and change across reboots in BOTH station_gui_observer and local_models."""
    # 1. Primary path: NtQuerySystemInformation(SystemTimeOfDayInformation.BootTime).
    boot_filetime = [133700000000000000]
    tick_ms = [60_000]

    def _nt_tod_obs(_cls: int, buf_ptr: Any, _len: int, _ret: Any) -> int:
        info = ctypes.cast(buf_ptr, ctypes.POINTER(station_gui_observer._WinSystemTimeOfDayInfo)).contents
        info.BootTime = boot_filetime[0]
        return 0

    def _nt_tod_lm(_cls: int, buf_ptr: Any, _len: int, _ret: Any) -> int:
        info = ctypes.cast(buf_ptr, ctypes.POINTER(local_models._WinSystemTimeOfDayInfo)).contents
        info.BootTime = boot_filetime[0]
        return 0

    windll_obs = types.SimpleNamespace(
        ntdll=types.SimpleNamespace(NtQuerySystemInformation=_StubFunc(_nt_tod_obs)),
        kernel32=types.SimpleNamespace(GetTickCount64=_StubFunc(lambda: tick_ms[0])),
    )
    windll_lm = types.SimpleNamespace(
        ntdll=types.SimpleNamespace(NtQuerySystemInformation=_StubFunc(_nt_tod_lm)),
        kernel32=types.SimpleNamespace(GetTickCount64=_StubFunc(lambda: tick_ms[0])),
    )

    boot_obs_t0 = station_gui_observer._derive_windows_boot_id(windll_obs)
    boot_lm_t0 = local_models._derive_windows_boot_id(windll_lm)
    assert boot_obs_t0 == boot_lm_t0
    assert boot_lm_t0 != "windows-local"

    # Advance uptime by 5 minutes within the SAME boot -> boot ID MUST stay identical!
    tick_ms[0] += 300_000
    assert station_gui_observer._derive_windows_boot_id(windll_obs) == boot_obs_t0
    assert local_models._derive_windows_boot_id(windll_lm) == boot_lm_t0

    # Simulate reboot (new kernel BootTime) -> boot ID MUST change!
    boot_filetime[0] = 133700009000000000
    assert station_gui_observer._derive_windows_boot_id(windll_obs) != boot_obs_t0
    assert local_models._derive_windows_boot_id(windll_lm) != boot_lm_t0

    # 2. Fallback path: NtQuerySystemInformation unavailable -> stable time.time() - GetTickCount64()/1000!
    now_sec = [1_700_000_100.0]
    tick_ms[0] = 60_000
    monkeypatch.setattr(station_gui_observer.time, "time", lambda: now_sec[0])
    monkeypatch.setattr(local_models.time, "time", lambda: now_sec[0])

    fallback_windll = types.SimpleNamespace(
        ntdll=types.SimpleNamespace(NtQuerySystemInformation=_StubFunc(lambda *_a: -1)),
        kernel32=types.SimpleNamespace(GetTickCount64=_StubFunc(lambda: tick_ms[0])),
    )
    fb_obs_0 = station_gui_observer._derive_windows_boot_id(fallback_windll)
    fb_lm_0 = local_models._derive_windows_boot_id(fallback_windll)
    assert fb_obs_0 == fb_lm_0

    # Advance BOTH wall clock and GetTickCount64 by 5 minutes (crossing 5x 60s buckets!) -> IDENTICAL!
    now_sec[0] += 300.0
    tick_ms[0] += 300_000
    assert station_gui_observer._derive_windows_boot_id(fallback_windll) == fb_obs_0
    assert local_models._derive_windows_boot_id(fallback_windll) == fb_lm_0

    # Simulate reboot: wall clock +20s, tick counter resets to 5_000 ms -> DIFFERENT!
    now_sec[0] += 20.0
    tick_ms[0] = 5_000
    assert station_gui_observer._derive_windows_boot_id(fallback_windll) != fb_obs_0
    assert local_models._derive_windows_boot_id(fallback_windll) != fb_lm_0

    # 3. Negative control: both APIs unavailable -> fail closed!
    broken_windll = types.SimpleNamespace(
        ntdll=types.SimpleNamespace(NtQuerySystemInformation=_StubFunc(lambda *_a: -1)),
        kernel32=types.SimpleNamespace(GetTickCount64=_StubFunc(lambda: -1)),
    )
    with pytest.raises(station_store.StationError, match=r"^gui_process_observation_unknown$"):
        station_gui_observer._derive_windows_boot_id(broken_windll)
    assert local_models._derive_windows_boot_id(broken_windll) is None
