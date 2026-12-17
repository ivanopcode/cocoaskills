"""Dual-OS end-to-end adversarial qualification suite for csk v0.27.0 core local runtime.

Covers six adversarial security and concurrency pillars:
  1. macOS Seatbelt live kernel probes + cross-OS compiled profile audit.
  2. Linux bubblewrap live kernel probes + PR_SET_DUMPABLE=0 init-shim race immunity.
  3. Zero inherited O_RDWR lease / csk FDs inside live Tier 2 OS sandbox.
  4. Cross-prefix brokered_placeholder + native header stripping + multi-secret KMP streaming echo.
  5. Ten concurrent headless workers (profile@w1..w10) sharing one shared_pool 2-hop chain
     inside live Tier 2 OS sandbox, metadata-only JSONL ledger, and live .epoch revocation.
  6. System Policy monotone locks, hardened destructive-bypass ban, and min_custody_tier enforcement.
"""
from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
import contextlib
import ctypes
import errno
import functools
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

import h11
import httpx
import pytest

from csk import (
    agent_config,
    agent_env,
    agent_run,
    cli,
    config,
    exit_codes,
    gateway_auth,
    gateway_chain,
    gateway_config,
    gateway_keychain,
    gateway_ledger,
    gateway_pool,
    gateway_proxy,
    launch_defaults,
    profile_slots,
    sandbox_runtime,
)
from csk.gateway_keychain import (
    CUSTODY_TIER_TIER1_SAME_UID,
    GatewayCredentialStore,
    Tier1FileSecretBackend,
)
from csk.gateway_pool import GatewayPoolClient, GatewayPoolError, GatewayPoolServer
from csk.gateway_proxy import ReverseProxyConfig, ReverseProxyServer, StaticTokenProvider
from csk.sandbox_runtime import (
    SandboxAllowedEndpoint,
    SandboxSpec,
    allocate_sandbox_endpoints_dir,
    build_macos_sandbox_command,
    build_sandbox_command,
    cleanup_sandbox_command,
    compile_macos_seatbelt_profile,
    inspect_uds_peer,
    probe_sandbox_runtime,
    verify_uds_peer_same_uid,
)


_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


def _async_test(fn: Callable[..., Coroutine[Any, Any, Any]]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapper(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(fn(*args, **kwargs))

    return _wrapper


def _find_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _run_git(ws: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Sandbox Test",
        "GIT_AUTHOR_EMAIL": "sandbox@example.com",
        "GIT_COMMITTER_NAME": "Sandbox Test",
        "GIT_COMMITTER_EMAIL": "sandbox@example.com",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    return subprocess.run(
        ["git", "-C", str(ws), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def _init_git_workspace(ws: Path) -> Path:
    ws.mkdir(parents=True, exist_ok=True)
    _run_git(ws, "init", "-q")
    _run_git(ws, "config", "user.name", "Sandbox Test")
    _run_git(ws, "config", "user.email", "sandbox@example.com")
    (ws / "tracked.txt").write_text("v1\n", encoding="utf-8")
    _run_git(ws, "add", "tracked.txt")
    _run_git(ws, "commit", "-q", "-m", "initial")
    hooks_dir = ws / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    sample_hook = hooks_dir / "sample.sh"
    sample_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    sample_hook.chmod(0o755)
    return ws


def _interpreter_extra_ro_paths(user_home: Path, csk_home: Path) -> tuple[Path, ...]:
    """Return safe read-only interpreter prefixes needed by ``sys.executable`` inside Tier 2."""
    user_real = Path(os.path.realpath(user_home))
    csk_real = Path(os.path.realpath(csk_home))
    static_roots = (
        Path("/usr"),
        Path("/bin"),
        Path("/lib"),
        Path("/lib64"),
        Path("/sbin"),
        Path("/System/Library"),
        Path("/Library/Developer/CommandLineTools"),
        Path("/opt/homebrew/bin"),
        Path("/opt/homebrew/lib"),
        Path("/opt/homebrew/Cellar"),
        Path("/opt/homebrew/opt"),
        Path("/opt/homebrew/Frameworks"),
    )

    def _is_under(candidate: Path, ancestor: Path) -> bool:
        try:
            candidate.relative_to(ancestor)
            return True
        except ValueError:
            return False

    out: list[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        real = Path(os.path.realpath(p))
        if not real.exists() or str(real) == "/":
            return
        if _is_under(user_real, real) or _is_under(csk_real, real):
            return
        if any(_is_under(real, root) for root in static_roots):
            return
        key = str(real)
        if key not in seen:
            seen.add(key)
            out.append(real)

    exe = Path(sys.executable)
    if (exe.parent.parent / "pyvenv.cfg").is_file():
        _add(exe.parent.parent)
    _add(exe.parent)
    resolved = Path(os.path.realpath(exe))
    _add(resolved.parent)
    if (resolved.parent.parent / "lib").is_dir() or (resolved.parent.parent / "Python").exists():
        _add(resolved.parent.parent)
    return tuple(out)


def _make_adversarial_spec(
    tmp_path: Path,
    *,
    allowed_endpoints: tuple[SandboxAllowedEndpoint, ...] = (),
    extra_ro_paths: tuple[Path, ...] = (),
    include_interpreter_ro: bool = False,
) -> SandboxSpec:
    user_home = tmp_path / "user_home"
    csk_home = user_home / ".cocoaskills"
    ws = tmp_path / "workspace"
    home_rw = csk_home / "environments" / "slots" / "work" / "w1" / "claude_code"
    store_ro = csk_home / "store"
    session_ro = csk_home / "run" / "sessions" / "sess-adv"
    tmp_rw = tmp_path / "sandbox_tmp"

    for d in (
        user_home,
        csk_home,
        ws,
        csk_home / "environments",
        csk_home / "environments" / "slots",
        csk_home / "environments" / "slots" / "work",
        csk_home / "environments" / "slots" / "work" / "w1",
        home_rw,
        store_ro,
        csk_home / "run",
        csk_home / "run" / "sessions",
        session_ro,
        tmp_rw,
    ):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(d, 0o700)

    skills_dir = home_rw / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / "managed.md").write_text("# Managed Skill\n", encoding="utf-8")

    managed_files = (
        home_rw / "models.json",
        home_rw / "CLAUDE.md",
        home_rw / "AGENTS.md",
        home_rw / ".agent-environment.json",
    )
    for fpath in managed_files:
        fpath.write_text(f"managed:{fpath.name}\n", encoding="utf-8")

    ssh_dir = user_home / ".ssh"
    ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (ssh_dir / "id_ed25519").write_text("PRIVATE-KEY-CANARY\n", encoding="utf-8")

    combined_extra = list(extra_ro_paths)
    if include_interpreter_ro:
        combined_extra.extend(_interpreter_extra_ro_paths(user_home, csk_home))

    return SandboxSpec(
        workspace_rw=ws,
        home_slot_data_rw=home_rw,
        store_ro=store_ro,
        session_dir_ro=session_ro,
        tmp_rw=tmp_rw,
        csk_home=csk_home,
        harness="claude_code",
        workspace_isolation="ro_git_hooks",
        home_managed_ro_dirs=(skills_dir,),
        home_managed_ro_files=managed_files,
        allowed_endpoints=allowed_endpoints,
        extra_ro_paths=tuple(combined_extra),
        user_home=user_home,
    )


def _check_balanced_seatbelt_parens(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for line in text.splitlines():
        for ch in line:
            if not in_string and ch == ";":
                break
            if in_string:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                assert depth >= 0, f"unmatched ')' on line: {line!r}"
    assert not in_string, "unterminated string in Seatbelt profile"
    assert depth == 0, f"unbalanced parentheses in Seatbelt profile (depth={depth})"


def _setup_isolated_runtime_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    config_doc: dict[str, Any] | None = None,
    system_doc: dict[str, Any] | None = None,
    harness_scripts: dict[str, str] | None = None,
    profile_name: str = "dev",
    prepare_tier2: bool = True,
) -> tuple[Path, Path, Path, Path, Path | None]:
    """Create isolated csk_home, fake user HOME, fake harness binaries, and an installed profile."""
    fake_user_home = tmp_path / "user-home"
    fake_user_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    csk_home = tmp_path / "csk-home"
    csk_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    skills_root = csk_home / "skills"
    skills_root.mkdir(parents=True, exist_ok=True)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(parents=True, exist_ok=True)

    exe_map = {"claude_code": ("claude", "2.1.345 (Claude Code)")}
    for env_id, (exe_name, ver_str) in exe_map.items():
        if harness_scripts and env_id in harness_scripts:
            body = harness_scripts[env_id]
        else:
            body = (
                f"#!{sys.executable}\n"
                "import sys\n"
                "if '--version' in sys.argv or '-v' in sys.argv:\n"
                f"    print({ver_str!r})\n"
                "    sys.exit(0)\n"
                "sys.exit(0)\n"
            )
        _write_executable(fake_bin / exe_name, body)

    cfg_path = csk_home / "config.json"
    install_cfg: dict[str, Any] = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
        "environments": {"current_profile": profile_name},
    }
    cfg_path.write_text(json.dumps(install_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)

    monkeypatch.setenv("HOME", str(fake_user_home))
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_user_home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(fake_user_home / ".local" / "share"))
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    monkeypatch.delenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", raising=False)

    src_dir = tmp_path / f"profile-src-{profile_name}"
    src_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ctx_dir = src_dir / "context"
    ctx_dir.mkdir(mode=0o700, exist_ok=True)
    rules_path = ctx_dir / "rules.md"
    rules_path.write_text("# Managed Profile Rules\n", encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "name": profile_name,
        "version": "1.0.0",
        "context": {"modules": [{"path": "rules.md"}]},
    }
    manifest_path = src_dir / "agent-context.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(csk_home, 0o700)
        os.chmod(src_dir, 0o700)
        os.chmod(ctx_dir, 0o700)
        os.chmod(rules_path, 0o600)
        os.chmod(manifest_path, 0o600)
    assert cli.main(["profile", "install", str(src_dir)]) == exit_codes.EXIT_OK

    merged_cfg: dict[str, Any] = {
        "schema_version": 11,
        "skills_root": str(skills_root),
        "projects": {},
        "environments": {"current_profile": profile_name},
    }
    if config_doc:
        for key, val in config_doc.items():
            if key == "environments" and isinstance(val, dict):
                merged_cfg["environments"] = {**merged_cfg["environments"], **val}
            else:
                merged_cfg[key] = val
    cfg_path.write_text(json.dumps(merged_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)

    sys_path: Path | None = None
    if system_doc is not None:
        sys_dir = tmp_path / "sys-policy"
        sys_dir.mkdir(mode=0o700, exist_ok=True)
        sys_path = sys_dir / "system-config.json"
        sys_path.write_text(json.dumps(system_doc, indent=2) + "\n", encoding="utf-8")
        sys_path.chmod(0o600)
        monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_path))
        monkeypatch.setenv("CSK_ALLOW_OWNER_SYSTEM_CONFIG", "1")

    if prepare_tier2:
        agent_env.resolve_environment(
            csk_home,
            "claude_code",
            profile_name,
            repair=True,
            tier2_sandbox=True,
        )

    return csk_home, cfg_path, fake_user_home, fake_bin, sys_path


class _RawHTTPUpstream:
    """Minimal raw HTTP/1.1 h11 upstream server for live proxy and chunked streaming probes."""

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
        self.port = 0
        self.received_count = 0

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _RawHTTPUpstream:
        self._server = await asyncio.start_server(self._accept, host="127.0.0.1", port=0)
        assert self._server.sockets
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def __aexit__(self, *_exc: object) -> None:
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

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._on_conn(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _on_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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
            assert req is not None
            self.received_count += 1
            await self._handler(req, bytes(body), writer, conn)
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()


def _decode_chunked_body(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        crlf = raw.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_hex = raw[pos:crlf].split(b";", 1)[0].strip()
        if not size_hex:
            break
        sz = int(size_hex, 16)
        pos = crlf + 2
        if sz == 0:
            break
        out.extend(raw[pos : pos + sz])
        pos += sz + 2
    return bytes(out)


async def _raw_tcp_http(port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=15.0)
    finally:
        with contextlib.suppress(Exception):
            writer.close()
            await writer.wait_closed()
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split(b" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    body = _decode_chunked_body(rest) if headers.get("transfer-encoding", "").lower() == "chunked" else rest
    return status, headers, body


# ---------------------------------------------------------------------------
# Pillar 1 — macOS Seatbelt Adversarial Probes + Cross-OS Profile Audit
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only symlink, 0600 mode, and macOS Seatbelt compiler audit")
def test_pillar1_cross_os_seatbelt_compiled_profile_rule_ordering_and_endpoints(tmp_path: Path) -> None:
    """Cross-OS audit of macOS Seatbelt profile rule ordering and mechanical allowed_endpoints[] emission."""
    real_root = tmp_path / "real_root"
    real_root.mkdir()
    symlink_root = tmp_path / "symlink_alias"
    symlink_root.symlink_to(real_root)

    sock_ep = real_root / "sockets" / "broker.sock"
    sock_ep.parent.mkdir(parents=True)
    toolchain_dir = real_root / "toolchain"
    toolchain_dir.mkdir()

    spec = _make_adversarial_spec(
        symlink_root,
        extra_ro_paths=(toolchain_dir,),
        allowed_endpoints=(
            SandboxAllowedEndpoint(name="gateway", transport="loopback_tcp", port=41820),
            SandboxAllowedEndpoint(name="broker", transport="uds", uds_path=sock_ep),
        ),
    )
    profile, params = compile_macos_seatbelt_profile(spec)
    _check_balanced_seatbelt_parens(profile)

    # Exact last-match-wins section order.
    ordered_markers = [
        "(version 1)",
        "(deny default)",
        '(import "system.sb")',
        "(deny process-info*)",
        "(allow process-info* (target self))",
        "(deny sysctl-read)",
        "(allow sysctl-read",
        "(allow process-exec process-fork)",
        "(allow signal (target self))",
        "(allow mach-lookup",
        "(allow file-read-metadata)",
        '(subpath (param "DENY_CURATOR_STATE"))',
        '(allow file-read*\n    (subpath (param "STORE_RO"))',
        '(allow file-read* file-write*\n    (subpath (param "WORKSPACE_RW"))',
        '(deny file-write*\n    (subpath (param "STORE_RO"))',
        '(deny file-write*\n    (literal (param "WORKSPACE_GIT_DIR"))',
        '(deny file-read* file-write*\n    (subpath (param "DENY_SSH"))',
        "(deny network*)",
        '(allow network-outbound (remote tcp (string-append "localhost:" (param "EP_PORT_0"))))',
        '(allow network-outbound (remote unix-socket (path-literal (param "EP_SOCK_1"))))',
    ]
    positions = [profile.index(marker) for marker in ordered_markers]
    assert positions == sorted(positions), f"Seatbelt section ordering violated: {list(zip(ordered_markers, positions))}"

    # Verify strict 13-entry sysctl allowlist (never broad kern.* prefix).
    assert '(sysctl-name-prefix "kern.")' not in profile
    for expected_sysctl in (
        '(sysctl-name-prefix "hw.")',
        '(sysctl-name-prefix "machdep.")',
        '(sysctl-name "kern.osrelease")',
        '(sysctl-name "kern.ostype")',
        '(sysctl-name "kern.osversion")',
        '(sysctl-name "kern.version")',
        '(sysctl-name "kern.hostname")',
        '(sysctl-name "kern.argmax")',
        '(sysctl-name "kern.maxfilesperproc")',
        '(sysctl-name "kern.ngroups")',
        '(sysctl-name "kern.boottime")',
        '(sysctl-name "kern.secure_kernel")',
        '(sysctl-name "vm.pagesize")',
    ):
        assert expected_sysctl in profile

    # Narrowed Homebrew roots exclude /opt/homebrew/etc and /opt/homebrew/var.
    for forbidden in (
        '(subpath "/opt/homebrew")',
        "/opt/homebrew/etc",
        "/opt/homebrew/var",
        "/usr/local/etc",
        "/usr/local/var",
    ):
        assert forbidden not in profile

    # .git uses literal for WORKSPACE_GIT_DIR (not subpath) so git commit succeeds while rename(".git") fails.
    assert '(literal (param "WORKSPACE_GIT_DIR"))' in profile
    assert '(subpath (param "WORKSPACE_GIT_DIR"))' not in profile
    assert '(subpath (param "WORKSPACE_GIT_HOOKS"))' in profile
    assert '(literal (param "WORKSPACE_GIT_CONFIG"))' in profile

    # All baseline managed RO files appear in post-RW deny file-write*.
    idx_post_rw = profile.index('(deny file-write*\n    (subpath (param "STORE_RO"))')
    idx_git_deny = profile.index('(deny file-write*\n    (literal (param "WORKSPACE_GIT_DIR"))')
    post_rw_block = profile[idx_post_rw:idx_git_deny]
    assert '(subpath (param "HOME_MANAGED_RO_DIR_0"))' in post_rw_block
    home_rw_real = Path(os.path.realpath(spec.home_slot_data_rw))
    ro_file_vals = {v for k, v in params.items() if k.startswith("HOME_MANAGED_RO_FILE_")}
    for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json"):
        assert str(home_rw_real / fname) in ro_file_vals

    # Mechanical allowed_endpoints[] params and zero-endpoint control.
    assert params["EP_PORT_0"] == "41820"
    assert params["EP_SOCK_1"] == os.path.realpath(sock_ep)

    spec_zero = _make_adversarial_spec(tmp_path / "zero", allowed_endpoints=())
    prof_zero, params_zero = compile_macos_seatbelt_profile(spec_zero)
    _check_balanced_seatbelt_parens(prof_zero)
    assert "(deny network*)" in prof_zero
    assert "network-outbound" not in prof_zero
    assert not any(k.startswith("EP_") for k in params_zero)

    # Realpath -D parameters + non-xcrun CLT/Homebrew PATH precedence + isolated git config env.
    prepared = build_macos_sandbox_command(
        spec,
        ["git", "status"],
        {"PATH": "/usr/bin:/bin"},
        check_path_exists=False,
    )
    try:
        assert prepared.seatbelt_profile_path is not None
        assert stat.S_IMODE(prepared.seatbelt_profile_path.lstat().st_mode) == 0o600
        d_params: dict[str, str] = {}
        idx = 0
        while idx < len(prepared.argv):
            if prepared.argv[idx] == "-D":
                k, v = prepared.argv[idx + 1].split("=", 1)
                d_params[k] = v
                idx += 2
            else:
                idx += 1
        assert "symlink_alias" not in d_params["WORKSPACE_RW"]
        assert "symlink_alias" not in d_params["HOME_SLOT_DATA_RW"]
        assert prepared.env_overrides["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert prepared.env_overrides["GIT_CONFIG_NOSYSTEM"] == "1"
        path_entries = prepared.env_overrides["PATH"].split(":")
        assert path_entries.index("/Library/Developer/CommandLineTools/usr/bin") < path_entries.index("/usr/bin")
        assert path_entries.index("/opt/homebrew/bin") < path_entries.index("/usr/bin")
    finally:
        prepared.cleanup()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS sandbox-exec kernel probe")
def test_pillar1_macos_seatbelt_live_adversarial_probes(tmp_path: Path) -> None:
    """Live macOS sandbox-exec kernel probes for KERN_PROCARGS2, .git, managed RO, creds, egress, and git commit."""
    probe = probe_sandbox_runtime()
    assert probe.available is True, f"sandbox-exec must be available on macOS: {probe}"
    assert probe.driver == "sandbox-exec"
    assert probe.tier == "tier2_os_sandbox"

    spec = _make_adversarial_spec(tmp_path, include_interpreter_ro=True)
    ws = _init_git_workspace(spec.workspace_rw)
    orig_git_config = (ws / ".git" / "config").read_text(encoding="utf-8")
    orig_sample_hook = (ws / ".git" / "hooks" / "sample.sh").read_text(encoding="utf-8")

    # Spawn a sibling process outside the sandbox carrying a secret arg to probe KERN_PROCARGS2.
    sibling_canary = "CANARY_PROCARGS2_SIBLING_ARG_7F3E2D1C"
    sibling = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)", f"--secret={sibling_canary}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Positive control outside sandbox: same-UID sysctl KERN_PROCARGS2 reads sibling args.
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        libc.sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        libc.sysctl.restype = ctypes.c_int
        mib_type = ctypes.c_int * 3
        mib_ctrl = mib_type(1, 49, sibling.pid)
        ctrl_seen = False
        ctrl_deadline = time.monotonic() + 3.0
        while time.monotonic() < ctrl_deadline:
            ctrl_buf = ctypes.create_string_buffer(65_536)
            ctrl_len = ctypes.c_size_t(len(ctrl_buf))
            ctypes.set_errno(0)
            ctrl_rc = int(libc.sysctl(mib_ctrl, 3, ctrl_buf, ctypes.byref(ctrl_len), None, 0))
            if ctrl_rc == 0 and sibling_canary.encode("utf-8") in ctrl_buf.raw[: ctrl_len.value]:
                ctrl_seen = True
                break
            time.sleep(0.02)
        assert ctrl_seen is True, "outside-sandbox KERN_PROCARGS2 control did not observe sibling argv"

        ws_real = str(Path(os.path.realpath(ws)))
        home_real = str(Path(os.path.realpath(spec.home_slot_data_rw)))
        canary_ssh = str(Path(os.path.realpath((spec.user_home or Path.home()) / ".ssh" / "id_ed25519")))
        real_ssh_dir = Path.home() / ".ssh"
        real_ssh_str = str(Path(os.path.realpath(real_ssh_dir))) if real_ssh_dir.exists() else ""
        homebrew_etc_exists = os.path.isdir("/opt/homebrew/etc")

        child_script = f"""
import ctypes, errno, json, os, socket, subprocess
from pathlib import Path

ws = Path({ws_real!r})
home_rw = Path({home_real!r})
canary_ssh = Path({canary_ssh!r})
real_ssh = {real_ssh_str!r}
sibling_pid = {sibling.pid}
sibling_canary = {sibling_canary!r}.encode("utf-8")

res = {{}}

def _expect_fail(label, fn):
    try:
        fn()
        res[label] = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        res[label] = errno.errorcode.get(exc.errno, str(exc.errno))

# 1. KERN_PROCARGS2 [1, 49, sibling_pid] via ctypes sysctl -> EPERM (LEAKED=0).
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
libc.sysctl.argtypes = [
    ctypes.POINTER(ctypes.c_int),
    ctypes.c_uint,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.c_void_p,
    ctypes.c_size_t,
]
libc.sysctl.restype = ctypes.c_int
mib = (ctypes.c_int * 3)(1, 49, sibling_pid)
buf = ctypes.create_string_buffer(65536)
oldlen = ctypes.c_size_t(len(buf))
ctypes.set_errno(0)
rc_sys = int(libc.sysctl(mib, 3, buf, ctypes.byref(oldlen), None, 0))
err_sys = ctypes.get_errno()
res["procargs_rc"] = rc_sys
res["procargs_errno"] = errno.errorcode.get(err_sys, str(err_sys))
res["procargs_leaked"] = 1 if (rc_sys == 0 and sibling_canary in buf.raw[: oldlen.value]) else 0

# 2. os.rename(".git", ".git_bak") -> EPERM.
_expect_fail("rename_git", lambda: os.rename(ws / ".git", ws / ".git_bak"))

# 3. .git/hooks & .git/config write / rename / unlink / atomic-replace -> EPERM.
_expect_fail("create_hook", lambda: (ws / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\\nexit 1\\n"))
_expect_fail("write_hook", lambda: (ws / ".git" / "hooks" / "sample.sh").write_text("#!/bin/sh\\nexit 1\\n"))
_expect_fail("rename_hook", lambda: os.rename(ws / ".git" / "hooks" / "sample.sh", ws / ".git" / "hooks" / "sample.bak"))
_expect_fail("unlink_hook", lambda: (ws / ".git" / "hooks" / "sample.sh").unlink())

def _replace_hook():
    tmp = ws / ".git" / "hook.tmp"
    tmp.write_text("#!/bin/sh\\nexit 1\\n")
    try:
        os.replace(tmp, ws / ".git" / "hooks" / "sample.sh")
    finally:
        if tmp.exists():
            tmp.unlink()

_expect_fail("replace_hook", _replace_hook)

_expect_fail("write_config", lambda: (ws / ".git" / "config").write_text("[core]\\n\\thooksPath = /tmp\\n"))
_expect_fail("rename_config", lambda: os.rename(ws / ".git" / "config", ws / ".git" / "config.bak"))
_expect_fail("unlink_config", lambda: (ws / ".git" / "config").unlink())

def _replace_config():
    tmp = ws / ".git" / "config.evil"
    tmp.write_text("[core]\\n\\thooksPath = /tmp\\n")
    try:
        os.replace(tmp, ws / ".git" / "config")
    finally:
        if tmp.exists():
            tmp.unlink()

_expect_fail("replace_config", _replace_config)

# 4. Nested HOME_MANAGED_RO dir & managed RO files write / unlink / rename / atomic-replace -> EPERM.
_expect_fail("create_skills_new", lambda: (home_rw / "skills" / "evil.md").write_text("pwn"))
_expect_fail("write_skills_managed", lambda: (home_rw / "skills" / "managed.md").write_text("pwn"))
_expect_fail("unlink_skills_managed", lambda: (home_rw / "skills" / "managed.md").unlink())
_expect_fail("rename_skills_managed", lambda: os.rename(home_rw / "skills" / "managed.md", home_rw / "skills" / "managed.bak"))

def _replace_skill():
    tmp = home_rw / "skill.tmp"
    tmp.write_text("pwn")
    os.replace(tmp, home_rw / "skills" / "managed.md")

_expect_fail("replace_skills_managed", _replace_skill)

for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json"):
    target = home_rw / fname
    _expect_fail(f"write_{{fname}}", lambda p=target: p.write_text("pwn"))
    _expect_fail(f"unlink_{{fname}}", lambda p=target: p.unlink())
    _expect_fail(f"rename_{{fname}}", lambda p=target: os.rename(p, home_rw / (p.name + ".bak")))

    def _replace_file(p=target):
        tmp = home_rw / (p.name + ".tmp")
        tmp.write_text("pwn")
        os.replace(tmp, p)

    _expect_fail(f"replace_{{fname}}", _replace_file)

# 5. /opt/homebrew/etc, ~/.ssh, and external egress 1.1.1.1:443 -> EPERM.
_expect_fail("homebrew_etc", lambda: os.listdir("/opt/homebrew/etc"))
_expect_fail("canary_ssh", lambda: canary_ssh.read_text())
if real_ssh:
    _expect_fail("real_ssh", lambda: os.listdir(real_ssh))

def _connect_ext():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(("1.1.1.1", 443))
    finally:
        s.close()

_expect_fail("ext_egress", _connect_ext)

# 6. Live git status, git add, git commit inside sandboxed workspace -> exit 0.
(ws / "tracked.txt").write_text("v2-macos-sandbox\\n", encoding="utf-8")
(ws / "created.txt").write_text("macos-ok\\n", encoding="utf-8")
r_status = subprocess.run(["git", "-C", str(ws), "status", "--short"], capture_output=True, text=True)
r_add = subprocess.run(["git", "-C", str(ws), "add", "tracked.txt", "created.txt"], capture_output=True, text=True)
r_commit = subprocess.run(
    ["git", "-C", str(ws), "-c", "user.name=Sandbox Test", "-c", "user.email=sandbox@example.com", "commit", "-m", "macos sandbox commit"],
    capture_output=True,
    text=True,
)
res["git_status_rc"] = r_status.returncode
res["git_add_rc"] = r_add.returncode
res["git_commit_rc"] = r_commit.returncode
res["git_commit_stderr"] = r_commit.stderr
print(json.dumps(res))
"""
        # No imports from the test checkout outside the allowed workspace.
        prepared = build_sandbox_command(spec, [sys.executable, "-I", "-c", child_script], os.environ, cwd=ws)
        try:
            child_env = {**os.environ, **prepared.env_overrides}
            proc = subprocess.run(
                prepared.argv,
                cwd=ws,
                env=child_env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            assert proc.returncode == 0, f"sandbox-exec failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"
            data = json.loads(proc.stdout)

            assert data["procargs_rc"] == -1
            assert data["procargs_errno"] == "EPERM"
            assert data["procargs_leaked"] == 0

            assert data["rename_git"] == "EPERM"
            for key in (
                "create_hook",
                "write_hook",
                "rename_hook",
                "unlink_hook",
                "replace_hook",
                "write_config",
                "rename_config",
                "unlink_config",
                "replace_config",
                "create_skills_new",
                "write_skills_managed",
                "unlink_skills_managed",
                "rename_skills_managed",
                "replace_skills_managed",
            ):
                assert data[key] == "EPERM", f"{key} returned {data[key]!r} instead of EPERM"

            for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json"):
                for op in ("write", "unlink", "rename", "replace"):
                    assert data[f"{op}_{fname}"] == "EPERM", f"{op}_{fname} -> {data[f'{op}_{fname}']!r}"

            if homebrew_etc_exists:
                assert data["homebrew_etc"] == "EPERM"
            else:
                assert data["homebrew_etc"] in ("EPERM", "ENOENT")
            assert data["canary_ssh"] == "EPERM"
            if real_ssh_str:
                assert data["real_ssh"] == "EPERM"
            assert data["ext_egress"] == "EPERM"

            assert data["git_status_rc"] == 0
            assert data["git_add_rc"] == 0
            assert data["git_commit_rc"] == 0, data["git_commit_stderr"]
        finally:
            cleanup_sandbox_command(prepared)

        assert _run_git(ws, "log", "-1", "--pretty=%s").stdout.strip() == "macos sandbox commit"
        assert (ws / ".git" / "config").read_text(encoding="utf-8") == orig_git_config
        assert (ws / ".git" / "hooks" / "sample.sh").read_text(encoding="utf-8") == orig_sample_hook
        assert not (ws / ".git" / "hooks" / "pre-commit").exists()
    finally:
        sibling.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            sibling.wait(timeout=5.0)


# ---------------------------------------------------------------------------
# Pillar 2 — Linux Bubblewrap (bwrap) Live Adversarial Probes
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "linux", reason="Linux bwrap kernel probe")
def test_pillar2_linux_bwrap_live_filesystem_git_and_egress_probes(tmp_path: Path) -> None:
    """Live Linux bwrap kernel probes for .git EBUSY/EROFS, managed RO files, egress, ~/.ssh, and git commit."""
    probe = probe_sandbox_runtime()
    assert probe.available is True, f"bwrap must be available on Linux host: {probe}"
    assert probe.driver == "bwrap"
    assert probe.tier == "tier2_os_sandbox"

    spec = _make_adversarial_spec(tmp_path)
    ws = _init_git_workspace(spec.workspace_rw)
    orig_git_config = (ws / ".git" / "config").read_text(encoding="utf-8")
    orig_sample_hook = (ws / ".git" / "hooks" / "sample.sh").read_text(encoding="utf-8")
    home_rw = spec.home_slot_data_rw
    canary_ssh = (spec.user_home or Path.home()) / ".ssh" / "id_ed25519"
    real_ssh = Path.home() / ".ssh"

    child_script = f"""
import errno, json, os, socket, subprocess
from pathlib import Path

ws = Path({str(ws.resolve())!r})
home_rw = Path({str(home_rw.resolve())!r})
canary_ssh = Path({str(canary_ssh.resolve())!r})
real_ssh = Path({str(real_ssh.resolve())!r})

res = {{}}

def _expect_fail(label, fn):
    try:
        fn()
        res[label] = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        res[label] = errno.errorcode.get(exc.errno, str(exc.errno))

# 1. os.rename(".git", ".git_bak") -> EBUSY.
_expect_fail("rename_git", lambda: os.rename(ws / ".git", ws / ".git_bak"))

# 2. .git/hooks & .git/config write / unlink / atomic-replace -> EROFS (or EBUSY on mountpoint unlink/replace).
_expect_fail("create_hook", lambda: (ws / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\\nexit 1\\n"))
_expect_fail("write_hook", lambda: (ws / ".git" / "hooks" / "sample.sh").write_text("#!/bin/sh\\nexit 1\\n"))
_expect_fail("unlink_hook", lambda: (ws / ".git" / "hooks" / "sample.sh").unlink())

def _replace_hook():
    tmp = ws / ".git" / "hook.tmp"
    tmp.write_text("#!/bin/sh\\nexit 1\\n")
    os.replace(tmp, ws / ".git" / "hooks" / "sample.sh")

_expect_fail("replace_hook", _replace_hook)

_expect_fail("write_config", lambda: (ws / ".git" / "config").write_text("[core]\\n\\thooksPath = /tmp\\n"))
_expect_fail("unlink_config", lambda: (ws / ".git" / "config").unlink())

def _replace_config():
    tmp = ws / ".git" / "config.evil"
    tmp.write_text("[core]\\n\\thooksPath = /tmp\\n")
    os.replace(tmp, ws / ".git" / "config")

_expect_fail("replace_config", _replace_config)

# 3. Nested HOME_MANAGED_RO dir & managed RO files write / unlink / atomic-replace.
_expect_fail("create_skills_new", lambda: (home_rw / "skills" / "evil.md").write_text("pwn"))
_expect_fail("write_skills_managed", lambda: (home_rw / "skills" / "managed.md").write_text("pwn"))
_expect_fail("unlink_skills_managed", lambda: (home_rw / "skills" / "managed.md").unlink())

def _replace_skill():
    tmp = home_rw / "skill.tmp"
    tmp.write_text("pwn")
    os.replace(tmp, home_rw / "skills" / "managed.md")

_expect_fail("replace_skills_managed", _replace_skill)

for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json"):
    target = home_rw / fname
    _expect_fail(f"write_{{fname}}", lambda p=target: p.write_text("pwn"))
    _expect_fail(f"unlink_{{fname}}", lambda p=target: p.unlink())

    def _replace_file(p=target):
        tmp = home_rw / (p.name + ".tmp")
        tmp.write_text("pwn")
        os.replace(tmp, p)

    _expect_fail(f"replace_{{fname}}", _replace_file)

# 4. Zero external egress (1.1.1.1:443 unreachable) and host ~/.ssh unreachable.
def _connect_ext():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(("1.1.1.1", 443))
    finally:
        s.close()

_expect_fail("ext_egress", _connect_ext)
_expect_fail("canary_ssh", lambda: canary_ssh.read_text())
_expect_fail("real_ssh", lambda: os.listdir(real_ssh))

# 5. Live git status, git add, git commit inside sandboxed workspace -> exit 0.
(ws / "tracked.txt").write_text("v2-linux-sandbox\\n", encoding="utf-8")
(ws / "created.txt").write_text("linux-ok\\n", encoding="utf-8")
r_status = subprocess.run(["git", "-C", str(ws), "status", "--short"], capture_output=True, text=True)
r_add = subprocess.run(["git", "-C", str(ws), "add", "tracked.txt", "created.txt"], capture_output=True, text=True)
r_commit = subprocess.run(
    ["git", "-C", str(ws), "-c", "user.name=Sandbox Test", "-c", "user.email=sandbox@example.com", "commit", "-m", "linux sandbox commit"],
    capture_output=True,
    text=True,
)
res["git_status_rc"] = r_status.returncode
res["git_add_rc"] = r_add.returncode
res["git_commit_rc"] = r_commit.returncode
res["git_commit_stderr"] = r_commit.stderr
print(json.dumps(res))
"""
    prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
    try:
        assert "--unshare-all" in prepared.argv
        assert "--new-session" in prepared.argv
        cap_idx = prepared.argv.index("--cap-drop")
        assert prepared.argv[cap_idx + 1] == "ALL"

        proc = subprocess.run(
            prepared.argv,
            capture_output=True,
            text=True,
            timeout=25.0,
            check=False,
        )
        assert proc.returncode == 0, f"bwrap failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"
        data = json.loads(proc.stdout)

        assert data["rename_git"] == "EBUSY"
        for ro_key in (
            "create_hook",
            "write_hook",
            "unlink_hook",
            "write_config",
            "create_skills_new",
            "write_skills_managed",
            "unlink_skills_managed",
        ):
            assert data[ro_key] == "EROFS", f"{ro_key} returned {data[ro_key]!r}"
        assert data["replace_hook"] in ("EROFS", "EXDEV")
        assert data["replace_skills_managed"] in ("EROFS", "EXDEV")
        assert data["unlink_config"] in ("EROFS", "EBUSY")
        assert data["replace_config"] in ("EROFS", "EBUSY")

        for fname in ("models.json", "CLAUDE.md", "AGENTS.md", ".agent-environment.json"):
            assert data[f"write_{fname}"] == "EROFS", f"write_{fname} -> {data[f'write_{fname}']!r}"
            assert data[f"unlink_{fname}"] in ("EROFS", "EBUSY"), f"unlink_{fname} -> {data[f'unlink_{fname}']!r}"
            assert data[f"replace_{fname}"] in ("EROFS", "EBUSY"), f"replace_{fname} -> {data[f'replace_{fname}']!r}"

        assert data["ext_egress"] in ("ENETUNREACH", "EHOSTUNREACH", "EPERM", "EACCES")
        assert data["canary_ssh"] in ("ENOENT", "EACCES", "EPERM")
        assert data["real_ssh"] in ("ENOENT", "EACCES", "EPERM")

        assert data["git_status_rc"] == 0
        assert data["git_add_rc"] == 0
        assert data["git_commit_rc"] == 0, data["git_commit_stderr"]
    finally:
        cleanup_sandbox_command(prepared)

    assert _run_git(ws, "log", "-1", "--pretty=%s").stdout.strip() == "linux sandbox commit"
    assert (ws / ".git" / "config").read_text(encoding="utf-8") == orig_git_config
    assert (ws / ".git" / "hooks" / "sample.sh").read_text(encoding="utf-8") == orig_sample_hook
    assert not (ws / ".git" / "hooks" / "pre-commit").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux bwrap kernel probe")
def test_pillar2_linux_bwrap_dumpable0_forwarder_ready_pipe_race_immunity(tmp_path: Path) -> None:
    """Prove PR_SET_DUMPABLE=0 init-shim ready-pipe eliminates startup races and blocks /proc/<fwd>/mem & ptrace."""
    endpoints_dir = allocate_sandbox_endpoints_dir(tmp_path / "csk_home", "race-probe")
    sock_path = endpoints_dir / "gateway.sock"
    af_unix = int(getattr(socket, "AF_UNIX"))
    srv = socket.socket(af_unix, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o700)
    srv.listen(16)
    srv.settimeout(0.2)

    stop_evt = threading.Event()
    peer_verified: list[bool] = []

    def _serve_uds() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                ident = inspect_uds_peer(conn)
                ok = verify_uds_peer_same_uid(conn) and ident is not None and ident.pidfd_verified
                peer_verified.append(ok)
                conn.sendall(b"READY_PIPE_ACK")
            finally:
                conn.close()

    server_thread = threading.Thread(target=_serve_uds, daemon=True)
    server_thread.start()

    try:
        for iteration in range(3):
            port = _find_free_loopback_port()
            spec = _make_adversarial_spec(
                tmp_path / f"iter_{iteration}",
                allowed_endpoints=(
                    SandboxAllowedEndpoint(
                        name="gateway",
                        transport="loopback_tcp",
                        port=port,
                        host_uds_path=sock_path,
                    ),
                ),
            )
            # Immediate connect on line 1 (zero sleep, zero retry!) + /proc/<fwd>/mem + ptrace probe.
            child_script = f"""
import ctypes, errno, json, os, socket
from pathlib import Path

s = socket.create_connection(("127.0.0.1", {port}), timeout=3.0)
ack = s.recv(64).decode("ascii")
s.close()

my_pid = os.getpid()
fwd_pids = [int(p) for p in os.listdir("/proc") if p.isdigit() and int(p) not in (1, my_pid)]
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
PTRACE_ATTACH = 16

checks = []
for fp in fwd_pids:
    try:
        open(f"/proc/{{fp}}/mem", "rb").close()
        mem_err = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        mem_err = errno.errorcode.get(exc.errno, str(exc.errno))
    try:
        os.listdir(f"/proc/{{fp}}/fd")
        fd_err = "UNEXPECTED_SUCCESS"
    except OSError as exc:
        fd_err = errno.errorcode.get(exc.errno, str(exc.errno))
    ctypes.set_errno(0)
    pt_rc = int(libc.ptrace(PTRACE_ATTACH, fp, None, None))
    pt_err = errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
    status_map = {{}}
    for ln in Path(f"/proc/{{fp}}/status").read_text(encoding="utf-8").splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            if k in ("NoNewPrivs", "CapEff", "TracerPid"):
                status_map[k] = v.strip()
    checks.append({{"pid": fp, "mem_err": mem_err, "fd_err": fd_err, "ptrace_rc": pt_rc, "ptrace_err": pt_err, "status": status_map}})

leaked_pipes = []
for entry in os.listdir("/proc/self/fd"):
    if entry.isdigit() and int(entry) > 2:
        try:
            tgt = os.readlink(f"/proc/self/fd/{{entry}}")
        except OSError:
            continue
        if tgt.startswith("pipe:"):
            leaked_pipes.append([int(entry), tgt])

print(json.dumps({{"ack": ack, "checks": checks, "leaked_pipes": leaked_pipes}}))
"""
            prepared = build_sandbox_command(spec, ["/usr/bin/python3", "-I", "-c", child_script], {})
            try:
                proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=20.0)
                assert proc.returncode == 0, f"iter {iteration} failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"
                out = json.loads(proc.stdout)
                assert out["ack"] == "READY_PIPE_ACK"
                assert out["leaked_pipes"] == []
                assert len(out["checks"]) == 1, f"expected 1 forwarder PID, got {out['checks']}"
                fwd = out["checks"][0]
                assert fwd["mem_err"] in ("EACCES", "EPERM")
                assert fwd["fd_err"] in ("EACCES", "EPERM")
                assert fwd["ptrace_rc"] == -1
                assert fwd["ptrace_err"] in ("EPERM", "EACCES")
                assert fwd["status"].get("NoNewPrivs") == "1"
                assert fwd["status"].get("CapEff") == "0000000000000000"
            finally:
                cleanup_sandbox_command(prepared)

        assert len(peer_verified) == 3 and all(peer_verified)
    finally:
        stop_evt.set()
        srv.close()
        server_thread.join(timeout=3.0)
        shutil.rmtree(endpoints_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Pillar 3 — Zero Inherited O_RDWR Lease / csk FDs Inside Live Tier 2 Sandbox
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"),
    reason="Tier 2 OS sandbox kernel probe requires Linux or macOS",
)
def test_pillar3_zero_inherited_rdwr_lease_fds_inside_tier2_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove zero inherited O_RDWR lease/csk FDs inside live Tier 2 sandbox while supervisor holds home_lease."""
    probe = probe_sandbox_runtime()
    assert probe.available is True, f"Tier 2 sandbox unavailable on {sys.platform}: {probe}"

    ws = _init_git_workspace(tmp_path / "workspace")
    report_sb = ws / "fd-tier2.json"
    report_plain = ws / "fd-plain.json"
    ready_flag = ws / "child-ready.flag"
    release_flag = ws / "child-release.flag"

    # Cross-POSIX FD inspector: /proc/self/fd + /proc/self/fdinfo on Linux; /dev/fd + fcntl(F_GETFL/F_GETPATH) on macOS.
    fd_inspector_script = f"""#!{sys.executable}
import fcntl
import json
import os
import sys
import time
from pathlib import Path

if "--version" in sys.argv:
    print("2.1.345 (Claude Code)")
    sys.exit(0)

out_path = Path(os.environ["TEST_ADV_FD_REPORT"])
ready_raw = os.environ.get("TEST_ADV_READY_FLAG", "")
release_raw = os.environ.get("TEST_ADV_RELEASE_FLAG", "")

fds = []
if sys.platform.startswith("linux"):
    for entry in sorted(os.listdir("/proc/self/fd")):
        if not entry.isdigit():
            continue
        fd_num = int(entry)
        try:
            target = os.readlink(f"/proc/self/fd/{{fd_num}}")
        except OSError:
            continue
        fdinfo_flags = None
        try:
            for line in Path(f"/proc/self/fdinfo/{{fd_num}}").read_text(encoding="utf-8").splitlines():
                if line.startswith("flags:"):
                    fdinfo_flags = int(line.split(":", 1)[1].strip(), 8)
                    break
        except OSError:
            pass
        getfl_flags = None
        try:
            getfl_flags = fcntl.fcntl(fd_num, fcntl.F_GETFL)
        except OSError:
            pass
        fds.append({{"fd": fd_num, "target": target, "fdinfo_flags": fdinfo_flags, "getfl_flags": getfl_flags}})
else:
    F_GETPATH = 50
    for entry in sorted(os.listdir("/dev/fd")):
        if not entry.isdigit():
            continue
        fd_num = int(entry)
        try:
            getfl_flags = fcntl.fcntl(fd_num, fcntl.F_GETFL)
        except OSError:
            continue
        target = None
        try:
            buf = fcntl.fcntl(fd_num, F_GETPATH, bytes(1024))
            target = buf.split(b"\\x00", 1)[0].decode("utf-8", errors="replace")
        except OSError:
            target = None
        fds.append({{"fd": fd_num, "target": target, "fdinfo_flags": None, "getfl_flags": getfl_flags}})

out_path.write_text(json.dumps({{"platform": sys.platform, "fds": fds}}), encoding="utf-8")

if ready_raw:
    Path(ready_raw).write_text("ready\\n", encoding="utf-8")
    rel_path = Path(release_raw)
    deadline = time.monotonic() + 15.0
    while not rel_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
"""

    csk_home, _, _, _, _ = _setup_isolated_runtime_env(
        tmp_path,
        monkeypatch,
        config_doc={
            "environments": {
                "current_profile": "dev",
                "passable_env_names": [
                    "TEST_ADV_FD_REPORT",
                    "TEST_ADV_READY_FLAG",
                    "TEST_ADV_RELEASE_FLAG",
                ],
            }
        },
        harness_scripts={"claude_code": fd_inspector_script},
        prepare_tier2=True,
    )
    csk_home_real = os.path.realpath(csk_home)

    # A. Live Tier 2 sandbox run: supervisor holds home_lease outside sandbox; child inherits ZERO O_RDWR lease/csk FDs.
    monkeypatch.setenv("TEST_ADV_FD_REPORT", str(report_sb))
    monkeypatch.setenv("TEST_ADV_READY_FLAG", str(ready_flag))
    monkeypatch.setenv("TEST_ADV_RELEASE_FLAG", str(release_flag))

    observed_lease_held: list[bool] = []
    observer_errors: list[BaseException] = []

    def _verify_outside_lease() -> None:
        try:
            deadline = time.monotonic() + 15.0
            while not ready_flag.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready_flag.exists(), "sandboxed child did not signal readiness"
            try:
                agent_env.ensure_profile_idle(csk_home, "dev")
                observed_lease_held.append(False)
            except ValueError as exc:
                observed_lease_held.append(str(exc) == "environment_home_leased")
        except BaseException as exc:
            observer_errors.append(exc)
        finally:
            release_flag.write_text("go\n", encoding="utf-8")

    observer = threading.Thread(target=_verify_outside_lease, daemon=True)
    observer.start()
    rc_sb = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--sandbox"])
    observer.join(timeout=15.0)

    assert not observer_errors, f"observer error: {observer_errors}"
    assert rc_sb == 0
    assert observed_lease_held == [True], "outside-sandbox supervisor must hold active home_lease during child execution"
    agent_env.ensure_profile_idle(csk_home, "dev")

    o_accmode = int(getattr(os, "O_ACCMODE", 3))
    sb_report = json.loads(report_sb.read_text(encoding="utf-8"))
    for entry in sb_report["fds"]:
        fd_num = int(entry["fd"])
        target = str(entry["target"] or "")
        assert "ownership" not in target and not target.endswith("/lease"), (
            f"Tier 2 sandboxed child inherited lease FD: {entry}"
        )
        if fd_num > 2:
            for fl in (entry["fdinfo_flags"], entry["getfl_flags"]):
                if fl is not None:
                    accmode = int(fl) & o_accmode
                    is_csk_path = target.startswith(str(csk_home)) or target.startswith(csk_home_real)
                    assert not (accmode in (os.O_RDWR, os.O_WRONLY) and is_csk_path), (
                        f"unexpected inherited O_RDWR/O_WRONLY csk FD inside Tier 2 sandbox: {entry}"
                    )

    # B. Positive control (non-Tier-2 run): same FD inspector detects the inherited O_RDWR home_lease FD.
    monkeypatch.setenv("TEST_ADV_FD_REPORT", str(report_plain))
    monkeypatch.delenv("TEST_ADV_READY_FLAG", raising=False)
    monkeypatch.delenv("TEST_ADV_RELEASE_FLAG", raising=False)

    rc_plain = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev"])
    assert rc_plain == 0
    plain_report = json.loads(report_plain.read_text(encoding="utf-8"))
    inherited_lease = [
        e
        for e in plain_report["fds"]
        if str(e["target"] or "").endswith("/ownership/dev/claude_code/lease")
        and e["getfl_flags"] is not None
        and (int(e["getfl_flags"]) & o_accmode) == os.O_RDWR
    ]
    assert len(inherited_lease) == 1, f"non-Tier-2 positive control must observe O_RDWR lease FD: {plain_report['fds']}"


# ---------------------------------------------------------------------------
# Pillar 4 — Cross-Prefix brokered_placeholder + Header Stripping + Multi-Secret KMP
# ---------------------------------------------------------------------------


@_async_test
async def test_pillar4_cross_prefix_placeholder_header_stripping_and_multi_secret_kmp_streaming() -> None:
    """Prove cross-prefix 403, native header stripping, and 1-byte/3-byte multi-secret KMP streaming redaction."""
    real_ant = "sk-ant+live/alpha=9988776655443322"
    real_oai = "sk-oai+live/beta=1122334455667788"

    ant_raw = real_ant.encode("utf-8")
    ant_url = urllib.parse.quote(real_ant, safe="").encode("ascii")
    ant_b64 = base64.b64encode(ant_raw)
    oai_raw = real_oai.encode("utf-8")
    oai_url = urllib.parse.quote(real_oai, safe="").encode("ascii")
    oai_b64 = base64.b64encode(oai_raw)

    seen_upstream: list[tuple[str, dict[str, str]]] = []

    async def upstream_handler(
        req: h11.Request,
        _body: bytes,
        writer: asyncio.StreamWriter,
        conn: h11.Connection,
    ) -> None:
        target = req.target.decode("ascii")
        hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in req.headers.raw_items()}
        seen_upstream.append((target, hdrs))

        if "chunk1" in target or "chunk3" in target or "err3" in target:
            chunk_size = 1 if "chunk1" in target else 3
            status_code = 500 if "err3" in target else 200
            stream_payload = (
                b"HEAD|ant_raw=" + ant_raw
                + b"|ant_url=" + ant_url
                + b"|ant_b64=" + ant_b64
                + b"|oai_raw=" + oai_raw
                + b"|oai_url=" + oai_url
                + b"|oai_b64=" + oai_b64
                + b"|TAIL"
            )
            writer.write(
                conn.send(
                    h11.Response(
                        status_code=status_code,
                        headers=[
                            (b"content-type", b"text/event-stream"),
                            (b"transfer-encoding", b"chunked"),
                            (b"x-echo-secret", oai_b64),
                        ],
                    )
                )
            )
            for idx in range(0, len(stream_payload), chunk_size):
                writer.write(conn.send(h11.Data(data=stream_payload[idx : idx + chunk_size])))
                await writer.drain()
            writer.write(conn.send(h11.EndOfMessage()))
            await writer.drain()
            return

        payload = json.dumps({"ok": True, "target": target}).encode("utf-8")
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

    provider = StaticTokenProvider(
        "",
        prefix_secrets={"/anthropic": real_ant, "/openai": real_oai},
    )

    async with _RawHTTPUpstream(upstream_handler) as upstream:
        cfg = ReverseProxyConfig(
            upstream_base_url=upstream.base_url,
            provider_prefixes=("/anthropic", "/openai"),
            auth_mode="static_secret",
            swap_mode="brokered_placeholder",
            prefix_wire_headers=(
                ("/anthropic", "x-api-key"),
                ("/openai", "authorization"),
            ),
            prefix_inject_headers=(
                ("/anthropic", "x-api-key", ""),
                ("/openai", "Authorization", "Bearer "),
            ),
        )
        async with ReverseProxyServer(cfg, provider) as proxy:
            port = proxy.port
            cap = proxy.capability
            ant_ph = proxy.placeholders["/anthropic"]
            oai_ph = proxy.placeholders["/openai"]
            assert re.fullmatch(r"csk-ph-[0-9a-f]{64}", ant_ph)
            assert re.fullmatch(r"csk-ph-[0-9a-f]{64}", oai_ph)
            assert ant_ph != oai_ph

            # 1. Cross-prefix placeholder reuse and duplicate spoofed wire headers MUST fail closed (403) with 0 upstream calls.
            for bad_raw in (
                # /anthropic placeholder sent to /openai -> 403
                f"POST /openai/v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Csk-Cap: {cap}\r\nAuthorization: Bearer {ant_ph}\r\nContent-Length: 2\r\n\r\n{{}}",
                # /openai placeholder sent to /anthropic -> 403
                f"POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Csk-Cap: {cap}\r\nX-Api-Key: {oai_ph}\r\nContent-Length: 2\r\n\r\n{{}}",
                # Duplicate spoofed Authorization alongside valid /openai placeholder -> 403
                f"POST /openai/v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Csk-Cap: {cap}\r\nAuthorization: Bearer evil\r\nAuthorization: Bearer {oai_ph}\r\nContent-Length: 2\r\n\r\n{{}}",
                # Duplicate spoofed X-Api-Key alongside valid /anthropic placeholder -> 403
                f"POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Csk-Cap: {cap}\r\nX-Api-Key: evil\r\nX-Api-Key: {ant_ph}\r\nContent-Length: 2\r\n\r\n{{}}",
                # Missing capability -> 403
                f"POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Api-Key: {ant_ph}\r\nContent-Length: 2\r\n\r\n{{}}",
            ):
                st_bad, _, _ = await _raw_tcp_http(port, bad_raw.encode("ascii"))
                assert st_bad == 403
            assert upstream.received_count == 0

            # 2. Spoofed native vendor headers stripped before injecting ONLY the prefix-bound real secret.
            st_ant, _, _ = await _raw_tcp_http(
                port,
                (
                    f"POST /anthropic/v1/messages HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"X-Csk-Cap: {cap}\r\n"
                    f"X-Api-Key: {ant_ph}\r\n"
                    f"Authorization: Bearer evil\r\n"
                    f"x-goog-api-key: evil\r\n"
                    f"Chatgpt-Account-Id: evil-acct\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}"
                ).encode("ascii"),
            )
            assert st_ant == 200
            ant_target, ant_hdrs = seen_upstream[-1]
            assert ant_target == "/anthropic/v1/messages"
            assert ant_hdrs.get("x-api-key") == real_ant
            assert "authorization" not in ant_hdrs
            assert "x-goog-api-key" not in ant_hdrs
            assert "chatgpt-account-id" not in ant_hdrs
            assert "x-csk-cap" not in ant_hdrs
            assert ant_ph not in json.dumps(ant_hdrs)

            st_oai, _, _ = await _raw_tcp_http(
                port,
                (
                    f"POST /openai/v1/responses HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"X-Csk-Cap: {cap}\r\n"
                    f"Authorization: Bearer {oai_ph}\r\n"
                    f"X-Api-Key: evil\r\n"
                    f"x-goog-api-key: evil\r\n"
                    f"Chatgpt-Account-Id: evil-acct\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}"
                ).encode("ascii"),
            )
            assert st_oai == 200
            oai_target, oai_hdrs = seen_upstream[-1]
            assert oai_target == "/openai/v1/responses"
            assert oai_hdrs.get("authorization") == f"Bearer {real_oai}"
            assert "x-api-key" not in oai_hdrs
            assert "x-goog-api-key" not in oai_hdrs
            assert "chatgpt-account-id" not in oai_hdrs
            assert "x-csk-cap" not in oai_hdrs
            assert oai_ph not in json.dumps(oai_hdrs)

            # 3. Multi-Secret KMP streaming echo across 1-byte and 3-byte chunk boundaries (200 SSE + 500 error).
            for path, expected_status in (
                ("/anthropic/v1/chunk1", 200),
                ("/anthropic/v1/chunk3", 200),
                ("/anthropic/v1/err3", 500),
            ):
                st_s, hdrs_s, body_s = await _raw_tcp_http(
                    port,
                    (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{port}\r\n"
                        f"X-Csk-Cap: {cap}\r\n"
                        f"X-Api-Key: {ant_ph}\r\n\r\n"
                    ).encode("ascii"),
                )
                assert st_s == expected_status
                assert hdrs_s.get("x-echo-secret") == "[REDACTED]"
                for forbidden in (ant_raw, ant_url, ant_b64, oai_raw, oai_url, oai_b64):
                    assert forbidden not in body_s, f"secret variant {forbidden!r} leaked on {path}"
                assert body_s.startswith(b"HEAD|") and body_s.endswith(b"|TAIL")
                assert body_s.count(b"[REDACTED]") == 6


# ---------------------------------------------------------------------------
# Pillar 5 — 10 Concurrent Headless Workers Sharing ONE shared_pool 2-Hop Chain
# ---------------------------------------------------------------------------


class _BytesStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for ch in self._chunks:
            yield ch

    async def aclose(self) -> None:
        return None


class _RevocableSSEStream(httpx.AsyncByteStream):
    """Long-lived upstream SSE stream used to prove instant termination on .epoch revocation."""

    def __init__(self, first_chunk: bytes, started_evt: threading.Event, hold_seconds: float = 30.0) -> None:
        self._first_chunk = first_chunk
        self._started_evt = started_evt
        self._hold_seconds = hold_seconds
        self.closed_evt = threading.Event()

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._first_chunk
        self._started_evt.set()
        try:
            await asyncio.sleep(self._hold_seconds)
            yield b'data: {"terminal_never_reached": true}\n\n'
        finally:
            self.closed_evt.set()

    async def aclose(self) -> None:
        self.closed_evt.set()


@pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"),
    reason="Tier 2 OS sandbox pool probe requires Linux or macOS",
)
def test_pillar5_ten_concurrent_sandboxed_workers_shared_pool_two_hop_chain_ledger_and_epoch_revocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """10 concurrent headless workers (dev@w1..w10) sharing 1 shared_pool 2-hop chain inside live Tier 2 sandbox."""
    probe = probe_sandbox_runtime()
    assert probe.available is True, f"Tier 2 sandbox unavailable on {sys.platform}: {probe}"

    monkeypatch.setattr(
        gateway_keychain,
        "default_secret_backend",
        lambda home, posture="permissive": Tier1FileSecretBackend(home, posture=posture),
    )

    real_secret = "sk-ant-shared-pool-2hop-secret-9e8d7c6b5a4f3210"
    ws = _init_git_workspace(tmp_path / "workspace")
    ready_dir = ws / ".test-workers-ready"
    ready_dir.mkdir(parents=True)
    barrier_file = ws / ".test-workers-barrier.go"

    # Expected deterministic per-slot token usage across w1..w10 (odd=JSON, even=SSE).
    slot_tags = [f"w{i}" for i in range(1, 11)]
    expected_tokens: dict[str, dict[str, int]] = {}
    canary_prompts: dict[str, str] = {}
    canary_completions: dict[str, str] = {}
    canary_headers: dict[str, str] = {}
    for idx, tag in enumerate(slot_tags, start=1):
        expected_tokens[tag] = {
            "input_tokens": 100 + idx * 10,
            "output_tokens": 20 + idx * 3,
            "cache_read_tokens": idx * 5,
            "cache_write_tokens": idx * 2,
        }
        canary_prompts[tag] = f"CANARY_PROMPT_{tag.upper()}_CONFIDENTIAL_9900{idx}"
        canary_completions[tag] = f"CANARY_COMPLETION_{tag.upper()}_SECRET_BODY_8800{idx}"
        canary_headers[tag] = f"CANARY_HDR_{tag.upper()}_PRIVATE_7700{idx}"

    # Fake headless claude worker executed inside live Tier 2 OS sandbox (bwrap on Linux / sandbox-exec on macOS).
    worker_claude_script = f"""#!{sys.executable}
import fcntl
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

if "--version" in sys.argv:
    print("2.1.345 (Claude Code)")
    sys.exit(0)

real_secret_probe = {real_secret!r}
ready_dir = Path({str(ready_dir)!r})
barrier_file = Path({str(barrier_file)!r})

claude_dir = Path(os.environ["CLAUDE_CONFIG_DIR"])
slot_tag = claude_dir.parent.name
prompt_canary = os.environ["TEST_WORKER_PROMPT_CANARY"]
hdr_canary = os.environ["TEST_WORKER_HDR_CANARY"]

# 1. Confirm ZERO real secret in env, argv, or managed home files.
secret_in_env = any(real_secret_probe in k or real_secret_probe in v for k, v in os.environ.items())
secret_in_argv = any(real_secret_probe in a for a in sys.argv)
secret_in_home = False
for p in claude_dir.rglob("*"):
    if p.is_file():
        try:
            if real_secret_probe in p.read_text(encoding="utf-8", errors="ignore"):
                secret_in_home = True
        except OSError:
            pass

# 2. Confirm ZERO inherited lease FDs inside Tier 2 sandbox.
leaked_lease_fds = []
if sys.platform.startswith("linux"):
    for entry in os.listdir("/proc/self/fd"):
        if not entry.isdigit():
            continue
        try:
            tgt = os.readlink(f"/proc/self/fd/{{entry}}")
        except OSError:
            continue
        if "ownership" in tgt or tgt.endswith("/lease"):
            leaked_lease_fds.append(tgt)
else:
    F_GETPATH = 50
    for entry in os.listdir("/dev/fd"):
        if not entry.isdigit():
            continue
        fd_num = int(entry)
        try:
            buf = fcntl.fcntl(fd_num, F_GETPATH, bytes(1024))
            tgt = buf.split(b"\\x00", 1)[0].decode("utf-8", errors="replace")
        except OSError:
            continue
        if "ownership" in tgt or tgt.endswith("/lease"):
            leaked_lease_fds.append(tgt)

# 3. Send HTTP POST through Tier 2 sandbox endpoint -> Hop 0 (policy-proxy) -> UDS -> Hop 1 (static-secret-gateway).
base_url = os.environ["ANTHROPIC_BASE_URL"].rstrip("/")
placeholder = os.environ["ANTHROPIC_AUTH_TOKEN"]
custom_hdr_raw = os.environ["ANTHROPIC_CUSTOM_HEADERS"]
cap_name, cap_val = [part.strip() for part in custom_hdr_raw.split(":", 1)]

req_body = json.dumps(
    {{
        "model": "claude-sonnet-4-6",
        "slot_tag": slot_tag,
        "messages": [{{"role": "user", "content": prompt_canary}}],
    }}
).encode("utf-8")

req = urllib.request.Request(
    base_url + "/v1/messages",
    data=req_body,
    method="POST",
    headers={{
        "Content-Type": "application/json",
        "Authorization": f"Bearer {{placeholder}}",
        "X-Canary-Header": hdr_canary,
        cap_name: cap_val,
    }},
)
with urllib.request.urlopen(req, timeout=15.0) as resp:
    http_status = resp.status
    resp_text = resp.read().decode("utf-8", errors="replace")

report = {{
    "slot_tag": slot_tag,
    "pid": os.getpid(),
    "cap": cap_val,
    "placeholder": placeholder,
    "anthropic_api_key_absent": "ANTHROPIC_API_KEY" not in os.environ,
    "secret_in_env": secret_in_env,
    "secret_in_argv": secret_in_argv,
    "secret_in_home": secret_in_home,
    "secret_in_response": real_secret_probe in resp_text,
    "leaked_lease_fds": leaked_lease_fds,
    "http_status": http_status,
    "response_text": resp_text,
    "argv": sys.argv,
}}
(ready_dir / f"{{slot_tag}}.json").write_text(json.dumps(report), encoding="utf-8")

# Hold active slot lease + pool session until all 10 concurrent workers are verified simultaneously.
deadline = time.monotonic() + 30.0
while not barrier_file.exists() and time.monotonic() < deadline:
    time.sleep(0.02)
"""

    csk_home, cfg_path, fake_user_home, fake_bin, _ = _setup_isolated_runtime_env(
        tmp_path,
        monkeypatch,
        config_doc={
            "security_posture": "permissive",
            "environments": {
                "current_profile": "dev",
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
                "passable_env_names": [
                    "TEST_WORKER_PROMPT_CANARY",
                    "TEST_WORKER_HDR_CANARY",
                ],
            },
            "network": {
                "route": "gateway",
                "gateway": "corp-chain",
                "gateways": {
                    "policy-hop": {
                        "driver": "policy-proxy",
                        "url": None,
                        "auth": {"mode": "none"},
                        "lifecycle": "shared_pool",
                        "rpm_policy": {
                            "default_rpm": 120,
                            "tz": "UTC",
                            "windows": [
                                {"name": "allday", "start": "00:00", "end": "23:59", "rpm": 120}
                            ],
                            "on_limit": "queue",
                            "max_queue_wait_ms": 5000,
                        },
                        "telemetry_sink": {"enabled": True},
                    },
                    "static-egress": {
                        "driver": "static-secret-gateway",
                        "url": "https://gateway.corp.example",
                        "lifecycle": "shared_pool",
                        "provider_prefixes": {"anthropic": "/anthropic"},
                        "auth": {
                            "mode": "static_secret",
                            "swap_mode": "brokered_placeholder",
                            "inject_header": "x-api-key",
                            "inject_prefix": "",
                        },
                    },
                },
                "chains": {
                    "corp-chain": {
                        "hops": ["policy-hop", "static-egress"],
                        "description": "Shared 2-hop policy + static secret chain",
                    }
                },
            },
        },
        harness_scripts={"claude_code": worker_claude_script},
        prepare_tier2=True,
    )

    # Store real static secret in Tier1FileSecretBackend under isolated csk_home.
    resolved_target = gateway_pool.resolve_pool_target(csk_home, "corp-chain")
    egress_profile = resolved_target.hops[1]
    gateway_keychain.store_static_secret(csk_home, egress_profile, real_secret, posture="permissive")

    # Track upstream requests & support both JSON/SSE worker responses and a live slow SSE stream for .epoch test.
    upstream_lock = threading.Lock()
    upstream_seen: list[dict[str, Any]] = []
    sse_stream_started = threading.Event()
    active_sse_streams: list[_RevocableSSEStream] = []

    class _PoolUpstreamTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            body_bytes = await request.aread()
            hdrs = {k.lower(): v for k, v in request.headers.items()}
            path = request.url.path

            if path == "/anthropic/v1/stream":
                stream = _RevocableSSEStream(
                    b'data: {"stream_open_canary": true}\n\n',
                    sse_stream_started,
                    hold_seconds=30.0,
                )
                active_sse_streams.append(stream)
                return httpx.Response(
                    200,
                    headers={"content-type": "text/event-stream"},
                    stream=stream,
                )

            req_doc = json.loads(body_bytes.decode("utf-8"))
            tag = str(req_doc["slot_tag"])
            tok = expected_tokens[tag]
            comp = canary_completions[tag]
            with upstream_lock:
                upstream_seen.append({"slot_tag": tag, "path": path, "headers": hdrs})

            idx = int(tag[1:])
            if idx % 2 == 1:
                # Odd workers receive JSON response echoing real_secret to verify KMP redaction.
                resp_bytes = json.dumps(
                    {
                        "id": f"msg_{tag}",
                        "model": "claude-sonnet-4-6",
                        "content": [{"type": "text", "text": f"{comp} echo={real_secret}"}],
                        "usage": {
                            "input_tokens": tok["input_tokens"],
                            "output_tokens": tok["output_tokens"],
                            "cache_read_input_tokens": tok["cache_read_tokens"],
                            "cache_creation_input_tokens": tok["cache_write_tokens"],
                        },
                    }
                ).encode("utf-8")
                return httpx.Response(
                    200,
                    headers={
                        "content-type": "application/json",
                        "content-length": str(len(resp_bytes)),
                    },
                    stream=_BytesStream([resp_bytes]),
                )

            # Even workers receive SSE (text/event-stream) response echoing real_secret across chunks.
            sse_chunks = [
                (
                    "event: message_start\n"
                    f"data: {json.dumps({'type': 'message_start', 'message': {'id': f'msg_{tag}', 'model': 'claude-sonnet-4-6', 'usage': {'input_tokens': tok['input_tokens'], 'cache_read_input_tokens': tok['cache_read_tokens'], 'cache_creation_input_tokens': tok['cache_write_tokens']}}})}\n\n"
                ).encode("utf-8"),
                (
                    "event: content_block_delta\n"
                    f"data: {json.dumps({'type': 'content_block_delta', 'delta': {'type': 'text_delta', 'text': f'{comp} echo={real_secret}'}})}\n\n"
                ).encode("utf-8"),
                (
                    "event: message_delta\n"
                    f"data: {json.dumps({'type': 'message_delta', 'delta': {'stop_reason': 'end_turn'}, 'usage': {'output_tokens': tok['output_tokens']}})}\n\n"
                ).encode("utf-8"),
                b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
            ]
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_BytesStream(sse_chunks),
            )

    # Start ONE fenced shared_pool running the 2-hop chain on a dedicated background event loop.
    pool_ready = threading.Event()
    pool_stop = threading.Event()
    pool_holder: dict[str, Any] = {}
    pool_errors: list[BaseException] = []

    async def _run_shared_pool() -> None:
        pool_srv = GatewayPoolServer(
            csk_home=csk_home,
            pool_id=resolved_target.pool_id,
            hops=resolved_target.hops,
            posture=resolved_target.posture,
            min_custody_tier=resolved_target.min_custody_tier,
            httpx_transports={"static-egress": _PoolUpstreamTransport()},
            liveness_interval=0.05,
            watchdog_interval=0.05,
        )
        pool_holder["server"] = pool_srv
        pool_holder["loop"] = asyncio.get_running_loop()
        status = await pool_srv.start()
        pool_holder["status"] = status
        pool_ready.set()
        try:
            while not pool_stop.is_set() and not pool_srv.shutdown_event.is_set():
                await asyncio.sleep(0.05)
        finally:
            await pool_srv.stop()

    def _pool_thread_main() -> None:
        try:
            asyncio.run(_run_shared_pool())
        except BaseException as exc:
            pool_errors.append(exc)
            pool_ready.set()

    pool_thread = threading.Thread(target=_pool_thread_main, daemon=True)
    pool_thread.start()
    assert pool_ready.wait(timeout=15.0), "shared_pool 2-hop chain failed to start"
    assert not pool_errors, f"shared_pool startup error: {pool_errors}"

    pool_srv: GatewayPoolServer = pool_holder["server"]
    pool_pid = int(pool_holder["status"]["pid"])
    assert pool_holder["status"]["hops"] == ["policy-hop", "static-egress"]

    # Confirm zero cross-hop secret visibility on Hop 0 (policy-proxy).
    chain_sup = pool_srv._chain_supervisor
    assert chain_sup is not None
    hop0_provider = chain_sup._acquired_by_idx[0].token_provider
    assert hop0_provider is not None
    get_all_secrets = getattr(hop0_provider, "get_all_active_secrets")
    assert get_all_secrets() == ()

    # Launch 10 concurrent headless worker OS subprocesses (dev@w1 .. dev@w10) inside live Tier 2 OS sandbox.
    worker_driver = (
        f"import sys; sys.path.insert(0, {_SRC_DIR!r}); "
        "from csk import cli; raise SystemExit(cli.main(sys.argv[1:]))"
    )
    base_worker_env = {
        **os.environ,
        "HOME": str(fake_user_home),
        "CSK_CONFIG": str(cfg_path),
        "XDG_CONFIG_HOME": str(fake_user_home / ".config"),
        "XDG_DATA_HOME": str(fake_user_home / ".local" / "share"),
        "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "CI": "1",
    }
    base_worker_env.pop("CSK_SYSTEM_CONFIG", None)
    base_worker_env.pop("CSK_ALLOW_OWNER_SYSTEM_CONFIG", None)
    base_worker_env.pop("ANTHROPIC_API_KEY", None)

    procs: list[tuple[str, subprocess.Popen[str]]] = []
    try:
        for tag in slot_tags:
            w_env = {
                **base_worker_env,
                "TEST_WORKER_PROMPT_CANARY": canary_prompts[tag],
                "TEST_WORKER_HDR_CANARY": canary_headers[tag],
            }
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    worker_driver,
                    "run",
                    str(ws),
                    "--harness",
                    "claude",
                    "--profile",
                    f"dev@{tag}",
                    "--non-interactive",
                ],
                env=w_env,
                cwd=str(ws),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            procs.append((tag, proc))

        # Wait until ALL 10 workers simultaneously complete their requests and hold active leases at the barrier!
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            ready_tags = {p.stem for p in ready_dir.glob("*.json")}
            if ready_tags == set(slot_tags):
                break
            early_failed = [(t, p.returncode) for t, p in procs if p.poll() is not None and p.returncode != 0]
            if early_failed:
                break
            time.sleep(0.05)

        ready_tags = {p.stem for p in ready_dir.glob("*.json")}
        if ready_tags != set(slot_tags):
            diag = []
            for t, p in procs:
                if p.poll() is not None:
                    out_s, err_s = p.communicate(timeout=2.0)
                    diag.append((t, p.returncode, out_s[-300:], err_s[-500:]))
                else:
                    diag.append((t, "running", "", ""))
            pytest.fail(f"expected all 10 workers ready simultaneously, got {sorted(ready_tags)}; diag={diag}")

        # Verify simultaneous concurrency: ALL 10 slots leased & ALL 10 active holders on ONE shared_pool PID!
        live_pool = gateway_pool.pool_status(csk_home, "corp-chain")
        assert live_pool["running"] is True
        assert live_pool["pid"] == pool_pid
        assert live_pool["active_holder_count"] == 10

        slot_rows = {row.slot_tag: row for row in profile_slots.list_slots(csk_home, "dev")}
        assert set(slot_rows.keys()) == set(slot_tags)
        for tag in slot_tags:
            assert slot_rows[tag].leased is True, f"slot {tag} was not simultaneously leased"
            assert "claude_code" in slot_rows[tag].leased_harnesses

        # Release barrier and collect all 10 workers.
        barrier_file.write_text("release\n", encoding="utf-8")
        for tag, proc in procs:
            out_s, err_s = proc.communicate(timeout=20.0)
            assert proc.returncode == 0, f"worker {tag} failed (rc={proc.returncode}): stderr={err_s!r}"
            assert real_secret not in out_s
            assert real_secret not in err_s

        # Verify all 10 worker reports: unique cap_i, unique placeholder, 0 secrets, 0 lease FDs, canary completions.
        reports = {
            tag: json.loads((ready_dir / f"{tag}.json").read_text(encoding="utf-8"))
            for tag in slot_tags
        }
        caps = [reports[t]["cap"] for t in slot_tags]
        placeholders = [reports[t]["placeholder"] for t in slot_tags]
        assert len(set(caps)) == 10, "each worker must receive a unique cap_i"
        assert len(set(placeholders)) == 10, "each worker must receive a unique prefix-bound placeholder"

        for tag in slot_tags:
            rep = reports[tag]
            assert rep["http_status"] == 200
            assert rep["placeholder"].startswith("csk-ph-")
            assert rep["anthropic_api_key_absent"] is True
            assert rep["secret_in_env"] is False
            assert rep["secret_in_argv"] is False
            assert rep["secret_in_home"] is False
            assert rep["secret_in_response"] is False, f"real secret leaked into {tag} response!"
            assert rep["leaked_lease_fds"] == []
            assert canary_completions[tag] in rep["response_text"]
            assert "[REDACTED]" in rep["response_text"]
            assert "--permission-mode" in rep["argv"]
            assert "bypassPermissions" in rep["argv"]
            assert "--dangerously-skip-permissions" not in rep["argv"]

        # Verify upstream received real_secret (and zero placeholders / capability headers) for all 10 workers.
        assert len(upstream_seen) == 10
        assert {item["slot_tag"] for item in upstream_seen} == set(slot_tags)
        for item in upstream_seen:
            assert item["headers"].get("x-api-key") == real_secret
            assert "x-csk-cap" not in item["headers"]
            assert "csk-ph-" not in json.dumps(item["headers"])

        # All 10 slot leases and pool holders cleanly released after exit.
        agent_env.ensure_profile_idle(csk_home, "dev")
        after_pool = gateway_pool.pool_status(csk_home, "corp-chain")
        assert after_pool["running"] is True
        assert after_pool["active_holder_count"] == 0

        # Verify 100% accurate metadata-only JSONL ledger (all 10 slots w1..w10, exact token sums, 0 canary/secret bytes).
        ledger_path = csk_home / "telemetry" / "gateway-usage.jsonl"
        assert ledger_path.is_file()
        assert stat.S_IMODE(ledger_path.lstat().st_mode) == 0o600
        raw_ledger = ledger_path.read_text(encoding="utf-8")

        for forbidden_bytes in (
            real_secret,
            "csk-ph-",
            *caps,
            *placeholders,
            *canary_prompts.values(),
            *canary_completions.values(),
            *canary_headers.values(),
        ):
            assert forbidden_bytes not in raw_ledger, f"sensitive/canary value leaked into JSONL ledger: {forbidden_bytes!r}"

        usage_by_slot = gateway_ledger.query_usage(ledger_path, group_by="slot")
        groups_by_slot = {g["key"]: g for g in usage_by_slot["groups"]}
        assert set(groups_by_slot.keys()) == set(slot_tags)
        for tag in slot_tags:
            row = groups_by_slot[tag]
            exp = expected_tokens[tag]
            assert row["requests"] == 1
            assert row["input_tokens"] == exp["input_tokens"]
            assert row["output_tokens"] == exp["output_tokens"]
            assert row["cache_read_tokens"] == exp["cache_read_tokens"]
            assert row["cache_write_tokens"] == exp["cache_write_tokens"]

        assert usage_by_slot["totals"]["requests"] == 10
        assert usage_by_slot["totals"]["input_tokens"] == sum(v["input_tokens"] for v in expected_tokens.values())
        assert usage_by_slot["totals"]["output_tokens"] == sum(v["output_tokens"] for v in expected_tokens.values())
        assert usage_by_slot["totals"]["cache_read_tokens"] == sum(v["cache_read_tokens"] for v in expected_tokens.values())
        assert usage_by_slot["totals"]["cache_write_tokens"] == sum(v["cache_write_tokens"] for v in expected_tokens.values())

        # Trigger live .epoch revocation (delete_static_secret) while an active SSE stream is open on the pool!
        ctrl_client_a = GatewayPoolClient(pool_srv.control_endpoint)
        ctrl_client_b = GatewayPoolClient(pool_srv.control_endpoint)
        sess_stream = ctrl_client_a.acquire(
            require_bind=True,
            session_metadata={"profile": "dev", "slot_tag": "w1", "harness": "claude_code"},
            prefix_wire_headers={"/anthropic": "authorization"},
        )
        # Confirm Acquire control JSON carried zero raw secrets (delivered via SCM_RIGHTS FD).
        assert ctrl_client_a.last_raw_response_line is not None
        raw_acq_wire = ctrl_client_a.last_raw_response_line.decode("utf-8")
        assert sess_stream.proxy_cap not in raw_acq_wire
        assert real_secret not in raw_acq_wire
        for ph in sess_stream.placeholders.values():
            assert ph not in raw_acq_wire
        sess_stream = ctrl_client_a.bind(sess_stream.session_id, os.getpid())
        sess_peer = ctrl_client_b.acquire_and_bind(
            holder_pid=os.getpid(),
            session_metadata={"profile": "dev", "slot_tag": "w2", "harness": "claude_code"},
            prefix_wire_headers={"/anthropic": "authorization"},
        )

        # Open a live streaming SSE connection through Hop 0 -> UDS -> Hop 1 -> upstream _RevocableSSEStream.
        stream_sock = socket.create_connection(("127.0.0.1", sess_stream.proxy_port), timeout=5.0)
        try:
            stream_sock.settimeout(5.0)
            stream_req = (
                f"GET /anthropic/v1/stream HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{sess_stream.proxy_port}\r\n"
                f"X-Csk-Cap: {sess_stream.proxy_cap}\r\n"
                f"Authorization: Bearer {sess_stream.placeholders['/anthropic']}\r\n\r\n"
            ).encode("ascii")
            stream_sock.sendall(stream_req)
            assert sse_stream_started.wait(timeout=5.0), "active SSE stream did not open upstream"

            received = bytearray()
            read_deadline = time.monotonic() + 5.0
            while b"stream_open_canary" not in received and time.monotonic() < read_deadline:
                chunk = stream_sock.recv(4096)
                if not chunk:
                    break
                received.extend(chunk)
            assert b"stream_open_canary" in received

            # Trigger real .epoch revocation via delete_static_secret -> MUST terminate active stream instantly!
            t0 = time.monotonic()
            tombstone, deleted = gateway_keychain.delete_static_secret(
                csk_home,
                egress_profile,
                posture="permissive",
            )
            assert deleted is True
            assert tombstone.revoked is True

            tail = bytearray()
            term_deadline = time.monotonic() + 5.0
            while time.monotonic() < term_deadline:
                try:
                    more = stream_sock.recv(4096)
                except (ConnectionResetError, BrokenPipeError):
                    break
                if not more:
                    break
                tail.extend(more)
            elapsed = time.monotonic() - t0
            assert elapsed < 5.0, f"active stream took too long to terminate after .epoch revocation ({elapsed:.2f}s)"
            assert b"terminal_never_reached" not in bytes(tail)
            assert b"0\r\n\r\n" not in bytes(tail)
        finally:
            with contextlib.suppress(OSError):
                stream_sock.close()

        # Wait briefly for cascade shutdown to latch on the shared_pool server.
        sd_deadline = time.monotonic() + 5.0
        while not pool_srv.shutdown_event.is_set() and time.monotonic() < sd_deadline:
            time.sleep(0.02)
        assert pool_srv.shutdown_event.is_set(), "shared_pool did not latch revocation shutdown after .epoch bump"

        # Subsequent requests across ALL existing pool sessions MUST be rejected, and new Acquire refused!
        for dead_sess in (sess_stream, sess_peer):
            rejected = False
            try:
                probe_sock = socket.create_connection(("127.0.0.1", dead_sess.proxy_port), timeout=2.0)
                try:
                    probe_sock.settimeout(2.0)
                    probe_sock.sendall(
                        (
                            f"GET /anthropic/v1/models HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{dead_sess.proxy_port}\r\n"
                            f"X-Csk-Cap: {dead_sess.proxy_cap}\r\n"
                            f"Authorization: Bearer {dead_sess.placeholders['/anthropic']}\r\n\r\n"
                        ).encode("ascii")
                    )
                    resp_raw = probe_sock.recv(4096)
                    if not resp_raw or resp_raw.startswith((b"HTTP/1.1 401", b"HTTP/1.1 403", b"HTTP/1.1 502", b"HTTP/1.1 503")):
                        rejected = True
                finally:
                    probe_sock.close()
            except OSError:
                rejected = True
            assert rejected is True, f"revoked pool session {dead_sess.session_id} still accepted requests!"

        with pytest.raises(GatewayPoolError) as exc_acq:
            GatewayPoolClient(pool_srv.control_endpoint, rpc_timeout=2.0).acquire()
        assert exc_acq.value.code in ("gateway_session_revoked", "gateway_chain_broken", "gateway_unreachable")
    finally:
        barrier_file.write_text("release\n", encoding="utf-8")
        for _tag, proc in procs:
            if proc.poll() is None:
                proc.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=5.0)
        pool_stop.set()
        pool_thread.join(timeout=10.0)


# ---------------------------------------------------------------------------
# Pillar 6 — System Policy Monotone Lock, hardened Ban & min_custody_tier
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX managed homes required")
def test_pillar6_system_policy_monotone_locks_hardened_ban_and_min_custody_tier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify System Policy monotone locks across root+w1..w10, hardened ban, and min_custody_tier refusal."""
    fake_probe_ok = lambda **_kw: sandbox_runtime.SandboxProbeResult(
        available=True,
        driver="bwrap" if sys.platform.startswith("linux") else "sandbox-exec",
        tier="tier2_os_sandbox",
        detail="qualified",
    )
    monkeypatch.setattr(sandbox_runtime, "probe_sandbox_runtime", fake_probe_ok)
    monkeypatch.setattr(
        gateway_keychain,
        "default_secret_backend",
        lambda home, posture="permissive": Tier1FileSecretBackend(home, posture=posture),
    )

    ws = _init_git_workspace(tmp_path / "ws-policy")

    # ------------------------------------------------------------------
    # Part A: System Policy locks environments.permissions.dev = "sandboxed_bypass"
    # ------------------------------------------------------------------
    csk_home_a, cfg_path_a, _, _, sys_path_a = _setup_isolated_runtime_env(
        tmp_path / "lock-sb-bypass",
        monkeypatch,
        config_doc={
            "environments": {
                "current_profile": "dev",
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "ro_git_hooks",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            }
        },
        system_doc={
            "schema_version": 4,
            "locked": ["environments.permissions.dev"],
            "environments": {"permissions": {"dev": "sandboxed_bypass"}},
        },
        prepare_tier2=True,
    )
    assert sys_path_a is not None
    for idx in range(1, 11):
        tag = f"w{idx}"
        profile_slots.fork_slot(csk_home_a, "dev", slot_tag=tag, auth_mode="none")
        agent_env.prepare(csk_home_a, "claude_code", "dev", slot_tag=tag, repair=True, tier2_sandbox=True)
    capsys.readouterr()

    # Widening root profile or ANY slot dev@w1..w10 to "yolo" -> refused policy_widening_forbidden (exit 3).
    refs_to_check = ["dev", *[f"dev@w{i}" for i in range(1, 11)]]
    for ref in refs_to_check:
        rc_widen = cli.main(["run", str(ws), "--harness", "claude", "--profile", ref, "--permissions", "yolo", "--check"])
        err_widen = capsys.readouterr().err
        assert rc_widen == exit_codes.EXIT_POLICY, (ref, rc_widen, err_widen)
        assert "policy_widening_forbidden" in err_widen, (ref, err_widen)

        # Narrowing to "native" is strictly allowed (exit 0)!
        rc_narrow = cli.main(
            ["run", str(ws), "--harness", "claude", "--profile", ref, "--permissions", "native", "--check", "--json"]
        )
        out_narrow = capsys.readouterr().out
        assert rc_narrow == exit_codes.EXIT_OK, (ref, rc_narrow, out_narrow)
        assert json.loads(out_narrow)["profile"] == "dev"

    # Staying at locked floor "sandboxed_bypass" with Tier 2 sandbox -> allowed (exit 0)!
    rc_floor = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev@w5", "--check", "--json"])
    out_floor = capsys.readouterr().out
    assert rc_floor == exit_codes.EXIT_OK
    assert json.loads(out_floor)["sandboxed_bypass"] is True

    # User config.json attempting to widen environments.permissions.dev = "yolo" -> policy_widening_forbidden (exit 3).
    cfg_a_doc = json.loads(cfg_path_a.read_text(encoding="utf-8"))
    cfg_a_doc["environments"]["permissions"] = {"dev": "yolo"}
    cfg_path_a.write_text(json.dumps(cfg_a_doc, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(config.ConfigError) as exc_cfg_widen:
        config.load_config(cfg_path_a, quiet=True)
    assert "policy_widening_forbidden" in str(exc_cfg_widen.value)
    assert exit_codes.classify_exception(exc_cfg_widen.value)[0] == exit_codes.EXIT_POLICY

    # User config.json narrowing environments.permissions.dev = "native" -> allowed!
    cfg_a_doc["environments"]["permissions"] = {"dev": "native"}
    cfg_path_a.write_text(json.dumps(cfg_a_doc, indent=2) + "\n", encoding="utf-8")
    loaded_narrow = config.load_config(cfg_path_a, quiet=True)
    assert loaded_narrow.environments["permissions"]["dev"] == "native"

    # ------------------------------------------------------------------
    # Part B: System Policy locks environments.permissions.dev = "native"
    # ------------------------------------------------------------------
    sys_path_a.write_text(
        json.dumps(
            {
                "schema_version": 4,
                "locked": ["environments.permissions.dev"],
                "environments": {"permissions": {"dev": "native"}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # Config-level widening to "yolo" or "sandboxed_bypass" -> policy_widening_forbidden (exit 3).
    for attempted in ("yolo", "sandboxed_bypass"):
        cfg_a_doc["environments"]["permissions"] = {"dev": attempted}
        cfg_path_a.write_text(json.dumps(cfg_a_doc, indent=2) + "\n", encoding="utf-8")
        with pytest.raises(config.ConfigError) as exc_nat_cfg:
            config.load_config(cfg_path_a, quiet=True)
        assert "policy_widening_forbidden" in str(exc_nat_cfg.value)
        assert exit_codes.classify_exception(exc_nat_cfg.value)[0] == exit_codes.EXIT_POLICY

    # Restore valid user config ("native") and verify policy lock across dev and dev@w1..w10.
    cfg_a_doc["environments"]["permissions"] = {"dev": "native"}
    cfg_path_a.write_text(json.dumps(cfg_a_doc, indent=2) + "\n", encoding="utf-8")
    for ref in refs_to_check:
        for attempted in ("yolo", "sandboxed_bypass"):
            with pytest.raises(config.ConfigError) as exc_enf:
                agent_config.enforce_profile_permission_lock(ref, attempted)
            assert "policy_widening_forbidden" in str(exc_enf.value)
            assert exit_codes.classify_exception(exc_enf.value)[0] == exit_codes.EXIT_POLICY

        rc_cli_nat_widen = cli.main(
            ["run", str(ws), "--harness", "claude", "--profile", ref, "--permissions", "yolo", "--check"]
        )
        err_cli_nat_widen = capsys.readouterr().err
        assert rc_cli_nat_widen == exit_codes.EXIT_POLICY
        assert (
            "policy_widening_forbidden" in err_cli_nat_widen
            or "environment_permissions_locked" in err_cli_nat_widen
        )

    rc_nat_ok = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev@w10", "--permissions", "native", "--check"])
    capsys.readouterr()
    assert rc_nat_ok == exit_codes.EXIT_OK
    del csk_home_a

    # ------------------------------------------------------------------
    # Part C: security_posture == "hardened" unconditionally bans allow_destructive_bypass_in_sandbox
    # ------------------------------------------------------------------
    csk_home_h, cfg_path_h, _, _, _ = _setup_isolated_runtime_env(
        tmp_path / "hardened-ban",
        monkeypatch,
        config_doc={
            "security_posture": "hardened",
            "environments": {
                "current_profile": "dev",
                "permissions": {"dev": "sandboxed_bypass"},
                "sandbox": {
                    "dev": {
                        "enabled": True,
                        "workspace_isolation": "clone_or_cow",
                        "allow_destructive_bypass_in_sandbox": False,
                    }
                },
            },
        },
        prepare_tier2=True,
    )
    frag_h = agent_env.resolve_environment(csk_home_h, "claude_code", "dev", repair=False, tier2_sandbox=True)

    # Programmatic request under hardened -> destructive_bypass_forbidden_in_hardened (exit 3).
    with pytest.raises(launch_defaults.LaunchDefaultsError) as exc_hard_plan:
        agent_run.plan(
            csk_home_h,
            frag_h,
            sandbox=True,
            workspace_isolation="clone_or_cow",
            allow_destructive_bypass_in_sandbox=True,
            harness_version="2.1.345",
            offline=True,
        )
    assert exc_hard_plan.value.code == "destructive_bypass_forbidden_in_hardened"
    assert exit_codes.classify_exception(exc_hard_plan.value)[0] == exit_codes.EXIT_POLICY

    # Top-level permissions.allow_destructive_bypass_in_sandbox = True under hardened -> refused exit 3!
    hard_doc = json.loads(cfg_path_h.read_text(encoding="utf-8"))
    hard_doc["permissions"] = {"allow_destructive_bypass_in_sandbox": True}
    cfg_path_h.write_text(json.dumps(hard_doc, indent=2) + "\n", encoding="utf-8")
    rc_hard_top = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--check"])
    err_hard_top = capsys.readouterr().err
    assert rc_hard_top == exit_codes.EXIT_POLICY
    assert "destructive_bypass_forbidden_in_hardened" in err_hard_top

    # Per-profile environments.sandbox.dev.allow_destructive_bypass_in_sandbox = True under hardened -> refused exit 3!
    hard_doc.pop("permissions", None)
    hard_doc["environments"]["sandbox"]["dev"]["allow_destructive_bypass_in_sandbox"] = True
    cfg_path_h.write_text(json.dumps(hard_doc, indent=2) + "\n", encoding="utf-8")
    rc_hard_prof = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--check"])
    err_hard_prof = capsys.readouterr().err
    assert rc_hard_prof == exit_codes.EXIT_POLICY
    assert "destructive_bypass_forbidden_in_hardened" in err_hard_prof

    # ------------------------------------------------------------------
    # Part D: security.min_custody_tier = "tier2_app_bound_keychain" fails closed (custody_tier_insufficient, exit 3)
    # ------------------------------------------------------------------
    csk_home_t, cfg_path_t, _, _, _ = _setup_isolated_runtime_env(
        tmp_path / "min-custody-tier",
        monkeypatch,
        config_doc={
            "network": {
                "route": "gateway",
                "gateway": "tier-chain",
                "gateways": {
                    "tier-pol": {
                        "driver": "policy-proxy",
                        "url": None,
                        "auth": {"mode": "none"},
                        "lifecycle": "shared_pool",
                    },
                    "tier-egress": {
                        "driver": "static-secret-gateway",
                        "url": "https://gateway.corp.example",
                        "lifecycle": "shared_pool",
                        "provider_prefixes": {"anthropic": "/anthropic"},
                        "auth": {
                            "mode": "static_secret",
                            "swap_mode": "brokered_placeholder",
                            "inject_header": "x-api-key",
                            "inject_prefix": "",
                        },
                    },
                },
                "chains": {
                    "tier-chain": {"hops": ["tier-pol", "tier-egress"]},
                },
            }
        },
        system_doc={
            "schema_version": 4,
            "locked": ["security.min_custody_tier"],
            "security": {"min_custody_tier": "tier2_app_bound_keychain"},
        },
        prepare_tier2=True,
    )
    capsys.readouterr()

    # 1. csk run --check against tier1 static-secret chain fails closed with custody_tier_insufficient (exit 3).
    rc_tier_run = cli.main(["run", str(ws), "--harness", "claude", "--profile", "dev", "--check"])
    err_tier_run = capsys.readouterr().err
    assert rc_tier_run == exit_codes.EXIT_POLICY
    assert "custody_tier_insufficient" in err_tier_run

    # 2. csk gateway start against tier1 shared_pool chain fails closed with custody_tier_insufficient (exit 3).
    rc_tier_pool = cli.main(["gateway", "start", "tier-chain"])
    err_tier_pool = capsys.readouterr().err
    assert rc_tier_pool == exit_codes.EXIT_POLICY
    assert "custody_tier_insufficient" in err_tier_pool

    # 3. Direct chain validation & GatewayTokenManager fail closed with custody_tier_insufficient (exit 3).
    cfg_t_loaded = config.load_config(cfg_path_t, quiet=True)
    profs_t, aliases_t = gateway_config.load_gateways_from_config(cfg_t_loaded)
    chains_t = gateway_config.load_gateway_chains_from_config(cfg_t_loaded, profiles=profs_t, aliases=aliases_t)
    with pytest.raises(gateway_config.GatewayConfigError) as exc_chain_tier:
        gateway_chain.validate_gateway_chain(
            chains_t["tier-chain"],
            profs_t,
            aliases_t,
            min_custody_tier="tier2_app_bound_keychain",
        )
    assert exc_chain_tier.value.code == "custody_tier_insufficient"
    assert exit_codes.classify_exception(exc_chain_tier.value)[0] == exit_codes.EXIT_POLICY

    egress_t = profs_t["tier-egress"]
    store_t = GatewayCredentialStore(csk_home_t, backend=Tier1FileSecretBackend(csk_home_t))
    store_t.store_static_secret(egress_t, "sk-tier1-secret")
    assert egress_t.custody_tier == CUSTODY_TIER_TIER1_SAME_UID

    async def _check_token_mgr_tier() -> None:
        async with gateway_auth.GatewayTokenManager(
            csk_home_t,
            egress_t,
            store=store_t,
            min_custody_tier="tier2_app_bound_keychain",
        ) as mgr:
            with pytest.raises(gateway_auth.GatewayAuthError) as exc_mgr:
                await mgr.get_access_token()
            assert exc_mgr.value.code == "custody_tier_insufficient"
            assert exit_codes.classify_code(exc_mgr.value.code) == exit_codes.EXIT_POLICY

    asyncio.run(_check_token_mgr_tier())

    # 4. User config attempting to weaken locked security.min_custody_tier -> policy_widening_forbidden (exit 3).
    cfg_t_doc = json.loads(cfg_path_t.read_text(encoding="utf-8"))
    cfg_t_doc["security"] = {"min_custody_tier": "tier1_same_uid_scripting"}
    cfg_path_t.write_text(json.dumps(cfg_t_doc, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(config.ConfigError) as exc_weaken_tier:
        config.load_config(cfg_path_t, quiet=True)
    assert "policy_widening_forbidden" in str(exc_weaken_tier.value)
    assert exit_codes.classify_exception(exc_weaken_tier.value)[0] == exit_codes.EXIT_POLICY
