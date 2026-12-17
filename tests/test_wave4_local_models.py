"""Wave 4 Local Model Registry, Lifecycle, Proxy, CLI, Agent Run, and Policy Tests.

Covers deterministic single-verdict requirements with positive controls:
  - N22: managed_shared single short-path UDS spawn under concurrent holders,
         dead-holder crash reaper & PID-reuse safety, atomic acquire <-> drain
         state machine, stop refusal while live holders exist vs --force,
         managed_per_session cleanup, attached loopback-only guard (never kills
         attached PID), LocalModelProxyServer X-Csk-Cap + Host + browser/upgrade
         header enforcement + streaming secret redaction, Codex openai_responses
         only refusal on chat-only models, Claude full model-family vars without
         ambient subscription OAuth leak.
  - N23: Complete 5-root GC protection on ``csk local-model remove --purge-blobs``
         (installed profiles, active managed_shared, active managed_per_session,
         in-progress staging, pending publication journals) + positive purge control.
  - N24: Shared CAS blob reuse across launch presets (medium_ctx & max_context)
         with 0 re-download, 4-harness launch_plan/csk run wiring (Claude Code,
         Codex CLI, OpenCode, pi) + project.backend + offline --check + full
         csk local-model CLI + offline csk doctor row & text rendering.
  - N25: Policy boundary enforcement under sensitive_egress=true: default
         allow_local_models=false, System Policy enabling admin-pinned local
         engine while refusing unapproved attached/custom forwarders and user
         admin_pinned spoofing.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import textwrap
import threading
import time
from typing import Any

import pytest

from csk import (
    agent_env,
    agent_profiles,
    agent_run,
    cli,
    config,
    doctor,
    exit_codes,
    local_models,
    model_backend,
    model_engines,
    model_fetchers,
    model_hardware,
)


# ---------------------------------------------------------------------------
# Deterministic Mock Engine, Catalog, and Harness Fixtures
# ---------------------------------------------------------------------------

_MOCK_LLAMA_SERVER_CODE = textwrap.dedent(
    """\
    import http.server
    import json
    import os
    import signal
    import socketserver
    import sys
    import time
    from pathlib import Path


    def _parse_args(argv):
        opts = {}
        i = 0
        while i < len(argv):
            tok = argv[i]
            if tok in {
                "--host",
                "--port",
                "--api-key-file",
                "--model",
                "--alias",
                "--ctx-size",
                "--n-gpu-layers",
                "--threads",
                "--batch-size",
                "--ubatch-size",
                "--parallel",
                "--flash-attn",
            } and i + 1 < len(argv):
                opts[tok] = argv[i + 1]
                i += 2
            else:
                opts[tok] = True
                i += 1
        return opts


    def main():
        argv = sys.argv[1:]
        opts = _parse_args(argv)
        host = opts.get("--host", "127.0.0.1")
        port = int(opts.get("--port", "0"))
        key_file = opts.get("--api-key-file")
        expected_key = ""
        if key_file:
            expected_key = Path(key_file).read_text(encoding="utf-8").strip()

        spawn_log = os.environ.get("MOCK_ENGINE_SPAWN_LOG", "")
        if spawn_log:
            record = {
                "pid": os.getpid(),
                "argv": sys.argv,
                "host": host,
                "port": port,
                "alias": opts.get("--alias"),
                "ctx_size": opts.get("--ctx-size"),
                "has_offline": "--offline" in argv,
                "has_no_webui": "--no-webui" in argv,
                "has_no_slots": "--no-slots" in argv,
                "env_keys": sorted(os.environ.keys()),
                "ts": time.time(),
            }
            with open(spawn_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\\n")

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                return

            def _handle(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                auth = self.headers.get("Authorization", "")
                if expected_key and auth != f"Bearer {expected_key}":
                    payload = json.dumps({"error": "unauthorized", "got_auth": bool(auth)}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                if self.path == "/echo-secret":
                    # Intentionally echo the engine secret to verify proxy KMP redaction!
                    payload = f"engine-secret-leak:{expected_key}:end".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                resp = {
                    "ok": True,
                    "path": self.path,
                    "pid": os.getpid(),
                    "served_model": opts.get("--alias") or "local-model",
                    "ctx_size": opts.get("--ctx-size"),
                    "auth_ok": bool(expected_key and auth == f"Bearer {expected_key}"),
                    "had_csk_cap_header": "x-csk-cap" in {k.lower() for k in self.headers.keys()},
                    "request_body": body.decode("utf-8", errors="replace"),
                }
                payload = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

        is_uds = host.startswith("/") or host.endswith(".sock")
        if is_uds:
            if os.path.lexists(host):
                os.unlink(host)

            class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
                daemon_threads = True
                allow_reuse_address = True

            server = UnixHTTPServer(host, Handler)
            os.chmod(host, 0o600)
        else:
            class TcpHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
                daemon_threads = True
                allow_reuse_address = True

                def server_bind(self):
                    # HTTPServer resolves its own name (socket.getfqdn) between bind and
                    # listen; that reverse lookup can stall on CI hosts while clients are refused.
                    socketserver.TCPServer.server_bind(self)
                    self.server_name, self.server_port = self.server_address[:2]

            server = TcpHTTPServer((host, port), Handler)

        def _stop(_signum, _frame):
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        try:
            server.serve_forever(poll_interval=0.05)
        finally:
            server.server_close()
            if is_uds and os.path.lexists(host):
                try:
                    os.unlink(host)
                except OSError:
                    pass


    if __name__ == "__main__":
        main()
    """
)


_POSIX_ONLY = pytest.mark.skipif(
    os.name != "posix",
    reason="POSIX UDS mock engine, chmod 0700 custody, and shebang launcher tests",
)


def _chmod_posix(path: Path, mode: int) -> None:
    if os.name == "posix":
        os.chmod(path, mode)


def _write_mock_llama_server(directory: Path, *, spawn_log: Path | None = None) -> Path:
    """Create a real 0700 executable mock llama-server script."""
    script_py = directory / "mock_llama_server.py"
    script_py.write_text(_MOCK_LLAMA_SERVER_CODE, encoding="utf-8")
    _chmod_posix(script_py, 0o600)

    if os.name != "posix":
        launcher = directory / "mock-llama-server.cmd"
        env_line = f'set "MOCK_ENGINE_SPAWN_LOG={spawn_log}"\r\n' if spawn_log is not None else ""
        launcher.write_text(
            f'@echo off\r\n{env_line}"{sys.executable}" "{script_py}" %*\r\n',
            encoding="utf-8",
        )
        return launcher

    launcher = directory / "mock-llama-server"
    env_line = f'export MOCK_ENGINE_SPAWN_LOG="{spawn_log}"\n' if spawn_log is not None else ""
    launcher.write_text(
        f"#!/bin/sh\n{env_line}exec \"{sys.executable}\" \"{script_py}\" \"$@\"\n",
        encoding="utf-8",
    )
    _chmod_posix(launcher, 0o700)
    return launcher


def _write_fake_harness(bin_dir: Path, name: str, capture_path: Path, *, probe_local_http: bool = False) -> Path:
    """Create a fake harness executable capturing argv, env, settings file, and optional HTTP probe."""
    probe_snippet = ""
    if probe_local_http:
        probe_snippet = textwrap.dedent(
            """\
            import urllib.request
            base_url = os.environ.get("ANTHROPIC_BASE_URL", "")
            custom = os.environ.get("ANTHROPIC_CUSTOM_HEADERS", "")
            headers = {"Content-Type": "application/json", "Authorization": "Bearer csk-local-model-dummy"}
            for line in custom.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()
            if base_url:
                req = urllib.request.Request(
                    base_url.rstrip("/") + "/v1/messages",
                    data=b'{"model":"test","messages":[]}',
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    capture["http_status"] = resp.status
                    capture["http_body"] = json.loads(resp.read().decode("utf-8"))
            """
        )

    code = textwrap.dedent(
        f"""\
        #!{sys.executable}
        import json
        import os
        import sys
        from pathlib import Path

        if {name!r} == "opencode" and "--version" in sys.argv[1:]:
            print("1.18.30")
            sys.exit(0)
        if {name!r} == "codex" and "--help" in sys.argv[1:]:
            print("codex help")
            sys.exit(0)
        capture = {{
            "argv": sys.argv,
            "env": dict(os.environ),
        }}
        if "--settings" in sys.argv:
            idx = sys.argv.index("--settings")
            if idx + 1 < len(sys.argv):
                sp = Path(sys.argv[idx + 1])
                if sp.is_file():
                    capture["settings_json"] = json.loads(sp.read_text(encoding="utf-8"))
        pi_dir = os.environ.get("PI_CODING_AGENT_DIR")
        if pi_dir:
            mp = Path(pi_dir) / "models.json"
            if mp.is_file():
                capture["pi_models_json"] = json.loads(mp.read_text(encoding="utf-8"))
        {textwrap.indent(probe_snippet, "        ").strip()}
        Path({str(capture_path)!r}).write_text(json.dumps(capture, sort_keys=True), encoding="utf-8")
        """
    )
    exe = bin_dir / name
    exe.write_text(code, encoding="utf-8")
    _chmod_posix(exe, 0o700)
    return exe


def _init_csk_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    posture: str = "permissive",
    network: dict[str, Any] | None = None,
    catalogs: dict[str, Any] | None = None,
    projects: dict[str, Any] | None = None,
) -> tuple[Path, config.GlobalConfig]:
    user_home = tmp_path / "user-home"
    user_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    _chmod_posix(user_home, 0o700)
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setenv("USERPROFILE", str(user_home))
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    _chmod_posix(csk_home, 0o700)
    skills_root = tmp_path / "skills"
    skills_root.mkdir(parents=True, exist_ok=True)
    cfg_path = csk_home / "config.json"
    doc: dict[str, Any] = {
        "schema_version": 10,
        "security_posture": posture,
        "skills_root": str(skills_root),
        "projects": projects or {},
        "network": network or {},
        "catalogs": catalogs or {},
    }
    cfg_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _chmod_posix(cfg_path, 0o600)
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    monkeypatch.delenv("CSK_SYSTEM_LOCAL_MODELS", raising=False)
    cfg = config.load_config(cfg_path, quiet=True)
    return csk_home, cfg


def _install_dev_profile_and_envs(
    csk_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    harnesses: tuple[str, ...] = ("claude_code", "codex_cli", "opencode", "pi", "muse", "antigravity"),
    probe_claude_http: bool = False,
) -> tuple[Path, dict[str, Path]]:
    """Install a minimal 'dev' profile and materialize managed homes + fake harness binaries."""
    bin_dir = tmp_path / "fake-bin"
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    captures: dict[str, Path] = {}
    exe_names = {
        "claude_code": "claude",
        "codex_cli": "codex",
        "opencode": "opencode",
        "pi": "pi",
        "muse": "muse",
        "antigravity": "agy",
    }
    for ident in harnesses:
        cap = tmp_path / f"capture-{ident}.json"
        captures[ident] = cap
        _write_fake_harness(
            bin_dir,
            exe_names[ident],
            cap,
            probe_local_http=(probe_claude_http and ident == "claude_code"),
        )
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    profile_src = tmp_path / "profile-src"
    profile_src.mkdir(parents=True, exist_ok=True)
    (profile_src / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": "dev", "version": "1.0.0"}),
        encoding="utf-8",
    )
    assert cli.main(["profile", "install", str(profile_src)]) == exit_codes.EXIT_OK
    short_names = {
        "claude_code": "claude",
        "codex_cli": "codex",
        "opencode": "opencode",
        "pi": "pi",
        "muse": "muse",
        "antigravity": "agy",
    }
    for ident in harnesses:
        if ident in {"muse", "antigravity"}:
            continue
        assert cli.main(["env", "repair", "--harness", short_names[ident], "--profile", "dev"]) == exit_codes.EXIT_OK
    return bin_dir, captures


def _write_dummy_weights(path: Path, content: bytes = b"GGUF-mock-weights-v1") -> tuple[Path, str, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    _chmod_posix(path, 0o600)
    return path, hashlib.sha256(content).hexdigest(), len(content)


def _create_cached_model_catalog(
    csk_home: Path,
    cfg_path: Path,
    *,
    catalog_name: str = "corp",
    model_id: str = "qwen-coder",
    artifact_file: Path,
    artifact_sha256: str,
    artifact_size: int,
    fetcher: str = "local_file",
    artifact_url: str | None = None,
    allowed_roots: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
) -> config.GlobalConfig:
    """Populate a verified offline catalog snapshot + config.json for catalog model tests."""
    cdir = csk_home / "catalogs" / catalog_name
    cdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    art: dict[str, Any] = {
        "id": "q4_k_m-main",
        "quantization": "q4_k_m",
        "fetcher": fetcher,
        "sha256": artifact_sha256,
        "size": artifact_size,
        "rel_path": artifact_file.name,
    }
    if fetcher == "local_file":
        art["source"] = str(artifact_file)
    else:
        art["url"] = artifact_url or f"https://models.corp.example/{artifact_file.name}"

    catalog_doc = {
        "schema_version": 1,
        "id": catalog_name,
        "description": "Corporate curated models",
        "models": {
            model_id: {
                "family": "qwen2.5",
                "description": "Qwen Coder 14B local coding assistant",
                "params_billions": 14,
                "context_length": 32768,
                "engines": ["llama.cpp"],
                "tags": ["coding", "local"],
                "artifacts": [art],
                "launch_presets": {
                    "low_mem": {"ctx_size": 4096, "batch_size": 256, "parallel": 1},
                    "medium_ctx": {"ctx_size": 16384, "batch_size": 512, "parallel": 2},
                    "max_context": {"ctx_size": 32768, "batch_size": 512, "parallel": 1},
                },
            }
        },
    }
    (cdir / "catalog.json").write_text(json.dumps(catalog_doc, indent=2) + "\n", encoding="utf-8")
    _chmod_posix(cdir / "catalog.json", 0o600)

    cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg_doc["catalogs"] = {
        catalog_name: {
            "url": "https://git.corp.example/catalog.git",
            "allow_gateway_templates": False,
            "commit": "a" * 40,
        }
    }
    net = dict(cfg_doc.get("network") or {})
    if allowed_roots is not None:
        net["local_file_allowed_roots"] = allowed_roots
    if allowed_hosts is not None:
        net["allowed_model_hosts"] = allowed_hosts
    cfg_doc["network"] = net
    cfg_path.write_text(json.dumps(cfg_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _chmod_posix(cfg_path, 0o600)
    return config.load_config(cfg_path, quiet=True)


# ---------------------------------------------------------------------------
# N22: Lifecycle, Concurrent Shared Holders, Reaper, Acquire<->Drain, Proxy,
#      Codex Responses-Only, Claude Full Model-Family Without OAuth Leak
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_n22_managed_shared_concurrent_holders_single_uds_spawn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    spawn_log = tmp_path / "spawns.jsonl"
    exe = _write_mock_llama_server(tmp_path, spawn_log=spawn_log)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")

    profile = local_models.add_local_model(
        cfg,
        csk_home,
        "qwen-shared",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        lifecycle="managed_shared",
    )

    barrier = threading.Barrier(2)
    leases: list[local_models.LocalModelLease] = []
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            lease = local_models.acquire_local_model_lease(csk_home, profile, cfg)
            leases.append(lease)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker), threading.Thread(target=_worker)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    try:
        assert not errors, f"unexpected worker errors: {errors}"
        assert len(leases) == 2

        # Exactly 1 elected starter spawned; 0 duplicate spawns!
        spawn_records = [
            json.loads(line)
            for line in spawn_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(spawn_records) == 1
        rec = spawn_records[0]
        assert rec["has_offline"] is True
        assert rec["has_no_webui"] is True
        assert rec["has_no_slots"] is True

        assert sorted(l.spawned for l in leases) == [False, True]
        assert leases[0].instance_generation == 1
        assert leases[1].instance_generation == 1
        assert leases[0].endpoint == leases[1].endpoint
        assert leases[0].socket_path is not None
        assert len(str(leases[0].socket_path).encode("utf-8")) <= local_models.MAX_UDS_PATH_BYTES
        assert leases[0].engine_process is not None
        assert leases[0].engine_process["pid"] == leases[1].engine_process["pid"]

        st = local_models.inspect_local_model_status(csk_home, profile)
        assert st["state"] == "running"
        assert st["live_holders"] == 2
        assert st["containment"] == local_models.TIER1_CONTAINMENT_LABEL

        # Stop without --force MUST refuse deterministically with local_model_holders_active.
        with pytest.raises(local_models.LocalModelError) as exc_stop:
            local_models.stop_shared_local_model(csk_home, profile, force=False)
        assert exc_stop.value.code == "local_model_holders_active"

        # Releasing first holder keeps shared engine alive for second holder.
        leases[0].release()
        st_mid = local_models.inspect_local_model_status(csk_home, profile)
        assert st_mid["state"] == "running"
        assert st_mid["live_holders"] == 1

        # Positive control: stop with --force terminates engine even with live holder.
        forced = local_models.stop_shared_local_model(csk_home, profile, force=True)
        assert forced["stopped"] is True
        assert forced["forced"] is True
        assert forced["terminated_process"] is True
        assert not leases[0].socket_path.exists()
    finally:
        for lease in leases:
            lease.release()
        local_models.stop_shared_local_model(csk_home, profile, force=True)


@_POSIX_ONLY
def test_n22_dead_holder_crash_reaper_and_pid_reuse_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")
    profile = local_models.add_local_model(
        cfg,
        csk_home,
        "reaper-model",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        lifecycle="managed_shared",
    )

    lease = local_models.acquire_local_model_lease(csk_home, profile, cfg, keep_alive=True)
    try:
        # Spawn a real short-lived process, capture its kernel incarnation, and let it exit.
        short_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.15)"])
        short_inc = local_models.capture_process_incarnation(short_proc.pid)
        assert short_inc is not None
        short_proc.wait(timeout=5)

        # Also craft a PID-reuse holder entry pointing at our LIVE PID with mismatched start_time!
        my_inc = local_models.capture_process_incarnation(os.getpid())
        assert my_inc is not None
        reused_inc = {
            **my_inc,
            "start_time": {"kind": "forged-stale-epoch", "value": "0"},
        }

        state_file = local_models.shared_state_path(csk_home, profile.id)
        doc = json.loads(state_file.read_text(encoding="utf-8"))
        doc["holders"]["h-exited"] = {"holder_id": "h-exited", **short_inc}
        doc["holders"]["h-reused-pid"] = {"holder_id": "h-reused-pid", **reused_inc}
        state_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # Read-only status detects 1 live holder + 2 stale holders without mutating state.
        st = local_models.inspect_local_model_status(csk_home, profile)
        assert st["live_holders"] == 1
        assert st["stale_holders"] == 2

        # Negative control: stop without --force still refuses because live holder exists.
        with pytest.raises(local_models.LocalModelError) as exc_live:
            local_models.stop_shared_local_model(csk_home, profile, force=False)
        assert exc_live.value.code == "local_model_holders_active"

        # Release the live holder (keep_alive=True keeps engine running with 0 live holders).
        lease.release()

        # Now stop(force=False) succeeds and cleanly stops the engine (dead + PID-reused holders reaped!).
        stopped = local_models.stop_shared_local_model(csk_home, profile, force=False)
        assert stopped["stopped"] is True
        assert stopped["live_holders"] == 0

        # Safety check: _terminate_verified_process NEVER signals a PID whose incarnation mismatches!
        assert local_models._terminate_verified_process(reused_inc) is False
    finally:
        lease.release()
        local_models.stop_shared_local_model(csk_home, profile, force=True)


@_POSIX_ONLY
def test_n22_atomic_acquire_drain_race_and_clean_restart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")
    profile = local_models.add_local_model(
        cfg,
        csk_home,
        "drain-model",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        lifecycle="managed_shared",
    )

    lease1 = local_models.acquire_local_model_lease(csk_home, profile, cfg)
    lease2: local_models.LocalModelLease | None = None
    try:
        assert lease1.instance_generation == 1
        gen1_pid = lease1.engine_process["pid"]

        # Transition atomically to draining while holder 1 is live.
        drain_rep = local_models.drain_shared_local_model(csk_home, profile.id)
        assert drain_rep["state"] == "draining"
        assert drain_rep["live_holders"] == 1

        # Negative control: immediate acquire MUST NOT attach to draining generation 1!
        with pytest.raises(local_models.LocalModelError) as exc_drain:
            local_models.acquire_local_model_lease(
                csk_home,
                profile,
                cfg,
                wait_if_draining_seconds=0.0,
            )
        assert exc_drain.value.code == "local_model_draining"

        # Waiter acquires concurrently while drain finishes -> must spawn fresh gen 2 after lease1 releases!
        acquired_box: list[local_models.LocalModelLease] = []
        err_box: list[BaseException] = []

        def _waiter() -> None:
            try:
                acquired_box.append(
                    local_models.acquire_local_model_lease(
                        csk_home,
                        profile,
                        cfg,
                        wait_if_draining_seconds=5.0,
                    )
                )
            except BaseException as exc:
                err_box.append(exc)

        wt = threading.Thread(target=_waiter)
        wt.start()
        time.sleep(0.15)
        assert not acquired_box, "waiter must not attach while draining gen 1 still holds live lease"

        lease1.release()
        wt.join(timeout=10.0)
        assert not err_box, f"unexpected waiter error: {err_box}"
        assert len(acquired_box) == 1
        lease2 = acquired_box[0]
        assert lease2.spawned is True
        assert lease2.instance_generation == 2
        assert lease2.engine_process["pid"] != gen1_pid
    finally:
        lease1.release()
        if lease2 is not None:
            lease2.release()
        local_models.stop_shared_local_model(csk_home, profile, force=True)


@_POSIX_ONLY
def test_n22_managed_per_session_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")
    profile = local_models.add_local_model(
        cfg,
        csk_home,
        "per-sess-model",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        lifecycle="managed_per_session",
    )

    lease = local_models.acquire_local_model_lease(csk_home, profile, cfg)
    try:
        assert lease.lifecycle == "managed_per_session"
        assert lease.session_id is not None
        assert lease.socket_path is not None and lease.socket_path.exists()
        assert len(str(lease.socket_path).encode("utf-8")) <= local_models.MAX_UDS_PATH_BYTES
        sess_file = local_models.session_state_path(csk_home, lease.session_id)
        assert sess_file.is_file()

        st = local_models.inspect_local_model_status(csk_home, profile)
        assert st["state"] == "active"
        assert st["active_sessions"] == 1

        # stop_shared_local_model does NOT terminate per-session engines.
        stop_rep = local_models.stop_shared_local_model(csk_home, profile)
        assert stop_rep["stopped"] is False
        assert lease.socket_path.exists()
    finally:
        lease.release()

    # On session exit, engine terminated, socket removed, and session GC root removed.
    assert lease.session_id is not None
    assert not local_models.session_state_path(csk_home, lease.session_id).exists()
    assert lease.socket_path is not None and not lease.socket_path.exists()


def test_n22_attached_loopback_validation_and_never_kills_attached_pid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch, posture="permissive")

    # Positive controls: 127.0.0.1, [::1], unix://
    assert local_models.validate_attached_endpoint("http://127.0.0.1:18080")[0] == "http://127.0.0.1:18080"
    assert local_models.validate_attached_endpoint("http://[::1]:18080")[0] == "http://[::1]:18080"
    u_norm, u_path = local_models.validate_attached_endpoint("unix:///tmp/csk-attached.sock")
    assert u_norm == "unix:///tmp/csk-attached.sock" and u_path == Path("/tmp/csk-attached.sock")

    # Negative controls: non-loopback hosts, hostnames, and non-http schemes refused!
    for bad_url in (
        "http://192.168.1.50:18080",
        "http://10.0.0.1:8080",
        "http://0.0.0.0:8080",
        "http://models.corp.example:8080",
        "https://models.corp.example:8443",
        "http://localhost:8080",
        "ftp://127.0.0.1:18080",
    ):
        with pytest.raises(local_models.LocalModelError) as exc_ep:
            local_models.validate_attached_endpoint(bad_url)
        assert exc_ep.value.code == "local_model_endpoint_invalid", bad_url

    # Spawn a real external attached loopback server.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    exe = _write_mock_llama_server(tmp_path)
    ext_cmd = (
        [str(exe), "--host", "127.0.0.1", "--port", str(port), "--alias", "ext-model"]
        if os.name == "posix"
        else [sys.executable, str(tmp_path / "mock_llama_server.py"), "--host", "127.0.0.1", "--port", str(port), "--alias", "ext-model"]
    )
    ext_err = tmp_path / "attached-server.err"
    with ext_err.open("wb") as err_sink:
        ext_proc = subprocess.Popen(
            ext_cmd,
            stdout=subprocess.DEVNULL,
            stderr=err_sink,
        )
    try:
        # The probe returns as soon as the server accepts; the long bound only absorbs slow CI hosts.
        assert local_models._probe_engine_endpoint_ready(None, f"http://127.0.0.1:{port}", None, 30.0), (
            ext_proc.poll(),
            ext_err.read_text(encoding="utf-8", errors="replace")[-2000:],
        )

        # In standard posture, attached requires explicit operator acknowledgement.
        with pytest.raises(local_models.LocalModelError) as exc_ack:
            local_models.add_local_model(
                cfg,
                csk_home,
                "ext-llama",
                engine="llama.cpp",
                attached_url=f"http://127.0.0.1:{port}",
                ack_attached=False,
            )
        assert exc_ack.value.code == "local_model_ack_required"

        # With --ack-attached, registration succeeds.
        prof = local_models.add_local_model(
            cfg,
            csk_home,
            "ext-llama",
            engine="llama.cpp",
            attached_url=f"http://127.0.0.1:{port}",
            ack_attached=True,
        )
        assert prof.lifecycle == "attached"

        # Stopping an attached profile MUST NEVER kill the external attached PID!
        stop_rep = local_models.stop_shared_local_model(csk_home, prof, force=True)
        assert stop_rep["stopped"] is False
        assert ext_proc.poll() is None

        # Opening & closing a session MUST NEVER kill the external attached PID!
        with local_models.open_local_model_session(csk_home, "ext-llama", cfg) as sess:
            conn = http.client.HTTPConnection("127.0.0.1", sess.proxy.port, timeout=5)
            conn.request(
                "GET",
                "/v1/models",
                headers={
                    "Host": f"127.0.0.1:{sess.proxy.port}",
                    sess.proxy.capability_header: sess.proxy.capability,
                },
            )
            resp = conn.getresponse()
            assert resp.status == 200
            conn.close()
        assert ext_proc.poll() is None
    finally:
        ext_proc.terminate()
        ext_proc.wait(timeout=5)


@_POSIX_ONLY
def test_n22_local_model_proxy_server_security_and_uds_forwarding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")
    profile = local_models.add_local_model(
        cfg,
        csk_home,
        "proxy-test",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        lifecycle="managed_per_session",
    )

    with local_models.open_local_model_session(csk_home, profile.id, cfg) as sess:
        port = sess.proxy.port
        cap = sess.proxy.capability
        cap_hdr = sess.proxy.capability_header
        engine_key = sess.lease.api_key
        assert len(cap) == 64
        assert len(engine_key) == 64
        assert cap != engine_key

        def _req(path: str, headers: dict[str, str], method: str = "GET") -> tuple[int, bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, path, headers=headers)
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        # Positive control: exact Host + valid X-Csk-Cap + allowed Sec-Fetch-Mode succeeds;
        # engine receives its Bearer key and NEVER sees X-Csk-Cap or bogus client auth!
        status, body = _req(
            "/v1/messages",
            {
                "Host": f"127.0.0.1:{port}",
                cap_hdr: cap,
                "Sec-Fetch-Mode": "cors",
                "Authorization": "Bearer client-dummy-should-be-stripped",
            },
            method="POST",
        )
        assert status == 200
        data = json.loads(body.decode("utf-8"))
        assert data["auth_ok"] is True
        assert data["had_csk_cap_header"] is False

        # Negative controls: missing cap, wrong cap, spoofed Host, forbidden browser/upgrade headers -> 403.
        s_missing, _ = _req("/v1/models", {"Host": f"127.0.0.1:{port}"})
        assert s_missing == 403
        s_wrong, _ = _req("/v1/models", {"Host": f"127.0.0.1:{port}", cap_hdr: "0" * 64})
        assert s_wrong == 403
        s_host, _ = _req("/v1/models", {"Host": "evil.corp.example:1234", cap_hdr: cap})
        assert s_host == 403
        for bad_hdr, bad_val in (
            ("Origin", "https://evil.corp.example"),
            ("Referer", "https://evil.corp.example/page"),
            ("Sec-Fetch-Site", "cross-site"),
            ("Upgrade", "websocket"),
        ):
            s_hdr, _ = _req("/v1/models", {"Host": f"127.0.0.1:{port}", cap_hdr: cap, bad_hdr: bad_val})
            assert s_hdr == 403, f"expected 403 for forbidden header {bad_hdr}"

        # Streaming redaction: engine echoing its own --api-key-file secret is redacted before client sees it!
        s_redact, redact_body = _req(
            "/echo-secret",
            {"Host": f"127.0.0.1:{port}", cap_hdr: cap},
        )
        assert s_redact == 200
        assert engine_key.encode("utf-8") not in redact_body
        assert b"[REDACTED]" in redact_body


@_POSIX_ONLY
def test_n22_codex_responses_only_and_claude_full_model_family_no_oauth_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    _, captures = _install_dev_profile_and_envs(csk_home, tmp_path, monkeypatch, probe_claude_http=True)
    capsys.readouterr()
    spawn_log = tmp_path / "spawns.jsonl"
    exe = _write_mock_llama_server(tmp_path, spawn_log=spawn_log)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")

    local_models.add_local_model(
        cfg,
        csk_home,
        "local-full",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        dialects=("anthropic", "openai_responses", "openai_completions"),
        lifecycle="managed_per_session",
        served_model_id="qwen-14b-local",
    )
    local_models.add_local_model(
        cfg,
        csk_home,
        "local-chat-only",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        dialects=("openai_completions",),
        lifecycle="managed_per_session",
        served_model_id="chat-only-model",
    )

    # 1. Codex CLI: positive control on openai_responses succeeds offline --check & live!
    rc_codex_ok = cli.main(
        ["run", "--harness", "codex", "--profile", "dev", "--backend", "local:local-full", "--check", "--json"]
    )
    assert rc_codex_ok == exit_codes.EXIT_OK
    codex_plan_json = json.loads(capsys.readouterr().out)
    assert codex_plan_json["route"] == "local"
    assert codex_plan_json["backend"] == "local:local-full"
    assert codex_plan_json["containment"] == local_models.TIER1_CONTAINMENT_LABEL

    # Negative control: Codex CLI MUST refuse chat-only local model with local_model_dialect_unsupported (0 spawns!).
    rc_codex_bad = cli.main(
        ["run", "--harness", "codex", "--profile", "dev", "--backend", "local:local-chat-only"]
    )
    err_codex = capsys.readouterr().err
    assert rc_codex_bad == exit_codes.EXIT_POLICY
    assert err_codex.strip().startswith("local_model_dialect_unsupported"), err_codex
    assert not spawn_log.exists(), "chat-only refusal must happen before spawning any engine"

    # 2. Claude Code: full model-family vars + zero ambient OAuth / API-key / proxy / LLAMA_ARG leak + live UDS round-trip!
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "oauth-subscription-secret-must-not-leak")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-ambient-must-not-leak")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("LLAMA_ARG_MODEL", "/evil/ambient/weights.gguf")

    rc_claude = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:local-full"])
    out_claude = capsys.readouterr()
    assert rc_claude == exit_codes.EXIT_OK, out_claude.err

    cap = json.loads(captures["claude_code"].read_text(encoding="utf-8"))
    child_env = cap["env"]
    assert child_env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
    assert child_env["ANTHROPIC_BASE_URL"].startswith("http://127.0.0.1:")
    assert "X-Csk-Cap:" in child_env["ANTHROPIC_CUSTOM_HEADERS"]
    assert child_env["ANTHROPIC_AUTH_TOKEN"] == model_backend.LOCAL_MODEL_DUMMY_AUTH_TOKEN
    for family_var in (
        "ANTHROPIC_MODEL",
        "ANTHROPIC_DEFAULT_OPUS_MODEL",
        "ANTHROPIC_DEFAULT_SONNET_MODEL",
        "ANTHROPIC_DEFAULT_HAIKU_MODEL",
        "CLAUDE_CODE_SUBAGENT_MODEL",
    ):
        assert child_env[family_var] == "qwen-14b-local", family_var

    # Ambient secrets, proxies, and LLAMA_ARG_* MUST be scrubbed.
    for leaked in ("CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "HTTP_PROXY", "LLAMA_ARG_MODEL"):
        assert leaked not in child_env, f"{leaked} leaked to child!"

    # --settings file must carry empty 20 selector pins + 12 proxy pins (and NO capability secret!).
    settings_doc = cap["settings_json"]
    settings_env = settings_doc["env"]
    for proxy_key in (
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
    ):
        assert settings_env[proxy_key] == ""
    for np_key in ("NO_PROXY", "no_proxy"):
        assert "127.0.0.1" in settings_env[np_key]
    for sel_key in (
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
        "ANTHROPIC_AWS_BASE_URL",
        "ANTHROPIC_BEDROCK_BASE_URL",
    ):
        assert settings_env[sel_key] == ""
    assert "ANTHROPIC_CUSTOM_HEADERS" not in settings_env
    assert "ANTHROPIC_BASE_URL" not in settings_env

    # End-to-end UDS proxy round-trip verified!
    assert cap["http_status"] == 200
    assert cap["http_body"]["auth_ok"] is True
    assert cap["http_body"]["served_model"] == "qwen-14b-local"


# ---------------------------------------------------------------------------
# N23: Complete 5-Root GC Protection on remove --purge-blobs
# ---------------------------------------------------------------------------


def test_n23_purge_blobs_five_root_gc_protection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    blobs_dir = local_models.cas_blobs_dir(csk_home)
    blobs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _chmod_posix(blobs_dir, 0o700)

    def _seed_blob_and_profile(pid: str, payload: bytes, *, lifecycle: str = "managed_shared") -> tuple[str, Path]:
        digest = hashlib.sha256(payload).hexdigest()
        bpath = blobs_dir / digest
        bpath.write_bytes(payload)
        _chmod_posix(bpath, 0o600)
        local_models.add_local_model(
            cfg,
            csk_home,
            pid,
            engine="llama.cpp",
            weights=str(bpath),
            executable=str(exe),
            lifecycle=lifecycle,
        )
        return digest, bpath

    # Positive control: sole unreferenced blob IS purged when removing profile with --purge-blobs!
    d_solo, p_solo = _seed_blob_and_profile("solo-model", b"solo-blob-bytes")
    rep_solo = local_models.remove_local_model(csk_home, "solo-model", purge_blobs=True)
    assert d_solo in rep_solo["purged_blobs"]
    assert not p_solo.exists()

    # Root 1: Installed local-model profile (another profile references the exact same CAS blob).
    d1, p1 = _seed_blob_and_profile("r1-a", b"root1-shared-bytes")
    local_models.add_local_model(
        cfg,
        csk_home,
        "r1-b",
        engine="llama.cpp",
        weights=str(p1),
        executable=str(exe),
        lifecycle="managed_shared",
    )
    rep1 = local_models.remove_local_model(csk_home, "r1-a", purge_blobs=True)
    assert p1.exists()
    assert d1 not in rep1["purged_blobs"]
    assert any(lbl == "installed_profile:r1-b" for lbl in rep1["preserved_blobs"][d1])

    # Root 2: Active managed_shared engine state/leases.
    d2, p2 = _seed_blob_and_profile("r2-model", b"root2-shared-engine-bytes")
    my_inc = local_models.capture_process_incarnation(os.getpid())
    assert my_inc is not None
    local_models._write_shared_state(
        csk_home,
        "other-live-shared",
        {
            "schema_version": local_models.SHARED_STATE_SCHEMA_VERSION,
            "model_id": "other-live-shared",
            "instance_generation": 1,
            "state": "running",
            "engine_process": my_inc,
            "weights_sha256": d2,
            "blob_digests": [d2],
            "holders": {"h1": {"holder_id": "h1", **my_inc}},
        },
    )
    rep2 = local_models.remove_local_model(csk_home, "r2-model", purge_blobs=True)
    assert p2.exists()
    assert d2 not in rep2["purged_blobs"]
    assert any(lbl.startswith("managed_shared:") for lbl in rep2["preserved_blobs"][d2])

    # Root 3: Active managed_per_session engine records.
    d3, p3 = _seed_blob_and_profile("r3-model", b"root3-per-session-bytes", lifecycle="managed_per_session")
    local_models._write_session_state(
        csk_home,
        "sess-live-gc",
        {
            "schema_version": local_models.SESSION_STATE_SCHEMA_VERSION,
            "session_id": "sess-live-gc",
            "model_id": "r3-model",
            "engine_process": my_inc,
            "holder_process": my_inc,
            "weights_sha256": d3,
            "blob_digests": [d3],
        },
    )
    rep3 = local_models.remove_local_model(csk_home, "r3-model", purge_blobs=True)
    assert p3.exists()
    assert d3 not in rep3["purged_blobs"]
    assert any(lbl.startswith("managed_per_session:") for lbl in rep3["preserved_blobs"][d3])

    # Root 4: In-progress staging installs (models/staging/).
    d4, p4 = _seed_blob_and_profile("r4-model", b"root4-staging-bytes")
    staging_dir = local_models.models_staging_dir(csk_home) / "stage-in-progress"
    staging_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (staging_dir / "stage.json").write_text(json.dumps({"expected_sha256": d4}), encoding="utf-8")
    _chmod_posix(staging_dir / "stage.json", 0o600)
    rep4 = local_models.remove_local_model(csk_home, "r4-model", purge_blobs=True)
    assert p4.exists()
    assert d4 not in rep4["purged_blobs"]
    assert any(lbl.startswith("staging:") for lbl in rep4["preserved_blobs"][d4])

    # Root 5: Pending publication journals (models/journals/).
    d5, p5 = _seed_blob_and_profile("r5-model", b"root5-journal-bytes")
    jdir = local_models.models_journals_dir(csk_home)
    jdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    jfile = jdir / "pub-pending.json"
    jfile.write_text(json.dumps({"schema_version": 1, "blobs": [d5]}), encoding="utf-8")
    _chmod_posix(jfile, 0o600)
    rep5 = local_models.remove_local_model(csk_home, "r5-model", purge_blobs=True)
    assert p5.exists()
    assert d5 not in rep5["purged_blobs"]
    assert any(lbl.startswith("journal:") for lbl in rep5["preserved_blobs"][d5])


# ---------------------------------------------------------------------------
# N24: Shared CAS Across Presets (0 Re-Download) + 4-Harness Wiring + CLI + Doctor
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_n24_two_presets_share_single_cas_blob_zero_redownload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, _ = _init_csk_home(tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    src_root = tmp_path / "mirror-files"
    art_file, art_sha, art_size = _write_dummy_weights(src_root / "qwen-14b-q4_k_m.gguf", b"GGUF-q4km-shared-blob" * 16)

    cfg = _create_cached_model_catalog(
        csk_home,
        csk_home / "config.json",
        artifact_file=art_file,
        artifact_sha256=art_sha,
        artifact_size=art_size,
        fetcher="local_file",
        allowed_roots=[str(src_root)],
    )

    # Counting wrapper around LocalFileFetcher to prove 0 re-download on second preset!
    fetch_calls = {"count": 0}
    real_local_fetcher = model_fetchers.LocalFileFetcher()

    class _CountingFetcher(model_fetchers.ModelFetcher):
        name = "local_file"

        def fetch(self, spec: model_fetchers.FetchArtifactSpec, staging_dir: Path, policy: model_fetchers.FetchPolicy) -> list[Path]:
            fetch_calls["count"] += 1
            return real_local_fetcher.fetch(spec, staging_dir, policy)

    # First install: medium_ctx -> fetches once into CAS.
    p_med, reused1 = local_models.install_catalog_model(
        cfg,
        csk_home,
        "corp/qwen-coder",
        quant="q4_k_m",
        preset="medium_ctx",
        executable=str(exe),
        profile_id="qwen-med",
        custom_fetcher=_CountingFetcher(),
    )
    assert reused1 is False
    assert fetch_calls["count"] == 1
    assert p_med.weights_sha256 == art_sha
    assert p_med.runtime_params["ctx_size"] == 16384

    # Second install: max_context -> MUST reuse exact same CAS blob on disk with 0 re-download!
    p_max, reused2 = local_models.install_catalog_model(
        cfg,
        csk_home,
        "corp/qwen-coder",
        quant="q4_k_m",
        preset="max_context",
        executable=str(exe),
        profile_id="qwen-max",
        custom_fetcher=_CountingFetcher(),
    )
    assert reused2 is True
    assert fetch_calls["count"] == 1, "second preset must NOT re-download already-verified CAS blob"
    assert p_max.weights_path == p_med.weights_path
    assert p_max.weights_sha256 == p_med.weights_sha256
    assert p_max.runtime_params["ctx_size"] == 32768

    # Verify CLI search, recommend (offline!), install (reusing CAS via CLI), list, show, status, start, stop, remove.
    assert cli.main(["local-model", "search", "qwen", "--json"]) == exit_codes.EXIT_OK
    srch_doc = json.loads(capsys.readouterr().out)
    assert srch_doc["containment"] == local_models.TIER1_CONTAINMENT_LABEL
    assert srch_doc["models"][0]["ref"] == "corp/qwen-coder"

    assert cli.main(["local-model", "recommend", "corp/qwen-coder", "--json"]) == exit_codes.EXIT_OK
    rec_doc = json.loads(capsys.readouterr().out)
    assert rec_doc["is_estimate"] is True
    assert rec_doc["estimate_note"] == model_hardware.ESTIMATE_NOTE
    assert rec_doc["containment"] == local_models.TIER1_CONTAINMENT_LABEL

    assert cli.main(
        [
            "local-model",
            "install",
            "corp/qwen-coder",
            "--quant",
            "q4_k_m",
            "--preset",
            "low_mem",
            "--executable",
            str(exe),
            "--as",
            "qwen-low",
            "--json",
        ]
    ) == exit_codes.EXIT_OK
    inst_doc = json.loads(capsys.readouterr().out)
    assert inst_doc["reused_cas_blob"] is True
    assert inst_doc["model"]["runtime_params"]["ctx_size"] == 4096

    assert cli.main(["local-model", "list", "--json"]) == exit_codes.EXIT_OK
    list_doc = json.loads(capsys.readouterr().out)
    assert sorted(m["id"] for m in list_doc["models"]) == ["qwen-low", "qwen-max", "qwen-med"]
    assert list_doc["containment"] == local_models.TIER1_CONTAINMENT_LABEL

    assert cli.main(["local-model", "show", "qwen-med", "--json"]) == exit_codes.EXIT_OK
    show_doc = json.loads(capsys.readouterr().out)
    assert show_doc["model"]["preset"] == "medium_ctx"

    assert cli.main(["local-model", "start", "qwen-med", "--json"]) == exit_codes.EXIT_OK
    start_doc = json.loads(capsys.readouterr().out)
    assert start_doc["state"] == "running"
    assert start_doc["spawned"] is True

    assert cli.main(["local-model", "status", "qwen-med", "--json"]) == exit_codes.EXIT_OK
    st_doc = json.loads(capsys.readouterr().out)
    assert st_doc["models"][0]["state"] == "running"

    assert cli.main(["local-model", "stop", "qwen-med", "--json"]) == exit_codes.EXIT_OK
    stop_doc = json.loads(capsys.readouterr().out)
    assert stop_doc["stopped"] is True

    # Removing qwen-low with --purge-blobs MUST preserve the shared CAS blob (qwen-med/qwen-max still reference it!).
    assert cli.main(["local-model", "remove", "qwen-low", "--purge-blobs", "--json"]) == exit_codes.EXIT_OK
    rem_doc = json.loads(capsys.readouterr().out)
    assert rem_doc["removed"] == "qwen-low"
    assert art_sha in rem_doc["preserved_blobs"]
    assert Path(p_med.weights_path).is_file()


@_POSIX_ONLY
def test_n24_four_harness_local_backend_wiring_and_project_backend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "Skillfile.json").write_text(
        json.dumps({"schema_version": 2, "project": {"alias": "locapp"}, "skills": {}}),
        encoding="utf-8",
    )
    csk_home, cfg = _init_csk_home(
        tmp_path,
        monkeypatch,
        projects={
            "locapp": {
                "path": str(proj_dir),
                "agents": ["claude_code", "codex_cli", "opencode", "pi"],
                "default_profile": "dev",
                "backend": "local:qwen-all",
            }
        },
    )
    _, captures = _install_dev_profile_and_envs(csk_home, tmp_path, monkeypatch)
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")
    local_models.add_local_model(
        cfg,
        csk_home,
        "qwen-all",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        dialects=("anthropic", "openai_responses", "openai_completions"),
        lifecycle="managed_shared",
        served_model_id="qwen-all-served",
    )

    try:
        # 1. Claude Code via project.backend (no --backend flag needed!).
        assert cli.main(["run", "--harness", "claude", "locapp"]) == exit_codes.EXIT_OK
        c_cap = json.loads(captures["claude_code"].read_text(encoding="utf-8"))
        assert c_cap["env"]["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"
        assert c_cap["env"]["ANTHROPIC_MODEL"] == "qwen-all-served"

        # 2. Codex CLI via --backend local:qwen-all.
        assert cli.main(["run", "--harness", "codex", "--profile", "dev", "--backend", "local:qwen-all"]) == exit_codes.EXIT_OK
        x_cap = json.loads(captures["codex_cli"].read_text(encoding="utf-8"))
        x_argv = x_cap["argv"]
        assert any("model_provider=" in a and "csk_local" in a for a in x_argv)
        assert any('wire_api="responses"' in a for a in x_argv)

        # 3. OpenCode via --backend local:qwen-all (per-home persistent opaque csk_local_<16hex> ID + enabled_providers).
        assert cli.main(["run", "--harness", "opencode", "--profile", "dev", "--backend", "local:qwen-all"]) == exit_codes.EXIT_OK
        o_cap = json.loads(captures["opencode"].read_text(encoding="utf-8"))
        oc_cfg = json.loads(o_cap["env"]["OPENCODE_CONFIG_CONTENT"])
        enabled = oc_cfg["enabled_providers"]
        assert len(enabled) == 1 and enabled[0].startswith("csk_local_")
        assert oc_cfg["model"].startswith(enabled[0] + "/")
        assert oc_cfg["small_model"].startswith(enabled[0] + "/")

        # 4. pi via --backend local:qwen-all (atomic models.json + --no-approve + clean baseline restore on exit!).
        pi_home = agent_env.managed_home(csk_home, "pi", "dev")
        baseline_models = {"providers": {"baseline_provider": {"baseUrl": "https://baseline.corp.example"}}}
        pi_models_file = pi_home / "models.json"
        pi_models_file.write_text(json.dumps(baseline_models), encoding="utf-8")
        os.chmod(pi_models_file, 0o600)

        assert cli.main(["run", "--harness", "pi", "--profile", "dev", "--backend", "local:qwen-all"]) == exit_codes.EXIT_OK
        p_cap = json.loads(captures["pi"].read_text(encoding="utf-8"))
        assert "--no-approve" in p_cap["argv"]
        assert "csk_local" in p_cap["pi_models_json"]["providers"]
        # After child exits, pi models.json MUST be restored cleanly to baseline!
        assert json.loads(pi_models_file.read_text(encoding="utf-8")) == baseline_models

        # 5. Unsupported harnesses fail closed cleanly: muse -> local_model_harness_unsupported, agy -> local_model_dialect_unsupported.
        capsys.readouterr()
        rc_muse = cli.main(["run", "--harness", "muse", "--profile", "dev", "--backend", "local:qwen-all"])
        err_muse = capsys.readouterr().err
        assert rc_muse == exit_codes.EXIT_POLICY
        assert err_muse.strip().startswith("local_model_harness_unsupported"), err_muse

        rc_agy = cli.main(["run", "--harness", "agy", "--profile", "dev", "--backend", "local:qwen-all"])
        err_agy = capsys.readouterr().err
        assert rc_agy == exit_codes.EXIT_POLICY
        assert err_agy.strip().startswith("local_model_dialect_unsupported"), err_agy
    finally:
        prof = local_models.get_local_model_profile(csk_home, "qwen-all")
        local_models.stop_shared_local_model(csk_home, prof, force=True)


def test_n24_offline_doctor_local_models_row_and_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)

    # Clean home without local models: default doctor omits local_models; --all includes it.
    rep_clean, _ = doctor.collect_doctor_report(include_all=False)
    assert all(c["name"] != "local_models" for c in rep_clean["checks"])
    rep_all, _ = doctor.collect_doctor_report(include_all=True)
    lm_all = next(c for c in rep_all["checks"] if c["name"] == "local_models")
    assert lm_all["count"] == 0
    assert lm_all["containment"] == local_models.TIER1_CONTAINMENT_LABEL

    # Configured local model: default doctor includes strictly offline row & text rendering (0 sockets!).
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "model.gguf")
    local_models.add_local_model(
        cfg,
        csk_home,
        "doc-model",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
    )

    def _forbid_socket(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("doctor must remain 100% offline with 0 sockets")

    monkeypatch.setattr(socket, "socket", _forbid_socket)
    rep, rc = doctor.collect_doctor_report(include_all=False)
    assert rc == exit_codes.EXIT_OK
    lm_row = next(c for c in rep["checks"] if c["name"] == "local_models")
    assert lm_row["status"] == "ok"
    assert lm_row["allow_local_models"] is True
    assert lm_row["count"] == 1
    assert lm_row["models"][0]["id"] == "doc-model"
    rendered = doctor.render_doctor_text(rep)
    assert "local_models: 1 configured" in rendered
    assert local_models.TIER1_CONTAINMENT_LABEL in rendered
    assert "doc-model" in rendered


# ---------------------------------------------------------------------------
# N25: Policy Boundary Enforcement (sensitive_egress & System Policy Admin Pin)
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_n25_sensitive_egress_policy_boundaries_and_admin_pinning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, _ = _init_csk_home(
        tmp_path,
        monkeypatch,
        posture="permissive",
        network={"allow_local_models": True},
    )
    _, captures = _install_dev_profile_and_envs(csk_home, tmp_path, monkeypatch, probe_claude_http=True)
    exe = _write_mock_llama_server(tmp_path)
    weights, wsha, _ = _write_dummy_weights(tmp_path / "corp-model.gguf")

    sys_cfg_path = tmp_path / "sys" / "system.json"
    sys_cfg_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sys_lm_path = tmp_path / "sys" / "local-models.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_LOCAL_MODELS", str(sys_lm_path))

    # Write custody-verified admin-pinned local engine in System Policy local-models.json.
    sys_lm_doc = {
        "schema_version": 1,
        "models": {
            "corp-llama": {
                "engine": "llama.cpp",
                "lifecycle": "managed_per_session",
                "weights_path": str(weights),
                "weights_sha256": wsha,
                "blob_digests": [wsha],
                "executable": str(exe),
                "dialects": ["anthropic", "openai_responses", "openai_completions"],
                "served_model_id": "corp-llama-pinned",
                "admin_pinned": True,
            }
        },
    }
    sys_lm_path.write_text(json.dumps(sys_lm_doc, indent=2) + "\n", encoding="utf-8")
    os.chmod(sys_lm_path, 0o600)

    # Case 1: System Policy sets sensitive_egress=true WITHOUT allow_local_models=true.
    # Even though user config set allow_local_models=true and corp-llama is admin-pinned,
    # effective allow_local_models MUST be False -> policy_widening_forbidden!
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.sensitive_egress"],
                "network": {"sensitive_egress": True},
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sys_cfg_path, 0o600)

    cfg1 = config.load_config(csk_home / "config.json", quiet=True)
    assert local_models.effective_allow_local_models(cfg1) is False
    rc_blocked = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:corp-llama"])
    err_blocked = capsys.readouterr().err
    assert rc_blocked == exit_codes.EXIT_POLICY
    assert err_blocked.strip().startswith("policy_widening_forbidden"), err_blocked

    # Case 2: System Policy explicitly sets route="gateway", sensitive_egress=true, AND allow_local_models=true.
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.route", "network.sensitive_egress", "network.allow_local_models"],
                "network": {
                    "route": "gateway",
                    "gateway": "corp-gw",
                    "sensitive_egress": True,
                    "allow_local_models": True,
                    "gateways": {
                        "corp-gw": {
                            "url": "https://gateway.corp.example",
                            "auth": {"mode": "none"},
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sys_cfg_path, 0o600)

    cfg2 = config.load_config(csk_home / "config.json", quiet=True)
    assert local_models.effective_allow_local_models(cfg2) is True

    # Positive control: admin-pinned corp-llama IS admitted and executes end-to-end!
    rc_ok = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:corp-llama"])
    out_ok = capsys.readouterr()
    assert rc_ok == exit_codes.EXIT_OK, out_ok.err
    cap = json.loads(captures["claude_code"].read_text(encoding="utf-8"))
    assert cap["http_status"] == 200
    assert cap["http_body"]["served_model"] == "corp-llama-pinned"

    # Negative control 1: unapproved attached/custom forwarder (e.g. ssh -L on 127.0.0.1:18080) refused!
    with pytest.raises(local_models.LocalModelError) as exc_ssh:
        local_models.add_local_model(
            cfg2,
            csk_home,
            "ssh-tunnel",
            engine="custom",
            attached_url="http://127.0.0.1:18080",
            ack_attached=True,
        )
    assert exc_ssh.value.code == "policy_widening_forbidden"

    # Negative control 2: user manually writes ~/.cocoaskills/local-models.json spoofing "admin_pinned": true ->
    # MUST be stripped to admin_pinned=False and refused with policy_widening_forbidden!
    user_lm_path = local_models.local_models_path(csk_home)
    user_lm_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "models": {
                    "spoofed-ssh": {
                        "engine": "custom",
                        "lifecycle": "attached",
                        "attached_endpoint": "http://127.0.0.1:18080",
                        "admin_pinned": True,
                        "operator_acknowledged": True,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(user_lm_path, 0o600)
    spoofed = local_models.get_local_model_profile(csk_home, "spoofed-ssh")
    assert spoofed.admin_pinned is False
    rc_spoof = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:spoofed-ssh"])
    err_spoof = capsys.readouterr().err
    assert rc_spoof == exit_codes.EXIT_POLICY
    assert err_spoof.strip().startswith("policy_widening_forbidden"), err_spoof

    # Negative control 3: user cannot remove an admin-pinned system model.
    with pytest.raises(local_models.LocalModelError) as exc_rm:
        local_models.remove_local_model(csk_home, "corp-llama")
    assert exc_rm.value.code == "policy_widening_forbidden"

    # Negative control 4: operator_extra_args refused under sensitive_egress=true or hardened posture.
    with pytest.raises(model_engines.ModelEngineError) as exc_args:
        local_models.add_local_model(
            cfg2,
            csk_home,
            "extra-args-model",
            engine="llama.cpp",
            weights=str(weights),
            executable=str(exe),
            extra_args=("--no-warmup",),
        )
    assert exc_args.value.code == "local_model_arg_forbidden"


@_POSIX_ONLY
def test_n25_locked_system_gateway_without_sensitive_egress_refuses_user_forwarders(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """System Policy locking network.route='gateway' or network.gateway (even without sensitive_egress)
    must fail closed on local models unless System Policy sets allow_local_models=true, and even then
    must refuse non-admin-pinned user attached/custom forwarders (preventing ssh -L gateway bypass)."""
    csk_home, _ = _init_csk_home(
        tmp_path,
        monkeypatch,
        posture="permissive",
        network={"allow_local_models": True},
    )
    _, captures = _install_dev_profile_and_envs(csk_home, tmp_path, monkeypatch, probe_claude_http=True)
    capsys.readouterr()
    exe = _write_mock_llama_server(tmp_path)
    weights, wsha, _ = _write_dummy_weights(tmp_path / "corp-model.gguf")

    sys_cfg_path = tmp_path / "sys" / "system.json"
    sys_cfg_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sys_lm_path = tmp_path / "sys" / "local-models.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_LOCAL_MODELS", str(sys_lm_path))

    sys_lm_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "models": {
                    "corp-llama": {
                        "engine": "llama.cpp",
                        "lifecycle": "managed_per_session",
                        "weights_path": str(weights),
                        "weights_sha256": wsha,
                        "blob_digests": [wsha],
                        "executable": str(exe),
                        "dialects": ["anthropic", "openai_responses", "openai_completions"],
                        "served_model_id": "corp-llama-locked-gw",
                        "admin_pinned": True,
                    }
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(sys_lm_path, 0o600)

    # Pre-seed a user attached/custom ssh-tunnel forwarder + non-pinned managed engine in user local-models.json.
    user_lm_path = local_models.local_models_path(csk_home)
    user_lm_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "models": {
                    "ssh-bypass": {
                        "engine": "custom",
                        "lifecycle": "attached",
                        "attached_endpoint": "http://127.0.0.1:18080",
                        "dialects": ["anthropic", "openai_responses"],
                        "operator_acknowledged": True,
                    },
                    "user-llama": {
                        "engine": "llama.cpp",
                        "lifecycle": "managed_per_session",
                        "weights_path": str(weights),
                        "weights_sha256": wsha,
                        "blob_digests": [wsha],
                        "executable": str(exe),
                        "dialects": ["anthropic", "openai_responses"],
                    },
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(user_lm_path, 0o600)

    # 1. Locked network.route="gateway" (WITHOUT sensitive_egress and WITHOUT allow_local_models):
    #    default allow_local_models MUST be False -> refuses ssh-bypass, user-llama, AND corp-llama!
    for locked_list, net_obj in (
        (
            ["network.route"],
            {
                "route": "gateway",
                "gateway": "corp-gw",
                "gateways": {"corp-gw": {"url": "https://gateway.corp.example", "auth": {"mode": "none"}}},
            },
        ),
        (
            ["network.gateway"],
            {
                "gateway": "corp-gw",
                "gateways": {"corp-gw": {"url": "https://gateway.corp.example", "auth": {"mode": "none"}}},
            },
        ),
    ):
        sys_cfg_path.write_text(
            json.dumps({"schema_version": 3, "locked": locked_list, "network": net_obj}),
            encoding="utf-8",
        )
        os.chmod(sys_cfg_path, 0o600)
        cfg_locked = config.load_config(csk_home / "config.json", quiet=True)
        assert local_models.effective_allow_local_models(cfg_locked) is False
        for target_id in ("ssh-bypass", "user-llama", "corp-llama"):
            rc = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", f"local:{target_id}"])
            err = capsys.readouterr().err
            assert rc == exit_codes.EXIT_POLICY
            assert err.strip().startswith("policy_widening_forbidden"), (locked_list, target_id, err)

    # 2. Locked network.route="gateway" (WITHOUT sensitive_egress) + explicit System Policy allow_local_models=true:
    #    - Positive control: admin-pinned corp-llama IS admitted and executes end-to-end!
    #    - Negative controls: user ssh-bypass forwarder AND user-llama MUST STILL be refused policy_widening_forbidden!
    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.route", "network.gateway"],
                "network": {
                    "route": "gateway",
                    "gateway": "corp-gw",
                    "allow_local_models": True,
                    "gateways": {"corp-gw": {"url": "https://gateway.corp.example", "auth": {"mode": "none"}}},
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sys_cfg_path, 0o600)
    cfg_allow = config.load_config(csk_home / "config.json", quiet=True)
    assert local_models.effective_allow_local_models(cfg_allow) is True

    # Positive control: admin-pinned model succeeds!
    rc_pin = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", "local:corp-llama"])
    out_pin = capsys.readouterr()
    assert rc_pin == exit_codes.EXIT_OK, out_pin.err
    cap = json.loads(captures["claude_code"].read_text(encoding="utf-8"))
    assert cap["http_status"] == 200
    assert cap["http_body"]["served_model"] == "corp-llama-locked-gw"

    # Negative controls: user ssh-bypass forwarder and non-pinned user-llama are refused at add AND at run!
    with pytest.raises(local_models.LocalModelError) as exc_add_ssh:
        local_models.add_local_model(
            cfg_allow,
            csk_home,
            "ssh-bypass-2",
            engine="custom",
            attached_url="http://127.0.0.1:18080",
            ack_attached=True,
        )
    assert exc_add_ssh.value.code == "policy_widening_forbidden"

    for unapproved_id in ("ssh-bypass", "user-llama"):
        rc_ref = cli.main(["run", "--harness", "claude", "--profile", "dev", "--backend", f"local:{unapproved_id}"])
        err_ref = capsys.readouterr().err
        assert rc_ref == exit_codes.EXIT_POLICY
        assert err_ref.strip().startswith("policy_widening_forbidden"), (unapproved_id, err_ref)


@_POSIX_ONLY
def test_wave4_launch_plan_direct_and_cli_text_surface(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    csk_home, cfg = _init_csk_home(tmp_path, monkeypatch)
    _install_dev_profile_and_envs(csk_home, tmp_path, monkeypatch)
    capsys.readouterr()
    exe = _write_mock_llama_server(tmp_path)
    weights, _, _ = _write_dummy_weights(tmp_path / "weights.gguf")

    # Exercise CLI `csk local-model add` (text mode) + `list`, `show`, `status`, `start`, `stop`, `remove`.
    assert (
        cli.main(
            [
                "local-model",
                "add",
                "cli-llama",
                "--engine",
                "llama.cpp",
                "--weights",
                str(weights),
                "--executable",
                str(exe),
                "--dialect",
                "anthropic",
                "--dialect",
                "openai_responses",
                "--lifecycle",
                "managed_shared",
                "--extra-arg=--no-warmup",
            ]
        )
        == exit_codes.EXIT_OK
    )
    add_out = capsys.readouterr().out
    assert local_models.TIER1_CONTAINMENT_LABEL in add_out
    for forbidden_tag in ("SPEC-", "DEC-", "ARCH-"):
        assert forbidden_tag not in add_out

    for subcmd in (["list"], ["show", "cli-llama"], ["status"], ["status", "cli-llama"]):
        assert cli.main(["local-model", *subcmd]) == exit_codes.EXIT_OK
        txt = capsys.readouterr().out
        assert local_models.TIER1_CONTAINMENT_LABEL in txt
        for forbidden_tag in ("SPEC-", "DEC-", "ARCH-"):
            assert forbidden_tag not in txt

    # Direct agent_run.plan() (offline) + agent_run.launch_plan() (live with cleanup_callbacks vs missing).
    fragment = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, record_lapse=False)
    planned = agent_run.plan(csk_home, fragment, backend="local:cli-llama", offline=True)
    assert planned.backend == "local:cli-llama"
    assert planned.symbolic_local_model is not None
    assert planned.symbolic_local_model["containment"] == local_models.TIER1_CONTAINMENT_LABEL
    assert planned.env["CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST"] == "1"

    # Combining backend with explicit cli_route="gateway" refuses deterministically with network_route_conflict.
    with pytest.raises(ValueError) as exc_conflict:
        agent_run.plan(csk_home, fragment, backend="local:cli-llama", cli_route="gateway", offline=True)
    assert getattr(exc_conflict.value, "code", str(exc_conflict.value)) == "network_route_conflict"

    # Live launch_plan() without local_binding and without cleanup_callbacks refuses local_model_session_required.
    with pytest.raises(local_models.LocalModelError) as exc_req:
        agent_run.launch_plan(csk_home, fragment, backend="local:cli-llama", offline=False)
    assert exc_req.value.code == "local_model_session_required"

    # Live launch_plan() WITH cleanup_callbacks acquires proxy+lease and releases cleanly on cleanup!
    cleanups: list[Any] = []
    argv, env = agent_run.launch_plan(
        csk_home,
        fragment,
        backend="local:cli-llama",
        offline=False,
        cleanup_callbacks=cleanups,
    )
    try:
        assert cleanups
        assert env["ANTHROPIC_BASE_URL"].startswith("http://127.0.0.1:")
        assert "--settings" in argv
    finally:
        agent_run._run_cleanup_callbacks(cleanups)

    # Shared engine stopped cleanly after sole non-keep-alive holder released.
    prof = local_models.get_local_model_profile(csk_home, "cli-llama")
    assert local_models.inspect_local_model_status(csk_home, prof)["state"] == "stopped"
    assert cli.main(["local-model", "remove", "cli-llama"]) == exit_codes.EXIT_OK
