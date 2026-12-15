"""Batch 4 remediation regression tests: FIX-15, FIX-42, and FIX-43.

Covers deterministic positive and negative controls for:
- FIX-15: Automatic transitive shared-library closure discovery (real ELF via gcc
  on Linux, macOS otool LC_RPATH/@rpath/@loader_path/@executable_path, Windows
  sibling .dll), closures/<sha256>/{bin,lib} layout with st_nlink == 1, full
  post-verification on creation and reuse (tampering/planting/hardlinking a
  closure lib fails closed), and script/non-native engine refusal in hardened.
- FIX-42: CAS-reuse Root 5 journal + _registry-lock blob re-verification,
  managed_per_session Root 3 registration under _registry lock BEFORE engine
  spawn, and real create_staging_dir() stg-<hex>.json GC protection without
  hashing .part files + concurrent FileNotFoundError teardown tolerance (N23).
- FIX-43: Full ancestor custody walk (world-writable/untrusted intermediate dirs
  and symlinks; Homebrew root:admin support), per-UID /tmp/csk-r-<uid> short UDS
  (and deleted allocate_short_uds_path + 0o077 UDS re-attach mode check),
  loopback TCP listener PID/UID verification, VLLM_API_KEY + offline env +
  absolute weights + hardened/sensitive_egress refusal of mlx-lm/vllm/ollama,
  hardened expected_closure_sha256 & root/admin-owned admin_pinned exe,
  enforce_local_model_policy before closure copy, managed_shared (policy, argv,
  posture) reuse fingerprint, unlocked allow_local_models=false (false_wins),
  programmatic local_binding admin_pinned check, Codex -c model= &
  CSK_LOCAL_MODEL_KEY, Claude auth/proxy scrubbing + ANTHROPIC_SMALL_FAST_MODEL,
  and LocalModelProxyServer x-api-key stripping.
"""
from __future__ import annotations

import dataclasses
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from csk import (
    agent_env,
    agent_run,
    cli,
    config,
    exit_codes,
    gateway_connect,
    local_models,
    model_backend,
    model_engines,
    model_fetchers,
    protocol_json,
)


def _elf_stub(extra: bytes = b"") -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64 + extra


def _macho_stub(extra: bytes = b"") -> bytes:
    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + extra


def _pe_stub(extra: bytes = b"") -> bytes:
    return b"MZ" + b"\x00" * 62 + extra


def _native_stub(extra: bytes = b"") -> bytes:
    if sys.platform == "darwin":
        return _macho_stub(extra)
    if sys.platform == "win32":
        return _pe_stub(extra)
    return _elf_stub(extra)


def _write_exec(path: Path, body: bytes, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def _write_key(path: Path, key: str = "engine-key-0123456789abcdef0123456789abcdef") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def _init_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    posture: str = "permissive",
    network: dict[str, Any] | None = None,
    catalogs: dict[str, Any] | None = None,
) -> tuple[Path, config.GlobalConfig]:
    user_home = tmp_path / "user-home"
    user_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(user_home, 0o700)
    monkeypatch.setenv("HOME", str(user_home))
    monkeypatch.setenv("USERPROFILE", str(user_home))
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(csk_home, 0o700)
    skills_root = tmp_path / "skills"
    skills_root.mkdir(parents=True, exist_ok=True)
    cfg_path = csk_home / "config.json"
    doc: dict[str, Any] = {
        "schema_version": 10,
        "security_posture": posture,
        "skills_root": str(skills_root),
        "projects": {},
        "network": network or {},
        "catalogs": catalogs or {},
    }
    cfg_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(cfg_path, 0o600)
    monkeypatch.setenv("CSK_CONFIG", str(cfg_path))
    monkeypatch.delenv("CSK_SYSTEM_CONFIG", raising=False)
    monkeypatch.delenv("CSK_SYSTEM_LOCAL_MODELS", raising=False)
    return csk_home, config.load_config(cfg_path, quiet=True)


# ---------------------------------------------------------------------------
# FIX-15: Hardened Dylib Closure Discovery, Layout, Reuse Verification & Script Refusal
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("gcc") is None,
    reason="requires Linux + gcc to compile real ELF binary with transitive shared libraries",
)
def test_fix15_real_elf_transitive_dylib_closure_discovery_execution_and_tamper_detection(
    tmp_path: Path,
) -> None:
    csk_home = tmp_path / "csk"
    src_root = tmp_path / "orig-app"
    src_bin_dir = src_root / "bin"
    src_lib_dir = src_root / "lib"
    src_bin_dir.mkdir(mode=0o755, parents=True)
    src_lib_dir.mkdir(mode=0o755, parents=True)

    leaf_c = tmp_path / "leaf.c"
    leaf_c.write_text("int leaf_val(void) { return 42; }\n", encoding="utf-8")
    leaf_so = src_lib_dir / "libleaf.so"
    subprocess.run(
        ["gcc", "-shared", "-fPIC", str(leaf_c), "-o", str(leaf_so)],
        check=True,
    )

    mid_c = tmp_path / "mid.c"
    mid_c.write_text(
        "extern int leaf_val(void);\nint mid_val(void) { return leaf_val() + 1; }\n",
        encoding="utf-8",
    )
    mid_so = src_lib_dir / "libmid.so"
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            str(mid_c),
            f"-L{src_lib_dir}",
            "-lleaf",
            "-Wl,-rpath,$ORIGIN",
            "-o",
            str(mid_so),
        ],
        check=True,
    )

    main_c = tmp_path / "main.c"
    main_c.write_text(
        "extern int mid_val(void);\nint main(void) { return mid_val() == 43 ? 0 : 7; }\n",
        encoding="utf-8",
    )
    orig_exe = src_bin_dir / "fake-llama"
    subprocess.run(
        [
            "gcc",
            str(main_c),
            f"-L{src_lib_dir}",
            "-lmid",
            "-Wl,-rpath,$ORIGIN/../lib",
            "-o",
            str(orig_exe),
        ],
        check=True,
    )

    # Automatic transitive discovery WITHOUT hand-feeding extra_files!
    _, closure_sha, members = model_engines.compute_executable_closure_sha256(orig_exe)
    assert set(members.keys()) == {"lib/libleaf.so", "lib/libmid.so"}

    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf-bytes")
    key_file = _write_key(tmp_path / "engine.key")

    cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=orig_exe,
        weights_path=weights,
        served_model_id="local-elf",
        csk_home=csk_home,
        instance_id="inst-elf",
        api_key_file=key_file,
        posture="hardened",
        expected_closure_sha256=closure_sha,
        base_env={
            "PATH": "/usr/bin:/bin",
            "LD_PRELOAD": "/tmp/evil-preload.so",
            "LD_LIBRARY_PATH": "/tmp/evil-lib",
        },
        platform_name="linux",
    )
    assert cmd.closure_dir == csk_home / "models" / "closures" / closure_sha
    assert cmd.executable_path == cmd.closure_dir / "bin" / "fake-llama"
    closure_lib = cmd.closure_dir / "lib"
    assert (closure_lib / "libmid.so").is_file()
    assert (closure_lib / "libleaf.so").is_file()
    assert stat.S_IMODE(cmd.executable_path.lstat().st_mode) == 0o700
    assert cmd.executable_path.lstat().st_nlink == 1
    assert stat.S_IMODE((closure_lib / "libleaf.so").lstat().st_mode) == 0o700
    assert (closure_lib / "libleaf.so").lstat().st_nlink == 1
    assert "LD_PRELOAD" not in cmd.env
    assert cmd.env["LD_LIBRARY_PATH"] == str(closure_lib)

    # Reuse via original path passes while intact.
    reused_orig = model_engines.prepare_executable_closure(
        orig_exe,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=closure_sha,
    )
    assert reused_orig.launch_executable == cmd.executable_path

    # Tamper a discovered library in closures/<sha>/lib/ while orig_exe is STILL intact:
    # reusing from orig_exe MUST fail closed instead of silently overwriting tampering!
    orig_leaf_bytes = (closure_lib / "libleaf.so").read_bytes()
    (closure_lib / "libleaf.so").write_bytes(orig_leaf_bytes[:-1] + bytes([orig_leaf_bytes[-1] ^ 0xFF]))
    os.chmod(closure_lib / "libleaf.so", 0o700)
    with pytest.raises(model_engines.ModelEngineError) as exc_reuse_orig:
        model_engines.prepare_executable_closure(
            orig_exe,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=closure_sha,
        )
    assert exc_reuse_orig.value.code == "local_model_closure_mismatch"

    # Reusing directly from closures/<sha>/bin/fake-llama ALSO detects lib tampering!
    with pytest.raises(model_engines.ModelEngineError) as exc_reuse_bin:
        model_engines.prepare_executable_closure(
            cmd.executable_path,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=closure_sha,
        )
    assert exc_reuse_bin.value.code == "local_model_closure_mismatch"

    # Restore libleaf.so, then delete the ENTIRE original source dirs and prove the
    # materialized closure binary actually executes using ONLY closures/<sha>/lib/!
    (closure_lib / "libleaf.so").write_bytes(orig_leaf_bytes)
    os.chmod(closure_lib / "libleaf.so", 0o700)
    shutil.rmtree(src_lib_dir)
    shutil.rmtree(src_bin_dir)

    reverified = model_engines.prepare_executable_closure(
        cmd.executable_path,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=closure_sha,
    )
    assert reverified.lib_dir == closure_lib
    proc = subprocess.run([str(cmd.executable_path)], env=cmd.env, check=False)
    assert proc.returncode == 0

    # Planting an extra rogue library in closures/<sha>/lib/ fails closed on reuse!
    rogue_so = closure_lib / "librogue.so"
    rogue_so.write_bytes(b"evil")
    os.chmod(rogue_so, 0o700)
    with pytest.raises(model_engines.ModelEngineError) as exc_rogue:
        model_engines.prepare_executable_closure(
            cmd.executable_path,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=closure_sha,
        )
    assert exc_rogue.value.code == "local_model_closure_mismatch"
    rogue_so.unlink()

    # Hardlinking a closure library (st_nlink == 2) fails closed on reuse!
    hardlink_alias = tmp_path / "hardlink-mid.so"
    os.link(closure_lib / "libmid.so", hardlink_alias)
    try:
        with pytest.raises(model_engines.ModelEngineError) as exc_hl:
            model_engines.prepare_executable_closure(
                cmd.executable_path,
                csk_home=csk_home,
                posture="hardened",
                expected_closure_sha256=closure_sha,
            )
        assert exc_hl.value.code == "local_model_closure_mismatch"
    finally:
        hardlink_alias.unlink(missing_ok=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX executable script checks")
def test_fix15_refuses_script_and_non_native_engines_in_hardened(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg_hard = _init_home(tmp_path, monkeypatch, posture="hardened")
    script_exe = _write_exec(tmp_path / "bin" / "script-llama", b"#!/bin/sh\nexit 0\n")
    text_exe = _write_exec(tmp_path / "bin" / "plain-text-llama", b"not a native binary\n")
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")
    key_file = _write_key(tmp_path / "engine.key")

    # Positive control: script engine works in standard posture.
    std_closure = model_engines.prepare_executable_closure(
        script_exe,
        csk_home=csk_home,
        posture="standard",
    )
    assert std_closure.copied_into_closure is False
    assert std_closure.launch_executable == script_exe.resolve()

    # Negative controls: #! script AND non-native text refused in hardened posture!
    for bad_exe in (script_exe, text_exe):
        with pytest.raises(model_engines.ModelEngineError) as exc_prep:
            model_engines.prepare_executable_closure(
                bad_exe,
                csk_home=csk_home,
                posture="hardened",
            )
        assert exc_prep.value.code == "local_model_executable_untrusted"

        with pytest.raises(model_engines.ModelEngineError) as exc_add:
            local_models.add_local_model(
                cfg_hard,
                csk_home,
                "bad-script",
                engine="llama.cpp",
                weights=str(weights),
                executable=str(bad_exe),
            )
        assert exc_add.value.code == "local_model_executable_untrusted"

        with pytest.raises(model_engines.ModelEngineError) as exc_cmp:
            model_engines.compile_engine_command(
                engine="llama.cpp",
                executable=bad_exe,
                weights_path=weights,
                served_model_id="demo",
                csk_home=csk_home,
                instance_id="inst-bad",
                api_key_file=key_file,
                posture="hardened",
                expected_closure_sha256="a" * 64,
            )
        assert exc_cmp.value.code == "local_model_executable_untrusted"


def test_fix15_darwin_otool_and_windows_dll_closure_discovery(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk"
    mac_root = tmp_path / "mac-app"
    mac_bin = _write_exec(mac_root / "bin" / "llama-server", _macho_stub(b"bin"))
    mac_lib1 = _write_exec(mac_root / "lib" / "libggml.dylib", _macho_stub(b"ggml"), mode=0o755)
    mac_lib2 = _write_exec(mac_root / "lib" / "libggml-metal.dylib", _macho_stub(b"metal"), mode=0o755)
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")
    key_file = _write_key(tmp_path / "k.key")

    def _fake_otool(argv: Any, _timeout: float) -> tuple[int, str, str]:
        flag = argv[1]
        target = Path(argv[2]).resolve()
        if flag == "-l":
            if target == mac_bin.resolve():
                return 0, "Load command 12\n  cmd LC_RPATH\n  cmdsize 40\n  path @executable_path/../lib (offset 12)\n", ""
            return 0, "", ""
        if flag == "-D":
            if target == mac_lib1.resolve():
                return 0, f"{target}:\n@rpath/libggml.dylib\n", ""
            if target == mac_lib2.resolve():
                return 0, f"{target}:\n@loader_path/libggml-metal.dylib\n", ""
            return 0, f"{target}:\n", ""
        if flag == "-L":
            if target == mac_bin.resolve():
                return (
                    0,
                    f"{target}:\n"
                    "\t@rpath/libggml.dylib (compatibility version 0.0.0, current version 0.0.0)\n"
                    "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.0.0)\n"
                    "\t/System/Library/Frameworks/Metal.framework/Versions/A/Metal (compatibility version 1.0.0)\n",
                    "",
                )
            if target == mac_lib1.resolve():
                return (
                    0,
                    f"{target}:\n"
                    "\t@rpath/libggml.dylib (compatibility version 0.0.0, current version 0.0.0)\n"
                    "\t@loader_path/libggml-metal.dylib (compatibility version 0.0.0, current version 0.0.0)\n"
                    "\t/usr/lib/libc++.1.dylib (compatibility version 1.0.0)\n",
                    "",
                )
            if target == mac_lib2.resolve():
                return (
                    0,
                    f"{target}:\n"
                    "\t@loader_path/libggml-metal.dylib (compatibility version 0.0.0, current version 0.0.0)\n"
                    "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n",
                    "",
                )
        return 1, "", f"unexpected otool invocation: {argv}"

    _, mac_sha, mac_members = model_engines.compute_executable_closure_sha256(
        mac_bin,
        platform_name="darwin",
        run_cmd=_fake_otool,
    )
    assert set(mac_members.keys()) == {"lib/libggml.dylib", "lib/libggml-metal.dylib"}

    mac_cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=mac_bin,
        weights_path=weights,
        served_model_id="mac-model",
        csk_home=csk_home,
        instance_id="inst-mac",
        api_key_file=key_file,
        posture="hardened",
        expected_closure_sha256=mac_sha,
        base_env={"PATH": "/usr/bin:/bin", "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"},
        platform_name="darwin",
        dep_cmd_runner=_fake_otool,
    )
    assert mac_cmd.closure_dir is not None
    assert (mac_cmd.closure_dir / "lib" / "libggml.dylib").read_bytes() == mac_lib1.read_bytes()
    assert (mac_cmd.closure_dir / "lib" / "libggml-metal.dylib").read_bytes() == mac_lib2.read_bytes()
    assert "DYLD_INSERT_LIBRARIES" not in mac_cmd.env
    assert mac_cmd.env["DYLD_LIBRARY_PATH"] == str(mac_cmd.closure_dir / "lib")

    # Negative control: unresolved @rpath fails closed!
    def _broken_otool(argv: Any, _timeout: float) -> tuple[int, str, str]:
        if argv[1] == "-l":
            return 0, "", ""
        if argv[1] == "-D":
            return 0, f"{argv[2]}:\n", ""
        return 0, f"{argv[2]}:\n\t@rpath/libmissing.dylib (compatibility version 0.0.0)\n", ""

    with pytest.raises(model_engines.ModelEngineError) as exc_unres:
        model_engines.compute_executable_closure_sha256(
            mac_bin,
            platform_name="darwin",
            run_cmd=_broken_otool,
        )
    assert exc_unres.value.code == "local_model_executable_untrusted"

    # Windows sibling .dll discovery materializes DLLs inside bin/ alongside .exe (AppDir #2 precedence).
    win_dir = tmp_path / "win-app"
    win_bin = _write_exec(win_dir / "llama-server.exe", _pe_stub(b"exe"))
    win_dll = _write_exec(win_dir / "ggml.dll", _pe_stub(b"dll"), mode=0o644)
    _, win_sha, win_members = model_engines.compute_executable_closure_sha256(
        win_bin,
        platform_name="win32",
    )
    assert set(win_members.keys()) == {"bin/ggml.dll"}
    win_cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=win_bin,
        weights_path=weights,
        served_model_id="win-model",
        csk_home=csk_home,
        instance_id="inst-win",
        api_key_file=key_file,
        bind_port=45123,
        posture="hardened",
        expected_closure_sha256=win_sha,
        base_env={"PATH": "C:\\Windows\\System32"},
        platform_name="win32",
    )
    assert win_cmd.closure_dir is not None
    assert (win_cmd.closure_dir / "bin" / "ggml.dll").read_bytes() == win_dll.read_bytes()
    assert not (win_cmd.closure_dir / "lib").exists()
    assert win_cmd.env["PATH"] == "C:\\Windows\\System32"


@pytest.mark.skipif(
    sys.platform != "darwin" or shutil.which("clang") is None,
    reason="real clang Mach-O @rpath .dylib closure test requires macOS with clang",
)
def test_fix15_real_clang_macho_rpath_dylib_closure_discovery_and_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Compile real Mach-O binary + transitive @rpath .dylibs with clang and prove hardened closure & tamper detection."""
    clang = shutil.which("clang")
    assert clang is not None
    csk_home, _ = _init_home(tmp_path, monkeypatch, posture="hardened")

    src_bin_dir = tmp_path / "mac-src" / "bin"
    src_lib_dir = tmp_path / "mac-src" / "lib"
    src_bin_dir.mkdir(mode=0o700, parents=True)
    src_lib_dir.mkdir(mode=0o700, parents=True)

    leaf_c = tmp_path / "leaf.c"
    mid_c = tmp_path / "mid.c"
    main_c = tmp_path / "main.c"
    leaf_c.write_text("int leaf_val(void) { return 42; }\n", encoding="utf-8")
    mid_c.write_text("int leaf_val(void); int mid_val(void) { return leaf_val() + 1; }\n", encoding="utf-8")
    main_c.write_text("int mid_val(void); int main(void) { return mid_val() == 43 ? 0 : 1; }\n", encoding="utf-8")

    leaf_dylib = src_lib_dir / "libleaf.dylib"
    mid_dylib = src_lib_dir / "libmid.dylib"
    orig_exe = src_bin_dir / "fake-llama"

    subprocess.run(
        [
            clang,
            "-dynamiclib",
            "-install_name",
            "@rpath/libleaf.dylib",
            "-o",
            str(leaf_dylib),
            str(leaf_c),
        ],
        check=True,
    )
    subprocess.run(
        [
            clang,
            "-dynamiclib",
            "-install_name",
            "@rpath/libmid.dylib",
            "-o",
            str(mid_dylib),
            str(mid_c),
            "-L",
            str(src_lib_dir),
            "-lleaf",
            "-Wl,-rpath,@loader_path",
        ],
        check=True,
    )
    subprocess.run(
        [
            clang,
            "-o",
            str(orig_exe),
            str(main_c),
            "-L",
            str(src_lib_dir),
            "-lmid",
            "-Wl,-rpath,@executable_path/../lib",
        ],
        check=True,
    )
    for p in (leaf_dylib, mid_dylib, orig_exe):
        os.chmod(p, 0o755)

    # 1. Real otool discovers BOTH transitive @rpath dylibs.
    _, closure_sha, members = model_engines.compute_executable_closure_sha256(orig_exe)
    assert set(members.keys()) == {"lib/libleaf.dylib", "lib/libmid.dylib"}

    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"GGUF-macho-test")
    key_file = _write_key(tmp_path / "engine.key")

    cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=orig_exe,
        weights_path=weights,
        served_model_id="macho-model",
        csk_home=csk_home,
        instance_id="inst-macho",
        api_key_file=key_file,
        posture="hardened",
        expected_closure_sha256=closure_sha,
        base_env={"PATH": "/usr/bin:/bin", "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib"},
    )
    assert cmd.closure_dir is not None
    closure_lib = cmd.closure_dir / "lib"
    assert (closure_lib / "libleaf.dylib").read_bytes() == leaf_dylib.read_bytes()
    assert (closure_lib / "libmid.dylib").read_bytes() == mid_dylib.read_bytes()
    assert "DYLD_INSERT_LIBRARIES" not in cmd.env
    assert cmd.env["DYLD_LIBRARY_PATH"] == str(closure_lib)

    # 2. Tampering a materialized closure dylib MUST fail closed on reuse!
    orig_leaf_bytes = (closure_lib / "libleaf.dylib").read_bytes()
    (closure_lib / "libleaf.dylib").write_bytes(orig_leaf_bytes[:-1] + bytes([orig_leaf_bytes[-1] ^ 0xFF]))
    os.chmod(closure_lib / "libleaf.dylib", 0o700)
    with pytest.raises(model_engines.ModelEngineError) as exc_tamper:
        model_engines.prepare_executable_closure(
            cmd.executable_path,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=closure_sha,
        )
    assert exc_tamper.value.code == "local_model_closure_mismatch"

    # 3. Restore dylib, delete original sources, and prove materialized Mach-O executes cleanly from closure.
    (closure_lib / "libleaf.dylib").write_bytes(orig_leaf_bytes)
    os.chmod(closure_lib / "libleaf.dylib", 0o700)
    shutil.rmtree(src_lib_dir)
    shutil.rmtree(src_bin_dir)

    reverified = model_engines.prepare_executable_closure(
        cmd.executable_path,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=closure_sha,
    )
    assert reverified.lib_dir == closure_lib
    proc = subprocess.run([str(cmd.executable_path)], env=cmd.env, check=False)
    assert proc.returncode == 0


# ---------------------------------------------------------------------------
# FIX-42: Atomic 5-Root GC Protection
# ---------------------------------------------------------------------------


def test_fix42_cas_reuse_journal_and_registry_lock_blob_reverification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _ = _init_home(tmp_path, monkeypatch, posture="permissive")
    exe = _write_exec(tmp_path / "llama-server", b"#!/bin/sh\nexit 0\n")
    src_dir = tmp_path / "mirror"
    src_dir.mkdir(mode=0o700)
    payload = b"GGUF-cas-reuse-payload-bytes" * 4
    art_file = src_dir / "demo.gguf"
    art_file.write_bytes(payload)
    art_sha = hashlib.sha256(payload).hexdigest()

    cdir = csk_home / "catalogs" / "corp"
    cdir.mkdir(mode=0o700, parents=True)
    (cdir / "catalog.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "id": "corp",
                "models": {
                    "demo": {
                        "engines": ["llama.cpp"],
                        "artifacts": [
                            {
                                "quantization": "q4_k_m",
                                "fetcher": "local_file",
                                "source": str(art_file),
                                "rel_path": "demo.gguf",
                                "sha256": art_sha,
                                "size": len(payload),
                            }
                        ],
                        "launch_presets": {
                            "low_mem": {"ctx_size": 4096},
                            "medium_ctx": {"ctx_size": 8192},
                            "max_context": {"ctx_size": 16384},
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    cfg_path = csk_home / "config.json"
    cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg_doc["catalogs"] = {"corp": {"url": "https://git.corp.example/cat.git", "commit": "a" * 40}}
    cfg_doc["network"] = {"local_file_allowed_roots": [str(src_dir)]}
    cfg_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
    cfg = config.load_config(cfg_path, quiet=True)

    # First install populates CAS.
    p1, reused1 = local_models.install_catalog_model(
        cfg, csk_home, "corp/demo", preset="low_mem", executable=str(exe), profile_id="demo-1"
    )
    assert reused1 is False

    # Second install reuses CAS, verifying Root 5 reuse journal exists before _registry save!
    journals_seen_under_lock: list[list[str]] = []
    real_load_sys = local_models.load_system_local_models

    def _spy_load_sys() -> dict[str, local_models.LocalModelProfile]:
        jdir = local_models.models_journals_dir(csk_home)
        if jdir.is_dir():
            journals_seen_under_lock.append(sorted(p.name for p in jdir.iterdir()))
        return real_load_sys()

    monkeypatch.setattr(local_models, "load_system_local_models", _spy_load_sys)
    p2, reused2 = local_models.install_catalog_model(
        cfg, csk_home, "corp/demo", preset="medium_ctx", executable=str(exe), profile_id="demo-2"
    )
    assert reused2 is True
    assert p2.weights_path == p1.weights_path
    assert any(any(name.startswith("reuse-") for name in snap) for snap in journals_seen_under_lock)
    # Journal is cleaned up in finally.
    assert list(local_models.models_journals_dir(csk_home).iterdir()) == []

    # Negative control: if CAS blob vanishes before _registry lock writes local-models.json,
    # install_catalog_model fails closed and NEVER writes a dangling profile!
    vanished = {"done": False}
    blob_path = local_models.cas_blob_path(csk_home, art_sha)

    def _unlink_before_save() -> dict[str, local_models.LocalModelProfile]:
        if not vanished["done"] and list(local_models.models_journals_dir(csk_home).iterdir()):
            vanished["done"] = True
            blob_path.unlink(missing_ok=True)
        return real_load_sys()

    monkeypatch.setattr(local_models, "load_system_local_models", _unlink_before_save)
    with pytest.raises(local_models.LocalModelError) as exc_vanish:
        local_models.install_catalog_model(
            cfg, csk_home, "corp/demo", preset="max_context", executable=str(exe), profile_id="demo-3"
        )
    assert exc_vanish.value.code == "local_model_store_untrusted"
    assert "demo-3" not in local_models.load_user_local_models(csk_home)
    assert list(local_models.models_journals_dir(csk_home).iterdir()) == []


def test_fix42_managed_per_session_writes_root3_under_registry_lock_before_spawn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_home(tmp_path, monkeypatch, posture="permissive")
    exe = _write_exec(tmp_path / "llama-server", b"#!/bin/sh\nexit 0\n")
    payload = b"per-session-root3-cas-blob"
    digest = hashlib.sha256(payload).hexdigest()
    model_fetchers.ModelCasStore(csk_home).ensure_layout()
    blobs_dir = local_models.cas_blobs_dir(csk_home)
    blob_path = blobs_dir / digest
    blob_path.write_bytes(payload)
    if os.name == "posix":
        os.chmod(blob_path, 0o600)

    profile = local_models.add_local_model(
        cfg,
        csk_home,
        "sess-guard",
        engine="llama.cpp",
        weights=str(blob_path),
        executable=str(exe),
        lifecycle="managed_per_session",
    )

    gc_result_during_spawn: list[dict[str, Any]] = []
    sess_files_before_spawn: list[list[str]] = []

    class _DummyProc:
        def __init__(self) -> None:
            self.pid = os.getpid()
            self.returncode = None

        def poll(self) -> int | None:
            return None

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            return 0

    def _spawn_checks_root3(argv: Any, env: Any, prof: Any, sock: Path | None, tcp: str | None) -> Any:
        del argv, env, prof, tcp
        sdir = local_models.sessions_state_dir(csk_home)
        sess_files_before_spawn.append(sorted(p.name for p in sdir.iterdir()) if sdir.is_dir() else [])
        # Remove profile from local-models.json and trigger GC DURING spawn!
        # Root 3 MUST already protect the CAS blob before the engine finishes starting!
        local_models.save_user_local_models(csk_home, {})
        gc_result_during_spawn.append(local_models.purge_unreferenced_blobs(csk_home, candidate_digests=(digest,)))
        if sock is not None and hasattr(socket, "AF_UNIX"):
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock))
            os.chmod(sock, 0o600)
            srv.listen(1)
            # Keep socket alive briefly; cleaned up by lease.release()
            _sockets.append(srv)
        return _DummyProc()

    _sockets: list[socket.socket] = []
    lease: local_models.LocalModelLease | None = None
    try:
        lease = local_models.acquire_local_model_lease(
            csk_home,
            profile,
            cfg,
            spawn_fn=_spawn_checks_root3,
            readiness_fn=lambda *_a: True,
        )
        assert sess_files_before_spawn and len(sess_files_before_spawn[0]) == 1
        assert gc_result_during_spawn[0]["purged"] == []
        assert digest in gc_result_during_spawn[0]["preserved"]
        assert any(lbl.startswith("managed_per_session:") for lbl in gc_result_during_spawn[0]["preserved"][digest])
        assert blob_path.is_file()
    finally:
        if lease is not None:
            # Don't signal our own PID in test cleanup.
            lease.engine_process = None
            lease.release()
        for s in _sockets:
            s.close()

    # Negative control: failed spawn cleans up the pre-written Root 3 session record!
    def _failing_spawn(*_a: Any) -> Any:
        raise local_models.LocalModelError("local_model_engine_unavailable", "boom")

    with pytest.raises(local_models.LocalModelError):
        local_models.acquire_local_model_lease(csk_home, profile, cfg, spawn_fn=_failing_spawn)
    assert list(local_models.sessions_state_dir(csk_home).iterdir()) == []


def test_fix42_n23_real_create_staging_dir_gc_no_part_hashing_and_enoent_tolerance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_home(tmp_path, monkeypatch, posture="permissive")
    exe = _write_exec(tmp_path / "llama-server", b"#!/bin/sh\nexit 0\n")
    payload = b"real-staging-gc-protected-blob"
    digest = hashlib.sha256(payload).hexdigest()
    model_fetchers.ModelCasStore(csk_home).ensure_layout()
    blobs_dir = local_models.cas_blobs_dir(csk_home)
    blob_path = blobs_dir / digest
    blob_path.write_bytes(payload)
    if os.name == "posix":
        os.chmod(blob_path, 0o600)

    local_models.add_local_model(
        cfg,
        csk_home,
        "staged-model",
        engine="llama.cpp",
        weights=str(blob_path),
        executable=str(exe),
    )

    # Create REAL staging layout via ModelCasStore.create_staging_dir() -> stg-<hex>.json + stg-<hex>/!
    store = model_fetchers.ModelCasStore(csk_home)
    spec = model_fetchers.FetchArtifactSpec.single(
        fetcher="https",
        source="https://models.corp.example/big.gguf",
        rel_path="big.gguf",
        expected_size=len(payload),
        expected_sha256=digest,
    )
    stage_id, stage_dir, meta_path = store.create_staging_dir(spec)
    assert meta_path == csk_home / "models" / "staging" / f"{stage_id}.json"

    # Plant a large >1MiB .part file inside stage_dir; GC MUST NOT hash .part files under _registry lock!
    part_file = stage_dir / ".big.gguf.part"
    part_file.write_bytes(b"\x00" * (1_200_000))

    def _forbid_hashing(_path: Path) -> tuple[str, int]:
        raise AssertionError("GC must NEVER hash .part files under _registry lock")

    monkeypatch.setattr(local_models, "_sha256_regular_file", _forbid_hashing)
    rep = local_models.remove_local_model(csk_home, "staged-model", purge_blobs=True)
    assert digest not in rep["purged_blobs"]
    assert digest in rep["preserved_blobs"]
    assert any(lbl == f"staging:{stage_id}.json" for lbl in rep["preserved_blobs"][digest])
    assert blob_path.is_file()

    # Concurrent staging teardown: FileNotFoundError mid-scan MUST be tolerated cleanly!
    real_read_bytes = protocol_json.read_bytes

    def _racy_read_bytes(path: Path, **kw: Any) -> bytes:
        if path == meta_path:
            meta_path.unlink(missing_ok=True)
            raise FileNotFoundError(str(path))
        return real_read_bytes(path, **kw)

    monkeypatch.setattr(protocol_json, "read_bytes", _racy_read_bytes)
    protected = local_models.collect_gc_protected_blobs(csk_home)
    assert isinstance(protected, dict)


# ---------------------------------------------------------------------------
# FIX-43: Custody, Short UDS, Loopback TCP Verification, Engine Auth, Fingerprint & Wiring
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX ancestor custody permissions")
def test_fix43_ancestor_custody_walk_rejects_world_writable_and_untrusted_symlink_ancestors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. World-writable INTERMEDIATE ancestor dir (with clean leaf parent) MUST be refused!
    ww_anc = tmp_path / "ww-anc"
    sub_dir = ww_anc / "clean-sub"
    sub_dir.mkdir(parents=True, mode=0o755)
    exe = _write_exec(sub_dir / "llama-server", _native_stub())
    os.chmod(ww_anc, 0o777)
    try:
        with pytest.raises(model_engines.ModelEngineError) as exc_ww:
            model_engines.verify_executable_custody(exe)
        assert exc_ww.value.code == "local_model_executable_untrusted"
    finally:
        os.chmod(ww_anc, 0o755)
    # Positive control once intermediate dir is fixed to 0755.
    assert model_engines.verify_executable_custody(exe).resolved_path == exe.resolve()

    # 2. Untrusted-UID intermediate ancestor symlink MUST be refused!
    sym_parent = tmp_path / "sym-parent"
    os.symlink(sub_dir, sym_parent)
    sym_exe_path = sym_parent / "llama-server"
    # Positive control: current-user-owned ancestor symlink passes.
    assert model_engines.verify_executable_custody(sym_exe_path).resolved_path == exe.resolve()

    # Negative control: mock lstat on sym_parent to report untrusted st_uid=9999!
    real_lstat = Path.lstat

    def _untrusted_symlink_lstat(self: Path) -> os.stat_result:
        st = real_lstat(self)
        if self == sym_parent:
            vals = list(st)
            vals[stat.ST_UID] = 9999
            return os.stat_result(vals)
        return st

    monkeypatch.setattr(Path, "lstat", _untrusted_symlink_lstat)
    with pytest.raises(model_engines.ModelEngineError) as exc_sym:
        model_engines.verify_executable_custody(sym_exe_path)
    assert exc_sym.value.code == "local_model_executable_untrusted"
    monkeypatch.setattr(Path, "lstat", real_lstat)

    # 3. Root:admin Homebrew-style ancestor (uid=0, gid=80, mode=0o40775 on darwin) supported cleanly!
    hb_dir = tmp_path / "opt" / "homebrew" / "bin"
    hb_exe = _write_exec(hb_dir / "llama-server", _native_stub())
    monkeypatch.setattr(model_engines, "_TRUSTED_ADMIN_GIDS", frozenset({0, 80}))

    def _homebrew_lstat(self: Path) -> os.stat_result:
        st = real_lstat(self)
        if self in {tmp_path / "opt", tmp_path / "opt" / "homebrew", hb_dir}:
            vals = list(st)
            vals[stat.ST_UID] = 0
            vals[stat.ST_GID] = 80
            vals[stat.ST_MODE] = stat.S_IFDIR | 0o775
            return os.stat_result(vals)
        return st

    monkeypatch.setattr(Path, "lstat", _homebrew_lstat)
    assert model_engines.verify_executable_custody(hb_exe).resolved_path == hb_exe.resolve()
    monkeypatch.setattr(Path, "lstat", real_lstat)


@pytest.mark.skipif(os.name != "posix", reason="POSIX UDS socket custody")
def test_fix43_short_uds_per_uid_dir_dead_helper_deleted_and_0077_reattach_mode(tmp_path: Path) -> None:
    # Dead helper MUST be deleted.
    assert not hasattr(local_models, "allocate_short_uds_path")

    # Long csk_home falls back to per-UID /tmp/csk-r-<uid>/<12hex>.sock (0700).
    long_home = tmp_path / ("long-segment-" * 10) / "csk"
    sock_path = model_engines.short_uds_path(long_home, "inst-per-uid")
    assert len(str(sock_path).encode("utf-8")) <= model_engines.MAX_UDS_PATH_BYTES
    assert sock_path.parent == Path("/tmp") / f"csk-r-{os.geteuid()}"
    assert stat.S_IMODE(sock_path.parent.lstat().st_mode) == 0o700

    # Non-private world-writable fallback_root without sticky bit refused!
    bad_root = tmp_path / "bad-fallback"
    bad_root.mkdir(mode=0o755)
    os.chmod(bad_root, 0o777)
    try:
        with pytest.raises(model_engines.ModelEngineError) as exc_bad:
            model_engines.short_uds_path(long_home, "inst-bad", fallback_root=bad_root)
        assert exc_bad.value.code == "local_model_uds_unsafe"
    finally:
        os.chmod(bad_root, 0o755)

    # UDS re-attach verify_uds_socket_ownership enforces 0o077 mode check!
    sock_path.unlink(missing_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        local_models.verify_uds_socket_ownership(sock_path)
        os.chmod(sock_path, 0o660)
        with pytest.raises(local_models.LocalModelError) as exc_mode:
            local_models.verify_uds_socket_ownership(sock_path)
        assert exc_mode.value.code == "local_model_custody_mismatch"
    finally:
        srv.close()
        sock_path.unlink(missing_ok=True)


def test_fix43_loopback_tcp_listener_pid_uid_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    srv_code = (
        "import socket, threading\n"
        f"s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        f"s.bind(('127.0.0.1', {port})); s.listen(8)\n"
        "def _hold(c):\n"
        "    try:\n"
        "        c.recv(1)\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        c.close()\n"
        "while True:\n"
        "    c, _ = s.accept()\n"
        "    threading.Thread(target=_hold, args=(c,), daemon=True).start()\n"
    )
    proc_owner = subprocess.Popen([sys.executable, "-c", srv_code])
    proc_other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert local_models._probe_engine_endpoint_ready(None, f"http://127.0.0.1:{port}", None, 5.0)
        ep = f"http://127.0.0.1:{port}"

        # Positive controls: same-user (attached) and exact owning PID (managed).
        local_models.verify_loopback_tcp_listener_ownership(ep, expected_pid=None)
        local_models.verify_loopback_tcp_listener_ownership(ep, expected_pid=proc_owner.pid)

        # Negative control 1: port-squatter (wrong PID owned by same user) refused!
        with pytest.raises(local_models.LocalModelError) as exc_pid:
            local_models.verify_loopback_tcp_listener_ownership(ep, expected_pid=proc_other.pid, timeout=0.25)
        assert exc_pid.value.code == "local_model_custody_mismatch"

        # Negative control 2: different UID refused!
        monkeypatch.setattr(gateway_connect, "lookup_loopback_peer_uid", lambda _s, _c: 99999)
        monkeypatch.setattr(gateway_connect, "is_loopback_peer_same_user", lambda _s, _c: False)
        with pytest.raises(local_models.LocalModelError) as exc_uid:
            local_models.verify_loopback_tcp_listener_ownership(ep, expected_pid=None, timeout=0.25)
        assert exc_uid.value.code == "local_model_custody_mismatch"
    finally:
        proc_owner.terminate()
        proc_other.terminate()
        proc_owner.wait(timeout=5)
        proc_other.wait(timeout=5)


def test_fix43_vllm_mlx_offline_env_absolute_weights_and_hardened_tcp_engine_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg_hard = _init_home(tmp_path, monkeypatch, posture="hardened")
    exe = _write_exec(tmp_path / "engine-bin", _native_stub())
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")
    key_file = _write_key(tmp_path / "vllm.key", "vllm-secret-token-123")

    # Positive controls in standard posture: vllm gets VLLM_API_KEY + offline env; mlx-lm gets offline env.
    vllm_cmd = model_engines.compile_engine_command(
        engine="vllm",
        executable=exe,
        weights_path=weights,
        served_model_id="qwen-vllm",
        csk_home=csk_home,
        instance_id="inst-vllm",
        api_key_file=key_file,
        bind_port=45201,
        posture="standard",
        sensitive_egress=False,
    )
    assert vllm_cmd.env["VLLM_API_KEY"] == "vllm-secret-token-123"
    assert vllm_cmd.env["HF_HUB_OFFLINE"] == "1"
    assert vllm_cmd.env["TRANSFORMERS_OFFLINE"] == "1"
    assert vllm_cmd.env["VLLM_NO_USAGE_STATS"] == "1"

    mlx_cmd = model_engines.compile_engine_command(
        engine="mlx-lm",
        executable=exe,
        weights_path=weights,
        served_model_id="qwen-mlx",
        csk_home=csk_home,
        instance_id="inst-mlx",
        bind_port=45202,
        posture="standard",
        sensitive_egress=False,
    )
    assert mlx_cmd.env["HF_HUB_OFFLINE"] == "1"
    assert mlx_cmd.env["TRANSFORMERS_OFFLINE"] == "1"

    # Negative control 1: non-absolute weights (e.g. HF repo ID) refused!
    for rel_weights in ("meta-llama/Llama-3-8B", "./model.gguf", str(tmp_path / ".." / "escape.gguf")):
        with pytest.raises(model_engines.ModelEngineError) as exc_rel:
            model_engines.compile_engine_command(
                engine="vllm",
                executable=exe,
                weights_path=rel_weights,
                served_model_id="qwen-vllm",
                csk_home=csk_home,
                instance_id="inst-rel",
                bind_port=45203,
            )
        assert exc_rel.value.code == "local_model_config_invalid"

    # Negative control 2: mlx-lm, vllm, ollama ALL refused in hardened posture OR sensitive_egress=True!
    for eng in ("mlx-lm", "vllm", "ollama"):
        for posture, sens in (("hardened", False), ("standard", True)):
            with pytest.raises(model_engines.ModelEngineError) as exc_tcp:
                model_engines.compile_engine_command(
                    engine=eng,
                    executable=exe,
                    weights_path=weights,
                    served_model_id="demo",
                    csk_home=csk_home,
                    instance_id="inst-tcp",
                    bind_port=45204,
                    posture=posture,
                    sensitive_egress=sens,
                )
            assert exc_tcp.value.code == "local_model_engine_unsupported", (eng, posture, sens)

        with pytest.raises(local_models.LocalModelError) as exc_add_tcp:
            local_models.add_local_model(
                cfg_hard,
                csk_home,
                f"bad-{eng.replace('-', '_')}",
                engine=eng,
                weights=str(weights),
                executable=str(exe),
            )
        assert exc_add_tcp.value.code == "local_model_engine_unsupported"


@pytest.mark.skipif(os.name != "posix", reason="POSIX root/owner custody")
def test_fix43_hardened_expected_closure_sha_admin_pinned_root_and_policy_before_closure_copy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, _ = _init_home(tmp_path, monkeypatch, posture="hardened", network={"sensitive_egress": True})
    exe = _write_exec(tmp_path / "llama-server", _native_stub())
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")
    key_file = _write_key(tmp_path / "k.key")

    # 1. Hardened posture requires explicit expected_closure_sha256!
    with pytest.raises(model_engines.ModelEngineError) as exc_nosh:
        model_engines.compile_engine_command(
            engine="llama.cpp",
            executable=exe,
            weights_path=weights,
            served_model_id="demo",
            csk_home=csk_home,
            instance_id="inst-nosh",
            api_key_file=key_file,
            posture="hardened",
            expected_closure_sha256=None,
        )
    assert exc_nosh.value.code == "local_model_closure_mismatch"

    # 2. enforce_local_model_policy runs BEFORE copying closures -> 0 closure dirs created on refusal!
    cfg_sens = config.load_config(csk_home / "config.json", quiet=True)
    with pytest.raises(local_models.LocalModelError) as exc_pol:
        local_models.add_local_model(
            cfg_sens,
            csk_home,
            "blocked-model",
            engine="llama.cpp",
            weights=str(weights),
            executable=str(exe),
        )
    assert exc_pol.value.code == "policy_widening_forbidden"
    closures_dir = model_engines.closures_dir_for_home(csk_home)
    assert not closures_dir.exists() or list(closures_dir.iterdir()) == []

    # 3. admin_pinned + hardened requires root/admin-owned executable (rejects current non-root user exe)!
    if os.geteuid() != 0:
        _, user_sha, _ = model_engines.compute_executable_closure_sha256(exe)
        admin_prof = local_models.LocalModelProfile(
            id="pinned-user-exe",
            engine="llama.cpp",
            lifecycle="managed_per_session",
            weights_path=str(weights),
            executable=str(exe),
            executable_closure_sha256=user_sha,
            admin_pinned=True,
            source_layer="system",
        )
        with pytest.raises(model_engines.ModelEngineError) as exc_nonroot:
            local_models._compile_engine_launch(
                admin_prof,
                csk_home=csk_home,
                instance_id="inst-pin",
                posture="hardened",
                sensitive_egress=False,
                api_key_file=key_file,
            )
        assert exc_nonroot.value.code == "local_model_executable_untrusted"

        # Positive control: real root-owned ELF binary (/usr/bin/true) succeeds!
        root_bin = Path("/usr/bin/true")
        if root_bin.exists() and root_bin.stat().st_uid == 0:
            _, root_sha, _ = model_engines.compute_executable_closure_sha256(
                root_bin, allow_owner_custody=False
            )
            root_prof = local_models.LocalModelProfile(
                id="pinned-root-exe",
                engine="llama.cpp",
                lifecycle="managed_per_session",
                weights_path=str(weights),
                executable=str(root_bin),
                executable_closure_sha256=root_sha,
                admin_pinned=True,
                source_layer="system",
            )
            compiled = local_models._compile_engine_launch(
                root_prof,
                csk_home=csk_home,
                instance_id="inst-root-pin",
                posture="hardened",
                sensitive_egress=False,
                api_key_file=key_file,
            )
            assert compiled.executable_closure_sha256 == root_sha
            assert compiled.closure_dir == csk_home / "models" / "closures" / root_sha


@pytest.mark.skipif(
    sys.platform not in {"linux", "darwin"},
    reason="managed agent environments and profiles run on Linux and macOS only",
)
def test_fix43_managed_shared_reuse_fingerprint_unlocked_false_wins_and_programmatic_local_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home, cfg = _init_home(tmp_path, monkeypatch, posture="permissive")
    exe = _write_exec(tmp_path / "llama-server", b"#!/bin/sh\nexit 0\n")
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")

    # 1. managed_shared (policy, argv, posture) reuse fingerprint!
    prof_v1 = local_models.add_local_model(
        cfg,
        csk_home,
        "fp-model",
        engine="llama.cpp",
        weights=str(weights),
        executable=str(exe),
        lifecycle="managed_shared",
        runtime_params={"ctx_size": 4096},
    )
    prof_v2 = local_models.LocalModelProfile(
        **{**prof_v1.to_dict(include_source_layer=True), "runtime_params": {"ctx_size": 8192}}
    )

    spawn_count = {"n": 0}
    live_sockets: list[socket.socket] = []

    class _FakeProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.returncode = None

        def poll(self) -> int | None:
            return None

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            return 0

    def _spawn(_argv: Any, _env: Any, _prof: Any, sock: Path | None, _tcp: str | None) -> Any:
        spawn_count["n"] += 1
        if sock is not None and hasattr(socket, "AF_UNIX"):
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock))
            os.chmod(sock, 0o600)
            srv.listen(1)
            live_sockets.append(srv)
        return _FakeProc(os.getpid())

    fake_inc = lambda pid: {"pid": pid, "uid": os.geteuid() if os.name == "posix" else 0, "boot_id": "b1", "start_time": "t1"}
    # Keep track of "alive" generation so terminating stops gen 1 without killing pytest!
    monkeypatch.setattr(local_models, "_terminate_verified_process", lambda *_a, **_kw: True)

    lease1 = local_models.acquire_local_model_lease(
        csk_home, prof_v1, cfg, keep_alive=True, spawn_fn=_spawn, readiness_fn=lambda *_a: True, incarnation_fn=fake_inc
    )
    try:
        assert lease1.spawned is True
        assert lease1.instance_generation == 1

        # Positive control: matching (policy, argv, posture) reuses gen 1!
        lease1b = local_models.acquire_local_model_lease(
            csk_home, prof_v1, cfg, spawn_fn=_spawn, readiness_fn=lambda *_a: True, incarnation_fn=fake_inc
        )
        assert lease1b.spawned is False
        assert lease1b.instance_generation == 1
        lease1b.release()

        # Negative control: different argv (ctx_size=8192) while holder active REFUSES local_model_holders_active!
        with pytest.raises(local_models.LocalModelError) as exc_fp:
            local_models.acquire_local_model_lease(
                csk_home, prof_v2, cfg, spawn_fn=_spawn, readiness_fn=lambda *_a: True, incarnation_fn=fake_inc
            )
        assert exc_fp.value.code == "local_model_holders_active"
        assert spawn_count["n"] == 1

        # Once all holders release (keep_alive still running gen 1), acquiring with prof_v2 restarts -> gen 2!
        lease1.release()
        lease2 = local_models.acquire_local_model_lease(
            csk_home, prof_v2, cfg, spawn_fn=_spawn, readiness_fn=lambda *_a: True, incarnation_fn=fake_inc
        )
        assert lease2.spawned is True
        assert lease2.instance_generation == 2
        assert spawn_count["n"] == 2
        lease2.release()
    finally:
        for s in live_sockets:
            s.close()

    # 2. Unlocked System Policy allow_local_models: false MUST win (false_wins) over user true!
    sys_cfg_path = tmp_path / "sys" / "system.json"
    sys_cfg_path.parent.mkdir(mode=0o700, parents=True)
    sys_lm_path = tmp_path / "sys" / "local-models.json"
    monkeypatch.setenv("CSK_SYSTEM_CONFIG", str(sys_cfg_path))
    monkeypatch.setenv("CSK_SYSTEM_LOCAL_MODELS", str(sys_lm_path))

    cfg_path = csk_home / "config.json"
    cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg_doc["network"] = {"allow_local_models": True}
    cfg_path.write_text(json.dumps(cfg_doc), encoding="utf-8")

    # Note: locked=[] (UNLOCKED!), system sets allow_local_models=false!
    sys_cfg_path.write_text(
        json.dumps({"schema_version": 3, "locked": [], "network": {"allow_local_models": False}}),
        encoding="utf-8",
    )
    os.chmod(sys_cfg_path, 0o600)
    # System Policy monotone floor refuses user allow_local_models=true at merge_system() load time.
    with pytest.raises(config.ConfigError, match="policy_widening_forbidden"):
        config.load_config(cfg_path, quiet=True)
    # Without widening in user config, effective policy is false; even an in-memory allow_local_models=True
    # GlobalConfig still evaluates to False against the live unlocked System Policy floor.
    cfg_doc["network"] = {}
    cfg_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
    cfg_false_wins = config.load_config(cfg_path, quiet=True)
    assert local_models.effective_allow_local_models(cfg_false_wins) is False
    cfg_in_mem_true = dataclasses.replace(
        cfg_false_wins,
        network=dataclasses.replace(cfg_false_wins.network, allow_local_models=True),
    )
    assert local_models.effective_allow_local_models(cfg_in_mem_true) is False
    with pytest.raises(local_models.LocalModelError) as exc_fw:
        local_models.enforce_local_models_enabled(cfg_in_mem_true)
    assert exc_fw.value.code == "policy_widening_forbidden"

    # 3. Programmatic local_binding in agent_run.plan() MUST enforce admin_pinned under sensitive_egress!
    bin_dir = tmp_path / "fake-bin"
    _write_exec(bin_dir / "claude", b"#!/bin/sh\nexit 0\n")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    profile_src = tmp_path / "prof-src"
    profile_src.mkdir()
    (profile_src / "agent-context.json").write_text(
        json.dumps({"schema_version": 1, "name": "dev", "version": "1.0.0"}), encoding="utf-8"
    )
    assert cli.main(["profile", "install", str(profile_src)]) == exit_codes.EXIT_OK
    assert cli.main(["env", "repair", "--harness", "claude", "--profile", "dev"]) == exit_codes.EXIT_OK
    fragment = agent_env.resolve_environment(csk_home, "claude_code", "dev", repair=False, record_lapse=False)

    sys_cfg_path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "locked": ["network.sensitive_egress"],
                "network": {"sensitive_egress": True, "allow_local_models": True},
            }
        ),
        encoding="utf-8",
    )
    sys_lm_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "models": {
                    "corp-pinned": {
                        "engine": "llama.cpp",
                        "lifecycle": "managed_per_session",
                        "weights_path": str(weights),
                        "executable": str(exe),
                        "dialects": ["anthropic", "openai_responses"],
                        "served_model_id": "corp-pinned-served",
                        "admin_pinned": True,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sys_lm_path, 0o600)

    # Negative 1: unpinned programmatic local_binding refused!
    unpinned_binding = model_backend.LocalModelBinding(
        model_id="rogue-local",
        proxy_port=43210,
        proxy_cap="a" * 64,
        dialects=("anthropic",),
    )
    with pytest.raises(local_models.LocalModelError) as exc_prog1:
        agent_run.plan(csk_home, fragment, local_binding=unpinned_binding, offline=True)
    assert exc_prog1.value.code == "policy_widening_forbidden"

    # Negative 2: spoofed admin_pinned=True for non-system model refused!
    spoofed_binding = model_backend.LocalModelBinding(
        model_id="rogue-local",
        proxy_port=43210,
        proxy_cap="a" * 64,
        dialects=("anthropic",),
        admin_pinned=True,
    )
    with pytest.raises(local_models.LocalModelError) as exc_prog2:
        agent_run.plan(csk_home, fragment, local_binding=spoofed_binding, offline=True)
    assert exc_prog2.value.code == "policy_widening_forbidden"

    # Positive control: genuine admin-pinned system model binding succeeds!
    sys_prof = local_models.get_local_model_profile(csk_home, "corp-pinned")
    ok_binding = local_models.build_local_model_binding(sys_prof, offline=True)
    assert ok_binding.admin_pinned is True
    planned = agent_run.plan(csk_home, fragment, local_binding=ok_binding, offline=True)
    assert planned.env["ANTHROPIC_MODEL"] == "corp-pinned-served"


def test_fix43_codex_local_model_flag_and_key_and_claude_local_auth_proxy_strip(tmp_path: Path) -> None:
    # 1. Codex local-model: appends -c model="..." when no override present, uses CSK_LOCAL_MODEL_KEY!
    local_codex = model_backend.LocalModelBinding(
        model_id="qwen-32b-coder",
        proxy_port=43311,
        proxy_cap="e" * 64,
        wire_api="responses",
    )
    adapted_default = model_backend.bind_model_backend(
        "codex_cli",
        ["/usr/bin/codex", "exec"],
        {},
        local_binding=local_codex,
        codex_help_probe=lambda _exe: "",
    )
    assert 'model="qwen-32b-coder"' in adapted_default.argv
    assert 'model_providers.csk_local.env_key="CSK_LOCAL_MODEL_KEY"' in adapted_default.argv
    assert adapted_default.env[model_backend.CSK_LOCAL_MODEL_KEY_ENV] == model_backend.LOCAL_MODEL_DUMMY_AUTH_TOKEN
    assert adapted_default.env[model_backend.CSK_GATEWAY_CAP_ENV] == "e" * 64
    assert adapted_default.env[model_backend.CSK_LOCAL_MODEL_KEY_ENV] != adapted_default.env[model_backend.CSK_GATEWAY_CAP_ENV]

    # When explicit model override is present (--model, -m, or -c model=...), do NOT duplicate -c model=!
    for explicit_argv in (
        ["/usr/bin/codex", "--model", "override-m"],
        ["/usr/bin/codex", "-m", "override-m"],
        ["/usr/bin/codex", "-c", 'model="override-m"'],
    ):
        adapted_override = model_backend.bind_model_backend(
            "codex_cli",
            explicit_argv,
            {},
            local_binding=local_codex,
            codex_help_probe=lambda _exe: "",
        )
        assert 'model="qwen-32b-coder"' not in adapted_override.argv

    # 2. Claude local-model: pops ANTHROPIC_API_KEY, CLAUDE_CODE_OAUTH_TOKEN, and proxy vars; sets ANTHROPIC_SMALL_FAST_MODEL!
    session_dir = tmp_path / "sess"
    session_dir.mkdir(mode=0o700)
    local_claude = model_backend.LocalModelBinding(
        model_id="qwen-coder-local",
        proxy_port=43312,
        proxy_cap="f" * 64,
        dialects=("anthropic",),
        session_dir=session_dir,
    )
    dirty_env = {
        "HOME": str(tmp_path),
        "ANTHROPIC_API_KEY": "sk-ant-must-be-popped",
        "CLAUDE_CODE_OAUTH_TOKEN": "oauth-must-be-popped",
        "HTTP_PROXY": "http://proxy.corp.example:8080",
        "http_proxy": "http://proxy.corp.example:8080",
        "HTTPS_PROXY": "http://proxy.corp.example:8080",
        "https_proxy": "http://proxy.corp.example:8080",
        "ALL_PROXY": "socks5://127.0.0.1:9050",
        "SOCKS_PROXY": "socks5://127.0.0.1:9050",
    }
    adapted_claude = model_backend.bind_model_backend(
        "claude_code",
        ["/usr/bin/claude"],
        dirty_env,
        local_binding=local_claude,
    )
    try:
        for removed in (
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "SOCKS_PROXY",
        ):
            assert removed not in adapted_claude.env, f"{removed} leaked into Claude local env!"
        assert adapted_claude.env["ANTHROPIC_SMALL_FAST_MODEL"] == "qwen-coder-local"
    finally:
        adapted_claude.cleanup()

    # 3. LocalModelProxyServer strips x-api-key (and client authorization) before reaching the local engine!
    seen_headers: list[dict[str, str]] = []

    class _RecorderHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 0:
                self.rfile.read(length)
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    upstream = _ThreadedServer(("127.0.0.1", 0), _RecorderHandler)
    up_port = upstream.server_address[1]
    t = threading.Thread(target=upstream.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    t.start()
    try:
        # Case A: with engine_api_key -> x-api-key stripped, Authorization replaced with engine Bearer key.
        with local_models.LocalModelProxyServer(
            upstream_url=f"http://127.0.0.1:{up_port}",
            engine_api_key="real-engine-key-xyz",
        ) as proxy:
            conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
            conn.request(
                "POST",
                "/v1/messages",
                body=b"{}",
                headers={
                    "Host": f"127.0.0.1:{proxy.port}",
                    proxy.capability_header: proxy.capability,
                    "X-Api-Key": "sk-ant-client-secret-must-strip",
                    "Authorization": "Bearer client-auth-must-strip",
                },
            )
            resp = conn.getresponse()
            assert resp.status == 200
            resp.read()
            conn.close()

        assert seen_headers[-1].get("authorization") == "Bearer real-engine-key-xyz"
        assert "x-api-key" not in seen_headers[-1]
        assert "x-csk-cap" not in seen_headers[-1]

        # Case B: without engine_api_key (attached/auth_mode=none) -> BOTH x-api-key and client authorization stripped!
        with local_models.LocalModelProxyServer(
            upstream_url=f"http://127.0.0.1:{up_port}",
            engine_api_key=None,
        ) as proxy_noauth:
            conn = http.client.HTTPConnection("127.0.0.1", proxy_noauth.port, timeout=5)
            conn.request(
                "POST",
                "/v1/messages",
                body=b"{}",
                headers={
                    "Host": f"127.0.0.1:{proxy_noauth.port}",
                    proxy_noauth.capability_header: proxy_noauth.capability,
                    "x-api-key": "sk-ant-client-secret-2",
                    "Authorization": "Bearer client-auth-2",
                },
            )
            resp = conn.getresponse()
            assert resp.status == 200
            resp.read()
            conn.close()

        assert "x-api-key" not in seen_headers[-1]
        assert "authorization" not in seen_headers[-1]
    finally:
        upstream.shutdown()
        upstream.server_close()
        t.join(timeout=5)
