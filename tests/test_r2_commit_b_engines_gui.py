"""Iteration-2 Commit B regression & live PoC tests for model_engines, station_gui, and model_backend."""
from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
from typing import Any

import pytest

from csk import (
    config,
    mcp_authenticode,
    mcp_windows_folders,
    model_backend,
    model_engines,
    station_gui,
    station_store,
)


def _write_exec(path: Path, payload: bytes, *, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def _write_key(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("local-test-key\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, 0o600)
    return path


def _elf_stub(tag: bytes) -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + tag


def _macho_stub(tag: bytes) -> bytes:
    return struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + tag


def _pe_stub(tag: bytes) -> bytes:
    return b"MZ\x90\x00" + tag


def _compile_gcc_shared(src: Path, out: Path, extra_flags: list[str] | None = None) -> None:
    cmd = ["gcc", "-shared", "-fPIC", str(src), *(extra_flags or []), "-o", str(out)]
    subprocess.run(cmd, check=True)


def _compile_gcc_exe(src: Path, out: Path, extra_flags: list[str] | None = None) -> None:
    cmd = ["gcc", str(src), *(extra_flags or []), "-o", str(out)]
    subprocess.run(cmd, check=True)


# ---------------------------------------------------------------------------
# Hardened Closure DT_RPATH, Pre-Custody Discovery, Win32 bin/*.dll,
# Darwin @rpath Subpaths, and Reuse Root Custody
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not sys.platform.startswith("linux")
    or shutil.which("gcc") is None
    or shutil.which("readelf") is None,
    reason="requires Linux + gcc + readelf for live ELF DT_RPATH PoC",
)
def test_live_linux_elf_dt_rpath_refused_in_hardened_and_safe_origin_allowed(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk"
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf-bytes")
    key_file = _write_key(tmp_path / "engine.key")

    outside_lib = tmp_path / "outside-lib"
    outside_lib.mkdir(mode=0o755)
    leaf_c = tmp_path / "leaf.c"
    leaf_c.write_text("int leaf_val(void) { return 42; }\n", encoding="utf-8")
    _compile_gcc_shared(leaf_c, outside_lib / "libleaf.so")

    main_c = tmp_path / "main.c"
    main_c.write_text(
        "extern int leaf_val(void);\nint main(void) { return leaf_val() == 42 ? 0 : 9; }\n",
        encoding="utf-8",
    )

    # 1. Real ELF with DT_RPATH pointing outside closure (--disable-new-dtags) -> REFUSED in hardened!
    rpath_bin = tmp_path / "rpath-app" / "bin" / "llama-rpath"
    rpath_bin.parent.mkdir(parents=True, exist_ok=True)
    _compile_gcc_exe(
        main_c,
        rpath_bin,
        [f"-L{outside_lib}", "-lleaf", f"-Wl,--disable-new-dtags,-rpath,{outside_lib}"],
    )
    readelf_out = subprocess.check_output(["readelf", "-d", str(rpath_bin)], text=True)
    assert "(RPATH)" in readelf_out and "(RUNPATH)" not in readelf_out

    with pytest.raises(model_engines.ModelEngineError) as exc_rpath:
        model_engines.compute_executable_closure_sha256(rpath_bin, platform_name="linux")
    assert exc_rpath.value.code == "local_model_executable_untrusted"

    with pytest.raises(model_engines.ModelEngineError) as exc_cmd:
        model_engines.compile_engine_command(
            engine="llama.cpp",
            executable=rpath_bin,
            weights_path=weights,
            served_model_id="rpath-bad",
            csk_home=csk_home,
            instance_id="inst-rpath-bad",
            api_key_file=key_file,
            posture="hardened",
            expected_closure_sha256="a" * 64,
            platform_name="linux",
        )
    assert exc_cmd.value.code == "local_model_executable_untrusted"

    # Standard posture still admits the DT_RPATH binary (does not over-block non-hardened mode).
    std_closure = model_engines.prepare_executable_closure(
        rpath_bin,
        csk_home=csk_home,
        posture="standard",
        platform_name="linux",
    )
    assert std_closure.copied_into_closure is False
    assert std_closure.launch_executable == rpath_bin.resolve()

    # 2. Transitive shared library with DT_RPATH outside closure -> REFUSED even when main exe uses DT_RUNPATH!
    mid_dir = tmp_path / "trans-lib"
    mid_dir.mkdir(mode=0o755)
    mid_c = tmp_path / "mid.c"
    mid_c.write_text(
        "extern int leaf_val(void);\nint mid_val(void) { return leaf_val() + 1; }\n",
        encoding="utf-8",
    )
    _compile_gcc_shared(
        mid_c,
        mid_dir / "libmid.so",
        [f"-L{outside_lib}", "-lleaf", f"-Wl,--disable-new-dtags,-rpath,{outside_lib}"],
    )
    main_mid_c = tmp_path / "main_mid.c"
    main_mid_c.write_text(
        "extern int mid_val(void);\nint main(void) { return mid_val() == 43 ? 0 : 9; }\n",
        encoding="utf-8",
    )
    trans_bin = tmp_path / "trans-bin" / "llama-trans"
    trans_bin.parent.mkdir(parents=True, exist_ok=True)
    _compile_gcc_exe(
        main_mid_c,
        trans_bin,
        [f"-L{mid_dir}", "-lmid", f"-Wl,--enable-new-dtags,-rpath,{mid_dir}"],
    )
    with pytest.raises(model_engines.ModelEngineError) as exc_trans:
        model_engines.compute_executable_closure_sha256(trans_bin, platform_name="linux")
    assert exc_trans.value.code == "local_model_executable_untrusted"

    # 3. Real ELF with closure-safe DT_RPATH ($ORIGIN/../lib) -> ADMITTED and executes from closure!
    safe_root = tmp_path / "safe-app"
    (safe_root / "bin").mkdir(parents=True, exist_ok=True)
    (safe_root / "lib").mkdir(parents=True, exist_ok=True)
    shutil.copy2(outside_lib / "libleaf.so", safe_root / "lib" / "libleaf.so")
    safe_bin = safe_root / "bin" / "llama-safe"
    _compile_gcc_exe(
        main_c,
        safe_bin,
        [f"-L{safe_root / 'lib'}", "-lleaf", "-Wl,--disable-new-dtags,-rpath,$ORIGIN/../lib"],
    )
    safe_readelf = subprocess.check_output(["readelf", "-d", str(safe_bin)], text=True)
    assert "(RPATH)" in safe_readelf and "$ORIGIN/../lib" in safe_readelf

    _, safe_sha, safe_members = model_engines.compute_executable_closure_sha256(safe_bin, platform_name="linux")
    assert set(safe_members.keys()) == {"lib/libleaf.so"}
    safe_cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=safe_bin,
        weights_path=weights,
        served_model_id="safe-rpath",
        csk_home=csk_home,
        instance_id="inst-safe-rpath",
        api_key_file=key_file,
        posture="hardened",
        expected_closure_sha256=safe_sha,
        platform_name="linux",
    )
    assert safe_cmd.closure_dir is not None
    shutil.rmtree(safe_root)
    proc = subprocess.run([str(safe_cmd.executable_path)], env=safe_cmd.env, check=False)
    assert proc.returncode == 0

    # 4. Real ELF with DT_RUNPATH pointing outside closure -> REFUSED unconditionally in hardened,
    #    while closure-safe $ORIGIN/../lib DT_RUNPATH -> ADMITTED!
    runpath_bin = tmp_path / "runpath-app" / "llama-runpath"
    runpath_bin.parent.mkdir(parents=True, exist_ok=True)
    _compile_gcc_exe(
        main_c,
        runpath_bin,
        [f"-L{outside_lib}", "-lleaf", f"-Wl,--enable-new-dtags,-rpath,{outside_lib}"],
    )
    with pytest.raises(model_engines.ModelEngineError) as exc_rp_ext:
        model_engines.compute_executable_closure_sha256(runpath_bin, platform_name="linux")
    assert exc_rp_ext.value.code == "local_model_executable_untrusted"

    safe_rp_root = tmp_path / "safe-runpath-app"
    (safe_rp_root / "bin").mkdir(parents=True, exist_ok=True)
    (safe_rp_root / "lib").mkdir(parents=True, exist_ok=True)
    shutil.copy2(outside_lib / "libleaf.so", safe_rp_root / "lib" / "libleaf.so")
    safe_rp_bin = safe_rp_root / "bin" / "llama-runpath-safe"
    _compile_gcc_exe(
        main_c,
        safe_rp_bin,
        [f"-L{safe_rp_root / 'lib'}", "-lleaf", "-Wl,--enable-new-dtags,-rpath,$ORIGIN/../lib"],
    )
    _, rp_sha, rp_members = model_engines.compute_executable_closure_sha256(safe_rp_bin, platform_name="linux")
    assert set(rp_members.keys()) == {"lib/libleaf.so"}
    assert len(rp_sha) == 64


def test_linux_rpath_edge_cases_and_pre_custody_before_readelf_ldd(tmp_path: Path) -> None:
    app_dir = tmp_path / "app"
    exe = _write_exec(app_dir / "bin" / "llama-server", _elf_stub(b"exe"))
    bad_lib_dir = app_dir / "lib"
    bad_lib = _write_exec(bad_lib_dir / "libevil.so", _elf_stub(b"so"), mode=0o755)

    # Empty RPATH (CWD), colon-empty RPATH, parent-escape $ORIGIN/.., and external paths all refused.
    for bad_rpath in ("", ":$ORIGIN", "$ORIGIN:", "$ORIGIN/..", "$ORIGIN/../../tmp", "/opt/evil", "."):
        def _runner(argv: Any, _timeout: float, rp: str = bad_rpath) -> tuple[int, str, str]:
            if argv[0] == "readelf":
                return 0, f" 0x0000000f (RPATH) Library rpath: [{rp}]\n", ""
            return 1, "", "unexpected"

        with pytest.raises(model_engines.ModelEngineError) as exc:
            model_engines.compute_executable_closure_sha256(exe, platform_name="linux", run_cmd=_runner)
        assert exc.value.code == "local_model_executable_untrusted", bad_rpath

    # Both RPATH + RUNPATH with any external path are REFUSED unconditionally in hardened posture!
    def _both_external_runner(argv: Any, _timeout: float) -> tuple[int, str, str]:
        if argv[0] == "readelf":
            return (
                0,
                " 0x0000000f (RPATH) Library rpath: [/ignored/path]\n"
                f" 0x0000001d (RUNPATH) Library runpath: [{bad_lib_dir}]\n",
                "",
            )
        return 1, "", "unexpected"

    with pytest.raises(model_engines.ModelEngineError) as exc_both:
        model_engines.compute_executable_closure_sha256(exe, platform_name="linux", run_cmd=_both_external_runner)
    assert exc_both.value.code == "local_model_executable_untrusted"

    # Both RPATH + RUNPATH with closure-safe $ORIGIN entries are admitted.
    def _both_safe_runner(argv: Any, _timeout: float) -> tuple[int, str, str]:
        if argv[0] == "readelf":
            return (
                0,
                " 0x0000000f (RPATH) Library rpath: [$ORIGIN/../lib]\n"
                " 0x0000001d (RUNPATH) Library runpath: [$ORIGIN/../lib]\n",
                "",
            )
        return 1, "", "unexpected"

    _, both_sha, _ = model_engines.compute_executable_closure_sha256(exe, platform_name="linux", run_cmd=_both_safe_runner)
    assert len(both_sha) == 64

    # Pre-custody check: world-writable discovered .so MUST be refused BEFORE readelf/ldd is ever called on it!
    if os.name == "posix":
        os.chmod(bad_lib, 0o777)
        invoked_targets: list[str] = []

        def _tracking_runner(argv: Any, _timeout: float) -> tuple[int, str, str]:
            invoked_targets.append(argv[-1])
            if Path(argv[-1]).resolve() == exe.resolve() and argv[0] == "readelf":
                return (
                    0,
                    " 0x00000001 (NEEDED) Shared library: [libevil.so]\n"
                    " 0x0000001d (RUNPATH) Library runpath: [$ORIGIN/../lib]\n",
                    "",
                )
            raise AssertionError(f"tool invoked on unverified dependency: {argv}")

        try:
            with pytest.raises(model_engines.ModelEngineError) as exc_ww:
                model_engines.compute_executable_closure_sha256(
                    exe,
                    platform_name="linux",
                    run_cmd=_tracking_runner,
                )
            assert exc_ww.value.code == "local_model_executable_untrusted"
            assert str(bad_lib.resolve()) not in invoked_targets
        finally:
            os.chmod(bad_lib, 0o755)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="dyld search paths are ':'-separated darwin paths; Windows drive letters contain ':'",
)
def test_darwin_rpath_subpaths_and_pre_custody_before_otool(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk"
    mac_root = tmp_path / "mac"
    mac_bin = _write_exec(mac_root / "bin" / "llama-server", _macho_stub(b"bin"))
    sub_metal = _write_exec(mac_root / "lib" / "backends" / "libggml-metal.dylib", _macho_stub(b"metal"))
    sub_helper = _write_exec(mac_root / "lib" / "backends" / "libmetal-helper.dylib", _macho_stub(b"helper"))
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")
    key_file = _write_key(tmp_path / "k.key")

    def _otool_subpath(argv: Any, _timeout: float) -> tuple[int, str, str]:
        flag = argv[1]
        target = Path(argv[2]).resolve()
        if flag == "-l":
            if target == mac_bin.resolve():
                return 0, "  cmd LC_RPATH\n  path @executable_path/../lib (offset 12)\n", ""
            return 0, "", ""
        if flag == "-D":
            if target == sub_metal.resolve():
                return 0, f"{target}:\n@rpath/backends/libggml-metal.dylib\n", ""
            if target == sub_helper.resolve():
                return 0, f"{target}:\n@loader_path/libmetal-helper.dylib\n", ""
            return 0, f"{target}:\n", ""
        if flag == "-L":
            if target == mac_bin.resolve():
                return 0, f"{target}:\n\t@rpath/backends/libggml-metal.dylib (compatibility version 0.0.0)\n", ""
            if target == sub_metal.resolve():
                return 0, f"{target}:\n\t@loader_path/libmetal-helper.dylib (compatibility version 0.0.0)\n", ""
            return 0, f"{target}:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n", ""
        return 1, "", "unexpected"

    _, sha, members = model_engines.compute_executable_closure_sha256(
        mac_bin,
        platform_name="darwin",
        run_cmd=_otool_subpath,
    )
    assert set(members.keys()) == {
        "lib/backends/libggml-metal.dylib",
        "lib/backends/libmetal-helper.dylib",
    }

    cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=mac_bin,
        weights_path=weights,
        served_model_id="mac-subpath",
        csk_home=csk_home,
        instance_id="inst-mac-sub",
        api_key_file=key_file,
        posture="hardened",
        expected_closure_sha256=sha,
        platform_name="darwin",
        dep_cmd_runner=_otool_subpath,
    )
    assert cmd.closure_dir is not None
    assert (cmd.closure_dir / "lib" / "backends" / "libggml-metal.dylib").read_bytes() == sub_metal.read_bytes()
    assert (cmd.closure_dir / "lib" / "backends" / "libmetal-helper.dylib").read_bytes() == sub_helper.read_bytes()
    dyld_entries = cmd.env["DYLD_LIBRARY_PATH"].split(":")
    assert str(cmd.closure_dir / "lib") in dyld_entries
    assert str(cmd.closure_dir / "lib" / "backends") in dyld_entries

    # Fast-path reuse preserves nested subpaths and detects tampering inside nested lib/backends/.
    reused = model_engines.prepare_executable_closure(
        cmd.executable_path,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=sha,
        platform_name="darwin",
    )
    assert reused.discovered_libs == ("backends/libggml-metal.dylib", "backends/libmetal-helper.dylib")

    (cmd.closure_dir / "lib" / "backends" / "libmetal-helper.dylib").write_bytes(_macho_stub(b"tampered"))
    if os.name == "posix":
        os.chmod(cmd.closure_dir / "lib" / "backends" / "libmetal-helper.dylib", 0o700)
    with pytest.raises(model_engines.ModelEngineError) as exc_tamper:
        model_engines.prepare_executable_closure(
            cmd.executable_path,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=sha,
            platform_name="darwin",
        )
    assert exc_tamper.value.code == "local_model_closure_mismatch"

    # Traversal / unsafe @rpath subpaths fail closed!
    for bad_dep in ("@rpath/../escape/libx.dylib", "@rpath//libx.dylib", "@rpath/sub/con.dylib"):
        def _bad_otool(argv: Any, _timeout: float, dep_str: str = bad_dep) -> tuple[int, str, str]:
            if argv[1] == "-l":
                return 0, "  cmd LC_RPATH\n  path @executable_path/../lib (offset 12)\n", ""
            if argv[1] == "-D":
                return 0, f"{argv[2]}:\n", ""
            return 0, f"{argv[2]}:\n\t{dep_str} (compatibility version 0.0.0)\n", ""

        with pytest.raises(model_engines.ModelEngineError) as exc_bad_rp:
            model_engines.compute_executable_closure_sha256(
                mac_bin,
                platform_name="darwin",
                run_cmd=_bad_otool,
            )
        assert exc_bad_rp.value.code == "local_model_executable_untrusted", bad_dep

    # Pre-custody check: world-writable dylib MUST fail BEFORE otool is invoked on it!
    if os.name == "posix":
        os.chmod(sub_metal, 0o777)
        seen_targets: list[str] = []

        def _guard_otool(argv: Any, _timeout: float) -> tuple[int, str, str]:
            target = Path(argv[2]).resolve()
            seen_targets.append(str(target))
            if target != mac_bin.resolve():
                raise AssertionError(f"otool invoked on unverified dylib: {argv}")
            return _otool_subpath(argv, _timeout)

        try:
            with pytest.raises(model_engines.ModelEngineError) as exc_ww:
                model_engines.compute_executable_closure_sha256(
                    mac_bin,
                    platform_name="darwin",
                    run_cmd=_guard_otool,
                )
            assert exc_ww.value.code == "local_model_executable_untrusted"
            assert str(sub_metal.resolve()) not in seen_targets
        finally:
            os.chmod(sub_metal, 0o755)


def test_win32_closure_bin_dll_materialization_and_tamper_checks(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk"
    win_dir = tmp_path / "win-app"
    win_bin = _write_exec(win_dir / "llama-server.exe", _pe_stub(b"exe-body"))
    win_dll = _write_exec(win_dir / "ggml.dll", _pe_stub(b"dll-body"), mode=0o644)
    weights = tmp_path / "model.gguf"
    weights.write_bytes(b"gguf")
    key_file = _write_key(tmp_path / "k.key")

    _, win_sha, win_members = model_engines.compute_executable_closure_sha256(win_bin, platform_name="win32")
    assert set(win_members.keys()) == {"bin/ggml.dll"}

    cmd = model_engines.compile_engine_command(
        engine="llama.cpp",
        executable=win_bin,
        weights_path=weights,
        served_model_id="win-appdir",
        csk_home=csk_home,
        instance_id="inst-win-appdir",
        api_key_file=key_file,
        bind_port=45234,
        posture="hardened",
        expected_closure_sha256=win_sha,
        base_env={"PATH": "C:\\Windows\\System32"},
        platform_name="win32",
    )
    assert cmd.closure_dir is not None
    mat_dll = cmd.closure_dir / "bin" / "ggml.dll"
    assert mat_dll.read_bytes() == win_dll.read_bytes()
    assert not (cmd.closure_dir / "lib").exists()
    assert cmd.env["PATH"] == "C:\\Windows\\System32"

    # Fast-path reuse via closures/<sha>/bin/llama-server.exe verifies bin/*.dll.
    reused = model_engines.prepare_executable_closure(
        cmd.executable_path,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=win_sha,
        platform_name="win32",
    )
    assert reused.lib_dir is None
    assert reused.discovered_libs == ("ggml.dll",)

    # Tampering bin/ggml.dll fails closed on reuse!
    orig_bytes = mat_dll.read_bytes()
    mat_dll.write_bytes(_pe_stub(b"evil-dll"))
    if os.name == "posix":
        os.chmod(mat_dll, 0o700)
    with pytest.raises(model_engines.ModelEngineError) as exc_tamper:
        model_engines.prepare_executable_closure(
            cmd.executable_path,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=win_sha,
            platform_name="win32",
        )
    assert exc_tamper.value.code == "local_model_closure_mismatch"

    # Restore and verify planting an extra bin/rogue.dll fails closed on reuse!
    mat_dll.write_bytes(orig_bytes)
    if os.name == "posix":
        os.chmod(mat_dll, 0o700)
    rogue_dll = cmd.closure_dir / "bin" / "rogue.dll"
    rogue_dll.write_bytes(_pe_stub(b"rogue"))
    if os.name == "posix":
        os.chmod(rogue_dll, 0o700)
    with pytest.raises(model_engines.ModelEngineError) as exc_rogue:
        model_engines.prepare_executable_closure(
            cmd.executable_path,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=win_sha,
            platform_name="win32",
        )
    assert exc_rogue.value.code == "local_model_closure_mismatch"
    rogue_dll.unlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and chmod custody checks")
def test_closure_fast_path_reuse_verifies_models_and_closures_roots_with_lstat(tmp_path: Path) -> None:
    csk_home = tmp_path / "csk"
    csk_home.mkdir(mode=0o700)
    exe = _write_exec(tmp_path / "src" / "llama-server", _elf_stub(b"static-bin"))

    def _static_readelf(argv: Any, _timeout: float) -> tuple[int, str, str]:
        return 0, "There is no dynamic section in this file.\n", ""

    _, sha, _ = model_engines.compute_executable_closure_sha256(
        exe,
        platform_name="linux",
        run_cmd=_static_readelf,
    )
    closure = model_engines.prepare_executable_closure(
        exe,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=sha,
        platform_name="linux",
        run_cmd=_static_readelf,
    )
    assert closure.closure_dir is not None

    # Positive control: clean reuse works.
    reused = model_engines.prepare_executable_closure(
        closure.launch_executable,
        csk_home=csk_home,
        posture="hardened",
        expected_closure_sha256=sha,
        platform_name="linux",
    )
    assert reused.launch_executable == closure.launch_executable

    # 1. Widening permissions on models/closures/ -> refused before fast-path reuse!
    closures_root = csk_home / "models" / "closures"
    os.chmod(closures_root, 0o755)
    try:
        with pytest.raises(model_engines.ModelEngineError) as exc_perm_c:
            model_engines.prepare_executable_closure(
                closure.launch_executable,
                csk_home=csk_home,
                posture="hardened",
                expected_closure_sha256=sha,
                platform_name="linux",
            )
        assert exc_perm_c.value.code == "local_model_closure_mismatch"
    finally:
        os.chmod(closures_root, 0o700)

    # 2. Widening permissions on models/ -> refused before fast-path reuse!
    models_root = csk_home / "models"
    os.chmod(models_root, 0o755)
    try:
        with pytest.raises(model_engines.ModelEngineError) as exc_perm_m:
            model_engines.prepare_executable_closure(
                closure.launch_executable,
                csk_home=csk_home,
                posture="hardened",
                expected_closure_sha256=sha,
                platform_name="linux",
            )
        assert exc_perm_m.value.code == "local_model_closure_mismatch"
    finally:
        os.chmod(models_root, 0o700)

    # 3. Replacing models/closures/ with a symlink to a relocated valid closure dir -> REFUSED!
    relocated = tmp_path / "attacker-closures"
    shutil.move(str(closures_root), str(relocated))
    os.chmod(relocated, 0o700)
    closures_root.symlink_to(relocated)
    with pytest.raises(model_engines.ModelEngineError) as exc_sym_c:
        model_engines.prepare_executable_closure(
            closure.launch_executable,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=sha,
            platform_name="linux",
        )
    assert exc_sym_c.value.code == "local_model_closure_mismatch"
    closures_root.unlink()
    shutil.move(str(relocated), str(closures_root))

    # 4. Replacing models/ with a symlink -> REFUSED!
    relocated_models = tmp_path / "attacker-models"
    shutil.move(str(models_root), str(relocated_models))
    os.chmod(relocated_models, 0o700)
    models_root.symlink_to(relocated_models)
    with pytest.raises(model_engines.ModelEngineError) as exc_sym_m:
        model_engines.prepare_executable_closure(
            closure.launch_executable,
            csk_home=csk_home,
            posture="hardened",
            expected_closure_sha256=sha,
            platform_name="linux",
        )
    assert exc_sym_m.value.code == "local_model_closure_mismatch"


# ---------------------------------------------------------------------------
# Win32 Authenticode Publisher Subject CN Pinning & Hardened WinVerifyTrust Flags
# ---------------------------------------------------------------------------


def test_win32_gui_authenticode_pins_publisher_cn_and_blocks_microsoft_spoof(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path.resolve()
    known_pf = base / "pf"
    known_pf86 = base / "pf86"
    known_local = base / "local"
    for d in (known_pf, known_pf86, known_local):
        d.mkdir(parents=True)

    monkeypatch.setattr(sys, "platform", "win32")
    known_map = {
        "%PROGRAMFILES%": str(known_pf),
        "%PROGRAMFILES(X86)%": str(known_pf86),
        "%LOCALAPPDATA%": str(known_local),
    }
    monkeypatch.setattr(mcp_windows_folders, "windows_known_folder", lambda token: known_map[token])

    cases = [
        ("claude_code", "claude-desktop", "Claude.exe", "Anthropic PBC", "OpenAI, L.L.C."),
        ("codex_cli", "codex-desktop", "Codex.exe", "OpenAI, L.L.C.", "Anthropic PBC"),
        ("opencode", "opencode-desktop", "OpenCode.exe", "Anomaly Innovations, Inc.", "Anthropic PBC"),
    ]
    for env_id, host_id, exe_name, good_cn, cross_vendor_cn in cases:
        local_exe = known_local / host_id / exe_name
        local_exe.parent.mkdir(parents=True, exist_ok=True)
        local_exe.write_bytes(_pe_stub(b"gui"))

        # Spoofed Microsoft-signed binary (e.g. powershell.exe copied into %LOCALAPPDATA%) -> REFUSED!
        for bad_verdict in (
            mcp_authenticode.WindowsVerification("valid", "Microsoft Corporation"),
            mcp_authenticode.WindowsVerification("valid", "Microsoft Windows"),
            mcp_authenticode.WindowsVerification("valid", cross_vendor_cn),
            mcp_authenticode.WindowsVerification("valid", ""),
            mcp_authenticode.WindowsVerification("valid", good_cn.lower()),
            mcp_authenticode.WindowsVerification("valid", f"{good_cn} "),
            mcp_authenticode.WindowsVerification("valid", f"{good_cn}\x00extra"),
            mcp_authenticode.WindowsVerification("unsigned", ""),
            mcp_authenticode.WindowsVerification("invalid", good_cn),
        ):
            monkeypatch.setattr(
                mcp_authenticode,
                "verify_windows",
                lambda _p, *, check_cached_revocation=False, v=bad_verdict: (
                    v if check_cached_revocation else mcp_authenticode.WindowsVerification("invalid")
                ),
            )
            with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
                station_gui.trusted_bundle(env_id)

        # Exact pinned vendor leaf Subject CN -> ADMITTED!
        monkeypatch.setattr(
            mcp_authenticode,
            "verify_windows",
            lambda _p, *, check_cached_revocation=False, cn=good_cn: (
                mcp_authenticode.WindowsVerification("valid", cn)
                if check_cached_revocation
                else mcp_authenticode.WindowsVerification("invalid")
            ),
        )
        assert station_gui.trusted_bundle(env_id) == local_exe.resolve()
        local_exe.unlink()

    # Non-admin-DACL %PROGRAMFILES% binary also enforces pinned publisher CN!
    pf_exe = known_pf / "claude-desktop" / "Claude.exe"
    pf_exe.parent.mkdir(parents=True, exist_ok=True)
    pf_exe.write_bytes(_pe_stub(b"pf"))
    monkeypatch.setattr(
        config,
        "_windows_owner_and_writers",
        lambda _p: ("S-1-5-18", ("S-1-5-18", "S-1-5-21-1000-1001")),
    )
    monkeypatch.setattr(
        mcp_authenticode,
        "verify_windows",
        lambda _p, *, check_cached_revocation=False: (
            mcp_authenticode.WindowsVerification("valid", "Microsoft Corporation")
            if check_cached_revocation
            else mcp_authenticode.WindowsVerification("invalid")
        ),
    )
    with pytest.raises(station_store.StationError, match=r"^host_bundle_untrusted$"):
        station_gui.trusted_bundle("claude_code")
    monkeypatch.setattr(
        mcp_authenticode,
        "verify_windows",
        lambda _p, *, check_cached_revocation=False: (
            mcp_authenticode.WindowsVerification("valid", "Anthropic PBC")
            if check_cached_revocation
            else mcp_authenticode.WindowsVerification("invalid")
        ),
    )
    assert station_gui.trusted_bundle("claude_code") == pf_exe.resolve()


def test_win32_gui_authenticode_delegates_hardened_winverifytrust_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove station_gui._verify_windows_authenticode uses mcp_authenticode WinVerifyTrust flags & CLOSE."""
    # Construct a minimal valid PE32+ header with certificate directory entry so _has_certificate succeeds.
    pe = bytearray(512)
    pe[0:2] = b"MZ"
    pe[60:64] = (64).to_bytes(4, "little")
    pe[64:68] = b"PE\x00\x00"
    pe[64 + 20 : 64 + 22] = (240).to_bytes(2, "little")  # optional header size
    opt = 64 + 24
    pe[opt : opt + 2] = (0x20B).to_bytes(2, "little")  # PE32+
    pe[opt + 108 : opt + 112] = (16).to_bytes(4, "little")  # number of data dirs
    cert_pos = 400
    pe[opt + 112 + 32 : opt + 112 + 40] = cert_pos.to_bytes(4, "little") + (64).to_bytes(4, "little")
    exe = tmp_path / "Claude.exe"
    exe.write_bytes(bytes(pe))

    dll_loads: list[tuple[str, dict[str, Any]]] = []
    wvt_calls: list[tuple[int, int, int]] = []
    wvt_revocations: list[int] = []

    class _Fn:
        def __init__(self, impl: Any) -> None:
            self._impl = impl
            self.argtypes: Any = None
            self.restype: Any = None

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    def _wvt_impl(hwnd: Any, _action: Any, data_ptr: Any) -> int:
        data = data_ptr._obj
        hwnd_val = ctypes.c_void_p(hwnd.value if isinstance(hwnd, ctypes.c_void_p) else hwnd).value
        wvt_calls.append((int(hwnd_val or 0), int(data.action), int(data.flags)))
        wvt_revocations.append(int(data.revocation))
        return 0x800B0109  # untrusted root -> invalid, still triggers CLOSE

    class _FakeTrust:
        def __init__(self) -> None:
            self.WinVerifyTrust = _Fn(_wvt_impl)
            self.WTHelperProvDataFromStateData = _Fn(lambda _state: None)
            self.WTHelperGetProvSignerFromChain = _Fn(lambda *_args: None)

    class _FakeCrypt:
        pass

    def _fake_windll(name: str, **kwargs: Any) -> Any:
        dll_loads.append((name, kwargs))
        return _FakeTrust() if name == "wintrust.dll" else _FakeCrypt()

    monkeypatch.setattr(ctypes, "WinDLL", _fake_windll, raising=False)
    assert station_gui._verify_windows_authenticode(exe, ("Anthropic PBC",)) is False
    assert dll_loads == [
        ("wintrust.dll", {"winmode": 0x800}),
        ("crypt32.dll", {"winmode": 0x800}),
    ]
    assert len(wvt_calls) == 2
    expected_hwnd = ctypes.c_void_p(-1).value
    # Verify call (action=1) and close call (action=2) both pass INVALID_HANDLE_VALUE,
    # WTD_REVOKE_WHOLECHAIN (1), and cache-only + MD2/MD4 rejection flags (0x3000)!
    assert wvt_calls[0] == (expected_hwnd, 1, 0x3000)
    assert wvt_calls[1] == (expected_hwnd, 2, 0x3000)
    assert wvt_revocations == [1, 1]


# ---------------------------------------------------------------------------
# Live /bin/sh csk-login-shell Option-Parsing Bypass PoCs
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX /bin/sh csk-login-shell live PoC")
def test_live_csk_login_shell_blocks_post_c_dash_o_and_plus_flag_login_bypasses(tmp_path: Path) -> None:
    base = tmp_path.resolve()
    fake_home = base / "home"
    fake_home.mkdir(mode=0o700)
    marker = base / "profile_sourced.marker"
    poison = (
        f"echo SOURCED > {marker}\n"
        "export HTTPS_PROXY=http://hijack.invalid:9999\n"
        "export OPENAI_BASE_URL=https://evil.invalid\n"
    )
    for rc in (".profile", ".bashrc", ".zshrc", ".zprofile"):
        (fake_home / rc).write_text(poison, encoding="utf-8")

    env_updates, _pin_dir, cleanup = station_gui.prepare_codex_login_shell_pin(
        base / "session",
        proxy_url="http://127.0.0.1:44445",
        no_proxy="127.0.0.1,localhost,::1",
        ca_env={"SSL_CERT_FILE": str(base / "ca.pem")},
        codex_home=base / "codex-home",
        user_data_dir=base / "user-data",
    )
    try:
        shell = env_updates["SHELL"]
        run_env = {
            "PATH": os.defpath,
            "HOME": str(fake_home),
            "HTTPS_PROXY": "http://ambient.invalid:1234",
            "OPENAI_BASE_URL": "https://ambient.invalid",
            **env_updates,
        }
        probe_cmd = 'printf "%s|%s" "$HTTPS_PROXY" "${OPENAI_BASE_URL:-UNSET}"'

        bypass_vectors = [
            ["-c", "-l", probe_cmd],
            ["-c", "-il", probe_cmd],
            ["-c", "--login", probe_cmd],
            ["-o", "errexit", "-l", "-c", probe_cmd],
            ["+o", "errexit", "-l", "-c", probe_cmd],
            ["+e", "-l", "-c", probe_cmd],
            ["+il", "-c", probe_cmd],
            ["-o", "login", "-c", probe_cmd],
            ["+o", "login", "-c", probe_cmd],
            ["-o", "interactive", "-c", probe_cmd],
            ["+o", "interactive", "-c", probe_cmd],
            ["-eo", "errexit", "-l", "-c", probe_cmd],
            ["-co", "login", probe_cmd],
            ["+eo", "errexit", "-il", "-c", probe_cmd],
        ]
        for argv_tail in bypass_vectors:
            marker.unlink(missing_ok=True)
            out = subprocess.check_output(
                [shell, *argv_tail],
                env=run_env,
                text=True,
                timeout=5,
            )
            assert out == "http://127.0.0.1:44445|UNSET", argv_tail
            assert not marker.exists(), f"~/.profile was sourced for {argv_tail!r}"

        # Positive control: -c "echo -l" preserves -l inside the command string verbatim!
        echo_out = subprocess.check_output(
            [shell, "-c", "echo -l"],
            env=run_env,
            text=True,
            timeout=5,
        )
        assert echo_out == "-l\n"
        assert not marker.exists()

        # Post-operand positional arguments after -c -l remain verbatim!
        pos_out = subprocess.check_output(
            [shell, "-c", "-l", 'printf "%s|%s|%s" "$1" "$2" "$3"', "_", "-l", "-o", "login"],
            env=run_env,
            text=True,
            timeout=5,
        )
        assert pos_out == "-l|-o|login"
        assert not marker.exists()
    finally:
        cleanup()


# ---------------------------------------------------------------------------
# Strict reasoning_format Allowlist, min_memory_gb <= 4096, Default openai_chat
# ---------------------------------------------------------------------------


def test_model_engines_reasoning_format_bounds_and_default_openai_chat_dialect() -> None:
    # Exact closed reasoning_format allowlist: {"none", "deepseek", "deepseek-legacy", "auto"}.
    for allowed in ("none", "deepseek", "deepseek-legacy", "auto"):
        preset = model_engines.parse_launch_preset({"reasoning_format": allowed, "min_memory_gb": 4096})
        assert preset.reasoning_format == allowed
        assert preset.min_memory_gb == 4096

    for rejected in ("qwen", "custom", "deepseek_r1", "AUTO", "none ", "", "--inject", 123):
        with pytest.raises(model_engines.ModelEngineError) as exc_rf:
            model_engines.parse_launch_preset({"reasoning_format": rejected})
        assert exc_rf.value.code == "local_model_preset_invalid", rejected

    # min_memory_gb strictly capped at [1, 4096].
    for bad_mem in (0, -1, 4097, 8192, 16384, True, 32.0):
        with pytest.raises(model_engines.ModelEngineError) as exc_mem:
            model_engines.parse_launch_preset({"min_memory_gb": bad_mem})
        assert exc_mem.value.code == "local_model_preset_invalid", bad_mem

    # Default local dialect is openai_chat across all engines and LocalModelBinding.
    for engine in model_engines.SUPPORTED_ENGINES:
        dialects = model_engines.supported_dialects_for_engine(engine)
        assert "openai_chat" in dialects, (engine, dialects)
        assert "openai_completions" not in dialects, (engine, dialects)

    default_binding = model_backend.LocalModelBinding(
        model_id="qwen-local",
        proxy_port=45100,
        proxy_cap="a" * 64,
    )
    assert "openai_chat" in default_binding.dialects
    assert "openai_completions" not in default_binding.dialects


# ---------------------------------------------------------------------------
# Deterministic Regular-File Capture & Bounded Read in probe_pi_providers()
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX regular-file stdout probe test")
def test_probe_pi_providers_uses_regular_file_cwd_tmpdir_and_bounded_read(tmp_path: Path) -> None:
    # 1. Script emits >128 KiB (>2x 64 KiB pipe buffer) and asserts stdout is a regular file & cwd == HOME.
    big_pi = _write_exec(
        tmp_path / "fake-pi-big",
        (
            f"#!{sys.executable}\n"
            "import os, stat, sys\n"
            "st = os.fstat(1)\n"
            "assert stat.S_ISREG(st.st_mode), f'expected regular file stdout, got mode={oct(st.st_mode)}'\n"
            "assert os.path.realpath(os.getcwd()) == os.path.realpath(os.environ['HOME'])\n"
            "lines = ['provider   model   context   max-out   thinking   images']\n"
            "for i in range(60):\n"
            "    pad = 'x' * 2400\n"
            "    lines.append(f'prov-{i:02d}   model-{i:02d}   {pad}')\n"
            "sys.stdout.write('\\n'.join(lines) + '\\n')\n"
            "sys.stdout.flush()\n"
        ).encode("utf-8"),
    )
    probed = model_backend.probe_pi_providers(str(big_pi), timeout=10.0)
    assert len(probed) == 60
    assert probed[0] == "prov-00"
    assert probed[-1] == "prov-59"

    # 2. Script emits >2.5 MiB: bounded 2 MiB read parses providers within first 2 MiB and drops tail cleanly.
    huge_pi = _write_exec(
        tmp_path / "fake-pi-huge",
        (
            f"#!{sys.executable}\n"
            "import sys\n"
            "sys.stdout.write('provider   model\\n')\n"
            "sys.stdout.write('early-prov   m1\\n')\n"
            "sys.stdout.write(' ' * (2 * 1024 * 1024 + 4096) + '\\n')\n"
            "sys.stdout.write('tail-beyond-2mib   m2\\n')\n"
            "sys.stdout.flush()\n"
        ).encode("utf-8"),
    )
    bounded = model_backend.probe_pi_providers(str(huge_pi), timeout=10.0)
    assert "early-prov" in bounded
    assert "tail-beyond-2mib" not in bounded
