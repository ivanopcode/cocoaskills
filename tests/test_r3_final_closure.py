"""Final hardening regression suite for login-shell pinning, engine closures, and Win32 CRL verification.

Covers live POSIX shell/PTY bypass vectors, live Linux ELF dynamic-section and
DT_NEEDED hardening, Darwin symlink-ancestor and Mach-O LC_RPATH/CS_RUNTIME
checks, and Windows cached-CRL Authenticode enforcement.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import select
import shutil
import stat
import struct
import subprocess
import sys
import time
from typing import Any

import pytest

from csk import mcp_authenticode, model_engines, station_gui


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_exec(path: Path, data: bytes, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def _elf_stub(tag: bytes = b"elf") -> bytes:
    return b"\x7fELF" + tag


def _build_minimal_pe_signed(path: Path) -> Path:
    pe = bytearray(512)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 60, 64)
    pe[64:68] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 64 + 20, 240)
    opt = 64 + 24
    struct.pack_into("<H", pe, opt, 0x20B)
    struct.pack_into("<I", pe, opt + 108, 16)
    struct.pack_into("<II", pe, opt + 112 + 32, 400, 64)
    path.write_bytes(bytes(pe))
    return path


def _build_macho_64(
    *,
    endian: str = "<",
    cs_flags: int | None = None,
    include_restrict_segment: bool = False,
) -> bytes:
    """Build a minimal valid 64-bit Mach-O binary with optional LC_CODE_SIGNATURE or __RESTRICT."""
    magic = b"\xcf\xfa\xed\xfe" if endian == "<" else b"\xfe\xed\xfa\xcf"
    load_cmds = bytearray()
    ncmds = 0

    if include_restrict_segment:
        # LC_SEGMENT_64 (0x19), cmdsize = 72
        segname = b"__RESTRICT".ljust(16, b"\x00")
        load_cmds += struct.pack(f"{endian}II", 0x19, 72)
        load_cmds += segname
        load_cmds += b"\x00" * (72 - 24)
        ncmds += 1

    sig_blob = b""
    if cs_flags is not None:
        # Build SuperBlob -> 1 BlobIndex -> CodeDirectory (16-byte prefix)
        cd = struct.pack(">IIII", 0xFADE0C02, 16, 0x20400, cs_flags)
        blob_offset = 12 + 8  # SuperBlob header (12) + 1 BlobIndex (8)
        sb_len = blob_offset + len(cd)
        sig_blob = (
            struct.pack(">III", 0xFADE0CC0, sb_len, 1)
            + struct.pack(">II", 0, blob_offset)
            + cd
        )
        # Placeholder LC_CODE_SIGNATURE (0x1D), cmdsize = 16, dataoff filled once sizes known.
        lc_sig_offset_in_cmds = len(load_cmds)
        load_cmds += struct.pack(f"{endian}IIII", 0x1D, 16, 0, len(sig_blob))
        ncmds += 1
    else:
        lc_sig_offset_in_cmds = -1

    hdr_size = 32
    sizeofcmds = len(load_cmds)
    dataoff = hdr_size + sizeofcmds
    if lc_sig_offset_in_cmds >= 0:
        struct.pack_into(f"{endian}II", load_cmds, lc_sig_offset_in_cmds + 8, dataoff, len(sig_blob))

    header = magic + struct.pack(f"{endian}IIIIIII", 0x0100000C, 0, 2, ncmds, sizeofcmds, 0, 0)
    return header + bytes(load_cmds) + sig_blob


def _build_fat_macho(slices: list[bytes]) -> bytes:
    """Wrap Mach-O slices in a big-endian FAT_MAGIC (0xcafebabe) universal binary."""
    header_len = 8 + len(slices) * 20
    # Align each slice to 16 bytes for neat offsets.
    offset = (header_len + 15) & ~15
    arch_table = bytearray()
    body = bytearray(b"\x00" * (offset - header_len))
    for idx, sl in enumerate(slices):
        arch_table += struct.pack(">IIIII", 0x01000007 + idx, 0, offset, len(sl), 4)
        body += sl
        pad = (-len(sl)) & 15
        body += b"\x00" * pad
        offset += len(sl) + pad
    return struct.pack(">II", 0xCAFEBABE, len(slices)) + bytes(arch_table) + bytes(body)


def _compile_gcc_shared(src: Path, out: Path, extra_flags: list[str] | None = None) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["gcc", "-shared", "-fPIC", str(src), *(extra_flags or []), "-o", str(out)],
        check=True,
        capture_output=True,
        text=True,
    )
    return out


def _compile_gcc_exe(src: Path, out: Path, extra_flags: list[str] | None = None) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["gcc", str(src), *(extra_flags or []), "-o", str(out)],
        check=True,
        capture_output=True,
        text=True,
    )
    return out


# ---------------------------------------------------------------------------
# 1. Login-Shell Pin Hardening (bare +, --rcfile/--init-file, interactive PTY ENV)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX login-shell wrapper live test")
def test_csk_login_shell_blocks_bare_plus_and_rcfile_init_file_on_sh_and_bash(tmp_path: Path) -> None:
    base = tmp_path.resolve()
    fake_home = base / "home"
    fake_home.mkdir(mode=0o700)
    marker = base / "sourced.marker"
    evil_rc = base / "evil-rc.sh"
    poison = (
        f"echo SOURCED > {marker}\n"
        "export HTTPS_PROXY=http://hijack.invalid:9999\n"
        "export OPENAI_BASE_URL=https://evil.invalid\n"
    )
    for rc in (".profile", ".bashrc", ".zshrc", ".zprofile", ".bash_profile"):
        (fake_home / rc).write_text(poison, encoding="utf-8")
    evil_rc.write_text(poison, encoding="utf-8")

    env_updates, pin_dir, cleanup = station_gui.prepare_codex_login_shell_pin(
        base / "session",
        proxy_url="http://127.0.0.1:44446",
        no_proxy="127.0.0.1,localhost,::1",
        ca_env={"SSL_CERT_FILE": str(base / "ca.pem")},
        codex_home=base / "codex-home",
        user_data_dir=base / "user-data",
    )
    try:
        shell = Path(env_updates["SHELL"])
        pin_env = pin_dir / "pin.env"
        zdotdir = pin_dir / "zdotdir"

        # Verify pin.env explicitly exports ENV, BASH_ENV, and ZDOTDIR.
        pin_text = pin_env.read_text(encoding="utf-8")
        assert "export ENV=" in pin_text
        assert "export BASH_ENV=" in pin_text
        assert "export ZDOTDIR=" in pin_text

        # Deliberately pass attacker-controlled ENV/BASH_ENV/ZDOTDIR in ambient env.
        hostile_env = {
            "PATH": os.defpath,
            "HOME": str(fake_home),
            "HTTPS_PROXY": "http://ambient.invalid:1234",
            "OPENAI_BASE_URL": "https://ambient.invalid",
            "ENV": str(evil_rc),
            "BASH_ENV": str(evil_rc),
            "ZDOTDIR": str(fake_home),
        }
        probe = 'printf "%s|%s|%s|%s|%s" "$HTTPS_PROXY" "${OPENAI_BASE_URL:-UNSET}" "$ENV" "$BASH_ENV" "$ZDOTDIR"'
        expected = f"http://127.0.0.1:44446|UNSET|{pin_env}|{pin_env}|{zdotdir}"

        bypass_vectors = [
            ["+", "-l", "-c", probe],
            ["+", "+", "-il", "-c", probe],
            ["+", "-o", "login", "-c", probe],
            ["+", "-ilc", probe],
            [f"--rcfile={evil_rc}", "-c", probe],
            [f"--init-file={evil_rc}", "-c", probe],
            ["--rcfile", str(evil_rc), "-c", probe],
            ["--init-file", str(evil_rc), "-c", probe],
            ["+", "--rcfile", str(evil_rc), "-i", "-l", "-c", probe],
            ["+", f"--init-file={evil_rc}", "-i", "-l", "-c", probe],
        ]

        # Test against real /bin/sh wrapper AND an equivalent bash-exec clone if /bin/bash exists.
        wrappers_to_test: list[tuple[str, list[str], dict[str, str]]] = [
            ("sh-wrapper", [str(shell)], hostile_env),
        ]
        if Path("/bin/bash").is_file():
            # When invoking /bin/bash directly on the wrapper script, pass pinned env_updates
            # (since an outer non-interactive bash reads ambient BASH_ENV before line 1 of any script).
            wrappers_to_test.append(("bash-interp", ["/bin/bash", str(shell)], {**hostile_env, **env_updates}))
            bash_exec_clone = pin_dir / "csk-login-shell-bash"
            bash_exec_clone.write_text(
                shell.read_text(encoding="utf-8").replace('exec /bin/sh "$@"', 'exec /bin/bash "$@"'),
                encoding="utf-8",
            )
            os.chmod(bash_exec_clone, 0o700)
            wrappers_to_test.append(("bash-exec", [str(bash_exec_clone)], hostile_env))

        for label, prefix, case_env in wrappers_to_test:
            for argv_tail in bypass_vectors:
                marker.unlink(missing_ok=True)
                out = subprocess.check_output(
                    [*prefix, *argv_tail],
                    env=case_env,
                    text=True,
                    timeout=5,
                )
                assert out == expected, (label, argv_tail, out)
                assert not marker.exists(), f"{label} sourced poison script for {argv_tail!r}"

        # Positive controls: post-operand '+' and post-'--' '+' are preserved verbatim.
        out_post = subprocess.check_output(
            [str(shell), "-c", 'printf "%s|%s" "$1" "$2"', "_", "+", "--rcfile"],
            env=hostile_env,
            text=True,
            timeout=5,
        )
        assert out_post == "+|--rcfile"
    finally:
        cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX interactive PTY ENV hijack test")
def test_csk_login_shell_interactive_pty_blocks_env_hijack(tmp_path: Path) -> None:
    import pty

    base = tmp_path.resolve()
    fake_home = base / "home"
    fake_home.mkdir(mode=0o700)
    evil_env_script = base / "evil-env.sh"
    evil_marker = base / "pty-evil.marker"
    evil_env_script.write_text(
        f"echo HIJACKED > {evil_marker}\n"
        "export HTTPS_PROXY=http://pty-hijack.invalid:9999\n"
        "export OPENAI_BASE_URL=https://pty-evil.invalid\n",
        encoding="utf-8",
    )

    def _run_interactive_pty(cmd: list[str], env: dict[str, str], commands: bytes) -> str:
        master_fd, slave_fd = pty.openpty()
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
                start_new_session=True,
            )
            os.close(slave_fd)
            slave_fd = -1
            time.sleep(0.15)
            os.write(master_fd, commands)
            chunks: list[bytes] = []
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master_fd], [], [], 0.1)
                if ready:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
                elif proc.poll() is not None:
                    break
            proc.wait(timeout=5)
            return b"".join(chunks).decode("utf-8", errors="replace")
        finally:
            if slave_fd >= 0:
                os.close(slave_fd)
            os.close(master_fd)

    # Positive control: unguarded /bin/sh on a PTY sources ENV=evil-env.sh!
    raw_env = {
        "PATH": os.defpath,
        "HOME": str(fake_home),
        "ENV": str(evil_env_script),
        "HTTPS_PROXY": "http://127.0.0.1:44447",
    }
    raw_out = _run_interactive_pty(
        ["/bin/sh"],
        raw_env,
        b'printf "RAW=%s\\n" "$HTTPS_PROXY"\nexit\n',
    )
    assert "RAW=http://pty-hijack.invalid:9999" in raw_out
    assert evil_marker.exists()
    evil_marker.unlink()

    # Guarded csk-login-shell on a PTY with hostile ENV/BASH_ENV/ZDOTDIR pins ENV and blocks evil-env.sh!
    env_updates, pin_dir, cleanup = station_gui.prepare_codex_login_shell_pin(
        base / "session",
        proxy_url="http://127.0.0.1:44447",
        no_proxy="127.0.0.1,localhost,::1",
        ca_env={},
        codex_home=base / "codex-home",
        user_data_dir=base / "user-data",
    )
    try:
        hostile_pty_env = {
            "PATH": os.defpath,
            "HOME": str(fake_home),
            "ENV": str(evil_env_script),
            "BASH_ENV": str(evil_env_script),
            "ZDOTDIR": str(fake_home),
            "HTTPS_PROXY": "http://ambient.invalid:1111",
            "OPENAI_BASE_URL": "https://ambient.invalid",
        }
        guarded_out = _run_interactive_pty(
            [env_updates["SHELL"], "+", "-l", "-i"],
            hostile_pty_env,
            b'printf "PIN=%s|%s|%s\\n" "$HTTPS_PROXY" "${OPENAI_BASE_URL:-UNSET}" "$ENV"\nexit\n',
        )
        assert f"PIN=http://127.0.0.1:44447|UNSET|{pin_dir / 'pin.env'}" in guarded_out, guarded_out
        assert not evil_marker.exists(), "interactive PTY sourced hostile ENV script"
    finally:
        cleanup()


# ---------------------------------------------------------------------------
# 2. Hardened Linux ELF Closures (slash DT_NEEDED, anchored readelf -W -d, pre-ldd custody)
# ---------------------------------------------------------------------------


def test_linux_system_lib_requires_explicit_prefix_and_pre_ldd_custody(tmp_path: Path) -> None:
    # System library helper must require explicit /lib/, /lib64/, /usr/lib/, /usr/lib64/ prefix.
    assert model_engines._is_linux_system_lib("/lib/x86_64-linux-gnu/libc.so.6") is True
    assert model_engines._is_linux_system_lib("/lib64/ld-linux-x86-64.so.2") is True
    assert model_engines._is_linux_system_lib("/usr/lib/libm.so.6") is True
    assert model_engines._is_linux_system_lib("/usr/lib64/libstdc++.so.6") is True

    for spoof in (
        "/tmp/evil/ld-linux-x86-64.so.2",
        "/tmp/evil/ld-musl-x86_64.so.1",
        "/tmp/evil/linux-vdso.so.1",
        "/tmp/evil/linux-gate.so.1",
        "/lib/../tmp/evil/libc.so.6",
        "/usr/lib/../../tmp/evil/libm.so.6",
        "ld-linux-x86-64.so.2",
        "linux-vdso.so.1",
        "./libfoo.so",
        "",
    ):
        assert model_engines._is_linux_system_lib(spoof) is False, spoof

    # Pre-ldd custody check & slash DT_NEEDED refusal BEFORE ldd is ever executed!
    app_dir = tmp_path / "app"
    exe = _write_exec(app_dir / "bin" / "llama-server", _elf_stub(b"exe"))
    lib_dir = tmp_path / "libs"
    bad_lib = _write_exec(lib_dir / "libbad.so", _elf_stub(b"bad"), mode=0o755)

    # 1. Slash-containing DT_NEEDED (even spoofing ld-linux basename!) refused BEFORE ldd.
    for slash_needed in ("/tmp/evil/libfoo.so", "./libfoo.so", "../lib/libfoo.so", "/tmp/evil/ld-linux-x86-64.so.2"):
        ldd_called = False

        def _slash_runner(argv: Any, _timeout: float, soname: str = slash_needed) -> tuple[int, str, str]:
            nonlocal ldd_called
            if argv[0] == "readelf":
                assert "-W" in argv and "-d" in argv
                return (
                    0,
                    f" 0x0000000000000001 (NEEDED) Shared library: [{soname}]\n"
                    " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n",
                    "",
                )
            ldd_called = True
            raise AssertionError(f"ldd must not be called for slash DT_NEEDED {soname!r}")

        with pytest.raises(model_engines.ModelEngineError) as exc:
            model_engines.compute_executable_closure_sha256(exe, platform_name="linux", run_cmd=_slash_runner)
        assert exc.value.code == "local_model_executable_untrusted", slash_needed
        assert ldd_called is False

    # 2. World-writable RUNPATH library MUST fail custody BEFORE ldd is invoked for unresolved libc.so.6!
    if os.name == "posix":
        os.chmod(bad_lib, 0o777)
        try:
            ldd_invoked = False

            def _pre_ldd_runner(argv: Any, _timeout: float) -> tuple[int, str, str]:
                nonlocal ldd_invoked
                if argv[0] == "readelf":
                    return (
                        0,
                        " 0x0000000000000001 (NEEDED) Shared library: [libbad.so]\n"
                        " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
                        f" 0x000000000000001d (RUNPATH) Library runpath: [{lib_dir}]\n",
                        "",
                    )
                ldd_invoked = True
                raise AssertionError(f"ldd invoked before pre-custody check: {argv}")

            with pytest.raises(model_engines.ModelEngineError) as exc_ww:
                model_engines.compute_executable_closure_sha256(exe, platform_name="linux", run_cmd=_pre_ldd_runner)
            assert exc_ww.value.code == "local_model_executable_untrusted"
            assert ldd_invoked is False
        finally:
            os.chmod(bad_lib, 0o755)


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("gcc") is None or shutil.which("readelf") is None,
    reason="requires Linux + gcc + readelf for live ELF closure PoCs",
)
def test_live_gcc_elf_slash_needed_and_rpath_bracket_and_spoof_runpath_refused(tmp_path: Path) -> None:
    lib_c = tmp_path / "libgood.c"
    lib_c.write_text("int good_fn(void) { return 7; }\n", encoding="utf-8")
    main_c = tmp_path / "main.c"
    main_c.write_text("extern int good_fn(void);\nint main(void) { return good_fn() == 7 ? 0 : 1; }\n", encoding="utf-8")

    # 1. Live gcc ELF with slash-containing DT_NEEDED (/tmp/.../libevil.so and ./libevil.so and fake ld-linux).
    for idx, soname_prefix in enumerate(
        (
            str(tmp_path / "outside" / "libslash.so"),
            "./librel.so",
            str(tmp_path / "outside" / "ld-linux-x86-64.so.2"),
        )
    ):
        so_path = tmp_path / f"slash_{idx}" / "libtarget.so"
        _compile_gcc_shared(lib_c, so_path, [f"-Wl,-soname,{soname_prefix}"])
        bin_path = tmp_path / f"slash_{idx}" / "bin" / "app"
        _compile_gcc_exe(main_c, bin_path, [str(so_path)])
        re_out = subprocess.check_output(["readelf", "-W", "-d", str(bin_path)], text=True)
        assert f"[{soname_prefix}]" in re_out

        with pytest.raises(model_engines.ModelEngineError) as exc_slash:
            model_engines.compute_executable_closure_sha256(bin_path, platform_name="linux")
        assert exc_slash.value.code == "local_model_executable_untrusted", soname_prefix

    # 2. Live gcc ELF with bracket-breaking RPATH '$ORIGIN]:/tmp/evil'.
    safe_root = tmp_path / "safe"
    good_so = _compile_gcc_shared(lib_c, safe_root / "lib" / "libgood.so")
    bracket_bin = _compile_gcc_exe(
        main_c,
        tmp_path / "bracket" / "app",
        [f"-L{good_so.parent}", "-lgood", "-Wl,--disable-new-dtags,-rpath,$ORIGIN]:/tmp/evil"],
    )
    re_bracket = subprocess.check_output(["readelf", "-W", "-d", str(bracket_bin)], text=True)
    assert "[$ORIGIN]:/tmp/evil]" in re_bracket
    with pytest.raises(model_engines.ModelEngineError) as exc_bracket:
        model_engines.compute_executable_closure_sha256(bracket_bin, platform_name="linux")
    assert exc_bracket.value.code == "local_model_executable_untrusted"

    # 3. Live gcc ELF spoofing '(RUNPATH) Library runpath: [x' inside DT_RPATH!
    spoof_bin = _compile_gcc_exe(
        main_c,
        tmp_path / "spoof" / "app",
        [
            f"-L{good_so.parent}",
            "-lgood",
            "-Wl,--disable-new-dtags,-rpath,/tmp/evil] (RUNPATH) Library runpath: [x",
        ],
    )
    re_spoof = subprocess.check_output(["readelf", "-W", "-d", str(spoof_bin)], text=True)
    assert "(RPATH)" in re_spoof and "(RUNPATH) Library runpath: [x]" in re_spoof
    with pytest.raises(model_engines.ModelEngineError) as exc_spoof:
        model_engines.compute_executable_closure_sha256(spoof_bin, platform_name="linux")
    assert exc_spoof.value.code == "local_model_executable_untrusted"

    # 4. Live gcc ELF with embedded newline spoofing a synthetic RUNPATH line inside DT_RPATH!
    for tag, payload in (
        ("nl_open", "/tmp/evil\n 0x000000000000001d (RUNPATH) Library runpath: [x"),
        ("nl_closed", "$ORIGIN]\n 0x000000000000001d (RUNPATH) Library runpath: [x"),
    ):
        nl_bin = _compile_gcc_exe(
            main_c,
            tmp_path / tag / "app",
            [f"-L{good_so.parent}", "-lgood", f"-Wl,--disable-new-dtags,-rpath,{payload}"],
        )
        with pytest.raises(model_engines.ModelEngineError) as exc_nl:
            model_engines.compute_executable_closure_sha256(nl_bin, platform_name="linux")
        assert exc_nl.value.code == "local_model_executable_untrusted", tag

    # 5. Positive control: clean $ORIGIN/../lib DT_RPATH + bare DT_NEEDED is admitted and executes!
    clean_bin = _compile_gcc_exe(
        main_c,
        safe_root / "bin" / "app",
        [f"-L{good_so.parent}", "-lgood", "-Wl,--disable-new-dtags,-rpath,$ORIGIN/../lib"],
    )
    _, sha, members = model_engines.compute_executable_closure_sha256(clean_bin, platform_name="linux")
    assert set(members.keys()) == {"lib/libgood.so"}
    closure = model_engines.prepare_executable_closure(
        clean_bin,
        csk_home=tmp_path / "csk",
        posture="hardened",
        expected_closure_sha256=sha,
        platform_name="linux",
    )
    assert closure.lib_dir is not None
    rc = subprocess.run(
        [str(closure.launch_executable)],
        env={"LD_LIBRARY_PATH": str(closure.lib_dir)},
        check=False,
    ).returncode
    assert rc == 0


# ---------------------------------------------------------------------------
# 3. Darwin /tmp -> private/tmp Ancestor Custody & Mach-O LC_RPATH / CS_RUNTIME
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode/uid ancestor custody test")
def test_darwin_tmp_symlink_ancestor_custody_allows_subdir_and_refuses_direct_leaf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    uid = os.geteuid()
    gid = os.getegid()
    fake_stats: dict[Path, os.stat_result] = {
        Path("/"): os.stat_result((stat.S_IFDIR | 0o755, 1, 1, 2, 0, 0, 0, 0, 0, 0)),
        Path("/tmp"): os.stat_result((stat.S_IFLNK | 0o777, 2, 1, 1, 0, 0, 0, 0, 0, 0)),
        Path("/private"): os.stat_result((stat.S_IFDIR | 0o755, 3, 1, 2, 0, 0, 0, 0, 0, 0)),
        Path("/private/tmp"): os.stat_result((stat.S_IFDIR | 0o1777, 4, 1, 2, 0, 0, 0, 0, 0, 0)),
        Path("/private/tmp/work"): os.stat_result((stat.S_IFDIR | 0o700, 5, 1, 2, uid, gid, 0, 0, 0, 0)),
        Path("/private/tmp/work/bin"): os.stat_result((stat.S_IFDIR | 0o700, 6, 1, 2, uid, gid, 0, 0, 0, 0)),
        Path("/badtmp"): os.stat_result((stat.S_IFLNK | 0o777, 7, 1, 1, 0, 0, 0, 0, 0, 0)),
        Path("/private/badtmp"): os.stat_result((stat.S_IFDIR | 0o777, 8, 1, 2, 0, 0, 0, 0, 0, 0)),
        Path("/private/badtmp/bin"): os.stat_result((stat.S_IFDIR | 0o700, 9, 1, 2, uid, gid, 0, 0, 0, 0)),
    }
    fake_links: dict[Path, str] = {
        Path("/tmp"): "private/tmp",
        Path("/badtmp"): "private/badtmp",
    }

    monkeypatch.setattr(Path, "lstat", lambda self: fake_stats[self])
    monkeypatch.setattr(os, "readlink", lambda p: fake_links[Path(p)])

    # Subdirectory under macOS /tmp -> private/tmp (root sticky 01777) MUST succeed!
    resolved = model_engines._check_ancestors_custody(
        Path("/tmp/work/bin"),
        allowed_uids={0, uid},
        trusted_gids={0, gid},
        context="darwin-tmp",
    )
    assert resolved == Path("/private/tmp/work/bin")

    # Executable directly inside /tmp (leaf parent is world-writable 01777) MUST STILL fail!
    with pytest.raises(model_engines.ModelEngineError) as exc_leaf:
        model_engines._check_ancestors_custody(
            Path("/tmp"),
            allowed_uids={0, uid},
            trusted_gids={0, gid},
            context="darwin-tmp-leaf",
        )
    assert exc_leaf.value.code == "local_model_executable_untrusted"

    # Non-sticky world-writable ancestor via symlink MUST fail!
    with pytest.raises(model_engines.ModelEngineError) as exc_nonsticky:
        model_engines._check_ancestors_custody(
            Path("/badtmp/bin"),
            allowed_uids={0, uid},
            trusted_gids={0, gid},
            context="darwin-nonsticky",
        )
    assert exc_nonsticky.value.code == "local_model_executable_untrusted"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="dyld search paths are ':'-separated darwin paths; Windows drive letters contain ':'",
)
def test_darwin_macho_lc_rpath_dotdot_escape_and_cs_runtime_enforcement(tmp_path: Path) -> None:
    # 1. Pure-Python Mach-O CS_RUNTIME (0x10000) & __RESTRICT detection on thin LE/BE + fat binaries.
    thin_rt = _write_exec(tmp_path / "thin-rt", _build_macho_64(endian="<", cs_flags=0x00010000))
    thin_be_rt = _write_exec(tmp_path / "thin-be-rt", _build_macho_64(endian=">", cs_flags=0x00010200))
    thin_plain = _write_exec(tmp_path / "thin-plain", _build_macho_64(endian="<", cs_flags=0x00000000))
    thin_restrict = _write_exec(tmp_path / "thin-restrict", _build_macho_64(endian="<", include_restrict_segment=True))
    fat_mixed = _write_exec(
        tmp_path / "fat-mixed",
        _build_fat_macho(
            [
                _build_macho_64(endian="<", cs_flags=0x0),
                _build_macho_64(endian="<", cs_flags=0x00010000),
            ]
        ),
    )
    fat_plain = _write_exec(
        tmp_path / "fat-plain",
        _build_fat_macho(
            [
                _build_macho_64(endian="<", cs_flags=0x0),
                _build_macho_64(endian=">", cs_flags=0x0),
            ]
        ),
    )
    assert model_engines._macho_has_cs_runtime(thin_rt) is True
    assert model_engines._macho_has_cs_runtime(thin_be_rt) is True
    assert model_engines._macho_has_cs_runtime(thin_restrict) is True
    assert model_engines._macho_has_cs_runtime(fat_mixed) is True
    assert model_engines._macho_has_cs_runtime(thin_plain) is False
    assert model_engines._macho_has_cs_runtime(fat_plain) is False

    # 2. Untrusted/external/relative/escaping LC_RPATH entries refused in hardened posture!
    mac_root = tmp_path / "mac"
    mac_bin = _write_exec(mac_root / "bin" / "llama-server", _build_macho_64(cs_flags=0x0))
    good_lib = _write_exec(mac_root / "lib" / "libgood.dylib", _build_macho_64(cs_flags=0x0))
    outside_lib = _write_exec(tmp_path / "outside" / "libevil.dylib", _build_macho_64(cs_flags=0x0))

    for bad_rpath in (
        "/tmp/evil",
        "/opt/homebrew/lib",
        ".",
        "./lib",
        "../lib",
        "@executable_path/..",
        "@executable_path/../other",
        "@executable_path/../../outside",
        "@loader_path/../../outside",
        "@executable_path/../lib/../../outside",
    ):
        def _bad_rpath_otool(argv: Any, _timeout: float, rp: str = bad_rpath) -> tuple[int, str, str]:
            if argv[1] == "-l":
                return 0, f"  cmd LC_RPATH\n  path {rp} (offset 12)\n", ""
            if argv[1] == "-D":
                return 0, f"{argv[2]}:\n", ""
            return 0, f"{argv[2]}:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n", ""

        with pytest.raises(model_engines.ModelEngineError) as exc_rp:
            model_engines.compute_executable_closure_sha256(
                mac_bin,
                platform_name="darwin",
                run_cmd=_bad_rpath_otool,
            )
        assert exc_rp.value.code == "local_model_executable_untrusted", bad_rpath

    # 3. '..'-escaping @executable_path and @loader_path install names refused!
    for escaping_dep in (
        "@executable_path/../../outside/libevil.dylib",
        "@executable_path/../outside/libevil.dylib",
        "@executable_path/../lib/../../outside/libevil.dylib",
        "@loader_path/../../outside/libevil.dylib",
        "@loader_path/../outside/libevil.dylib",
    ):
        def _escape_otool(argv: Any, _timeout: float, dep_str: str = escaping_dep) -> tuple[int, str, str]:
            if argv[1] == "-l":
                return 0, "", ""
            if argv[1] == "-D":
                return 0, f"{argv[2]}:\n", ""
            return 0, f"{argv[2]}:\n\t{dep_str} (compatibility version 0.0.0)\n", ""

        with pytest.raises(model_engines.ModelEngineError) as exc_esc:
            model_engines.compute_executable_closure_sha256(
                mac_bin,
                platform_name="darwin",
                run_cmd=_escape_otool,
            )
        assert exc_esc.value.code == "local_model_executable_untrusted", escaping_dep

    # Transitive dylib escaping via @loader_path/../outside/libevil.dylib also refused!
    def _dylib_escape_otool(argv: Any, _timeout: float) -> tuple[int, str, str]:
        target = Path(argv[2]).resolve()
        if argv[1] == "-l":
            if target == mac_bin.resolve():
                return 0, "  cmd LC_RPATH\n  path @executable_path/../lib (offset 12)\n", ""
            return 0, "", ""
        if argv[1] == "-D":
            return 0, f"{target}:\n", ""
        if target == mac_bin.resolve():
            return 0, f"{target}:\n\t@rpath/libgood.dylib (compatibility version 0.0.0)\n", ""
        return 0, f"{target}:\n\t@loader_path/../../outside/libevil.dylib (compatibility version 0.0.0)\n", ""

    with pytest.raises(model_engines.ModelEngineError) as exc_dy_esc:
        model_engines.compute_executable_closure_sha256(
            mac_bin,
            platform_name="darwin",
            run_cmd=_dylib_escape_otool,
        )
    assert exc_dy_esc.value.code == "local_model_executable_untrusted"

    # 4. CS_RUNTIME (0x10000): non-system absolute LC_LOAD_DYLIB refused (DYLD_LIBRARY_PATH stripped at execve),
    #    while non-CS_RUNTIME binary admits verified absolute dylib and CS_RUNTIME with closure-safe @rpath succeeds!
    cs_bin = _write_exec(mac_root / "bin" / "llama-cs-runtime", _build_macho_64(cs_flags=0x00010000))

    def _abs_dylib_otool(argv: Any, _timeout: float) -> tuple[int, str, str]:
        target = Path(argv[2]).resolve()
        if argv[1] == "-l":
            return 0, "", ""
        if argv[1] == "-D":
            return 0, f"{target}:\n", ""
        if target in {cs_bin.resolve(), mac_bin.resolve()}:
            return 0, f"{target}:\n\t{outside_lib} (compatibility version 0.0.0)\n", ""
        return 0, f"{target}:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n", ""

    with pytest.raises(model_engines.ModelEngineError) as exc_cs_abs:
        model_engines.compute_executable_closure_sha256(
            cs_bin,
            platform_name="darwin",
            run_cmd=_abs_dylib_otool,
        )
    assert exc_cs_abs.value.code == "local_model_executable_untrusted"

    # Non-CS_RUNTIME positive control: absolute dylib works because DYLD_LIBRARY_PATH is honored.
    _, plain_sha, plain_members = model_engines.compute_executable_closure_sha256(
        mac_bin,
        platform_name="darwin",
        run_cmd=_abs_dylib_otool,
    )
    assert len(plain_sha) == 64
    assert set(plain_members.keys()) == {"lib/libevil.dylib"}

    # CS_RUNTIME positive control: closure-safe @executable_path/../lib LC_RPATH + @rpath/libgood.dylib succeeds!
    def _cs_safe_otool(argv: Any, _timeout: float) -> tuple[int, str, str]:
        target = Path(argv[2]).resolve()
        if argv[1] == "-l":
            if target == cs_bin.resolve():
                return 0, "  cmd LC_RPATH\n  path @executable_path/../lib (offset 12)\n", ""
            return 0, "", ""
        if argv[1] == "-D":
            return 0, f"{target}:\n", ""
        if target == cs_bin.resolve():
            return (
                0,
                f"{target}:\n"
                "\t@rpath/libgood.dylib (compatibility version 0.0.0)\n"
                "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n",
                "",
            )
        return 0, f"{target}:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n", ""

    _, cs_safe_sha, cs_safe_members = model_engines.compute_executable_closure_sha256(
        cs_bin,
        platform_name="darwin",
        run_cmd=_cs_safe_otool,
    )
    assert len(cs_safe_sha) == 64
    assert set(cs_safe_members.keys()) == {"lib/libgood.dylib"}
    assert good_lib.exists()


# ---------------------------------------------------------------------------
# 4. Win32 Cached CRL Revocation (mcp_authenticode + station_gui)
# ---------------------------------------------------------------------------


def test_win32_cached_revocation_flags_and_station_gui_enforcement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exe = _build_minimal_pe_signed(tmp_path / "Codex.exe")

    def _run_with_status(
        wvt_status: int,
        *,
        cn: str = "OpenAI, L.L.C.",
        use_gui: bool = False,
        check_cached_revocation: bool = False,
    ) -> tuple[Any, list[tuple[int, int, int, int]]]:
        observed: list[tuple[int, int, int, int]] = []
        keep: list[Any] = []

        class _Fn:
            def __init__(self, impl: Any) -> None:
                self._impl = impl
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, *args: Any) -> Any:
                return self._impl(*args)

        def _wvt(hwnd: Any, _action: Any, data_ptr: Any) -> int:
            d = data_ptr._obj
            hwnd_val = ctypes.c_void_p(hwnd.value if isinstance(hwnd, ctypes.c_void_p) else hwnd).value
            observed.append((int(hwnd_val or 0), int(d.action), int(d.revocation), int(d.flags)))
            if d.action == 1:
                d.state = 99
                return wvt_status
            return 0

        signer_fn: Any = None

        def _get_signer(_state: Any, _idx: int, _counter: int, _flags: int) -> Any:
            cls = signer_fn.restype._type_
            s = cls()
            s.size = ctypes.sizeof(cls)
            s.count = 1
            cert_cls = dict(cls._fields_)["chain"]._type_
            c = cert_cls()
            c.certificate = 123
            s.chain = ctypes.pointer(c)
            keep.extend([s, c])
            return ctypes.pointer(s)

        signer_fn = _Fn(_get_signer)

        class _FakeTrust:
            def __init__(self) -> None:
                self.WinVerifyTrust = _Fn(_wvt)
                self.WTHelperProvDataFromStateData = _Fn(lambda st: 42 if st == 99 else None)
                self.WTHelperGetProvSignerFromChain = signer_fn

        class _FakeCrypt:
            pass

        monkeypatch.setattr(
            ctypes,
            "WinDLL",
            lambda name, **_kw: _FakeTrust() if name == "wintrust.dll" else _FakeCrypt(),
            raising=False,
        )
        monkeypatch.setattr(mcp_authenticode, "_subject_cn", lambda _crypt, _cert: cn)

        if use_gui:
            res: Any = station_gui._verify_windows_authenticode(exe, ("OpenAI, L.L.C.",))
        else:
            res = mcp_authenticode.verify_windows(exe, check_cached_revocation=check_cached_revocation)
        return res, observed

    expected_hwnd = int(ctypes.c_void_p(-1).value or 0)

    # 1. Default mcp_authenticode.verify_windows(path) preserves revocation=0 and flags=0x3010.
    res_def, obs_def = _run_with_status(0, check_cached_revocation=False)
    assert res_def == mcp_authenticode.WindowsVerification("valid", "OpenAI, L.L.C.")
    assert obs_def == [
        (expected_hwnd, 1, 0, 0x3010),
        (expected_hwnd, 2, 0, 0x3010),
    ]

    # 2. Cached CRL revocation enabled: revocation=1 (WTD_REVOKE_WHOLECHAIN) & flags=0x3000.
    res_crl, obs_crl = _run_with_status(0, check_cached_revocation=True)
    assert res_crl == mcp_authenticode.WindowsVerification("valid", "OpenAI, L.L.C.")
    assert obs_crl == [
        (expected_hwnd, 1, 1, 0x3000),
        (expected_hwnd, 2, 1, 0x3000),
    ]

    # 3. Cached CRL reports CERT_E_REVOKED (0x800B010C) -> rejected as invalid and still CLOSEs state.
    res_rev, obs_rev = _run_with_status(0x800B010C, check_cached_revocation=True)
    assert res_rev == mcp_authenticode.WindowsVerification("invalid")
    assert obs_rev == [
        (expected_hwnd, 1, 1, 0x3000),
        (expected_hwnd, 2, 1, 0x3000),
    ]

    # 4. station_gui._verify_windows_authenticode enables cached CRL revocation (revocation=1, flags=0x3000).
    gui_ok, obs_gui_ok = _run_with_status(0, use_gui=True)
    assert gui_ok is True
    assert obs_gui_ok == [
        (expected_hwnd, 1, 1, 0x3000),
        (expected_hwnd, 2, 1, 0x3000),
    ]

    gui_rev, obs_gui_rev = _run_with_status(0x800B010C, use_gui=True)
    assert gui_rev is False
    assert obs_gui_rev == [
        (expected_hwnd, 1, 1, 0x3000),
        (expected_hwnd, 2, 1, 0x3000),
    ]
