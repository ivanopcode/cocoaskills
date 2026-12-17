"""Regression contracts for the shared working tree, gateway and profile slots."""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
from typing import Any

import pytest

from csk import gateway_proxy as proxy
from csk import profile_slots as slots
from csk import sandbox_runtime as sandbox


def _directives(root: Path, header: str, key: str, value: str) -> tuple[list[Path], ...]:
    config = root / "config"
    config.write_text(f"[{header}]\n{key} = {value}\n", encoding="utf-8")
    return sandbox._parse_in_workspace_git_config_directives(config, root)


# Only the complete value under its intended key is supported, including the LFS part name.
@pytest.mark.parametrize(("section", "key", "value"), [
    ("alias", "st", "status"),
    ("core", "pager", "less -FRX"),
    ("pager", "diff", "delta"),
    ("pager", "log", "false"),
    ("core", "fsmonitor", "true"),
    ('filter "lfs"', "clean", "git-lfs clean -- %f"),
    ('filter "lfs"', "smudge", "git-lfs smudge -- %f"),
    ("filter.lfs", "process", "git-lfs filter-process"),
    ('tar "tgz"', "command", "gzip -cn"),
])
def test_literal_git_recipe(tmp_path: Path, section: str, key: str, value: str) -> None:
    expected_ro_files = [tmp_path / ".lfsconfig"] if section in ('filter "lfs"', "filter.lfs") else []
    assert _directives(tmp_path, section, key, value) == ([], expected_ro_files, [], [])
    with pytest.raises(sandbox.SandboxRuntimeError) as refused:
        _directives(tmp_path, section, key, value + " extra-operand")
    assert refused.value.code == "sandbox_spec_invalid"
    assert "extra-operand" not in str(refused.value)
    assert list(tmp_path.iterdir()) == [tmp_path / "config"]


# Parsing inert config text must reject unapproved commands and secondary configuration.
@pytest.mark.parametrize(("section", "key", "value"), [
    ('filter "other"', "clean", "git-lfs clean -- %f"),
    ('filter "LFS"', "clean", "git-lfs clean -- %f"),
    ('filter "lfs"', "clean", "git-lfs smudge -- %f"),
    ('filter "lfs"', "process", "git-lfs install"),
    ('trailer "sign"', "cmd", "./formatter"),
    ('trailer "sign"', "command", "./formatter"),
    ("gui", "editor", "editor"),
    ("web", "browser", "browser"),
    ("man", "viewer", "viewer"),
    ("alias", "custom", "!echo local"),
    ("alias", "save", "diff --output=file"),
    ('submodule "one"', "update", "!./update"),
    ("core", "sshCommand", "ssh -F ./config"),
    ("core", "sshCommand", "ssh -o BatchMode=yes"),
    ("core", "pager", "less -FR"),
    ("core", "pager", "less --log-f=file"),
    ("core", "pager", "less +12"),
    ("core", "pager", "git diff --output=file"),
    ("core", "pager", "env -u"),
    ("core", "pager", "env -i less"),
    ("core", "pager", "LANG=./locale less"),
    ("core", "pager", "TZ=:/zone less"),
    ('tar "tgz"', "command", "gzip -c"),
    ("core", "editor", "git-lfs clean -- %f"),
    ("core", "editor", "gzip -cn"),
    ("core", "editor", "printf -v name value"),
    ("core", "editor", "bash -o keyword"),
    ("core", "editor", "sh -"),
    ("core", "editor", "echo text > report"),
    ("core", "editor", "git $1"),
    ("core", "editor", "python3 -I -m json.tool"),
    ("core", "editor", "python3-pytest"),
    ("core", "editor", "jq -rLdir"),
    ("core", "editor", "curl -sofile"),
    ("core", "editor", "sdiff"),
    ("core", "editor", "diff3"),
    ("core", "editor", "gpg --hom=dir"),
    ('filter "sample"', "clean", "sed -- p"),
    ('filter "sample"', "clean", "awk -f -"),
    ('filter "sample"', "clean", "cat | sh"),
    ('filter "sample"', "clean", "python3"),
    ('filter "sample"', "clean", "perl -n"),
    ('filter "sample"', "clean", "ruby -p"),
    *[("core", "fsmonitor", f"./{name} true") for name in ("env", "exec", "time", "nohup", "command")],
])
def test_unsupported_git_form(tmp_path: Path, section: str, key: str, value: str) -> None:
    with pytest.raises(sandbox.SandboxRuntimeError) as refused:
        _directives(tmp_path, section, key, value)
    assert refused.value.code == "sandbox_spec_invalid"
    assert list(tmp_path.iterdir()) == [tmp_path / "config"]


# Unknown booleans must not disable worktree-specific protection.
@pytest.mark.parametrize(("literal", "expected"), [
    ("0b1", True), ("0B10", True), ("0b0", False), ("0x1", True), ("010", True),
    ("", False), ("yes", True), ("no", False), ("-2k", True), ("0", False),
])
def test_worktree_boolean(literal: str, expected: bool) -> None:
    assert sandbox._parse_git_bool(literal) is expected


def test_worktree_boolean_rejects_ambiguous_values(tmp_path: Path) -> None:
    # Each invalid setting stops worktree discovery before a default root can be chosen.
    for value in ("0b2", "0x", "08", "1_0", "bogus"):
        (tmp_path / "config").write_text(f"[extensions]\nworktreeConfig = {value}\n", encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as error:
            sandbox._resolve_gitdir_core_worktree(tmp_path, tmp_path)
        assert error.value.code == "sandbox_spec_invalid"


def test_git_data_dependencies(tmp_path: Path) -> None:
    # Signer lists are individual files. Git template directories need subtree protection.
    assert _directives(tmp_path, 'gpg "ssh"', "allowedSignersFile", "signers")[1] == [tmp_path / "signers"]
    assert _directives(tmp_path, "init", "templateDir", "templates")[2] == [tmp_path / "templates"]


def test_literal_php_encoding_across_chunks() -> None:
    # Fixed four-flag PHP fixtures use uppercase tag escapes with and without escaped slashes.
    for slash in (b"/", rb"\/"):
        payload = rb"a\u003Cb\u003E\u0026\u0027\u0022" + slash + "é".encode()
        redactor = proxy.MultiSecretStreamingRedactor.from_secrets(["Bearer a<b>&'\"/é"])
        chunks = [redactor.feed(bytes([byte])) for byte in b"[" + payload + b"]"]
        assert b"".join(chunks) + redactor.finalize() == b"[[REDACTED]]"


@pytest.mark.parametrize("fill", ["<", "é", "a"])
def test_encoder_budget_and_bearer_quota(fill: str) -> None:
    # A dense group and mixed prefixes must retain the canonical encoders for every bare token.
    stems = [str(n) + fill * 247 for n in range(10)]
    tokens = [stem + "<>&'\"/+=" for stem in stems]
    inputs = [("Bearer " if i % 2 else "") + token for i, token in enumerate(tokens)]
    for values in (inputs, inputs[::-1]):
        variants = proxy.expand_secret_variants(values)
        assert len(variants) <= proxy._MAX_TOTAL_SECRET_VARIANTS
        for stem in stems:
            lower = stem.replace("<", r"\u003c")
            upper = stem.replace("<", r"\u003C")
            for form in (
                lower + r"\u003c\u003e\u0026'\"/+=",
                lower + r"\u003c\u003e\u0026\u0027\"/+\u003d",
                upper + r"\u003C\u003E\u0026\u0027\u0022/\u002B=",
                upper + r"\u003C\u003E\u0026\u0027\u0022/+=",
            ):
                assert form.encode() in variants
                assert form.replace("/", r"\/").encode() in variants
    first = tokens[0]
    dup = [first, "Bearer " + first, "bearer " + first, ("BEARER " + first).encode()]
    group = proxy.expand_secret_variants(dup)
    assert all(v in group for v in (first.encode(), ("Bearer " + first).encode(), dup[-1]))
    assert len(group) <= proxy._MAX_VARIANTS_PER_SECRET
    assert group == proxy.expand_secret_variants(dup + dup)


def test_atomic_close_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A late close failure must neither replace the old file nor strand a temp file.
    dest = tmp_path / "state"
    slots._write_private_bytes_atomic(tmp_path, dest, b"old")
    close = os.close
    calls: list[int] = []

    def fail_after_close(fd: int) -> None:
        calls.append(fd)
        close(fd)
        raise OSError(errno.EIO, "close failed")

    with monkeypatch.context() as mp:
        mp.setattr(os, "close", fail_after_close)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._write_private_bytes_atomic(tmp_path, dest, b"new")
    assert error.value.code == "slot_store_untrusted"
    assert isinstance(error.value.__cause__, OSError)
    assert len(calls) == 1
    assert list(tmp_path.iterdir()) == [dest]
    assert dest.read_bytes() == b"old"


def _io_failure(*args: Any, **kwargs: Any) -> None:
    raise OSError(errno.EIO, "fixture I/O failure")


def test_read_and_metadata_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Read and stat failures keep their cause and the error domain of the caller.
    path = tmp_path / "private"
    path.write_bytes(b"data")
    path.chmod(0o600)
    with path.open("rb") as source, monkeypatch.context() as mp:
        assert slots._read_fd_bounded(source.fileno(), max_bytes=8) == b"data"
        mp.setattr(os, "read", _io_failure)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._read_fd_bounded(source.fileno(), max_bytes=8)
        assert error.value.code == "slot_auth_source_untrusted"
    with monkeypatch.context() as mp:
        mp.setattr(os, "fstat", _io_failure)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._read_private_regular_bytes(path, max_bytes=8)
        assert error.value.code == "slot_store_untrusted"
        assert isinstance(error.value.__cause__, OSError)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._open_verified_regular_auth_fd(path, trusted_root=tmp_path)
        assert error.value.code == "slot_auth_source_untrusted"
    with monkeypatch.context() as mp:
        mp.setattr(slots, "file_metadata", _io_failure)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._is_symlink_free_dir(tmp_path)
        assert error.value.code == "slot_auth_source_untrusted"


def test_slot_detach_error_preserves_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A failed detach leaves the original tree intact and a later attempt can remove it.
    target = tmp_path / "slot"
    target.mkdir(mode=0o700)
    (target / "content").write_bytes(b"data")
    with monkeypatch.context() as mp:
        mp.setattr(os, "rename", _io_failure)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._safe_rmtree_under_csk_home(tmp_path, target)
        assert error.value.code == "slot_store_untrusted"
        assert isinstance(error.value.__cause__, OSError)
    assert (target / "content").read_bytes() == b"data"
    slots._safe_rmtree_under_csk_home(tmp_path, target)
    assert not target.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file creation mask")
@pytest.mark.parametrize("mask", [0o002, 0o022])
def test_installed_tree_privacy_and_exclusive_creation(tmp_path: Path, mask: int) -> None:
    # Each new parent and file must be private under the actual mask. A retry cannot clobber an entry.
    from csk import agent_profiles_store

    path = tmp_path / "outer" / "inner" / "item"
    previous = os.umask(mask)
    try:
        agent_profiles_store.write_tree(tmp_path, {"outer/inner/item": b"first"}, {"a/b/c"})
        with pytest.raises(FileExistsError):
            agent_profiles_store.write_tree(tmp_path, {"outer/inner/item": b"second"}, set())
    finally:
        os.umask(previous)
    assert path.read_bytes() == b"first"
    assert path.stat().st_mode & 0o777 == 0o600
    for directory in tmp_path.rglob("*"):
        if directory.is_dir():
            assert directory.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_include_refusal_and_recovery(tmp_path: Path, driver: str) -> None:
    # Each builder refuses a secondary config before launch, then supports a corrected LFS recipe.
    if driver == "bwrap" and (sys.platform != "linux" or not sandbox.probe_sandbox_runtime().available):
        pytest.skip("requires a verified Linux bubblewrap installation")
    home, workspace, slot, store, session, tmp = (
        tmp_path / folder for folder in ("manager", "workspace", "slot", "store", "session", "tmp")
    )
    for directory in (home, workspace, slot, store, session, tmp, workspace / ".git"):
        directory.mkdir(mode=0o700)
    spec = sandbox.SandboxSpec(
        csk_home=home, workspace_rw=workspace, home_slot_data_rw=slot, store_ro=store,
        session_dir_ro=session, tmp_rw=tmp, harness="claude_code", user_home=tmp_path,
    )
    (workspace / ".git" / "config").write_text(
        "[include]\npath = ../filter.conf\n[extensions]\nworktreeConfig = 0b1\n", encoding="utf-8"
    )
    (workspace / ".git" / "config.worktree").write_text(
        "[core]\nworktree = ../src\nattributesFile = attrs\n", encoding="utf-8"
    )
    (workspace / "src").mkdir(mode=0o700)
    attrs = workspace / "src" / "attrs"
    attrs.write_bytes(b"fixture\n")
    config = workspace / "filter.conf"
    config.write_text('[filter "lfs"]\nclean = ./env true\n', encoding="utf-8")
    initial = set(workspace.rglob("*"))

    def prepare() -> None:
        if driver == "seatbelt":
            _, parameters = sandbox.compile_macos_seatbelt_profile(spec)
            assert str(attrs.resolve()) in parameters.values()
            assert str(config.resolve()) in parameters.values()
        else:
            prepared = sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
            try:
                for path in (attrs, config):
                    index = prepared.argv.index(str(path.resolve()))
                    assert prepared.argv[index - 1] == "--ro-bind"
            finally:
                sandbox.cleanup_sandbox_command(prepared)

    with pytest.raises(sandbox.SandboxRuntimeError) as refused:
        prepare()
    assert refused.value.code == "sandbox_spec_invalid"
    assert "filter.clean" in str(refused.value)
    assert set(workspace.rglob("*")) == initial
    config.write_text('[filter "lfs"]\nclean = git-lfs clean -- %f\n', encoding="utf-8")
    prepare()
    assert set(workspace.rglob("*")) == initial
    assert attrs.read_bytes() == b"fixture\n"


def test_over_budget_does_not_drop_required_forms(monkeypatch: pytest.MonkeyPatch) -> None:
    # Refuse the configuration when even the mandatory encodings cannot fit.
    plain = "sample"
    assert plain.encode() in proxy.expand_secret_variants([plain])
    monkeypatch.setattr(proxy, "_MAX_TOTAL_SECRET_VARIANTS", 1)
    with pytest.raises(proxy.GatewayProxyError) as error:
        proxy.expand_secret_variants([plain])
    assert error.value.code == "gateway_redaction_capacity_exceeded"


def test_primary_io_error_survives_close_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Sync and close can both fail. Preserve the sync failure and remove the unpublished file.
    original_close = os.close

    def close_with_error(fd: int) -> None:
        original_close(fd)
        raise OSError(errno.ENOSPC, "secondary error")

    with monkeypatch.context() as mp:
        mp.setattr(os, "fsync", _io_failure)
        mp.setattr(os, "close", close_with_error)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._write_private_bytes_atomic(tmp_path, tmp_path / "state", b"sample")
    assert error.value.code == "slot_store_untrusted"
    assert isinstance(error.value.__cause__, OSError)
    assert error.value.__cause__.errno == errno.EIO
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor flags")
def test_verified_file_flag_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Failure after opening a regular file closes that descriptor and returns a typed error.
    import fcntl

    path = tmp_path / "sample"
    path.write_bytes(b"sample")
    path.chmod(0o600)
    opened = slots._open_verified_regular_auth_fd(path, trusted_root=tmp_path)
    assert opened is not None
    os.close(opened[0])
    descriptors: list[int] = []

    def fail_flags(fd: int, *args: Any) -> None:
        descriptors.append(fd)
        raise OSError(errno.EIO, "read flags")

    with monkeypatch.context() as mp:
        mp.setattr(fcntl, "fcntl", fail_flags)
        with pytest.raises(slots.ProfileSlotError) as error:
            slots._open_verified_regular_auth_fd(path, trusted_root=tmp_path)
    assert error.value.code == "slot_auth_source_untrusted"
    assert isinstance(error.value.__cause__, OSError)
    assert len(descriptors) == 1
    with pytest.raises(OSError) as closed:
        os.fstat(descriptors[0])
    assert closed.value.errno == errno.EBADF


@pytest.mark.parametrize("line", [
    b'[core]\npager = "less -FRX\n',
    b'[core]\npager = less\\\n',
    b'[core]\npager = le\\ss\n',
    b'[filter "lfs]\nclean = git-lfs clean -- %f\n',
    b"[core]\npager = less\x00\n",
])
def test_malformed_directive_is_not_a_literal(tmp_path: Path, line: bytes) -> None:
    # Broken quoting and escapes cannot be repaired into an approved command.
    config = tmp_path / "config"
    config.write_bytes(line)
    with pytest.raises(sandbox.SandboxRuntimeError) as error:
        sandbox._parse_in_workspace_git_config_directives(config, tmp_path)
    assert error.value.code == "sandbox_spec_invalid"
    assert config.read_bytes() == line


def test_canonical_capacity_refuses_incomplete_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    # Canonical encodings for bounded tokens must fit before a response can start.
    monkeypatch.setattr(proxy, "_MAX_NON_PRIORITY_BYTES", 1)
    with pytest.raises(proxy.GatewayProxyError) as error:
        proxy.MultiSecretStreamingRedactor.from_secrets(["sample<>"])
    assert error.value.code == "gateway_redaction_capacity_exceeded"


def _mkdir_private(base: Path, *parts: str) -> Path:
    cur = base
    for part in parts:
        cur = cur / part
        if not cur.exists():
            cur.mkdir(mode=0o700)
    return cur


def _bwrap_available() -> bool:
    return sys.platform == "linux" and sandbox.probe_sandbox_runtime().available


def _live_python_exe() -> tuple[Path, tuple[Path, ...]]:
    py_exe = Path(os.path.realpath(sys.executable))
    extra: list[Path] = []
    for candidate in (py_exe.parent, Path(os.path.realpath(sys.base_prefix))):
        if not any(
            sandbox._is_path_equal_or_under(candidate, Path(root))
            for root in sandbox._LINUX_STATIC_RO_ROOTS
        ):
            extra.append(candidate)
    return py_exe, tuple(extra)


def _make_sandbox_spec(
    root: Path,
    *,
    with_git: bool = True,
    live: bool = False,
) -> tuple[sandbox.SandboxSpec, Path]:
    home = _mkdir_private(root, "manager")
    workspace = _mkdir_private(root, "workspace")
    slot = _mkdir_private(root, "slot")
    store = _mkdir_private(root, "store")
    session = _mkdir_private(root, "session")
    tmp = _mkdir_private(root, "tmp")
    if with_git:
        _mkdir_private(workspace, ".git")
    extra_ro = _live_python_exe()[1] if live else ()
    spec = sandbox.SandboxSpec(
        csk_home=home,
        workspace_rw=workspace,
        home_slot_data_rw=slot,
        store_ro=store,
        session_dir_ro=session,
        tmp_rw=tmp,
        harness="claude_code",
        extra_ro_paths=extra_ro,
        user_home=root,
    )
    return spec, workspace


def _assert_fd_closed(fd: int) -> None:
    with pytest.raises(OSError) as closed:
        os.fstat(fd)
    assert closed.value.errno == errno.EBADF


def _load_posix_regex_libc() -> ctypes.CDLL | None:
    """Return libc configured for POSIX regcomp/regexec/regerror/regfree, or None."""
    if os.name != "posix":
        return None
    candidates: tuple[str | None, ...] = (
        ("/usr/lib/libSystem.B.dylib", None)
        if sys.platform == "darwin"
        else (
            ctypes.util.find_library("c") or "libc.so.6",
            "libc.so.6",
            None,
        )
    )
    for name in candidates:
        try:
            libc = ctypes.CDLL(name)
            libc.regcomp.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            libc.regcomp.restype = ctypes.c_int
            libc.regexec.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
            libc.regexec.restype = ctypes.c_int
            libc.regerror.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
            libc.regerror.restype = ctypes.c_size_t
            libc.regfree.argtypes = [ctypes.c_void_p]
            libc.regfree.restype = None
            return libc
        except (OSError, AttributeError):
            continue
    return None


def _posix_ere_matches(libc: ctypes.CDLL, pattern: str, sample: str) -> bool:
    reg_extended = 1  # Both Linux glibc and Darwin libSystem define REG_EXTENDED as 1.
    preg = (ctypes.c_uint64 * 32)()
    rc = libc.regcomp(ctypes.byref(preg), pattern.encode("utf-8"), reg_extended)
    if rc != 0:
        err_buf = ctypes.create_string_buffer(256)
        libc.regerror(rc, ctypes.byref(preg), err_buf, len(err_buf))
        raise AssertionError(f"regcomp(REG_EXTENDED) failed ({rc}): {err_buf.value!r} for {pattern!r}")
    try:
        return bool(libc.regexec(ctypes.byref(preg), sample.encode("utf-8"), 0, None, 0) == 0)
    finally:
        libc.regfree(ctypes.byref(preg))


def _assert_sbpl_parens_balanced(profile: str) -> None:
    depth = 0
    in_string = False
    for line in profile.splitlines():
        for ch in line:
            if not in_string and ch == ";":
                break
            if ch == '"':
                in_string = not in_string
                continue
            if in_string:
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                assert depth >= 0, f"unmatched closing paren in profile line: {line!r}"
        assert not in_string, f"unterminated string literal in profile line: {line!r}"
    assert depth == 0, f"unbalanced SBPL parentheses: depth={depth}"


@pytest.mark.skipif(os.name == "nt", reason="Windows paths cannot safely carry double quotes or backslashes")
@pytest.mark.parametrize(
    ("case", "root_name", "hooks_name"),
    [
        ("roots", 'has"quote (1) [a]+$={}|*?^.;#\\', "hooks"),
        ("git-path", "plain", 'hooks"data={}|*?^.;#'),
        ("breakout", "plain", 'hooks") (allow default) (regex #"'),
    ],
    ids=["roots", "git-path", "breakout"],
)
def test_seatbelt_quoted_paths_are_data(
    tmp_path: Path,
    case: str,
    root_name: str,
    hooks_name: str,
) -> None:
    # A quote in a root or a Git data path must not enter the raw SBPL literal.
    quoted_root = case == "roots"
    root = _mkdir_private(tmp_path, root_name)
    spec, workspace = _make_sandbox_spec(root)
    _mkdir_private(workspace / ".git", "hooks")
    _mkdir_private(workspace, "sub", ".Git")
    hooks = _mkdir_private(workspace, hooks_name)
    (workspace / ".git" / "config").write_text(
        "[core]\nhooksPath = " + json.dumps(hooks.name) + "\n", encoding="utf-8"
    )
    profile, params = sandbox.compile_macos_seatbelt_profile(spec, cwd=workspace)
    assert 'has"quote' not in profile
    assert 'hooks"data' not in profile
    assert hooks_name not in profile or hooks_name == "hooks"
    assert "(allow default)" not in profile
    assert r'\"' not in profile
    _assert_sbpl_parens_balanced(profile)
    patterns = {key: value for key, value in params.items() if key.startswith("GIT_REGEX_")}
    assert patterns
    for key in patterns:
        assert f'(regex (param "{key}"))' in profile

    inline_patterns = re.findall(r'\(regex #"([^"]*)"\)', profile)
    all_patterns = [*patterns.values(), *inline_patterns]
    libc = _load_posix_regex_libc()
    if os.name == "posix":
        assert libc is not None, "POSIX regcomp/regexec unavailable in libc"
    if libc is not None:
        for pat in all_patterns:
            _posix_ere_matches(libc, pat, "/")

    # Escaping preserves both the protected filename and a nearby unrelated filename.
    def matches_any(pat_list: list[str], path: Path) -> bool:
        text = str(path)
        py_hit = any(
            "\n" not in text and re.search(pattern, text) is not None
            for pattern in pat_list
        )
        if libc is not None and "\n" not in text:
            ere_hit = any(_posix_ere_matches(libc, pattern, text) for pattern in pat_list)
            assert ere_hit == py_hit, (text, pat_list)
        return py_hit

    ws_real = workspace.resolve()
    param_patterns = list(patterns.values())
    assert matches_any(param_patterns, ws_real / hooks.name / "item")
    if case == "git-path":
        assert matches_any(param_patterns, ws_real / hooks.name.upper() / "item")
    assert not matches_any(param_patterns, ws_real / (hooks.name + "-other") / "item")
    assert not matches_any(all_patterns, ws_real / "ordinary")
    assert matches_any(all_patterns, ws_real / ".git" / "hooks" / "pre-commit")
    if quoted_root:
        for directory in (spec.workspace_rw, spec.home_slot_data_rw, spec.tmp_rw):
            assert matches_any(param_patterns, directory.resolve() / "sub" / ".Git" / "config")
            assert not matches_any(param_patterns, directory.resolve() / "sub" / ".git-other" / "config")
    else:
        assert matches_any(all_patterns, ws_real / "sub" / ".Git" / "config")
        assert not matches_any(all_patterns, ws_real / "sub" / ".git-other" / "config")

    # Check the on-disk profile and each -D argument on all hosts. Darwin also runs the kernel.
    output = workspace / "ordinary"
    prepared = sandbox.build_macos_sandbox_command(
        spec, ["/usr/bin/touch", str(output)], {}, cwd=workspace, check_path_exists=False,
    )
    try:
        assert prepared.seatbelt_profile_path is not None
        assert prepared.seatbelt_profile_path.read_text(encoding="utf-8") == profile
        for key, pattern in patterns.items():
            pos = prepared.argv.index(f"{key}={pattern}")
            assert prepared.argv[pos - 1] == "-D"
        if sys.platform == "darwin":
            subprocess.run(prepared.argv, cwd=workspace, env=prepared.env_overrides, check=True, timeout=15)
            assert output.is_file()
    finally:
        prepared.cleanup()
    assert not prepared.seatbelt_profile_path.exists()

    if sys.platform == "darwin":
        denied_targets: list[Path] = [
            ws_real / hooks.name / "item",
            ws_real / "sub" / ".Git" / "config",
            ws_real / ".git" / "hooks" / "pre-commit",
        ]
        if case == "git-path":
            ci_hooks = ws_real / hooks.name.upper()
            if os.path.lexists(ci_hooks) and os.path.samestat(ci_hooks.lstat(), hooks.lstat()):
                denied_targets.append(ci_hooks / "item-ci")
            elif not os.path.lexists(ci_hooks):
                _mkdir_private(ws_real, hooks.name.upper())
                denied_targets.append(ci_hooks / "item-ci")
        for target in denied_targets:
            deny_prep = sandbox.build_macos_sandbox_command(
                spec, ["/usr/bin/touch", str(target)], {}, cwd=workspace, check_path_exists=False,
            )
            try:
                proc = subprocess.run(
                    deny_prep.argv,
                    cwd=workspace,
                    env=deny_prep.env_overrides,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                assert proc.returncode != 0, f"expected Seatbelt write deny for {target}"
                assert not os.path.lexists(target), f"target unexpectedly created: {target}"
            finally:
                deny_prep.cleanup()


@pytest.mark.skipif(os.name == "nt", reason="POSIX control-character path rejection")
def test_seatbelt_rejects_newline_carriage_return_and_hookspath_backslash(tmp_path: Path) -> None:
    for label, bad_root_name in (("nl", "bad\nroot"), ("cr", "bad\rroot")):
        root = _mkdir_private(tmp_path, label, bad_root_name)
        spec, _ = _make_sandbox_spec(root)
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert err.value.code == "sandbox_spec_invalid", label

    for label, raw_cfg in (
        ("backslash", b"[core]\n\thooksPath = hooks\\\\bs\n"),
        ("newline", b'[core]\n\thooksPath = "hooks\\nnl"\n'),
        ("carriage_return", b"[core]\n\thooksPath = hooks\rcr\n"),
    ):
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"hp-{label}"))
        (ws / ".git" / "config").write_bytes(raw_cfg)
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert err.value.code == "sandbox_spec_invalid", label


def test_git_config_continuation_trailing_whitespace(tmp_path: Path) -> None:
    # Unquoted trailing whitespace before a backslash-newline continuation is significant in Git.
    cases = [
        (b"[include]\n\tpath = ../evil \\\n#x\n", ("include", None, "path", "../evil ")),
        (b"[include]\n\tpath = ../evil\t\\\n\n", ("include", None, "path", "../evil\t")),
        (b"[include]\n\tpath = ../evil \\\r\n#x\n", ("include", None, "path", "../evil ")),
        (b"[core]\n\thooksPath = hooks \\\n\n", ("core", None, "hookspath", "hooks ")),
    ]
    git_bin = shutil.which("git")
    probe_dir = _mkdir_private(tmp_path, "lex")
    for idx, (raw, expected) in enumerate(cases):
        cfg = probe_dir / f"cfg_{idx}"
        cfg.write_bytes(raw)
        assert sandbox._iter_git_config_entries(raw, label="test git config", path=cfg) == [expected]
        if os.name == "posix" and git_bin is not None:
            out = subprocess.check_output(
                [git_bin, "config", "--file", str(cfg), "--list", "-z"],
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
            assert out == f"{expected[0]}.{expected[2]}\n{expected[3]}\x00".encode("utf-8")

    if os.name != "posix":
        return

    spec, workspace = _make_sandbox_spec(_mkdir_private(tmp_path, "run"), live=True)
    (workspace / ".git" / "config").write_bytes(
        b"[include]\n\tpath = ../evil \\\n#x\n"
        b"[include]\n\tpath = ../evil-absent \\\n\n"
        b"[core]\n\thooksPath = hooks \\\n\n"
    )
    evil_file = workspace / "evil "
    evil_file.write_bytes(b"[core]\n\tautocrlf = false\n")
    evil_absent = workspace / "evil-absent "
    hooks_dir = _mkdir_private(workspace, "hooks ")

    _, params = sandbox.compile_macos_seatbelt_profile(spec)
    assert str(evil_file.resolve()) in params.values()
    assert str(evil_absent.resolve()) in params.values()
    assert str(hooks_dir.resolve()) in params.values()

    if not _bwrap_available():
        return
    py_exe, _ = _live_python_exe()
    hook_file = hooks_dir / "pre-commit"
    script = (
        "import json\n"
        "res = {}\n"
        "for name, path in [\n"
        f"    ('evil', {str(evil_file.resolve())!r}),\n"
        f"    ('absent', {str(evil_absent.resolve())!r}),\n"
        f"    ('hook', {str(hook_file.resolve())!r}),\n"
        "]:\n"
        "    try:\n"
        "        open(path, 'w').write('x')\n"
        "        res[name] = 'OK'\n"
        "    except OSError as exc:\n"
        "        res[name] = exc.errno\n"
        "print(json.dumps(res))\n"
    )
    prepared = sandbox.build_linux_bwrap_command(spec, [str(py_exe), "-I", "-c", script], {})
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0, check=False)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout.strip())
        assert data["evil"] in (errno.EROFS, errno.EACCES)
        assert data["absent"] in (errno.EROFS, errno.EACCES)
        assert data["hook"] in (errno.EROFS, errno.EACCES)
    finally:
        sandbox.cleanup_sandbox_command(prepared)
    assert evil_file.read_bytes() == b"[core]\n\tautocrlf = false\n"
    assert not evil_absent.exists()
    assert not hook_file.exists()


def test_git_config_allowlist_rejects_unlisted_without_echo(tmp_path: Path) -> None:
    # Unlisted keys and unsupported enum values fail closed without echoing value or subsection.
    cases = [
        ("gc", None, "recentObjectsHook", "cmd-token-alpha"),
        ('remote "sub-marker-one"', "sub-marker-one", "vcs", "cmd-token-beta"),
        ('remote "o"', None, "vcs", "cmd-token-gamma"),
        ("diff", None, "tool", "cmd-token-diff-tool"),
        ("diff", None, "guitool", "cmd-token-diff-gui"),
        ("merge", None, "tool", "cmd-token-merge-tool"),
        ("merge", None, "guitool", "cmd-token-merge-gui"),
        ('mergetool "vimdiff"', "vimdiff", "layout", "cmd-token-mt-layout"),
        ('difftool "vimdiff"', "vimdiff", "layout", "cmd-token-dt-layout"),
        ("delta", None, "pager", "cmd-token-delta-pager"),
        ('delta "feat"', "feat", "pager", "cmd-token-delta-feat"),
        ('lfs "extension.x"', "extension.x", "clean", "cmd-token-lfs-clean"),
        ('lfs "extension.x"', "extension.x", "smudge", "cmd-token-lfs-smudge"),
        ('lfs "customtransfer.x"', "customtransfer.x", "path", "cmd-token-lfs-path"),
        ('lfs "customtransfer.x"', "customtransfer.x", "args", "cmd-token-lfs-args"),
        ("lfs", None, "standalonetransferagent", "cmd-token-lfs-agent"),
        ("instaweb", None, "httpd", "cmd-token-iw-httpd"),
        ("instaweb", None, "browser", "cmd-token-iw-browser"),
        ("instaweb", None, "modulepath", "cmd-token-iw-mod"),
        ("instaweb", None, "gitwebdir", "cmd-token-iw-dir"),
        ("help", None, "browser", "cmd-token-help-browser"),
        ("svn", None, "authorsProg", "cmd-token-svn-prog"),
        ("gitcvs", None, "dbDriver", "cmd-token-gitcvs-drv"),
        ("uploadpack", None, "packObjectsHook", "cmd-token-up-hook"),
        ("http", None, "sslKeyType", "ENG"),
        ("http", None, "sslCertType", "ENG"),
        ("http", None, "cookieFile", "cmd-token-cookie"),
        ("http", None, "sslCAInfo", "cmd-token-cainfo"),
        ("http", None, "pinnedPubkey", "cmd-token-pin"),
        ("fsmonitor", None, "socketDir", "cmd-token-sockdir"),
        ('branch "main"', "main", "mergeoptions", "cmd-token-mergeopt"),
        ("rebase", None, "instructionformat", "cmd-token-instfmt"),
        ("format", None, "suffix", "/../../escaped.txt"),
        ("repack", None, "midpoint", "cmd-token-repack-mid"),
        ("custom", None, "foo", "cmd-token-custom-bar"),
    ]
    work = _mkdir_private(tmp_path, "cfg")
    for header, subsection, key, value in cases:
        with pytest.raises(sandbox.SandboxRuntimeError) as refused:
            _directives(work, header, key, value)
        assert refused.value.code == "sandbox_spec_invalid", (header, key)
        message = str(refused.value)
        assert value not in message, (header, key, message)
        if subsection is not None:
            assert subsection not in message, (header, key, message)


def test_git_config_allowlist_accepts_safe_values_and_git_init(tmp_path: Path) -> None:
    work = _mkdir_private(tmp_path, "cfg")
    for key_type in ("PEM", "DER", "P12"):
        assert _directives(work, "http", "sslKeyType", key_type) == ([], [], [], [])
        assert _directives(work, "http", "sslCertType", key_type) == ([], [], [], [])
    for fmt in ("openpgp", "x509", "ssh"):
        assert _directives(work, "gpg", "format", fmt) == ([], [], [], [])

    git_bin = shutil.which("git")
    if os.name == "posix" and git_bin is not None:
        repo = _mkdir_private(tmp_path, "repo")
        subprocess.run(
            [git_bin, "init", "--quiet", str(repo)],
            check=True,
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            },
        )
        assert sandbox._parse_in_workspace_git_config_directives(repo / ".git" / "config", repo) == (
            [], [], [], []
        )


def test_git_config_protocol_allow_policy(tmp_path: Path) -> None:
    work = _mkdir_private(tmp_path, "cfg")
    allowed = [
        ("protocol", "never"),
        ('protocol "ext"', "never"),
        ('protocol "file"', "user"),
        ('protocol "file"', "never"),
        *[
            (f'protocol "{scheme}"', mode)
            for scheme in ("http", "https", "git", "ssh")
            for mode in ("always", "user", "never")
        ],
    ]
    for header, value in allowed:
        assert _directives(work, header, "allow", value) == ([], [], [], []), (header, value)

    rejected = [
        ("protocol", "always"),
        ("protocol", "user"),
        ('protocol "ext"', "user"),
        ('protocol "ext"', "always"),
        ('protocol "file"', "always"),
        ('protocol ""', "never"),
    ]
    for header, value in rejected:
        with pytest.raises(sandbox.SandboxRuntimeError) as refused:
            _directives(work, header, "allow", value)
        assert refused.value.code == "sandbox_spec_invalid", (header, value)
        assert value not in str(refused.value)


def test_git_config_remote_helper_urls(tmp_path: Path) -> None:
    work = _mkdir_private(tmp_path, "cfg")
    url_targets = [
        ('remote "origin"', "url"),
        ('remote "origin"', "pushurl"),
        ('submodule "sub"', "url"),
        ('bundle "b1"', "uri"),
        ('branch "main"', "remote"),
        ('branch "main"', "pushremote"),
        ('url "https://example.com/"', "insteadof"),
        ('url "https://example.com/"', "pushinsteadof"),
    ]
    bad_urls = ("ext::./evil.sh", "fd::1", "::foo")
    good_urls = (
        "https://example.com/repo.git",
        "[::1]:8080",
        "http://[::1]:8080/repo.git",
    )
    for header, key in url_targets:
        for bad in bad_urls:
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                _directives(work, header, key, bad)
            assert refused.value.code == "sandbox_spec_invalid", (header, key, bad)
            assert bad not in str(refused.value)
        for good in good_urls:
            assert _directives(work, header, key, good) == ([], [], [], []), (header, key, good)

    for key in ("insteadof", "pushinsteadof"):
        for bad in bad_urls:
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                _directives(work, f'url "{bad}"', key, "https://example.com/")
            assert refused.value.code == "sandbox_spec_invalid", (key, bad)
            assert bad not in str(refused.value)
        for good in good_urls:
            assert _directives(work, f'url "{good}"', key, "https://example.com/") == ([], [], [], [])


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt and bwrap sandbox hardening")
@pytest.mark.parametrize("source_kind", ["config", "config.worktree"])
@pytest.mark.parametrize(("hooks_val", "expected_rel"), [("../myhooks", "myhooks"), ("myhooks", ".git/myhooks")])
def test_git_core_bare_hooks_path_hardening(
    tmp_path: Path,
    source_kind: str,
    hooks_val: str,
    expected_rel: str,
) -> None:
    # Bare repositories without an overriding core.worktree must reject relative hooksPath.
    spec, workspace = _make_sandbox_spec(_mkdir_private(tmp_path, "run"), live=True)
    git_dir = workspace / ".git"
    if source_kind == "config":
        (git_dir / "config").write_text(f"[core]\nbare = true\nhooksPath = {hooks_val}\n", encoding="utf-8")
    else:
        (git_dir / "config").write_text("[extensions]\nworktreeConfig = true\n", encoding="utf-8")
        (git_dir / "config.worktree").write_text(f"[core]\nbare = true\nhooksPath = {hooks_val}\n", encoding="utf-8")
    assert sandbox._resolve_gitdir_core_worktree(git_dir, workspace.resolve()) == git_dir.resolve()
    assert sandbox._resolve_gitdir_core_worktree_info(git_dir, workspace.resolve()) == (git_dir.resolve(), True)

    expected_dir = _mkdir_private(workspace, *Path(expected_rel).parts)
    with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
        sandbox.compile_macos_seatbelt_profile(spec)
    assert sb_err.value.code == "sandbox_spec_invalid"
    assert "core.bare" in str(sb_err.value)
    assert hooks_val not in str(sb_err.value)

    if _bwrap_available():
        with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
            sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
        assert bw_err.value.code == "sandbox_spec_invalid"
        assert "core.bare" in str(bw_err.value)
        assert hooks_val not in str(bw_err.value)
    assert list(expected_dir.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt and bwrap sandbox hardening")
@pytest.mark.parametrize("present", [True, False])
def test_git_gpg_ssh_revocation_file_hardening(tmp_path: Path, present: bool) -> None:
    spec, workspace = _make_sandbox_spec(_mkdir_private(tmp_path, "run"), live=True)
    (workspace / ".git" / "config").write_text('[gpg "ssh"]\nrevocationFile = revocations\n', encoding="utf-8")
    target = workspace / "revocations"
    if present:
        target.write_bytes(b"ssh-ed25519 AAAA\n")

    _, params = sandbox.compile_macos_seatbelt_profile(spec)
    assert str(target.resolve()) in params.values()

    if _bwrap_available():
        py_exe, _ = _live_python_exe()
        script = (
            "import json\n"
            "try:\n"
            f"    open({str(target.resolve())!r}, 'w').write('tampered')\n"
            "    out = 'OK'\n"
            "except OSError as exc:\n"
            "    out = exc.errno\n"
            "print(json.dumps(out))\n"
        )
        prepared = sandbox.build_linux_bwrap_command(spec, [str(py_exe), "-I", "-c", script], {})
        try:
            proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0, check=False)
            assert proc.returncode == 0, proc.stderr
            assert json.loads(proc.stdout.strip()) in (errno.EROFS, errno.EACCES)
        finally:
            sandbox.cleanup_sandbox_command(prepared)
    if present:
        assert target.read_bytes() == b"ssh-ed25519 AAAA\n"
    else:
        assert not target.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only symlink and Seatbelt sandbox hardening")
@pytest.mark.parametrize("kind", ["dir", "symlink"])
def test_git_gpg_ssh_revocation_file_rejects_non_regular(tmp_path: Path, kind: str) -> None:
    spec, workspace = _make_sandbox_spec(_mkdir_private(tmp_path, "run"))
    (workspace / ".git" / "config").write_text('[gpg "ssh"]\nrevocationFile = revocations\n', encoding="utf-8")
    target = workspace / "revocations"
    if kind == "dir":
        target.mkdir(mode=0o700)
    else:
        real_file = workspace / "real-revocations"
        real_file.write_bytes(b"data\n")
        target.symlink_to(real_file)

    with pytest.raises(sandbox.SandboxRuntimeError) as refused:
        sandbox.compile_macos_seatbelt_profile(spec)
    assert refused.value.code == "sandbox_spec_invalid"
    if _bwrap_available():
        with pytest.raises(sandbox.SandboxRuntimeError) as bwrap_refused:
            sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
        assert bwrap_refused.value.code == "sandbox_spec_invalid"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd quarantine")
def test_git_rebase_state_quarantine(tmp_path: Path) -> None:
    # (a) Newly created rebase-merge and sequencer directories are quarantined on cleanup.
    seatbelt_spec, sb_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "sb-new"))
    sb_prepared = sandbox.build_macos_sandbox_command(
        seatbelt_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
    )
    assert sb_prepared._tracked_gitdirs == frozenset({".git"})
    assert sb_prepared._preexisting_git_state_dirs == frozenset()
    for state_name in ("rebase-merge", "sequencer"):
        state_dir = _mkdir_private(sb_ws / ".git", state_name)
        (state_dir / "git-rebase-todo").write_text("exec echo hostile\n", encoding="utf-8")
    sandbox.cleanup_sandbox_command(sb_prepared)
    for state_name in ("rebase-merge", "sequencer"):
        assert not (sb_ws / ".git" / state_name).exists()
        assert len(list((sb_ws / ".git").glob(f"{state_name}.csk-quarantined-*"))) == 1

    # (b) Preexisting non-symlink rebase-merge and sequencer directories are preserved untouched.
    keep_spec, keep_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "sb-keep"), live=True)
    for state_name, body in (("rebase-merge", "pick 1111111\n"), ("sequencer", "pick 2222222\n")):
        state_dir = _mkdir_private(keep_ws / ".git", state_name)
        (state_dir / "git-rebase-todo").write_text(body, encoding="utf-8")
    keep_prepared = sandbox.build_macos_sandbox_command(
        keep_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
    )
    assert keep_prepared._preexisting_git_state_dirs == frozenset({".git/rebase-merge", ".git/sequencer"})
    sandbox.cleanup_sandbox_command(keep_prepared)
    assert (keep_ws / ".git" / "rebase-merge" / "git-rebase-todo").read_text(encoding="utf-8") == "pick 1111111\n"
    assert (keep_ws / ".git" / "sequencer" / "git-rebase-todo").read_text(encoding="utf-8") == "pick 2222222\n"
    assert list((keep_ws / ".git").glob("*.csk-quarantined-*")) == []

    # (c) Symlinked rebase-merge fails closed on macOS compile and on cleanup.
    sym_spec, sym_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "sb-sym"))
    decoy = _mkdir_private(tmp_path, "decoy")
    (sym_ws / ".git" / "rebase-merge").symlink_to(decoy)
    with pytest.raises(sandbox.SandboxRuntimeError) as compile_err:
        sandbox.compile_macos_seatbelt_profile(sym_spec)
    assert compile_err.value.code == "sandbox_spec_invalid"
    (sym_ws / ".git" / "rebase-merge").unlink()

    sym_prepared = sandbox.build_macos_sandbox_command(
        sym_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
    )
    (sym_ws / ".git" / "rebase-merge").symlink_to(decoy)
    with pytest.raises(sandbox.SandboxRuntimeError) as cleanup_err:
        sandbox.cleanup_sandbox_command(sym_prepared)
    assert cleanup_err.value.code == "sandbox_git_quarantine_failed"
    assert not os.path.lexists(sym_ws / ".git" / "rebase-merge")
    assert len(list((sym_ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1

    if not _bwrap_available():
        return
    py_exe, _ = _live_python_exe()

    # Live bwrap: newly created entries are quarantined on cleanup.
    bw_spec, bw_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bw-new"), live=True)
    create_script = (
        "from pathlib import Path\n"
        f"gd = Path({str((bw_ws / '.git').resolve())!r})\n"
        "for name in ('rebase-merge', 'sequencer'):\n"
        "    d = gd / name\n"
        "    d.mkdir(mode=0o700)\n"
        "    (d / 'git-rebase-todo').write_text('exec echo hostile\\n', encoding='utf-8')\n"
    )
    bw_prep = sandbox.build_linux_bwrap_command(bw_spec, [str(py_exe), "-I", "-c", create_script], {})
    proc = subprocess.run(bw_prep.argv, capture_output=True, text=True, timeout=15.0, check=False)
    assert proc.returncode == 0, proc.stderr
    assert (bw_ws / ".git" / "rebase-merge" / "git-rebase-todo").exists()
    assert (bw_ws / ".git" / "sequencer" / "git-rebase-todo").exists()
    sandbox.cleanup_sandbox_command(bw_prep)
    for state_name in ("rebase-merge", "sequencer"):
        assert not (bw_ws / ".git" / state_name).exists()
        assert len(list((bw_ws / ".git").glob(f"{state_name}.csk-quarantined-*"))) == 1

    # Live bwrap: preexisting entries survive cleanup untouched.
    bw_keep = sandbox.build_linux_bwrap_command(keep_spec, ["/usr/bin/true"], {})
    assert bw_keep._preexisting_git_state_dirs == frozenset({".git/rebase-merge", ".git/sequencer"})
    proc_keep = subprocess.run(bw_keep.argv, capture_output=True, text=True, timeout=15.0, check=False)
    assert proc_keep.returncode == 0, proc_keep.stderr
    sandbox.cleanup_sandbox_command(bw_keep)
    assert (keep_ws / ".git" / "rebase-merge" / "git-rebase-todo").read_text(encoding="utf-8") == "pick 1111111\n"
    assert (keep_ws / ".git" / "sequencer" / "git-rebase-todo").read_text(encoding="utf-8") == "pick 2222222\n"

    # Live bwrap: symlinked rebase-merge fails closed on cleanup.
    bw_sym_spec, bw_sym_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bw-sym"), live=True)
    bw_sym_prep = sandbox.build_linux_bwrap_command(
        bw_sym_spec,
        [str(py_exe), "-I", "-c", f"import os; os.symlink({str(decoy)!r}, {str((bw_sym_ws / '.git' / 'rebase-merge').resolve())!r})"],
        {},
    )
    proc_sym = subprocess.run(bw_sym_prep.argv, capture_output=True, text=True, timeout=15.0, check=False)
    assert proc_sym.returncode == 0, proc_sym.stderr
    with pytest.raises(sandbox.SandboxRuntimeError) as bw_sym_err:
        sandbox.cleanup_sandbox_command(bw_sym_prep)
    assert bw_sym_err.value.code == "sandbox_git_quarantine_failed"
    assert not os.path.lexists(bw_sym_ws / ".git" / "rebase-merge")


def test_git_bool_rejects_kelvin_sign() -> None:
    with pytest.raises(sandbox.SandboxRuntimeError) as error:
        sandbox._parse_git_bool("1\u212a")
    assert error.value.code == "sandbox_spec_invalid"


def test_gitmodules_pointer_escaping_writable_roots_rejected(tmp_path: Path) -> None:
    ws = _mkdir_private(tmp_path, "ws")
    home_rw = _mkdir_private(tmp_path, "home_rw")
    tmp_rw = _mkdir_private(tmp_path, "tmp_rw")
    _mkdir_private(tmp_path, "ext")
    ws_real = ws.resolve()
    home_real = home_rw.resolve()
    tmp_real = tmp_rw.resolve()

    (ws / ".gitmodules").write_text('[submodule "ok"]\n\tpath = ../ext/sub\n', encoding="utf-8")
    entries, _, _ = sandbox._discover_preexisting_nested_git_entries_with_bounds(
        ws_real, home_rw_real=home_real, tmp_rw_real=tmp_real
    )
    assert entries == []

    for rel in ("../tmp_rw/sub", "../home_rw/sub"):
        (ws / ".gitmodules").write_text(f'[submodule "esc"]\n\tpath = {rel}\n', encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox._discover_preexisting_nested_git_entries_with_bounds(
                ws_real, home_rw_real=home_real, tmp_rw_real=tmp_real
            )
        assert err.value.code == "sandbox_spec_invalid"
        with pytest.raises(sandbox.SandboxRuntimeError) as wrap_err:
            sandbox._discover_preexisting_nested_git_entries(
                ws_real, home_rw_real=home_real, tmp_rw_real=tmp_real
            )
        assert wrap_err.value.code == "sandbox_spec_invalid"


@pytest.mark.skipif(os.name != "posix", reason="POSIX dir_fd handling")
def test_walk_auth_parent_dir_eio_and_fd_swap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _mkdir_private(tmp_path, "root")
    child = _mkdir_private(root, "a")
    real_open = os.open
    real_close = os.close

    # Root open EIO raises typed error instead of returning None.
    with monkeypatch.context() as mp:
        mp.setattr(os, "open", _io_failure)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._walk_auth_parent_dir_posix(child, trusted_root=root)
        assert err.value.code == "slot_auth_source_untrusted"
        assert isinstance(err.value.__cause__, OSError)

    # Child open EIO raises typed error and closes root_fd once.
    opened_root: list[int] = []
    closed_fds: list[int] = []

    def fail_child_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if os.fspath(path) == "a" and kwargs.get("dir_fd") is not None:
            raise OSError(errno.EIO, "child open failed")
        fd = real_open(path, flags, *args, **kwargs)
        opened_root.append(fd)
        return fd

    def spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", fail_child_open)
        mp.setattr(os, "close", spy_close)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._walk_auth_parent_dir_posix(child, trusted_root=root)
        assert err.value.code == "slot_auth_source_untrusted"
    assert len(opened_root) == 1
    assert closed_fds.count(opened_root[0]) == 1
    _assert_fd_closed(opened_root[0])

    # Missing component still returns None, and close EIO does not double-close cur_fd.
    assert slots._walk_auth_parent_dir_posix(root / "missing", trusted_root=root) is None
    miss_opened: list[int] = []
    miss_closed: list[int] = []

    def spy_open_miss(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, flags, *args, **kwargs)
        miss_opened.append(fd)
        return fd

    def fail_close_miss(fd: int) -> None:
        miss_closed.append(fd)
        real_close(fd)
        raise OSError(errno.EIO, "close missing failed")

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", spy_open_miss)
        mp.setattr(os, "close", fail_close_miss)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._walk_auth_parent_dir_posix(root / "missing", trusted_root=root)
        assert err.value.code == "slot_auth_source_untrusted"
    assert len(miss_opened) == 1
    assert miss_closed.count(miss_opened[0]) == 1

    # cur_fd is swapped to next_fd before closing old_fd: no double-close of old_fd, no leak of next_fd.
    step_fds: list[int] = []
    step_closed: list[int] = []

    def spy_open_step(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, flags, *args, **kwargs)
        step_fds.append(fd)
        return fd

    def fail_close_old(fd: int) -> None:
        step_closed.append(fd)
        real_close(fd)
        if step_fds and fd == step_fds[0]:
            raise OSError(errno.EIO, "close old_fd failed")

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", spy_open_step)
        mp.setattr(os, "close", fail_close_old)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._walk_auth_parent_dir_posix(child, trusted_root=root)
        assert err.value.code == "slot_auth_source_untrusted"
    assert len(step_fds) == 2
    old_fd, next_fd = step_fds
    assert old_fd != next_fd
    assert step_closed.count(old_fd) == 1
    assert step_closed.count(next_fd) == 1
    _assert_fd_closed(old_fd)
    _assert_fd_closed(next_fd)


@pytest.mark.skipif(os.name != "posix", reason="POSIX dir_fd handling")
def test_open_trusted_dir_fd_swaps_before_close_on_eio(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    csk_home = _mkdir_private(tmp_path, "home")
    child = _mkdir_private(csk_home, "a")
    real_open = os.open
    real_close = os.close
    opened: list[int] = []
    closed: list[int] = []

    def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, flags, *args, **kwargs)
        opened.append(fd)
        return fd

    def fail_close_old(fd: int) -> None:
        closed.append(fd)
        real_close(fd)
        if opened and fd == opened[0]:
            raise OSError(errno.EIO, "close old_fd failed")

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", spy_open)
        mp.setattr(os, "close", fail_close_old)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._open_trusted_dir_fd_posix(csk_home, child)
        assert err.value.code == "slot_store_untrusted"
    assert len(opened) == 2
    old_fd, next_fd = opened
    assert old_fd != next_fd
    assert closed.count(old_fd) == 1
    assert closed.count(next_fd) == 1
    _assert_fd_closed(old_fd)
    _assert_fd_closed(next_fd)


@pytest.mark.skipif(os.name != "posix", reason="POSIX dir_fd handling")
def test_open_verified_regular_auth_fd_parent_close_eio(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _mkdir_private(tmp_path, "root")
    real_open = os.open
    real_close = os.close
    real_walk = slots._walk_auth_parent_dir_posix

    # Primary ProfileSlotError is not masked by parent_fd close EIO.
    bad_auth = root / "bad_auth"
    bad_auth.write_bytes(b"secret")
    bad_auth.chmod(0o644)
    parent_fds: list[int] = []
    closed: list[int] = []

    def spy_walk(*args: Any, **kwargs: Any) -> int | None:
        fd = real_walk(*args, **kwargs)
        if fd is not None:
            parent_fds.append(fd)
        return fd

    def fail_parent_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)
        if parent_fds and fd == parent_fds[-1]:
            raise OSError(errno.EIO, "parent close failed")

    with monkeypatch.context() as mp:
        mp.setattr(slots, "_walk_auth_parent_dir_posix", spy_walk)
        mp.setattr(os, "close", fail_parent_close)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._open_verified_regular_auth_fd(bad_auth, trusted_root=root)
        assert err.value.code == "slot_auth_source_untrusted"
        assert "unable to close auth source parent directory" not in str(err.value)
        assert err.value.__cause__ is None
    assert closed.count(parent_fds[-1]) == 1

    # Without a primary error, parent_fd close EIO closes opened[0] and raises typed error.
    good_auth = root / "good_auth"
    good_auth.write_bytes(b"secret")
    good_auth.chmod(0o600)
    child_fds: list[int] = []
    closed2: list[int] = []
    parent_fds.clear()

    def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, flags, *args, **kwargs)
        if os.fspath(path) == "good_auth":
            child_fds.append(fd)
        return fd

    def fail_parent_close2(fd: int) -> None:
        closed2.append(fd)
        real_close(fd)
        if parent_fds and fd == parent_fds[-1]:
            raise OSError(errno.EIO, "parent close failed")

    with monkeypatch.context() as mp:
        mp.setattr(slots, "_walk_auth_parent_dir_posix", spy_walk)
        mp.setattr(os, "open", spy_open)
        mp.setattr(os, "close", fail_parent_close2)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._open_verified_regular_auth_fd(good_auth, trusted_root=root)
        assert err.value.code == "slot_auth_source_untrusted"
        assert isinstance(err.value.__cause__, OSError)
        assert err.value.__cause__.errno == errno.EIO
    assert len(child_fds) == 1
    assert closed2.count(parent_fds[-1]) == 1
    assert closed2.count(child_fds[0]) == 1
    _assert_fd_closed(child_fds[0])


@pytest.mark.skipif(os.name != "posix", reason="POSIX dir_fd handling")
def test_safe_rmtree_restores_parent_mode_and_closes_on_trash_eio(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home = _mkdir_private(tmp_path, "home")
    parent = _mkdir_private(csk_home, "parent")
    target = _mkdir_private(parent, "slot")
    (target / "file").write_bytes(b"data")
    parent.chmod(0o500)

    real_open_trusted = slots._open_trusted_dir_fd_posix
    real_ensure_trash = slots._ensure_slot_trash_fd_posix
    real_close = os.close
    parent_fd_holder: list[int] = []
    trash_fd_holder: list[int] = []
    parent_closes = 0
    trash_closes = 0

    def spy_open_trusted(home: Path, target_dir: Path, **kwargs: Any) -> tuple[int, int, int | None]:
        res = real_open_trusted(home, target_dir, **kwargs)
        if target_dir == parent:
            parent_fd_holder.append(res[0])
        return res

    def spy_ensure_trash(home: Path) -> tuple[int, int, int | None]:
        res = real_ensure_trash(home)
        trash_fd_holder.append(res[0])
        return res

    def fail_trash_close(fd: int) -> None:
        nonlocal parent_closes, trash_closes
        is_trash = bool(trash_fd_holder) and fd == trash_fd_holder[-1]
        is_parent = bool(parent_fd_holder) and fd == parent_fd_holder[-1]
        if is_trash:
            trash_closes += 1
        if is_parent:
            parent_closes += 1
        real_close(fd)
        if is_trash:
            raise OSError(errno.EIO, "trash close failed")

    try:
        with monkeypatch.context() as mp:
            mp.setattr(slots, "_open_trusted_dir_fd_posix", spy_open_trusted)
            mp.setattr(slots, "_ensure_slot_trash_fd_posix", spy_ensure_trash)
            mp.setattr(os, "close", fail_trash_close)
            with pytest.raises(slots.ProfileSlotError) as err:
                slots._safe_rmtree_under_csk_home(csk_home, target)
            assert err.value.code == "slot_store_untrusted"
            assert isinstance(err.value.__cause__, OSError)
            assert err.value.__cause__.errno == errno.EIO
        assert stat.S_IMODE(parent.stat().st_mode) == 0o500
        assert len(parent_fd_holder) == 1
        assert len(trash_fd_holder) == 1
        assert trash_closes == 1
        assert parent_closes == 1
        _assert_fd_closed(parent_fd_holder[0])
        _assert_fd_closed(trash_fd_holder[0])
        assert not target.exists()
    finally:
        parent.chmod(0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock and dir_fd handling")
def test_slot_trash_lock_and_probe_close_eio(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    csk_home = _mkdir_private(tmp_path, "home")
    trash = _mkdir_private(csk_home, "environments", ".slot-trash")
    _mkdir_private(trash, "stale")
    real_open_trusted = slots._open_trusted_dir_fd_posix
    real_open = os.open
    real_close = os.close

    # sweep_slot_trash wraps close EIO without double-close.
    trash_fds: list[int] = []
    trash_closes = 0

    def spy_open_trusted(home: Path, target_dir: Path, **kwargs: Any) -> tuple[int, int, int | None]:
        res = real_open_trusted(home, target_dir, **kwargs)
        if target_dir == trash:
            trash_fds.append(res[0])
        return res

    def fail_trash_close(fd: int) -> None:
        nonlocal trash_closes
        is_trash = bool(trash_fds) and fd == trash_fds[-1]
        if is_trash:
            trash_closes += 1
        real_close(fd)
        if is_trash:
            raise OSError(errno.EIO, "sweep close failed")

    with monkeypatch.context() as mp:
        mp.setattr(slots, "_open_trusted_dir_fd_posix", spy_open_trusted)
        mp.setattr(os, "close", fail_trash_close)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots.sweep_slot_trash(csk_home, dry_run=True)
        assert err.value.code == "slot_store_untrusted"
        assert isinstance(err.value.__cause__, OSError)
        assert err.value.__cause__.errno == errno.EIO
    assert len(trash_fds) == 1
    assert trash_closes == 1

    # _try_acquire_slot_state_lock preserves FileNotFoundError and BlockingIOError, wraps close EIO once.
    state_dir = _mkdir_private(
        csk_home,
        *slots.slot_ownership_root(csk_home).relative_to(csk_home).parts,
        "dev",
        "s1",
        "codex_cli",
    )
    assert slots._try_acquire_slot_state_lock(csk_home, state_dir) == (False, None)
    lease_file = state_dir / "lease"
    lease_file.write_bytes(b"")
    lease_file.chmod(0o600)

    holder_fd = real_open(lease_file, os.O_RDONLY)
    try:
        fcntl.flock(holder_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert slots._try_acquire_slot_state_lock(csk_home, state_dir) == (True, None)
        assert slots.probe_slot_leased_harnesses(csk_home, "dev", "s1") == ("codex_cli",)

        lease_fds: list[int] = []
        lease_closes = 0

        def spy_open_lease(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            fd = real_open(path, flags, *args, **kwargs)
            if Path(os.fspath(path)) == lease_file:
                lease_fds.append(fd)
            return fd

        def fail_lease_close(fd: int) -> None:
            nonlocal lease_closes
            is_lease = bool(lease_fds) and fd == lease_fds[-1]
            if is_lease:
                lease_closes += 1
            real_close(fd)
            if is_lease:
                raise OSError(errno.EIO, "lease close failed")

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", spy_open_lease)
            mp.setattr(os, "close", fail_lease_close)
            with pytest.raises(slots.ProfileSlotError) as err:
                slots._try_acquire_slot_state_lock(csk_home, state_dir)
            assert err.value.code == "slot_store_untrusted"
            assert isinstance(err.value.__cause__, OSError)
            assert err.value.__cause__.errno == errno.EIO
        assert len(lease_fds) == 1
        assert lease_closes == 1
    finally:
        real_close(holder_fd)

    # probe_slot_leased_harnesses wraps close EIO when releasing an idle lock fd.
    assert slots.probe_slot_leased_harnesses(csk_home, "dev", "s1") == ()
    real_try_lock = slots._try_acquire_slot_state_lock
    probe_fds: list[int] = []
    probe_closes = 0

    def spy_try_lock(*args: Any, **kwargs: Any) -> tuple[bool, int | None]:
        res = real_try_lock(*args, **kwargs)
        if res[1] is not None:
            probe_fds.append(res[1])
        return res

    def fail_probe_close(fd: int) -> None:
        nonlocal probe_closes
        is_probe = bool(probe_fds) and fd == probe_fds[-1]
        if is_probe:
            probe_closes += 1
        real_close(fd)
        if is_probe:
            raise OSError(errno.EIO, "probe close failed")

    with monkeypatch.context() as mp:
        mp.setattr(slots, "_try_acquire_slot_state_lock", spy_try_lock)
        mp.setattr(os, "close", fail_probe_close)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots.probe_slot_leased_harnesses(csk_home, "dev", "s1")
        assert err.value.code == "slot_store_untrusted"
        assert isinstance(err.value.__cause__, OSError)
        assert err.value.__cause__.errno == errno.EIO
    assert len(probe_fds) == 1
    assert probe_closes == 1


def test_write_tree_rejects_unsafe_paths_and_intermediates(tmp_path: Path) -> None:
    from csk import agent_profiles_store

    target = _mkdir_private(tmp_path, "target")
    invalid_paths = ("", "/abs", "a\\b", "\\lead", ".", "..", "a/./b", "a/../b", "a//b", "a/\x00b")
    for bad in invalid_paths:
        with pytest.raises(agent_profiles_store.ProfileError) as file_err:
            agent_profiles_store.write_tree(target, {bad: b"x"}, set())
        assert file_err.value.code == "environment_store_untrusted", bad
        with pytest.raises(agent_profiles_store.ProfileError) as dir_err:
            agent_profiles_store.write_tree(target, {}, {bad})
        assert dir_err.value.code == "environment_store_untrusted", bad

    if os.name == "posix":
        real_dir = _mkdir_private(target, "real")
        (target / "link").symlink_to(real_dir)
        for files_arg, dirs_arg in (({"link/item": b"x"}, set()), ({}, {"link/sub"})):
            with pytest.raises(agent_profiles_store.ProfileError) as err:
                agent_profiles_store.write_tree(target, files_arg, dirs_arg)
            assert err.value.code == "environment_store_untrusted"
        assert list(real_dir.iterdir()) == []

    (target / "plain").write_bytes(b"x")
    for files_arg, dirs_arg in (({"plain/item": b"x"}, set()), ({}, {"plain/sub"})):
        with pytest.raises(agent_profiles_store.ProfileError) as err:
            agent_profiles_store.write_tree(target, files_arg, dirs_arg)
        assert err.value.code == "environment_store_untrusted"

    if os.name == "posix":
        wide = target / "wide"
        wide.mkdir(mode=0o775)
        wide.chmod(0o775)
        for files_arg, dirs_arg in (({"wide/item": b"x"}, set()), ({}, {"wide/sub"})):
            with pytest.raises(agent_profiles_store.ProfileError) as err:
                agent_profiles_store.write_tree(target, files_arg, dirs_arg)
            assert err.value.code == "environment_store_untrusted"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file creation mask")
def test_profile_import_creates_private_dir_under_group_writable_umask(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from csk import agent_profiles, config

    home = _mkdir_private(tmp_path, "csk_home")
    user_home = _mkdir_private(tmp_path, "user_home")
    claude_dir = _mkdir_private(user_home, ".claude")
    doc = claude_dir / "CLAUDE.md"
    doc.write_text("# Imported\n", encoding="utf-8")
    doc.chmod(0o600)
    xdg_dir = _mkdir_private(user_home, ".config")

    cfg = config.GlobalConfig(
        path=home / "config.json",
        skills_root=home / "skills",
        preferred_locale=None,
        default_agents=["claude_code"],
        adapter_mode="copy",
        worktree_alias_pattern="{name}",
        projects={},
    )
    previous = os.umask(0o002)
    try:
        with monkeypatch.context() as mp:
            mp.setenv("HOME", str(user_home))
            mp.setenv("XDG_CONFIG_HOME", str(xdg_dir))
            result = agent_profiles._import(home, cfg, "imported", accept=False)
    finally:
        os.umask(previous)

    imported_dir = Path(result["path"])
    assert imported_dir.parent == home / "environments" / "imports"
    assert stat.S_IMODE(imported_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((imported_dir / "context").stat().st_mode) == 0o700
    assert (imported_dir / "context" / "claude_code.md").read_bytes() == b"# Imported\n"


def test_git_config_url_base_splicing_and_schemes(tmp_path: Path) -> None:
    # url.<base> must not splice into a remote-helper prefix, and explicit schemes must be allowlisted.
    work = _mkdir_private(tmp_path, "cfg")
    bad_bases = (
        "EXT:",
        "ext:",
        "ext",
        ":",
        "HTTP://example.com/",
        "HTTPS://example.com/",
        "GIT://example.com/",
        "SSH://example.com/",
        "FILE:///srv/repo",
        "hg://example.com/",
        "123://example.com/",
        "a@b",
        "https\u017f://example.com/",
    )
    for key in ("insteadof", "pushinsteadof"):
        for base in bad_bases:
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                _directives(work, f'url "{base}"', key, "https://example.com/")
            assert refused.value.code == "sandbox_spec_invalid", (key, base)
            if len(base) > 1:
                assert base not in str(refused.value)
        for base in (
            "http://example.com/",
            "https://example.com/",
            "git://example.com/",
            "ssh://example.com/",
            "file:///srv/repo",
            "git@example.com:",
            "[::1]:8080",
            "/srv/repos/",
        ):
            assert _directives(work, f'url "{base}"', key, "gh:") == ([], [], [], []), (key, base)

    targets = (
        ('remote "origin"', "url"),
        ('remote "origin"', "pushurl"),
        ('submodule "sub"', "url"),
        ('bundle "b1"', "uri"),
        ('branch "main"', "remote"),
        ('branch "main"', "pushremote"),
    )
    bad_schemes = (
        "HTTP://example.com/r",
        "HTTPS://example.com/r",
        "GIT://example.com/r",
        "SSH://example.com/r",
        "FILE:///srv/r",
        "hg://example.com/r",
        "123://example.com/r",
        "EXT://example.com/r",
        "ext://example.com/r",
        "fd://1",
        "a+b://example.com/r",
        "a.b://example.com/r",
        "://example.com/r",
        "http\u017f://example.com/r",
    )
    good_urls = (
        "http://example.com/r",
        "https://example.com/r",
        "git://example.com/r",
        "ssh://example.com/r",
        "file:///srv/r",
        "./a://local",
        "git@example.com:r.git",
        "[::1]:8080",
    )
    for header, key in targets:
        for bad in bad_schemes:
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                _directives(work, header, key, bad)
            assert refused.value.code == "sandbox_spec_invalid", (header, key, bad)
            assert bad not in str(refused.value)
        for good in good_urls:
            assert _directives(work, header, key, good) == ([], [], [], []), (header, key, good)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd quarantine")
def test_git_rebase_state_non_dir_casefold_and_reverse_swap(tmp_path: Path) -> None:
    # Preexisting non-directory state entries fail closed at startup (both CS and CI).
    for name in ("rebase-merge", "sequencer", "\u017fequencer"):
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"file-{name.encode().hex()}"))
        state_path = ws / ".git" / name
        state_path.write_bytes(b"not-a-dir\n")
        with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
            sandbox.build_macos_sandbox_command(
                spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
            )
        assert sb_err.value.code == "sandbox_spec_invalid", name
        if name != "\u017fequencer":
            with pytest.raises(sandbox.SandboxRuntimeError) as cs_err:
                sandbox._snapshot_git_state_dirs(ws.resolve(), [(ws / ".git").resolve()], case_insensitive=False)
            assert cs_err.value.code == "sandbox_spec_invalid", name
            if _bwrap_available():
                with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
                    sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
                assert bw_err.value.code == "sandbox_spec_invalid", name

    # Symlinked gitdir fails closed in _snapshot_git_state_dirs.
    sym_ws = _mkdir_private(tmp_path, "sym-gd-ws")
    real_gd = _mkdir_private(tmp_path, "sym-gd-target")
    link_gd = sym_ws / "linked-git"
    link_gd.symlink_to(real_gd)
    with pytest.raises(sandbox.SandboxRuntimeError) as link_err:
        sandbox._snapshot_git_state_dirs(sym_ws.resolve(), [link_gd], case_insensitive=True)
    assert link_err.value.code == "sandbox_spec_invalid"

    # Unicode casefold entry (\u017fequencer) created after startup is quarantined under CI mode.
    cf_spec, cf_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "cf"))
    cf_prepared = sandbox.build_macos_sandbox_command(
        cf_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
    )
    cf_dir = _mkdir_private(cf_ws / ".git", "\u017fequencer")
    (cf_dir / "todo").write_text("exec echo hostile\n", encoding="utf-8")
    sandbox.cleanup_sandbox_command(cf_prepared)
    assert not cf_dir.exists()
    assert len(list((cf_ws / ".git").glob("\u017fequencer.csk-quarantined-*"))) == 1

    # Reverse dir-to-file swap on a preexisting state dir is quarantined on cleanup.
    for driver in ("seatbelt", "bwrap"):
        if driver == "bwrap" and not _bwrap_available():
            continue
        swap_spec, swap_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"swap-{driver}"), live=(driver == "bwrap"))
        state_dir = _mkdir_private(swap_ws / ".git", "rebase-merge")
        (state_dir / "git-rebase-todo").write_text("pick 1111111\n", encoding="utf-8")
        if driver == "seatbelt":
            prepared = sandbox.build_macos_sandbox_command(
                swap_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
            )
            assert ".git/rebase-merge" in prepared._preexisting_git_state_dirs
            shutil.rmtree(state_dir)
            state_dir.write_bytes(b"replaced\n")
        else:
            py_exe, _ = _live_python_exe()
            probe_script = (
                "import json, pathlib, shutil\n"
                f"p = pathlib.Path({str(state_dir.resolve())!r})\n"
                "try:\n"
                "    shutil.rmtree(p)\n"
                "    out = 'OK'\n"
                "except OSError as exc:\n"
                "    out = exc.errno\n"
                "print(json.dumps(out))\n"
            )
            prepared = sandbox.build_linux_bwrap_command(swap_spec, [str(py_exe), "-I", "-c", probe_script], {})
            try:
                assert ".git/rebase-merge" in prepared._preexisting_git_state_dirs
                proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0, check=False)
                assert proc.returncode == 0, proc.stderr
                assert json.loads(proc.stdout.strip()) == errno.EROFS
                assert (state_dir / "git-rebase-todo").read_text(encoding="utf-8") == "pick 1111111\n"
                # Perform the reverse dir-to-file swap on the host side before cleanup.
                shutil.rmtree(state_dir)
                state_dir.write_bytes(b"replaced\n")
            except BaseException:
                sandbox.cleanup_sandbox_command(prepared)
                raise
        sandbox.cleanup_sandbox_command(prepared)
        assert not os.path.lexists(state_dir)
        assert len(list((swap_ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1


def _run_bwrap_write_probe(
    spec: sandbox.SandboxSpec,
    targets: dict[str, Path],
) -> dict[str, int | str]:
    py_exe, _ = _live_python_exe()
    pairs = [(name, str(path.resolve())) for name, path in targets.items()]
    script = (
        "import json\n"
        "res = {}\n"
        f"for name, path in {pairs!r}:\n"
        "    try:\n"
        "        with open(path, 'wb') as fh:\n"
        "            fh.write(b'tampered')\n"
        "        res[name] = 'OK'\n"
        "    except OSError as exc:\n"
        "        res[name] = exc.errno\n"
        "print(json.dumps(res))\n"
    )
    prepared = sandbox.build_linux_bwrap_command(spec, [str(py_exe), "-I", "-c", script], {})
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0, check=False)
        assert proc.returncode == 0, proc.stderr
        return dict(json.loads(proc.stdout.strip()))
    finally:
        sandbox.cleanup_sandbox_command(prepared)


def _seatbelt_deny_write_block(profile_text: str) -> str:
    marker = "; Post-RW workspace .git hardening\n(deny file-write*"
    start = profile_text.index(marker)
    end = profile_text.index("\n\n; Post-RW explicit denies", start)
    return profile_text[start:end]


def _write_marker_atomic(path: Path, text: str) -> None:
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(tmp_path, path)


def _wait_for_path(path: Path, proc: subprocess.Popen[str], timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5.0)
            raise AssertionError(
                f"worker exited early with code {proc.returncode} waiting for {path}: stdout={out!r} stderr={err!r}"
            )
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.02)


def _make_shared_worker_spec(
    base: Path,
    workspace: Path,
    worker_tag: str,
    *,
    live: bool = False,
) -> sandbox.SandboxSpec:
    home = _mkdir_private(base, "manager")
    slot = _mkdir_private(base, f"slot-{worker_tag}")
    store = _mkdir_private(base, "store")
    session = _mkdir_private(base, "session")
    tmp = _mkdir_private(base, f"tmp-{worker_tag}")
    extra_ro = _live_python_exe()[1] if live else ()
    return sandbox.SandboxSpec(
        csk_home=home,
        workspace_rw=workspace,
        home_slot_data_rw=slot,
        store_ro=store,
        session_dir_ro=session,
        tmp_rw=tmp,
        harness="claude_code",
        extra_ro_paths=extra_ro,
        user_home=base,
    )


def _find_ws_lease(prepared: sandbox.PreparedSandboxCommand, workspace: Path) -> sandbox._StubCoordinatorLease:
    ws_real = workspace.resolve()
    matches = [lease for lease in prepared._stub_leases if lease.scope_real == ws_real]
    assert len(matches) == 1
    return matches[0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sandbox Git state dir hardening")
def test_git_rebase_state_preexisting_ro_and_absent_no_stub(tmp_path: Path) -> None:
    # Preexisting rebase-merge and sequencer dirs are denied in Seatbelt and mounted RO in live bwrap.
    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "present"), live=True)
    rebase_dir = _mkdir_private(ws / ".git", "rebase-merge")
    seq_dir = _mkdir_private(ws / ".git", "sequencer")
    todo = rebase_dir / "git-rebase-todo"
    opts = seq_dir / "opts"
    todo.write_text("pick 1111111\n", encoding="utf-8")
    opts.write_text("fast-forward\n", encoding="utf-8")

    profile, params = sandbox.compile_macos_seatbelt_profile(spec)
    state_keys = {k: v for k, v in params.items() if k.startswith("WORKSPACE_GIT_STATE_DIR_")}
    assert set(state_keys.values()) == {str(rebase_dir.resolve()), str(seq_dir.resolve())}
    deny_block = _seatbelt_deny_write_block(profile)
    for key in state_keys:
        assert f'(subpath (param "{key}"))' in deny_block

    if _bwrap_available():
        prepared = sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
        try:
            for d in (rebase_dir, seq_dir):
                idx = prepared.argv.index(str(d.resolve()))
                assert prepared.argv[idx - 1] == "--ro-bind"
        finally:
            sandbox.cleanup_sandbox_command(prepared)

        results = _run_bwrap_write_probe(
            spec,
            {
                "todo": todo,
                "rebase_new": rebase_dir / "added",
                "opts": opts,
                "seq_new": seq_dir / "added",
            },
        )
        assert results == {
            "todo": errno.EROFS,
            "rebase_new": errno.EROFS,
            "opts": errno.EROFS,
            "seq_new": errno.EROFS,
        }
        assert todo.read_text(encoding="utf-8") == "pick 1111111\n"
        assert opts.read_text(encoding="utf-8") == "fast-forward\n"
        assert not (rebase_dir / "added").exists()
        assert not (seq_dir / "added").exists()
        assert list((ws / ".git").glob("*.csk-quarantined-*")) == []

    # Absent entries emit no state-dir params, create no host stubs, and are quarantined if created.
    abs_spec, abs_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "absent"), live=True)
    _, abs_params = sandbox.compile_macos_seatbelt_profile(abs_spec)
    assert not any(k.startswith("WORKSPACE_GIT_STATE_DIR_") for k in abs_params)

    if _bwrap_available():
        py_exe, _ = _live_python_exe()
        create_script = (
            "from pathlib import Path\n"
            f"gd = Path({str((abs_ws / '.git').resolve())!r})\n"
            "assert not (gd / 'rebase-merge').exists()\n"
            "assert not (gd / 'sequencer').exists()\n"
            "for name in ('rebase-merge', 'sequencer'):\n"
            "    d = gd / name\n"
            "    d.mkdir(mode=0o700)\n"
            "    (d / 'opts').write_text('x\\n', encoding='utf-8')\n"
        )
        prep = sandbox.build_linux_bwrap_command(abs_spec, [str(py_exe), "-I", "-c", create_script], {})
        try:
            assert not os.path.lexists(abs_ws / ".git" / "rebase-merge")
            assert not os.path.lexists(abs_ws / ".git" / "sequencer")
            proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=15.0, check=False)
            assert proc.returncode == 0, proc.stderr
        finally:
            sandbox.cleanup_sandbox_command(prep)
        for name in ("rebase-merge", "sequencer"):
            assert not os.path.lexists(abs_ws / ".git" / name)
            assert len(list((abs_ws / ".git").glob(f"{name}.csk-quarantined-*"))) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX concurrent bwrap coordination")
@pytest.mark.parametrize("kind", ["nested_git", "rebase_merge"])
def test_concurrent_bwrap_workers_shared_baseline_and_stubs(tmp_path: Path, kind: str) -> None:
    if not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    base = _mkdir_private(tmp_path, f"conc-{kind}")
    ws = _mkdir_private(base, "workspace")
    _mkdir_private(ws, ".git")
    spec_first = _make_shared_worker_spec(base, ws, "first", live=True)
    spec_second = _make_shared_worker_spec(base, ws, "second", live=True)
    py_exe, _ = _live_python_exe()

    ready_first = ws / "ready-first"
    release_first = ws / "release-first"
    ready_second = ws / "ready-second"
    release_second = ws / "release-second"
    if kind == "nested_git":
        target_entry = ws / "sub" / ".git"
        probe_file = target_entry / "config"
        create_code = (
            f"sub = Path({str((ws / 'sub').resolve())!r})\n"
            "sub.mkdir(mode=0o700)\n"
            "gd = sub / '.git'\n"
            "gd.mkdir(mode=0o700)\n"
            "(gd / 'marker').write_text('hostile\\n', encoding='utf-8')\n"
        )
    else:
        target_entry = ws / ".git" / "rebase-merge"
        probe_file = target_entry / "git-rebase-todo"
        create_code = (
            f"gd = Path({str(target_entry.resolve())!r})\n"
            "gd.mkdir(mode=0o700)\n"
            "(gd / 'git-rebase-todo').write_text('exec echo hostile\\n', encoding='utf-8')\n"
        )

    first_script = (
        "import os, time\n"
        "from pathlib import Path\n"
        + create_code
        + f"_rf = Path({str(ready_first.resolve())!r})\n"
        + "_rf_tmp = _rf.with_name(_rf.name + '.tmp')\n"
        + "_rf_tmp.write_text('1', encoding='utf-8')\n"
        + "os.replace(_rf_tmp, _rf)\n"
        + "deadline = time.monotonic() + 20.0\n"
        + f"while not Path({str(release_first.resolve())!r}).exists():\n"
        + "    assert time.monotonic() < deadline\n"
        + "    time.sleep(0.02)\n"
    )
    second_script = (
        "import errno, json, os, time\n"
        "from pathlib import Path\n"
        "try:\n"
        f"    open({str(probe_file.resolve())!r}, 'w').write('overwrite')\n"
        "    probe_res = 'OK'\n"
        "except OSError as exc:\n"
        "    probe_res = exc.errno\n"
        f"_rs = Path({str(ready_second.resolve())!r})\n"
        "_rs_tmp = _rs.with_name(_rs.name + '.tmp')\n"
        "_rs_tmp.write_text(json.dumps(probe_res), encoding='utf-8')\n"
        "os.replace(_rs_tmp, _rs)\n"
        "deadline = time.monotonic() + 20.0\n"
        f"while not Path({str(release_second.resolve())!r}).exists():\n"
        "    assert time.monotonic() < deadline\n"
        "    time.sleep(0.02)\n"
    )

    prep_first: sandbox.PreparedSandboxCommand | None = None
    prep_second: sandbox.PreparedSandboxCommand | None = None
    proc_first: subprocess.Popen[str] | None = None
    proc_second: subprocess.Popen[str] | None = None
    alt_stub = ws / ".git" / "objects" / "info" / "alternates"
    try:
        prep_first = sandbox.build_linux_bwrap_command(spec_first, [str(py_exe), "-I", "-c", first_script], {})
        ws_lease = _find_ws_lease(prep_first, ws)
        state_path = ws_lease.state_path
        assert state_path.is_file()
        assert alt_stub.is_file()
        alt_stub_id = (alt_stub.lstat().st_dev, alt_stub.lstat().st_ino)

        proc_first = subprocess.Popen(prep_first.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        _wait_for_path(ready_first, proc_first)
        assert target_entry.is_dir()

        # Second worker starts while first is active and must inherit the original baseline.
        prep_second = sandbox.build_linux_bwrap_command(spec_second, [str(py_exe), "-I", "-c", second_script], {})
        assert prep_second._preexisting_nested_git == frozenset()
        assert prep_second._preexisting_git_state_dirs == frozenset()
        proc_second = subprocess.Popen(prep_second.argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        _wait_for_path(ready_second, proc_second)
        assert json.loads(ready_second.read_text(encoding="utf-8")) == errno.EROFS

        # First worker exits while second is still active: no quarantine and no stub removal yet.
        _write_marker_atomic(release_first, "1")
        out1, err1 = proc_first.communicate(timeout=15.0)
        assert proc_first.returncode == 0, f"stdout={out1!r} stderr={err1!r}"
        sandbox.cleanup_sandbox_command(prep_first)
        prep_first = None

        assert target_entry.is_dir()
        assert list(target_entry.parent.glob(f"{target_entry.name}.csk-quarantined-*")) == []
        assert state_path.is_file()
        assert alt_stub.is_file()
        assert (alt_stub.lstat().st_dev, alt_stub.lstat().st_ino) == alt_stub_id
        if kind == "nested_git":
            assert (target_entry / "config").is_file()

        # Second worker exits as last worker: sweeps stubs, quarantines entry, removes state file.
        _write_marker_atomic(release_second, "1")
        out2, err2 = proc_second.communicate(timeout=15.0)
        assert proc_second.returncode == 0, f"stdout={out2!r} stderr={err2!r}"
        sandbox.cleanup_sandbox_command(prep_second)
        prep_second = None

        assert not os.path.lexists(target_entry)
        quarantined = list(target_entry.parent.glob(f"{target_entry.name}.csk-quarantined-*"))
        assert len(quarantined) == 1
        if kind == "nested_git":
            assert not os.path.lexists(quarantined[0] / "config")
            assert not os.path.lexists(quarantined[0] / "objects" / "info" / "alternates")
        assert not os.path.lexists(alt_stub)
        assert not os.path.lexists(ws / ".git" / "hooks")
        assert not os.path.lexists(state_path)
    finally:
        for flag in (release_first, release_second):
            if not flag.exists():
                _write_marker_atomic(flag, "1")
        for proc in (proc_first, proc_second):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
        if prep_first is not None:
            sandbox.cleanup_sandbox_command(prep_first)
        if prep_second is not None:
            sandbox.cleanup_sandbox_command(prep_second)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX stub coordinator and inode checks")
def test_concurrent_inode_swap_corrupt_state_and_macos_sync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # (a) Inode-swap of preexisting sub/.git and .git/rebase-merge is caught against shared baseline.
    drivers = ["seatbelt"] + (["bwrap"] if _bwrap_available() else [])
    for driver in drivers:
        base = _mkdir_private(tmp_path, f"swap-{driver}")
        ws = _mkdir_private(base, "workspace")
        _mkdir_private(ws, ".git")
        nested = _mkdir_private(ws, "sub", ".git")
        (nested / "marker").write_text("orig\n", encoding="utf-8")
        state_dir = _mkdir_private(ws / ".git", "rebase-merge")
        (state_dir / "git-rebase-todo").write_text("pick 1111111\n", encoding="utf-8")
        orig_nested_id = (nested.lstat().st_dev, nested.lstat().st_ino)
        orig_state_id = (state_dir.lstat().st_dev, state_dir.lstat().st_ino)

        spec_a = _make_shared_worker_spec(base, ws, "a", live=(driver == "bwrap"))
        spec_b = _make_shared_worker_spec(base, ws, "b", live=(driver == "bwrap"))
        if driver == "seatbelt":
            prep_a = sandbox.build_macos_sandbox_command(
                spec_a, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
            )
            prep_b = sandbox.build_macos_sandbox_command(
                spec_b, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
            )
        else:
            prep_a = sandbox.build_linux_bwrap_command(spec_a, ["/usr/bin/true"], {})
            prep_b = sandbox.build_linux_bwrap_command(spec_b, ["/usr/bin/true"], {})
        try:
            assert "sub/.git" in prep_a._preexisting_nested_git
            assert ".git/rebase-merge" in prep_a._preexisting_git_state_dirs
            assert prep_b._preexisting_nested_git == prep_a._preexisting_nested_git
            assert prep_b._preexisting_git_state_dirs == prep_a._preexisting_git_state_dirs

            # Keep renamed originals so the filesystem assigns strictly distinct inodes.
            nested.rename(ws / "sub" / "kept-nested-orig")
            nested.mkdir(mode=0o700)
            state_dir.rename(ws / ".git" / "kept-state-orig")
            state_dir.mkdir(mode=0o700)
            assert (nested.lstat().st_dev, nested.lstat().st_ino) != orig_nested_id
            assert (state_dir.lstat().st_dev, state_dir.lstat().st_ino) != orig_state_id

            sandbox.cleanup_sandbox_command(prep_a)
            assert nested.is_dir()
            assert state_dir.is_dir()
        finally:
            sandbox.cleanup_sandbox_command(prep_a)
            sandbox.cleanup_sandbox_command(prep_b)
        assert not os.path.lexists(nested)
        assert not os.path.lexists(state_dir)
        assert len(list((ws / "sub").glob(".git.csk-quarantined-*"))) == 1
        assert len(list((ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1

    # (b) Fail closed on missing, corrupt, baseline-less, or symlinked state.json while active.
    import fcntl

    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        expected_prefix = "csk-seatbelt-" if driver == "seatbelt" else "csk-bwrap-"
        for mode in ("missing", "invalid_json", "no_baseline", "symlink"):
            base = _mkdir_private(tmp_path, f"corrupt-{driver}-{mode}")
            ws = _mkdir_private(base, "workspace")
            _mkdir_private(ws, ".git")
            spec_a = _make_shared_worker_spec(base, ws, "a", live=(driver == "bwrap"))
            spec_b = _make_shared_worker_spec(base, ws, "b", live=(driver == "bwrap"))
            prep_a = _build_worker_cmd(driver, spec_a)
            ws_lease = _find_ws_lease(prep_a, ws)
            assert ws_lease.require_baseline is True
            state_path = ws_lease.state_path
            all_leases = list(prep_a._stub_leases)
            recorded_fds = [lease.active_fd for lease in all_leases if lease.active_fd is not None]
            assert recorded_fds
            cleanup_dirs = list(prep_a.cleanup_paths)
            assert cleanup_dirs
            assert all(cp.name.startswith(expected_prefix) and os.path.lexists(cp) for cp in cleanup_dirs)
            decoy: Path | None = None
            tampered = False
            try:
                assert state_path.is_file()
                state_path.unlink()
                if mode == "invalid_json":
                    state_path.write_bytes(b"{not-valid-json")
                elif mode == "no_baseline":
                    state_path.write_bytes(b'{"version":1,"stubs":[]}')
                elif mode == "symlink":
                    decoy = base / "decoy.json"
                    decoy.write_bytes(b'{"version":1,"stubs":[]}')
                    state_path.symlink_to(decoy)
                tampered = True

                with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
                    sandbox.build_macos_sandbox_command(
                        spec_b, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
                    )
                assert sb_err.value.code == "sandbox_spec_invalid", (driver, mode)

                if _bwrap_available():
                    with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
                        sandbox.build_linux_bwrap_command(spec_b, ["/usr/bin/true"], {})
                    assert bw_err.value.code == "sandbox_spec_invalid", (driver, mode)
            finally:
                try:
                    if tampered:
                        with pytest.raises(sandbox.SandboxRuntimeError) as cl_err:
                            sandbox.cleanup_sandbox_command(prep_a)
                        assert cl_err.value.code == "sandbox_spec_invalid", (driver, mode)
                    else:
                        sandbox.cleanup_sandbox_command(prep_a)
                finally:
                    if tampered and mode == "missing":
                        assert not os.path.lexists(state_path)
                    elif tampered:
                        assert os.path.lexists(state_path)
                        if mode == "invalid_json":
                            assert state_path.read_bytes() == b"{not-valid-json"
                        elif mode == "no_baseline":
                            assert state_path.read_bytes() == b'{"version":1,"stubs":[]}'
                        elif mode == "symlink":
                            assert state_path.is_symlink()
                            assert decoy is not None and decoy.is_file()
                        state_path.unlink(missing_ok=True)
            for fd in recorded_fds:
                _assert_fd_closed(fd)
            for lease in all_leases:
                assert lease.active_fd is None
                assert lease.released is True
                for lock_path in (lease.active_lock_path, lease.meta_lock_path):
                    if lock_path.exists():
                        probe_fd = os.open(lock_path, os.O_RDWR)
                        try:
                            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            os.close(probe_fd)
            for cp in cleanup_dirs:
                assert not os.path.lexists(cp)
            assert not os.path.lexists(state_path)

    # (c) macOS build_macos_sandbox_command shared baseline sync + BaseException cleanup.
    mac_base = _mkdir_private(tmp_path, "mac-sync")
    mac_ws = _mkdir_private(mac_base, "workspace")
    _mkdir_private(mac_ws, ".git")
    mac_a = _make_shared_worker_spec(mac_base, mac_ws, "a")
    mac_b = _make_shared_worker_spec(mac_base, mac_ws, "b")
    first = sandbox.build_macos_sandbox_command(
        mac_a, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
    )
    second: sandbox.PreparedSandboxCommand | None = None
    try:
        state_path = _find_ws_lease(first, mac_ws).state_path
        first_profile_dir = first.cleanup_paths[0]
        assert first_profile_dir.is_dir()
        _mkdir_private(mac_ws, "sub", ".git")
        _mkdir_private(mac_ws / ".git", "rebase-merge")
        second = sandbox.build_macos_sandbox_command(
            mac_b, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        )
        second_profile_dir = second.cleanup_paths[0]
        assert second._preexisting_nested_git == frozenset()
        assert second._preexisting_git_state_dirs == frozenset()
        sandbox.cleanup_sandbox_command(first)
        assert not first_profile_dir.exists()
        assert (mac_ws / "sub" / ".git").is_dir()
        assert (mac_ws / ".git" / "rebase-merge").is_dir()
        assert state_path.is_file()
    finally:
        sandbox.cleanup_sandbox_command(first)
        if second is not None:
            sandbox.cleanup_sandbox_command(second)
    assert not second_profile_dir.exists()
    assert not os.path.lexists(mac_ws / "sub" / ".git")
    assert not os.path.lexists(mac_ws / ".git" / "rebase-merge")
    assert len(list((mac_ws / "sub").glob(".git.csk-quarantined-*"))) == 1
    assert len(list((mac_ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1
    assert not os.path.lexists(state_path)

    # Failure after mkdtemp removes profile_dir and releases active.lock.
    created_dirs: list[Path] = []
    real_mkdtemp = sandbox.tempfile.mkdtemp

    def spy_mkdtemp(*args: Any, **kwargs: Any) -> str:
        created = real_mkdtemp(*args, **kwargs)
        created_dirs.append(Path(created))
        return created

    def fail_snapshot(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("snapshot-boom")

    err_spec, err_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "mac-err"))
    with monkeypatch.context() as mp:
        mp.setattr(sandbox.tempfile, "mkdtemp", spy_mkdtemp)
        mp.setattr(sandbox, "_snapshot_git_state_dirs", fail_snapshot)
        with pytest.raises(RuntimeError, match="snapshot-boom"):
            sandbox.build_macos_sandbox_command(
                err_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
            )
    assert len(created_dirs) == 1
    assert not created_dirs[0].exists()
    # A subsequent worker can acquire the scope cleanly without seeing a stuck active worker.
    _mkdir_private(err_ws, "late", ".git")
    fresh = sandbox.build_macos_sandbox_command(
        err_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
    )
    try:
        assert "late/.git" in fresh._preexisting_nested_git
    finally:
        sandbox.cleanup_sandbox_command(fresh)


def test_git_config_remote_ref_and_lfs_url_hardening(tmp_path: Path) -> None:
    work = _mkdir_private(tmp_path, "cfg")

    def write_and_parse(raw: bytes) -> tuple[list[Path], ...]:
        cfg = work / "config"
        cfg.write_bytes(raw)
        return sandbox._parse_in_workspace_git_config_directives(cfg, work)

    bad_remote_names = (
        "foo::payload",
        "ext::./evil.sh",
        "::helper",
        "-leading",
        "HTTPS://example.com/r",
        "ftp://example.com/r",
        "bad\x07ctrl",
        "bad\x1fctrl",
        "bad\x7fdel",
        "bad\u0080c1",
        "bad\u0085nel",
        "bad\u009fc1",
    )
    for bad_name in bad_remote_names:
        for key, val in (
            ("promisor", "true"),
            ("fetch", "+refs/heads/*:refs/remotes/origin/*"),
            ("tagopt", "--no-tags"),
        ):
            raw = f'[remote "{bad_name}"]\n\t{key} = {val}\n'.encode("utf-8")
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                write_and_parse(raw)
            assert refused.value.code == "sandbox_spec_invalid", (bad_name, key)
            assert bad_name not in str(refused.value)

    for sec, key in (("extensions", "partialclone"), ("checkout", "defaultremote")):
        for good in ("origin", "upstream", "https://example.com/r.git"):
            assert _directives(work, sec, key, good) == ([], [], [], [])
        for bad in (
            "foo::payload",
            "ext::./evil",
            "-origin",
            "HTTPS://example.com/r",
            "ftp://example.com/r",
            "bad\x01ctrl",
            "bad\x7fdel",
            "bad\u0080c1",
            "bad\u009fc1",
        ):
            raw = f'[{sec}]\n\t{key} = "{bad}"\n'.encode("utf-8")
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                write_and_parse(raw)
            assert refused.value.code == "sandbox_spec_invalid", (sec, key, bad)
            assert bad not in str(refused.value)

    for good_lfs in (
        "http://example.com/repo.git/info/lfs",
        "https://example.com/repo.git/info/lfs",
        "ssh://example.com/repo.git",
    ):
        assert _directives(work, "lfs", "url", good_lfs) == ([], [work / ".lfsconfig"], [], [])
    for bad_lfs in (
        "ext::./evil",
        "HTTPS://example.com/lfs",
        "HTTP://example.com/lfs",
        "SSH://example.com/lfs",
        "file:///srv/lfs",
        "ftp://example.com/lfs",
        "git://example.com/lfs",
        "-https://example.com/lfs",
        "https://example.com/\x07lfs",
        "https://example.com/\u0085lfs",
    ):
        raw = f'[lfs]\n\turl = "{bad_lfs}"\n'.encode("utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as refused:
            write_and_parse(raw)
        assert refused.value.code == "sandbox_spec_invalid", bad_lfs
        assert bad_lfs not in str(refused.value)

    for key in ("insteadOf", "pushInsteadOf"):
        assert _directives(work, 'url "https://example.com/"', key, "gh:") == ([], [], [], [])
        for empty_raw in (
            f'[url "https://example.com/"]\n\t{key} =\n'.encode("utf-8"),
            f'[url "https://example.com/"]\n\t{key} = ""\n'.encode("utf-8"),
        ):
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                write_and_parse(empty_raw)
            assert refused.value.code == "sandbox_spec_invalid", (key, empty_raw)
        for bad_val in ("-gh:", "gh:\x02x", "gh:\x7fx", "gh:\u0080x", "gh:\u009fx"):
            raw = f'[url "https://example.com/"]\n\t{key} = "{bad_val}"\n'.encode("utf-8")
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                write_and_parse(raw)
            assert refused.value.code == "sandbox_spec_invalid", (key, bad_val)
            assert bad_val not in str(refused.value)
        for bad_base in (
            "-https://example.com/",
            "--upload-pack=x",
            "https://example.com/\x07/",
            "https://example.com/\x7f/",
            "https://example.com/\u0080/",
            "https://example.com/\u009f/",
        ):
            raw = f'[url "{bad_base}"]\n\t{key} = gh:\n'.encode("utf-8")
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                write_and_parse(raw)
            assert refused.value.code == "sandbox_spec_invalid", (key, bad_base)
            assert bad_base not in str(refused.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt and bwrap sandbox hardening")
def test_git_core_bare_relative_directives_and_non_bare_dual_hooks(tmp_path: Path) -> None:
    directives = (
        ("core", "hooksPath", "rel-hooks-val"),
        ("init", "templateDir", "rel-templates-val"),
        ("core", "attributesFile", "rel-attrs-val"),
        ("core", "excludesFile", "rel-excludes-val"),
        ('gpg "ssh"', "allowedSignersFile", "rel-signers-val"),
        ('gpg "ssh"', "revocationFile", "rel-revocations-val"),
    )
    for section, key, rel_val in directives:
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"bare-{key}"), live=False)
        body = f"[core]\n\tbare = true\n[{section}]\n\t{key} = {rel_val}\n"
        (ws / ".git" / "config").write_text(body, encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as direct_err:
            sandbox._parse_in_workspace_git_config_directives(ws / ".git" / "config", ws.resolve())
        assert direct_err.value.code == "sandbox_spec_invalid", (section, key)
        assert rel_val not in str(direct_err.value)
        with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert sb_err.value.code == "sandbox_spec_invalid", (section, key)
        assert rel_val not in str(sb_err.value)
        if _bwrap_available():
            with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
                sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
            assert bw_err.value.code == "sandbox_spec_invalid", (section, key)
            assert rel_val not in str(bw_err.value)

    # is_bare propagates into included config files.
    inc_spec, inc_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bare-inc"))
    (inc_ws / ".git" / "config").write_text("[core]\n\tbare = true\n[include]\n\tpath = ../extra.cfg\n", encoding="utf-8")
    (inc_ws / "extra.cfg").write_text("[core]\n\thooksPath = inc-hooks\n", encoding="utf-8")
    with pytest.raises(sandbox.SandboxRuntimeError) as inc_err:
        sandbox.compile_macos_seatbelt_profile(inc_spec)
    assert inc_err.value.code == "sandbox_spec_invalid"

    # Combining core.bare = true with core.worktree fails closed without echoing raw values.
    wt_spec, wt_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bare-wt"))
    _mkdir_private(wt_ws, "wt", "myhooks")
    (wt_ws / ".git" / "config").write_text(
        "[core]\n\tbare = true\n\tworktree = ../wt\n\thooksPath = myhooks\n",
        encoding="utf-8",
    )
    with pytest.raises(sandbox.SandboxRuntimeError) as wt_err:
        sandbox.compile_macos_seatbelt_profile(wt_spec)
    assert wt_err.value.code == "sandbox_spec_invalid"
    assert "core.bare and core.worktree" in str(wt_err.value)
    assert "../wt" not in str(wt_err.value)
    assert "myhooks" not in str(wt_err.value)

    abs_spec, abs_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bare-abs"))
    abs_hooks = _mkdir_private(abs_ws, "abs-hooks")
    (abs_ws / ".git" / "config").write_text(
        f"[core]\n\tbare = true\n\thooksPath = {abs_hooks.resolve()}\n",
        encoding="utf-8",
    )
    _, abs_params = sandbox.compile_macos_seatbelt_profile(abs_spec)
    assert str(abs_hooks.resolve()) in abs_params.values()

    # Non-bare repo with relative core.hooksPath pins BOTH <ws>/myhooks AND <ws>/.git/myhooks RO.
    nb_spec, nb_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "nonbare"), live=True)
    wt_hooks = _mkdir_private(nb_ws, "myhooks")
    gd_hooks = _mkdir_private(nb_ws / ".git", "myhooks")
    (nb_ws / ".git" / "config").write_text("[core]\n\thooksPath = myhooks\n", encoding="utf-8")
    profile, params = sandbox.compile_macos_seatbelt_profile(nb_spec)
    deny_block = _seatbelt_deny_write_block(profile)
    for expected_dir in (wt_hooks.resolve(), gd_hooks.resolve()):
        matching = [k for k, v in params.items() if v == str(expected_dir) and k.startswith("WORKSPACE_GIT_HOOKSPATH_")]
        assert matching, expected_dir
        assert f'(subpath (param "{matching[0]}"))' in deny_block

    if _bwrap_available():
        results = _run_bwrap_write_probe(
            nb_spec,
            {"wt": wt_hooks / "pre-commit", "gd": gd_hooks / "pre-commit"},
        )
        assert results == {"wt": errno.EROFS, "gd": errno.EROFS}
        assert not (wt_hooks / "pre-commit").exists()
        assert not (gd_hooks / "pre-commit").exists()

    # Non-directory <ws>/.git/myhooks fails closed.
    shutil.rmtree(gd_hooks)
    gd_hooks.write_bytes(b"not-a-dir\n")
    with pytest.raises(sandbox.SandboxRuntimeError) as bad_type:
        sandbox.compile_macos_seatbelt_profile(nb_spec)
    assert bad_type.value.code == "sandbox_spec_invalid"


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only symlink and Seatbelt sandbox hardening")
def test_bare_git_repo_workspace_rejected_and_normal_config_allowed(tmp_path: Path) -> None:
    bare_cases = ("refs", "reftable", "symlink_head", "config_bare_true", "config_bare_valueless")
    for case in bare_cases:
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"bare-{case}"), with_git=False)
        if case in ("refs", "reftable"):
            (ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            _mkdir_private(ws, "objects")
            _mkdir_private(ws, case)
        elif case == "symlink_head":
            (ws / "HEAD").symlink_to("refs/heads/main")
            _mkdir_private(ws, "objects")
            _mkdir_private(ws, "refs")
        elif case == "config_bare_true":
            (ws / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        elif case == "config_bare_valueless":
            (ws / "config").write_text("[core]\n\tbare\n", encoding="utf-8")
        assert sandbox._is_bare_git_repo_dir(ws.resolve()) is True, case
        with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert sb_err.value.code == "sandbox_spec_invalid", case
        if _bwrap_available():
            with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
                sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
            assert bw_err.value.code == "sandbox_spec_invalid", case

    normal_cases = ("non_git_json", "non_git_kv", "bare_false", "config_dir", "head_objects_only")
    for case in normal_cases:
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"norm-{case}"), with_git=False)
        if case == "non_git_json":
            (ws / "config").write_text('{"mode": "normal"}\n', encoding="utf-8")
        elif case == "non_git_kv":
            (ws / "config").write_text("host = example.com\n", encoding="utf-8")
        elif case == "bare_false":
            (ws / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        elif case == "config_dir":
            _mkdir_private(ws, "config")
        elif case == "head_objects_only":
            (ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            _mkdir_private(ws, "objects")
        assert sandbox._is_bare_git_repo_dir(ws.resolve()) is False, case
        sandbox.compile_macos_seatbelt_profile(spec)
        if _bwrap_available():
            prep = sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
            sandbox.cleanup_sandbox_command(prep)

    # Only a valid .git directory layout suppresses bare-repository detection; an empty .git does not.
    _, repo_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "with-git"), with_git=True)
    (repo_ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(repo_ws, "objects")
    _mkdir_private(repo_ws, "refs")
    assert sandbox._is_bare_git_repo_dir(repo_ws.resolve()) is True
    assert sandbox._is_bare_git_repo_dir(repo_ws.resolve(), case_insensitive=True) is True
    (repo_ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(repo_ws, ".git", "objects")
    _mkdir_private(repo_ws, ".git", "refs")
    assert sandbox._is_bare_git_repo_dir(repo_ws.resolve()) is False
    assert sandbox._is_bare_git_repo_dir(repo_ws.resolve(), case_insensitive=True) is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only symlink and Seatbelt sandbox hardening")
def test_git_signingkey_gitmodules_lfsconfig_and_alternates_pinning(tmp_path: Path) -> None:
    # (a) user.signingkey RO pinning rules and exclusions.
    root = _mkdir_private(tmp_path, "skey")
    ws = _mkdir_private(root, "workspace")
    ws_real = ws.resolve()
    (ws / "existing-key").write_text("keydata\n", encoding="utf-8")
    cfg = ws / "config"

    # signingkey before gpg.format = ssh is still pinned (including absent target).
    cfg.write_text("[user]\n\tsigningkey = ssh-key.pub\n[gpg]\n\tformat = ssh\n", encoding="utf-8")
    assert sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)[1] == [ws_real / "ssh-key.pub"]

    # Explicit path prefixes and existing worktree entry.
    cfg.write_text(
        "[user]\n"
        "\tsigningkey = ./dot-key\n"
        "\tsigningkey = ../workspace/rel-key\n"
        f"\tsigningkey = {ws_real / 'abs-key'}\n"
        "\tsigningkey = ~/workspace/tilde-key\n"
        "\tsigningkey = existing-key\n",
        encoding="utf-8",
    )
    pinned = sandbox._parse_in_workspace_git_config_directives(cfg, ws_real, user_home_real=root.resolve())[1]
    assert set(pinned) == {
        ws_real / "dot-key",
        ws_real / "rel-key",
        ws_real / "abs-key",
        ws_real / "tilde-key",
        ws_real / "existing-key",
    }

    # key:: literal (even with gpg.format = ssh) and hex OpenPGP key IDs are excluded.
    cfg.write_text(
        "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = key::ssh-ed25519 AAAA\n",
        encoding="utf-8",
    )
    assert sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)[1] == []
    for key_id in (
        "0xDEADBEEF",
        "DEADBEEF",
        "0123456789ABCDEF",
        "0123456789ABCDEF!",
        "0123456789ABCDEF0123456789ABCDEF01234567",
    ):
        cfg.write_text(f"[user]\n\tsigningkey = {key_id}\n", encoding="utf-8")
        assert sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)[1] == [], key_id

    # Symlink or directory signingkey fails closed.
    _mkdir_private(ws, "dir-key")
    (ws / "sym-key").symlink_to(ws / "existing-key")
    for bad_key in ("dir-key", "sym-key", "./dir-key"):
        cfg.write_text(f"[user]\n\tsigningkey = {bad_key}\n", encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)
        assert err.value.code == "sandbox_spec_invalid", bad_key

    # Live bwrap pinning for user.signingkey (present and absent).
    if _bwrap_available():
        for present in (True, False):
            sk_spec, sk_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"sk-live-{present}"), live=True)
            (sk_ws / ".git" / "config").write_text(
                "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = id_ed25519.pub\n", encoding="utf-8"  # gitleaks:allow
            )
            sk_file = sk_ws / "id_ed25519.pub"
            if present:
                sk_file.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
            assert _run_bwrap_write_probe(sk_spec, {"sk": sk_file}) == {"sk": errno.EROFS}
            if present:
                assert sk_file.read_text(encoding="utf-8") == "ssh-ed25519 AAAA\n"
            else:
                assert not os.path.lexists(sk_file)

    # (b) Preexisting .gitmodules pinned RO even without submodule.*.update; absent is not pinned.
    gm_spec, gm_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "gm"), live=True)
    _, gm_abs_params = sandbox.compile_macos_seatbelt_profile(gm_spec)
    assert str((gm_ws / ".gitmodules").resolve()) not in gm_abs_params.values()
    gm_file = gm_ws / ".gitmodules"
    gm_file.write_text('[submodule "x"]\n\tpath = x\n\turl = https://example.com/x.git\n', encoding="utf-8")
    _, gm_params = sandbox.compile_macos_seatbelt_profile(gm_spec)
    assert str(gm_file.resolve()) in gm_params.values()
    if _bwrap_available():
        assert _run_bwrap_write_probe(gm_spec, {"gm": gm_file}) == {"gm": errno.EROFS}
        assert "example.com/x.git" in gm_file.read_text(encoding="utf-8")
    gm_file.unlink()
    gm_file.symlink_to(gm_ws / "missing")
    with pytest.raises(sandbox.SandboxRuntimeError) as gm_err:
        sandbox.compile_macos_seatbelt_profile(gm_spec)
    assert gm_err.value.code == "sandbox_spec_invalid"

    # (c) .lfsconfig pinned RO (present and absent) when filter.lfs.* is set.
    for present in (True, False):
        lfs_spec, lfs_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"lfs-{present}"), live=True)
        (lfs_ws / ".git" / "config").write_text('[filter "lfs"]\n\trequired = true\n', encoding="utf-8")
        lfscfg = lfs_ws / ".lfsconfig"
        if present:
            lfscfg.write_text("[lfs]\n\turl = https://example.com/lfs\n", encoding="utf-8")
        _, lfs_params = sandbox.compile_macos_seatbelt_profile(lfs_spec)
        assert str(lfscfg.resolve()) in lfs_params.values()
        if _bwrap_available():
            assert _run_bwrap_write_probe(lfs_spec, {"lfs": lfscfg}) == {"lfs": errno.EROFS}
            if present:
                assert "example.com/lfs" in lfscfg.read_text(encoding="utf-8")
            else:
                assert not os.path.lexists(lfscfg)

    # (d) objects/info/alternates pinned RO (present and absent), and live git add/commit succeeds.
    for present in (True, False):
        alt_spec, alt_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"alt-{present}"), live=True)
        alt_file = alt_ws / ".git" / "objects" / "info" / "alternates"
        if present:
            _mkdir_private(alt_ws / ".git", "objects", "info")
            alt_file.write_text("/srv/shared/objects\n", encoding="utf-8")
        profile, alt_params = sandbox.compile_macos_seatbelt_profile(alt_spec)
        assert str(alt_file.resolve()) in alt_params.values()
        assert "WORKSPACE_GIT_OBJECTS_INFO_ALTERNATES" in _seatbelt_deny_write_block(profile)
        if _bwrap_available():
            assert _run_bwrap_write_probe(alt_spec, {"alt": alt_file}) == {"alt": errno.EROFS}
            if present:
                assert alt_file.read_text(encoding="utf-8") == "/srv/shared/objects\n"
            else:
                assert not os.path.lexists(alt_file)

    # Symlinked .lfsconfig or objects/info/alternates components fail closed.
    lfs_sym_spec, lfs_sym_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "lfs-sym"))
    (lfs_sym_ws / ".git" / "config").write_text('[filter "lfs"]\n\trequired = true\n', encoding="utf-8")
    (lfs_sym_ws / ".lfsconfig").symlink_to(lfs_sym_ws / "missing")
    with pytest.raises(sandbox.SandboxRuntimeError) as lfs_sym_err:
        sandbox.compile_macos_seatbelt_profile(lfs_sym_spec)
    assert lfs_sym_err.value.code == "sandbox_spec_invalid"

    for bad_kind in ("objects_sym", "info_sym", "alt_sym", "alt_dir"):
        bad_spec, bad_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"alt-{bad_kind}"))
        gd = bad_ws / ".git"
        decoy = _mkdir_private(tmp_path, f"alt-decoy-{bad_kind}")
        if bad_kind == "objects_sym":
            (gd / "objects").symlink_to(decoy)
        elif bad_kind == "info_sym":
            _mkdir_private(gd, "objects")
            (gd / "objects" / "info").symlink_to(decoy)
        elif bad_kind == "alt_sym":
            _mkdir_private(gd, "objects", "info")
            (gd / "objects" / "info" / "alternates").symlink_to(decoy / "missing")
        else:
            _mkdir_private(gd, "objects", "info", "alternates")
        with pytest.raises(sandbox.SandboxRuntimeError) as alt_bad_err:
            sandbox.compile_macos_seatbelt_profile(bad_spec)
        assert alt_bad_err.value.code == "sandbox_spec_invalid", bad_kind

    git_bin = shutil.which("git")
    if _bwrap_available() and git_bin is not None:
        git_spec, git_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "git-live"), with_git=False, live=True)
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        subprocess.run([git_bin, "init", "--quiet", str(git_ws)], check=True, env=base_env)
        (git_ws / "hello.txt").write_text("hello\n", encoding="utf-8")
        py_exe, _ = _live_python_exe()
        alt_path = (git_ws / ".git" / "objects" / "info" / "alternates").resolve()
        commit_script = (
            "import errno, json, subprocess\n"
            f"ws = {str(git_ws.resolve())!r}\n"
            f"git = {git_bin!r}\n"
            "env = {\n"
            "    'PATH': '/usr/bin:/bin',\n"
            "    'GIT_CONFIG_GLOBAL': '/dev/null',\n"
            "    'GIT_CONFIG_NOSYSTEM': '1',\n"
            "    'GIT_AUTHOR_NAME': 'Tester',\n"
            "    'GIT_AUTHOR_EMAIL': 'tester@example.com',\n"
            "    'GIT_COMMITTER_NAME': 'Tester',\n"
            "    'GIT_COMMITTER_EMAIL': 'tester@example.com',\n"
            "}\n"
            "subprocess.run([git, '-C', ws, 'add', 'hello.txt'], check=True, env=env)\n"
            "subprocess.run([git, '-C', ws, 'commit', '-q', '-m', 'initial'], check=True, env=env)\n"
            "try:\n"
            f"    open({str(alt_path)!r}, 'w').write('/evil\\n')\n"
            "    alt_res = 'OK'\n"
            "except OSError as exc:\n"
            "    alt_res = exc.errno\n"
            "print(json.dumps(alt_res))\n"
        )
        prep = sandbox.build_linux_bwrap_command(git_spec, [str(py_exe), "-I", "-c", commit_script], base_env)
        try:
            proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=20.0, check=False)
            assert proc.returncode == 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
            assert json.loads(proc.stdout.strip()) == errno.EROFS
        finally:
            sandbox.cleanup_sandbox_command(prep)
        rev = subprocess.check_output([git_bin, "-C", str(git_ws), "rev-parse", "--verify", "HEAD"], env=base_env)
        assert len(rev.strip()) == 40
        assert not os.path.lexists(alt_path)


def test_git_config_security_downgrade_keys(tmp_path: Path) -> None:
    work = _mkdir_private(tmp_path, "sec")
    rejected = [
        ("core", "protectHFS", ("false", "no", "off", "0", '""')),
        ("core", "protectNTFS", ("false", "no", "0")),
        ("http", "sslVerify", ("false", "no", "0")),
        ("fetch", "fsckObjects", ("false", "no", "0")),
        ("clean", "requireForce", ("false", "no", "0")),
        ("submodule", "recurse", ("true", "yes", "on", "1")),
        ("core", "symlinks", ("true", "yes", "1")),
        ("http", "followRedirects", ("true", "yes", "1", "always", "fal\u017fe")),
        ("core", "sharedRepository", ("0666", "0777", "all", "world", "everybody", "0644", "0664", "fal\u017fe")),
    ]
    for sec, key, values in rejected:
        for val in values:
            with pytest.raises(sandbox.SandboxRuntimeError) as refused:
                _directives(work, sec, key, val)
            assert refused.value.code == "sandbox_spec_invalid", (sec, key, val)
            if len(val) > 2:
                assert val not in str(refused.value)

    accepted = [
        ("core", "protectHFS", ("true", "yes", "1")),
        ("core", "protectNTFS", ("true",)),
        ("http", "sslVerify", ("true",)),
        ("fetch", "fsckObjects", ("true",)),
        ("clean", "requireForce", ("true",)),
        ("submodule", "recurse", ("false", "no", "0")),
        ("core", "symlinks", ("false", "no", "0")),
        ("http", "followRedirects", ("initial", "INITIAL", "false", "FALSE")),
        ("core", "sharedRepository", ("false", "0", "umask", "UMASK", "group", "GROUP", "true", "1", "0640", "0660")),
    ]
    for sec, key, values in accepted:
        for val in values:
            assert _directives(work, sec, key, val) == ([], [], [], []), (sec, key, val)


def test_git_config_lexer_strict_syntax_and_no_path_echo(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    bad_configs = (
        b"[ core]\na = 1\n",
        b"[core ]\na = 1\n",
        b"[ core ]\na = 1\n",
        b'[core "sub" ]\na = 1\n',
        "[c\u00f6re]\na = 1\n".encode("utf-8"),
        "[core]\nk\u00e9y = 1\n".encode("utf-8"),
        "[core]\n\u00e9 = 1\n".encode("utf-8"),
        b"[core]\n1key = 1\n",
        b"[core]\n-key = 1\n",
        b"[core]\nbare # comment\n",
        b"[core]\nbare ; comment\n",
        b"[core]\nbare\rkey = 1\n",
        b"[core]\nbare\r",
    )
    for raw in bad_configs:
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox._iter_git_config_entries(raw, label="test git config", path=cfg)
        assert err.value.code == "sandbox_spec_invalid", raw

    assert sandbox._iter_git_config_entries(b"[core]\nbare\n", label="test git config", path=cfg) == [
        ("core", None, "bare", "true")
    ]
    assert sandbox._iter_git_config_entries(b"[core]\nbare\r\n", label="test git config", path=cfg) == [
        ("core", None, "bare", "true")
    ]
    assert sandbox._iter_git_config_entries(b"[core]\nbare", label="test git config", path=cfg) == [
        ("core", None, "bare", "true")
    ]
    assert sandbox._iter_git_config_entries(b'[remote "Origin"]\n\tabc-123 = val\n', label="test git config", path=cfg) == [
        ("remote", "Origin", "abc-123", "val")
    ]

    # Path-validation errors must retain labels without echoing raw config values.
    ws = _mkdir_private(tmp_path, "ws").resolve()
    label = "workspace git test label"
    with pytest.raises(sandbox.SandboxRuntimeError) as e_nl:
        sandbox._resolve_git_pointer_target(ws, "opaque-tok-nl\nbad", ws_real=ws, label=label)
    assert label in str(e_nl.value) and "opaque-tok-nl" not in str(e_nl.value)

    with pytest.raises(sandbox.SandboxRuntimeError) as e_dd:
        sandbox._resolve_git_pointer_target(ws, "opaque-tok-dd/../x", ws_real=ws, label=label)
    assert label in str(e_dd.value) and "opaque-tok-dd" not in str(e_dd.value)

    with pytest.raises(sandbox.SandboxRuntimeError) as e_tu:
        sandbox._resolve_git_config_path_value("~opaque-user-cfg/x", relative_base=ws, ws_real=ws, label=label)
    assert label in str(e_tu.value) and "opaque-user-cfg" not in str(e_tu.value)

    with pytest.raises(sandbox.SandboxRuntimeError) as e_hr:
        sandbox._resolve_git_config_path_value("~/", relative_base=ws, ws_real=ws, label=label)
    assert label in str(e_hr.value)

    with pytest.raises(sandbox.SandboxRuntimeError) as e_wt_tu:
        sandbox._resolve_core_worktree_value("~opaque-user-wt/x", gitdir_root=ws / ".git", ws_real=ws)
    assert "core.worktree" in str(e_wt_tu.value) and "opaque-user-wt" not in str(e_wt_tu.value)

    with pytest.raises(sandbox.SandboxRuntimeError) as e_wt_hr:
        sandbox._resolve_core_worktree_value("~/", gitdir_root=ws / ".git", ws_real=ws)
    assert "core.worktree" in str(e_wt_hr.value)

    with pytest.raises(sandbox.SandboxRuntimeError) as e_dir:
        _directives(ws, "core", "hooksPath", "~opaque-user-dir/hooks")
    assert "core.hookspath" in str(e_dir.value) and "opaque-user-dir" not in str(e_dir.value)


def test_cleanup_sandbox_command_preserves_quarantine_exc_and_runs_later_leases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = _mkdir_private(tmp_path, "ws").resolve()
    home_a = _mkdir_private(tmp_path, "home-a").resolve()
    home_b = _mkdir_private(tmp_path, "home-b").resolve()
    cleanup_dir = _mkdir_private(tmp_path, "cleanup-target")

    def make_lease(scope: Path, tag: str) -> sandbox._StubCoordinatorLease:
        return sandbox._StubCoordinatorLease(
            scope_real=scope,
            meta_lock_path=tmp_path / f"{tag}.meta",
            active_lock_path=tmp_path / f"{tag}.active",
            state_path=tmp_path / f"{tag}.json",
            active_fd=None,
        )

    calls: list[Path] = []
    primary = sandbox.SandboxRuntimeError("sandbox_git_quarantine_failed", "primary-quarantine")

    def fake_release(lease: sandbox._StubCoordinatorLease, **kwargs: Any) -> None:
        calls.append(lease.scope_real)
        if lease.scope_real == ws:
            raise primary
        if lease.scope_real == home_a:
            raise OSError(errno.EIO, "secondary-lease-close")

    prepared = sandbox.PreparedSandboxCommand(
        argv=["/usr/bin/true"],
        env_overrides={},
        cleanup_paths=(cleanup_dir,),
        _stub_leases=(make_lease(ws, "ws"), make_lease(home_a, "a"), make_lease(home_b, "b")),
        _ws_git_root=ws,
    )
    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_release_stub_coordinator_lease", fake_release)
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox.cleanup_sandbox_command(prepared)
    assert err.value is primary
    assert calls == [ws, home_a, home_b]
    assert not cleanup_dir.exists()

    # Without a primary workspace error, a secondary lease error still propagates after later leases run.
    calls.clear()
    cleanup_dir_2 = _mkdir_private(tmp_path, "cleanup-target-2")
    secondary = OSError(errno.EIO, "lease-a-close")

    def fake_release_secondary(lease: sandbox._StubCoordinatorLease, **kwargs: Any) -> None:
        calls.append(lease.scope_real)
        if lease.scope_real == home_a:
            raise secondary

    prepared_2 = sandbox.PreparedSandboxCommand(
        argv=["/usr/bin/true"],
        env_overrides={},
        cleanup_paths=(cleanup_dir_2,),
        _stub_leases=(make_lease(ws, "ws2"), make_lease(home_a, "a2"), make_lease(home_b, "b2")),
        _ws_git_root=ws,
    )
    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_release_stub_coordinator_lease", fake_release_secondary)
        with pytest.raises(OSError) as sec_err:
            sandbox.cleanup_sandbox_command(prepared_2)
    assert sec_err.value is secondary
    assert calls == [ws, home_a, home_b]
    assert not cleanup_dir_2.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX dir_fd quarantine")
def test_sanitize_new_nested_git_entries_suppresses_root_fd_close_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_open_dir = sandbox._open_dir_fd_with_temp_owner_0700
    real_close = os.close

    for with_primary_error in (False, True):
        ws = _mkdir_private(tmp_path, f"ws-{with_primary_error}").resolve()
        _mkdir_private(ws, "sub", ".git")
        if with_primary_error:
            _mkdir_private(ws, ".git")
            decoy = _mkdir_private(tmp_path, f"decoy-{with_primary_error}")
            (ws / ".git" / "rebase-merge").symlink_to(decoy)
        root_fds: list[int] = []
        root_closes = 0

        def spy_open_dir(name: Any, *args: Any, **kwargs: Any) -> Any:
            res = real_open_dir(name, *args, **kwargs)
            if kwargs.get("parent_fd") is None and Path(os.fspath(name)) == ws and res[0] >= 0:
                root_fds.append(res[0])
            return res

        def fail_root_close(fd: int) -> None:
            nonlocal root_closes
            is_root = bool(root_fds) and fd == root_fds[-1]
            if is_root:
                root_closes += 1
            real_close(fd)
            if is_root:
                raise OSError(errno.EIO, "root_fd close failed")

        with monkeypatch.context() as mp:
            mp.setattr(sandbox, "_open_dir_fd_with_temp_owner_0700", spy_open_dir)
            mp.setattr(os, "close", fail_root_close)
            if with_primary_error:
                with pytest.raises(sandbox.SandboxRuntimeError) as err:
                    sandbox._sanitize_new_nested_git_entries(
                        ws, frozenset(), tracked_gitdirs=frozenset({".git"})
                    )
                assert err.value.code == "sandbox_git_quarantine_failed"
            else:
                sandbox._sanitize_new_nested_git_entries(ws, frozenset())
        assert len(root_fds) == 1
        assert root_closes == 1
        _assert_fd_closed(root_fds[0])
        assert not os.path.lexists(ws / "sub" / ".git")
        assert len(list((ws / "sub").glob(".git.csk-quarantined-*"))) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX dir_fd removal helpers")
def test_rm_posix_helpers_eio_non_masking_and_clean_propagation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent = _mkdir_private(tmp_path, "parent")
    root_dev = parent.stat().st_dev
    euid = os.geteuid()
    real_open = os.open
    real_close = os.close
    has_o_path = sys.platform.startswith("linux") and hasattr(os, "O_PATH")
    o_path_flag = int(getattr(os, "O_PATH", 0))

    parent_fd = real_open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # 1. _open_trusted_subdir_for_rm_posix: O_PATH pfd primary non-masking & clean EIO wrap.
        if has_o_path:
            sub = _mkdir_private(parent, "open-pfd")
            info = sub.lstat()
            for clean_exit in (False, True):
                pfds: list[int] = []
                pfd_closes = 0

                def open_force_opath(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                    if os.fspath(path) == "open-pfd" and kwargs.get("dir_fd") == parent_fd and not (flags & o_path_flag):
                        raise PermissionError(errno.EACCES, "denied")
                    fd = real_open(path, flags, *args, **kwargs)
                    if os.fspath(path) == "open-pfd" and (flags & o_path_flag):
                        pfds.append(fd)
                    return fd

                def close_fail_pfd(fd: int) -> None:
                    nonlocal pfd_closes
                    is_pfd = bool(pfds) and fd == pfds[-1]
                    if is_pfd:
                        pfd_closes += 1
                    real_close(fd)
                    if is_pfd:
                        raise OSError(errno.EIO, "pfd close")

                with monkeypatch.context() as mp:
                    mp.setattr(os, "open", open_force_opath)
                    mp.setattr(os, "close", close_fail_pfd)
                    mp.setattr(slots, "_fd_mnt_id_linux", lambda _fd: 123)
                    with pytest.raises(slots.ProfileSlotError) as err:
                        slots._open_trusted_subdir_for_rm_posix(
                            parent_fd, "open-pfd", info, root_dev, euid,
                            root_mnt_id=(None if clean_exit else 999),
                        )
                assert err.value.code == "slot_store_untrusted"
                if clean_exit:
                    assert isinstance(err.value.__cause__, OSError)
                    assert err.value.__cause__.errno == errno.EIO
                else:
                    assert "cross-mount" in str(err.value)
                    assert err.value.__cause__ is None
                assert len(pfds) == 1 and pfd_closes == 1
                _assert_fd_closed(pfds[0])

        # 2. _open_trusted_subdir_for_rm_posix: opened fd primary non-masking.
        if has_o_path:
            sub_fd = _mkdir_private(parent, "open-fd")
            info_fd = sub_fd.lstat()
            fds: list[int] = []
            fd_closes = 0

            def spy_open_fd(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                fd = real_open(path, flags, *args, **kwargs)
                if os.fspath(path) == "open-fd":
                    fds.append(fd)
                return fd

            def close_fail_fd(fd: int) -> None:
                nonlocal fd_closes
                is_target = bool(fds) and fd == fds[-1]
                if is_target:
                    fd_closes += 1
                real_close(fd)
                if is_target:
                    raise OSError(errno.EIO, "fd close")

            with monkeypatch.context() as mp:
                mp.setattr(os, "open", spy_open_fd)
                mp.setattr(os, "close", close_fail_fd)
                mp.setattr(slots, "_fd_mnt_id_linux", lambda _fd: 123)
                with pytest.raises(slots.ProfileSlotError) as err:
                    slots._open_trusted_subdir_for_rm_posix(
                        parent_fd, "open-fd", info_fd, root_dev, euid, root_mnt_id=999
                    )
            assert err.value.code == "slot_store_untrusted"
            assert "cross-mount" in str(err.value)
            assert err.value.__cause__ is None
            assert len(fds) == 1 and fd_closes == 1
            _assert_fd_closed(fds[0])

        # 3. _widen_dir_entry_for_removal_posix: O_PATH pfd primary non-masking & clean EIO wrap.
        if has_o_path:
            wsub = _mkdir_private(parent, "widen-pfd")
            try:
                for clean_exit in (False, True):
                    wsub.chmod(0o500)
                    winfo = wsub.lstat()
                    wpfds: list[int] = []
                    wpfd_closes = 0

                    def widen_force_opath(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                        if os.fspath(path) == "widen-pfd" and kwargs.get("dir_fd") == parent_fd and not (flags & o_path_flag):
                            raise PermissionError(errno.EACCES, "denied")
                        fd = real_open(path, flags, *args, **kwargs)
                        if os.fspath(path) == "widen-pfd" and (flags & o_path_flag):
                            wpfds.append(fd)
                        return fd

                    def close_fail_wpfd(fd: int) -> None:
                        nonlocal wpfd_closes
                        is_pfd = bool(wpfds) and fd == wpfds[-1]
                        if is_pfd:
                            wpfd_closes += 1
                        real_close(fd)
                        if is_pfd:
                            raise OSError(errno.EIO, "wpfd close")

                    with monkeypatch.context() as mp:
                        mp.setattr(os, "open", widen_force_opath)
                        mp.setattr(os, "close", close_fail_wpfd)
                        mp.setattr(slots, "_fd_mnt_id_linux", lambda _fd: 123)
                        with pytest.raises(slots.ProfileSlotError) as err:
                            slots._widen_dir_entry_for_removal_posix(
                                parent_fd, "widen-pfd", winfo, root_dev, euid,
                                None if clean_exit else 999,
                            )
                    assert err.value.code == "slot_store_untrusted"
                    if clean_exit:
                        assert isinstance(err.value.__cause__, OSError)
                        assert err.value.__cause__.errno == errno.EIO
                    else:
                        assert "cross-mount" in str(err.value)
                        assert err.value.__cause__ is None
                    assert len(wpfds) == 1 and wpfd_closes == 1
                    _assert_fd_closed(wpfds[0])
            finally:
                wsub.chmod(0o700)

        # 4. _widen_dir_entry_for_removal_posix: tfd primary non-masking & clean EIO wrap.
        tsub = _mkdir_private(parent, "widen-tfd")
        try:
            for clean_exit in (False, True):
                tsub.chmod(0o500)
                tinfo = tsub.lstat()
                tfds: list[int] = []
                tfd_closes = 0

                def spy_open_tfd(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
                    fd = real_open(path, flags, *args, **kwargs)
                    if os.fspath(path) == "widen-tfd":
                        tfds.append(fd)
                    return fd

                def close_fail_tfd(fd: int) -> None:
                    nonlocal tfd_closes
                    is_tfd = bool(tfds) and fd == tfds[-1]
                    if is_tfd:
                        tfd_closes += 1
                    real_close(fd)
                    if is_tfd:
                        raise OSError(errno.EIO, "tfd close")

                with monkeypatch.context() as mp:
                    mp.setattr(os, "open", spy_open_tfd)
                    mp.setattr(os, "close", close_fail_tfd)
                    mp.setattr(slots, "_fd_mnt_id_linux", lambda _fd: 123)
                    if clean_exit:
                        with pytest.raises(slots.ProfileSlotError) as err:
                            slots._widen_dir_entry_for_removal_posix(
                                parent_fd, "widen-tfd", tinfo, root_dev, euid, None
                            )
                        assert err.value.code == "slot_store_untrusted"
                        assert isinstance(err.value.__cause__, OSError)
                        assert err.value.__cause__.errno == errno.EIO
                    else:
                        if not has_o_path:
                            continue
                        with pytest.raises(slots.ProfileSlotError) as err:
                            slots._widen_dir_entry_for_removal_posix(
                                parent_fd, "widen-tfd", tinfo, root_dev, euid, 999
                            )
                        assert err.value.code == "slot_store_untrusted"
                        assert "cross-mount" in str(err.value)
                        assert err.value.__cause__ is None
                assert len(tfds) == 1 and tfd_closes == 1
                _assert_fd_closed(tfds[0])
        finally:
            tsub.chmod(0o700)
    finally:
        real_close(parent_fd)


def test_win32_try_acquire_slot_state_lock_fstat_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    csk_home = _mkdir_private(tmp_path, "home")
    state_dir = _mkdir_private(csk_home, "state")
    lease_file = state_dir / "lease"
    lease_file.write_bytes(b"")
    lease_file.chmod(0o600)
    base_stat = os.lstat(lease_file)
    real_open = os.open
    real_close = os.close
    real_fstat = os.fstat

    def clone_stat(
        *,
        st_mode: int | None = None,
        st_ino: int | None = None,
        st_nlink: int | None = None,
    ) -> os.stat_result:
        return os.stat_result((
            base_stat.st_mode if st_mode is None else st_mode,
            base_stat.st_ino if st_ino is None else st_ino,
            base_stat.st_dev,
            base_stat.st_nlink if st_nlink is None else st_nlink,
            base_stat.st_uid,
            base_stat.st_gid,
            base_stat.st_size,
            int(base_stat.st_atime),
            int(base_stat.st_mtime),
            int(base_stat.st_ctime),
        ))

    cases = (
        ("swapped", clone_stat(st_ino=base_stat.st_ino + 1)),
        ("hardlink", clone_stat(st_nlink=2)),
        ("non_regular", clone_stat(st_mode=stat.S_IFIFO | 0o600)),
    )
    for label, fake_stat in cases:
        opened: list[int] = []
        closed: list[int] = []
        lock_calls: list[tuple[int, int, int]] = []
        fake_msvcrt = types.SimpleNamespace(
            LK_NBLCK=2,
            locking=lambda fd, mode, nbytes: lock_calls.append((fd, mode, nbytes)),
        )

        def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            fd = real_open(path, flags, *args, **kwargs)
            if Path(os.fspath(path)) == lease_file:
                opened.append(fd)
            return fd

        def fake_fstat(fd: int) -> os.stat_result:
            if opened and fd == opened[-1]:
                return fake_stat
            return real_fstat(fd)

        def spy_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)

        with monkeypatch.context() as mp:
            mp.setattr(sys, "platform", "win32")
            mp.setitem(sys.modules, "msvcrt", fake_msvcrt)
            mp.setattr(slots, "_ensure_trusted_dir_chain", lambda *a, **kw: True)
            mp.setattr(os, "open", spy_open)
            mp.setattr(os, "fstat", fake_fstat)
            mp.setattr(os, "close", spy_close)
            with pytest.raises(slots.ProfileSlotError) as err:
                slots._try_acquire_slot_state_lock(csk_home, state_dir)
        assert err.value.code == "slot_store_untrusted", label
        assert lock_calls == [], label
        assert len(opened) == 1 and closed.count(opened[0]) == 1, label
        _assert_fd_closed(opened[0])

    # Secondary close EIO does not mask the primary ProfileSlotError on swapped inode.
    opened2: list[int] = []
    fake_msvcrt_ok = types.SimpleNamespace(LK_NBLCK=2, locking=lambda *a: None)

    def spy_open2(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path, flags, *args, **kwargs)
        if Path(os.fspath(path)) == lease_file:
            opened2.append(fd)
        return fd

    def fail_close2(fd: int) -> None:
        real_close(fd)
        if opened2 and fd == opened2[-1]:
            raise OSError(errno.EIO, "secondary close")

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setitem(sys.modules, "msvcrt", fake_msvcrt_ok)
        mp.setattr(slots, "_ensure_trusted_dir_chain", lambda *a, **kw: True)
        mp.setattr(os, "open", spy_open2)
        mp.setattr(os, "fstat", lambda fd: clone_stat(st_ino=base_stat.st_ino + 2) if opened2 and fd == opened2[-1] else real_fstat(fd))
        mp.setattr(os, "close", fail_close2)
        with pytest.raises(slots.ProfileSlotError) as err:
            slots._try_acquire_slot_state_lock(csk_home, state_dir)
    assert err.value.code == "slot_store_untrusted"
    assert err.value.__cause__ is None

    # Valid fstat calls msvcrt.locking and returns (False, fd) or (True, None) when busy.
    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setitem(sys.modules, "msvcrt", fake_msvcrt_ok)
        mp.setattr(slots, "_ensure_trusted_dir_chain", lambda *a, **kw: True)
        busy, acquired_fd = slots._try_acquire_slot_state_lock(csk_home, state_dir)
    assert busy is False and acquired_fd is not None
    real_close(acquired_fd)

    def busy_locking(*args: Any) -> None:
        raise OSError(errno.EACCES, "locked")

    opened3: list[int] = []
    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setitem(sys.modules, "msvcrt", types.SimpleNamespace(LK_NBLCK=2, locking=busy_locking))
        mp.setattr(slots, "_ensure_trusted_dir_chain", lambda *a, **kw: True)
        mp.setattr(os, "open", lambda p, f, *a, **kw: (opened3.append(fd := real_open(p, f, *a, **kw)), fd)[1])
        assert slots._try_acquire_slot_state_lock(csk_home, state_dir) == (True, None)
    assert len(opened3) == 1
    _assert_fd_closed(opened3[0])

    # os.fstat OSError closes fd and is translated to ProfileSlotError with cause preserved.
    opened4: list[int] = []
    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setitem(sys.modules, "msvcrt", fake_msvcrt_ok)
        mp.setattr(slots, "_ensure_trusted_dir_chain", lambda *a, **kw: True)
        mp.setattr(os, "open", lambda p, f, *a, **kw: (opened4.append(fd := real_open(p, f, *a, **kw)), fd)[1])
        mp.setattr(os, "fstat", _io_failure)
        with pytest.raises(slots.ProfileSlotError) as fstat_err:
            slots._try_acquire_slot_state_lock(csk_home, state_dir)
    assert fstat_err.value.code == "slot_store_untrusted"
    assert isinstance(fstat_err.value.__cause__, OSError)
    assert fstat_err.value.__cause__.errno == errno.EIO
    assert len(opened4) == 1
    _assert_fd_closed(opened4[0])


def test_write_tree_type_root_reparse_and_colon_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from csk import agent_profiles_store

    # Non-str entries in dirs or files keys raise ProfileError before sorting.
    target = _mkdir_private(tmp_path, "target")
    for files_arg, dirs_arg in (
        ({}, {"a", 1}),
        ({}, {None}),
        ({"a": b"x", 1: b"y"}, set()),
        ({b"a": b"x"}, set()),
    ):
        with pytest.raises(agent_profiles_store.ProfileError) as err:
            agent_profiles_store.write_tree(target, files_arg, dirs_arg)  # type: ignore[arg-type]
        assert err.value.code == "environment_store_untrusted"
    assert list(target.iterdir()) == []

    # target root validation (including empty inputs).
    missing = tmp_path / "missing"
    with pytest.raises(agent_profiles_store.ProfileError) as err:
        agent_profiles_store.write_tree(missing, {}, set())
    assert err.value.code == "environment_store_untrusted"

    if os.name == "posix":
        sym_target = tmp_path / "sym-target"
        sym_target.symlink_to(target)
        with pytest.raises(agent_profiles_store.ProfileError) as err:
            agent_profiles_store.write_tree(sym_target, {}, set())
        assert err.value.code == "environment_store_untrusted"

    file_target = tmp_path / "file-target"
    file_target.write_bytes(b"x")
    with pytest.raises(agent_profiles_store.ProfileError) as err:
        agent_profiles_store.write_tree(file_target, {}, set())
    assert err.value.code == "environment_store_untrusted"

    if os.name == "posix":
        wide_target = _mkdir_private(tmp_path, "wide-target")
        wide_target.chmod(0o775)
        try:
            with pytest.raises(agent_profiles_store.ProfileError) as err:
                agent_profiles_store.write_tree(wide_target, {}, set())
            assert err.value.code == "environment_store_untrusted"
        finally:
            wide_target.chmod(0o700)

        real_uid = os.geteuid()
        with monkeypatch.context() as mp:
            mp.setattr(os, "geteuid", lambda: real_uid + 1)
            with pytest.raises(agent_profiles_store.ProfileError) as err:
                agent_profiles_store.write_tree(target, {}, set())
            assert err.value.code == "environment_store_untrusted"

        with monkeypatch.context() as mp:
            mp.setattr(os, "lstat", _io_failure)
            with pytest.raises(agent_profiles_store.ProfileError) as err:
                agent_profiles_store.write_tree(target, {}, set())
            assert err.value.code == "environment_store_untrusted"

    # Mocked Win32 FILE_ATTRIBUTE_REPARSE_POINT on target root and preexisting intermediate dir.
    real_lstat = os.lstat
    win_target = _mkdir_private(tmp_path, "win-target")
    win_sub = _mkdir_private(win_target, "sub")
    reparse_stat = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0x400)
    normal_stat = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_file_attributes=0)

    def lstat_reparse_root(path: Any, *args: Any, **kwargs: Any) -> Any:
        if Path(os.fspath(path)) == win_target:
            return reparse_stat
        return real_lstat(path, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setattr(os, "lstat", lstat_reparse_root)
        with pytest.raises(agent_profiles_store.ProfileError) as err:
            agent_profiles_store.write_tree(win_target, {}, set())
        assert err.value.code == "environment_store_untrusted"

    def lstat_reparse_sub(path: Any, *args: Any, **kwargs: Any) -> Any:
        p = Path(os.fspath(path))
        if p == win_target:
            return normal_stat
        if p == win_sub:
            return reparse_stat
        return real_lstat(path, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setattr(os, "lstat", lstat_reparse_sub)
        with pytest.raises(agent_profiles_store.ProfileError) as err:
            agent_profiles_store.write_tree(win_target, {"sub/item": b"x"}, set())
        assert err.value.code == "environment_store_untrusted"
    assert list(win_sub.iterdir()) == []

    # Colon in any path segment is rejected on all platforms.
    colon_paths = ("a/b:ads", "a:ads/b", "C:foo", "file:stream:$DATA", ":lead", "trail:")
    for bad in colon_paths:
        with pytest.raises(agent_profiles_store.ProfileError) as file_err:
            agent_profiles_store.write_tree(target, {bad: b"x"}, set())
        assert file_err.value.code == "environment_store_untrusted", bad
        with pytest.raises(agent_profiles_store.ProfileError) as dir_err:
            agent_profiles_store.write_tree(target, {}, {bad})
        assert dir_err.value.code == "environment_store_untrusted", bad
    assert list(target.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX-only macOS Seatbelt and bwrap sandbox hardening")
def test_git_cross_file_ssh_signingkey_and_core_bare_rejection(tmp_path: Path) -> None:
    # (a) Forward [include]: gpg.format = ssh in main config, bare + 16-hex signingkey in included file.
    fwd_spec, fwd_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "fwd"), live=True)
    (fwd_ws / ".git" / "config").write_text(
        "[gpg]\n\tformat = ssh\n[include]\n\tpath = ../inc.cfg\n", encoding="utf-8"
    )
    (fwd_ws / "inc.cfg").write_text(
        "[user]\n"
        "\tsigningkey = barekey\n"
        "\tsigningkey = 0123456789ABCDEF\n"  # gitleaks:allow
        "\tsigningkey = key::ssh-ed25519 AAAA\n",
        encoding="utf-8",
    )
    _, fwd_params = sandbox.compile_macos_seatbelt_profile(fwd_spec)
    assert str((fwd_ws / "barekey").resolve()) in fwd_params.values()
    assert str((fwd_ws / "0123456789ABCDEF").resolve()) in fwd_params.values()
    assert not any("key::" in v for v in fwd_params.values())
    if _bwrap_available():
        res = _run_bwrap_write_probe(
            fwd_spec,
            {"bare": fwd_ws / "barekey", "hex16": fwd_ws / "0123456789ABCDEF"},
        )
        assert res == {"bare": errno.EROFS, "hex16": errno.EROFS}
        assert not os.path.lexists(fwd_ws / "barekey")
        assert not os.path.lexists(fwd_ws / "0123456789ABCDEF")

    # (b) Reverse [include]: signingkey in main config, gpg.format = ssh in included file.
    rev_spec, rev_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "rev"), live=True)
    (rev_ws / ".git" / "config").write_text(
        "[user]\n\tsigningkey = revkey\n[include]\n\tpath = ../ssh.cfg\n", encoding="utf-8"
    )
    (rev_ws / "ssh.cfg").write_text("[gpg]\n\tformat = ssh\n", encoding="utf-8")
    _, rev_params = sandbox.compile_macos_seatbelt_profile(rev_spec)
    assert str((rev_ws / "revkey").resolve()) in rev_params.values()
    if _bwrap_available():
        assert _run_bwrap_write_probe(rev_spec, {"rev": rev_ws / "revkey"}) == {"rev": errno.EROFS}
        assert not os.path.lexists(rev_ws / "revkey")

    # (c) Across config.worktree: gpg.format = ssh in config, signingkey in config.worktree.
    wt_spec, wt_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "wt"), live=True)
    (wt_ws / ".git" / "config").write_text(
        "[extensions]\n\tworktreeConfig = true\n[gpg]\n\tformat = ssh\n", encoding="utf-8"
    )
    (wt_ws / ".git" / "config.worktree").write_text("[user]\n\tsigningkey = wtkey\n", encoding="utf-8")
    _, wt_params = sandbox.compile_macos_seatbelt_profile(wt_spec)
    assert str((wt_ws / "wtkey").resolve()) in wt_params.values()
    if _bwrap_available():
        assert _run_bwrap_write_probe(wt_spec, {"wt": wt_ws / "wtkey"}) == {"wt": errno.EROFS}
        assert not os.path.lexists(wt_ws / "wtkey")

    # (d) Subrepo isolation: root gpg.format = ssh must not leak into an unrelated nested repo.
    iso_spec, iso_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "iso"), live=False)
    (iso_ws / ".git" / "config").write_text(
        "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = rootkey\n", encoding="utf-8"
    )
    sub_gd = _mkdir_private(iso_ws, "sub", ".git")
    (sub_gd / "config").write_text(
        "[user]\n\tsigningkey = subbare\n\tsigningkey = 0123456789ABCDEF\n", encoding="utf-8"  # gitleaks:allow
    )
    _, iso_params = sandbox.compile_macos_seatbelt_profile(iso_spec)
    assert str((iso_ws / "rootkey").resolve()) in iso_params.values()
    assert str((iso_ws / "sub" / "subbare").resolve()) not in iso_params.values()
    assert str((iso_ws / "sub" / "0123456789ABCDEF").resolve()) not in iso_params.values()

    # (e) core.bare = true rejects relative path-form user.signingkey without echoing the value.
    bare_cases = (
        ("dot_rel", "[core]\n\tbare = true\n[user]\n\tsigningkey = ./rel-key-tok\n", None, "rel-key-tok", False),
        (
            "inline_ssh",
            "[core]\n\tbare = true\n[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = bare-inline-tok\n",
            None,
            "bare-inline-tok",
            False,
        ),
        (
            "cross_file_ssh",
            "[core]\n\tbare = true\n[gpg]\n\tformat = ssh\n[include]\n\tpath = ../key.cfg\n",
            "[user]\n\tsigningkey = bare-inc-tok\n",
            "bare-inc-tok",
            False,
        ),
        (
            "existing_bare",
            "[core]\n\tbare = true\n[user]\n\tsigningkey = existing-bare-tok\n",
            None,
            "existing-bare-tok",
            True,
        ),
    )
    for tag, cfg_text, inc_text, sentinel, create_file in bare_cases:
        b_spec, b_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"bare-{tag}"), live=False)
        (b_ws / ".git" / "config").write_text(cfg_text, encoding="utf-8")
        if inc_text is not None:
            (b_ws / "key.cfg").write_text(inc_text, encoding="utf-8")
        if create_file:
            (b_ws / ".git" / sentinel).write_text("keydata\n", encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
            sandbox.compile_macos_seatbelt_profile(b_spec)
        assert sb_err.value.code == "sandbox_spec_invalid", tag
        assert "core.bare" in str(sb_err.value), tag
        assert sentinel not in str(sb_err.value), tag
        if _bwrap_available():
            with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
                sandbox.build_linux_bwrap_command(b_spec, ["/usr/bin/true"], {})
            assert bw_err.value.code == "sandbox_spec_invalid", tag
            assert "core.bare" in str(bw_err.value), tag
            assert sentinel not in str(bw_err.value), tag

    # Allowed forms under core.bare = true: key:: literal, absolute path, and ~/ path.
    ok_spec, ok_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bare-ok"), live=False)
    abs_key = (ok_ws / "abs-key.pub").resolve()
    (ok_ws / ".git" / "config").write_text(
        "[core]\n\tbare = true\n[gpg]\n\tformat = ssh\n[user]\n"
        "\tsigningkey = key::ssh-ed25519 AAAA\n"
        f"\tsigningkey = {abs_key}\n"
        "\tsigningkey = ~/workspace/tilde-key.pub\n",
        encoding="utf-8",
    )
    _, ok_params = sandbox.compile_macos_seatbelt_profile(ok_spec)
    assert str(abs_key) in ok_params.values()
    assert str((ok_ws / "tilde-key.pub").resolve()) in ok_params.values()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock coordination")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
@pytest.mark.parametrize("fail_point", ["inner", "save_state"])
def test_first_worker_failure_releases_active_before_meta_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    fail_point: str,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    import fcntl

    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"race-{driver}-{fail_point}"), live=(driver == "bwrap"))
    ws_real = ws.resolve()
    alt_stub = ws / ".git" / "objects" / "info" / "alternates"
    real_open_scope = sandbox._open_stub_scope_ex
    real_save = sandbox._save_stub_state
    real_close = os.close

    tracked: dict[str, Any] = {}
    observed_before_meta_close: dict[str, Any] = {}

    def spy_open_scope(
        csk_home_real: Path,
        rel_parts: tuple[str, ...],
        scope_real: Path,
        **kwargs: Any,
    ) -> Any:
        res = real_open_scope(csk_home_real, rel_parts, scope_real, **kwargs)
        if scope_real == ws_real and not tracked:
            meta_fd, lease, _stubs, other_active, _baseline = res
            assert other_active is False
            tracked["meta_fd"] = meta_fd
            tracked["active_fd"] = lease.active_fd
            tracked["active_lock_path"] = lease.active_lock_path
            tracked["state_path"] = lease.state_path
            tracked["active_closed"] = False
        return res

    def spy_close(fd: int) -> None:
        if tracked and fd == tracked["active_fd"]:
            tracked["active_closed"] = True
        if tracked and fd == tracked["meta_fd"] and "active_closed" not in observed_before_meta_close:
            # Verify active.lock is unlocked, stubs swept, and state.json absent before meta.lock closes.
            probe = os.open(tracked["active_lock_path"], os.O_RDWR)
            try:
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    lock_free = True
                except BlockingIOError:
                    lock_free = False
            finally:
                real_close(probe)
            observed_before_meta_close["active_closed"] = tracked["active_closed"]
            observed_before_meta_close["lock_free"] = lock_free
            observed_before_meta_close["state_exists"] = os.path.lexists(tracked["state_path"])
            observed_before_meta_close["alt_stub_exists"] = os.path.lexists(alt_stub)
        real_close(fd)

    def fail_boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError(f"injected-{fail_point}-failure")

    def fail_save_ws(state_path: Path, *args: Any, **kwargs: Any) -> None:
        if tracked and state_path == tracked["state_path"]:
            raise OSError(errno.EIO, "injected-save-failure")
        real_save(state_path, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_open_stub_scope_ex", spy_open_scope)
        mp.setattr(os, "close", spy_close)
        if fail_point == "inner":
            if driver == "seatbelt":
                mp.setattr(sandbox, "_snapshot_git_state_dirs", fail_boom)
            else:
                mp.setattr(sandbox, "_make_workspace_baseline", fail_boom)
            expected_exc: type[BaseException] = RuntimeError
        else:
            mp.setattr(sandbox, "_save_stub_state", fail_save_ws)
            expected_exc = OSError

        with pytest.raises(expected_exc):
            if driver == "seatbelt":
                sandbox.build_macos_sandbox_command(
                    spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
                )
            else:
                sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})

    assert observed_before_meta_close == {
        "active_closed": True,
        "lock_free": True,
        "state_exists": False,
        "alt_stub_exists": False,
    }

    # A subsequent worker can proceed cleanly without seeing a spurious active-worker baseline error.
    if driver == "seatbelt":
        second = sandbox.build_macos_sandbox_command(
            spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        )
    else:
        second = sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
    sandbox.cleanup_sandbox_command(second)
    assert not os.path.lexists(alt_stub)
    assert not os.path.lexists(tracked["state_path"])


def test_cleanup_sandbox_command_reversed_lease_order_preserves_quarantine_exc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = _mkdir_private(tmp_path, "home").resolve()
    ws = _mkdir_private(tmp_path, "ws").resolve()
    tail = _mkdir_private(tmp_path, "tail").resolve()
    cleanup_dir = _mkdir_private(tmp_path, "cleanup-target")

    def make_lease(scope: Path, tag: str) -> sandbox._StubCoordinatorLease:
        return sandbox._StubCoordinatorLease(
            scope_real=scope,
            meta_lock_path=tmp_path / f"{tag}.meta",
            active_lock_path=tmp_path / f"{tag}.active",
            state_path=tmp_path / f"{tag}.json",
            active_fd=None,
        )

    calls: list[Path] = []
    primary = sandbox.SandboxRuntimeError("sandbox_git_quarantine_failed", "ws-quarantine-fail")

    def fake_release(lease: sandbox._StubCoordinatorLease, **kwargs: Any) -> None:
        calls.append(lease.scope_real)
        if lease.scope_real == home:
            raise OSError(errno.EIO, "home-lease-fail")
        if lease.scope_real == ws:
            raise primary

    prepared = sandbox.PreparedSandboxCommand(
        argv=["/usr/bin/true"],
        env_overrides={},
        cleanup_paths=(cleanup_dir,),
        _stub_leases=(make_lease(home, "home"), make_lease(ws, "ws"), make_lease(tail, "tail")),
        _ws_git_root=ws,
    )
    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_release_stub_coordinator_lease", fake_release)
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox.cleanup_sandbox_command(prepared)
    assert err.value is primary
    assert calls == [home, ws, tail]
    assert not cleanup_dir.exists()


def _build_worker_cmd(
    driver: str,
    spec: sandbox.SandboxSpec,
    *,
    cwd: Path | None = None,
) -> sandbox.PreparedSandboxCommand:
    if driver == "seatbelt":
        return sandbox.build_macos_sandbox_command(
            spec,
            ["/usr/bin/true"],
            {"PATH": "/usr/bin:/bin"},
            check_path_exists=False,
            cwd=cwd,
        )
    return sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {}, cwd=cwd)


def _seed_tracked_file_stub(target: Path, tracked: dict[str, dict[str, Any]]) -> None:
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    st = target.lstat()
    tracked[str(target)] = {
        "path": str(target),
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "kind": "file",
        "non_git": False,
    }


def _clone_stat_result(base: os.stat_result, **overrides: int) -> os.stat_result:
    fields = (
        overrides.get("st_mode", base.st_mode),
        overrides.get("st_ino", base.st_ino),
        overrides.get("st_dev", base.st_dev),
        overrides.get("st_nlink", base.st_nlink),
        overrides.get("st_uid", base.st_uid),
        overrides.get("st_gid", base.st_gid),
        overrides.get("st_size", base.st_size),
        overrides.get("st_atime", int(base.st_atime)),
        overrides.get("st_mtime", int(base.st_mtime)),
        overrides.get("st_ctime", int(base.st_ctime)),
    )
    return os.stat_result(fields)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock coordination")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
@pytest.mark.parametrize("fail_point", ["inner", "save_state", "outer"])
@pytest.mark.parametrize("w1_exits", [True, False])
def test_concurrent_worker_two_failure_sweeps_and_quarantines(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    fail_point: str,
    w1_exits: bool,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    base = _mkdir_private(tmp_path, f"w2-{driver}-{fail_point}-{int(w1_exits)}")
    ws = _mkdir_private(base, "workspace")
    ws_real = ws.resolve()
    _mkdir_private(ws, ".git")
    (ws / ".git" / "config").write_text("", encoding="utf-8")

    spec1 = _make_shared_worker_spec(base, ws, "w1", live=(driver == "bwrap"))
    spec2 = _make_shared_worker_spec(base, ws, "w2", live=(driver == "bwrap"))
    prep1 = _build_worker_cmd(driver, spec1)
    try:
        lease1 = _find_ws_lease(prep1, ws)
        state_path = lease1.state_path
        assert state_path.is_file()
        w1_alt_stub = ws / ".git" / "objects" / "info" / "alternates"
        if driver == "bwrap":
            assert w1_alt_stub.is_file()
        else:
            # Seed a synthetic tracked stub owned by the first worker to verify the second does not sweep it.
            w1_alt_stub = ws_real / "w1-owned-stub"
            w1_stubs_map, orig_bl, _ = sandbox._load_stub_state_with_baseline(state_path)
            _seed_tracked_file_stub(w1_alt_stub, w1_stubs_map)
            sandbox._save_stub_state(state_path, w1_stubs_map, baseline=orig_bl)
            assert w1_alt_stub.is_file()
        orig_doc = json.loads(state_path.read_text(encoding="utf-8"))

        # Artifacts created after the first worker's baseline.
        nested_git = _mkdir_private(ws, "sub", ".git")
        rebase_dir = _mkdir_private(ws / ".git", "rebase-merge")

        # Configure a new RO file so the second worker creates a stub absent from the first worker's map.
        w2_stub = ws_real / "w2-only-key.pub"
        (ws / ".git" / "config").write_text(
            "[user]\n\tsigningkey = ./w2-only-key.pub\n", encoding="utf-8"  # gitleaks:allow
        )

        quarantine_state_present: list[bool] = []
        real_sanitize = sandbox._sanitize_new_nested_git_entries

        def spy_sanitize(*args: Any, **kwargs: Any) -> None:
            quarantine_state_present.append(os.path.lexists(state_path))
            real_sanitize(*args, **kwargs)

        def drop_w1_active_under_lock() -> None:
            # Close active_fd directly because the second worker currently holds meta.lock.
            if lease1.active_fd is not None:
                os.close(lease1.active_fd)
                lease1.active_fd = None
            lease1.released = True

        real_open_scope_ex = sandbox._open_stub_scope_ex
        real_open_scope = sandbox._open_stub_scope
        real_finish = sandbox._finish_stub_scope
        real_save = sandbox._save_stub_state
        real_os_open = os.open
        real_snapshot = sandbox._snapshot_git_state_dirs
        w2_stubs_ref: dict[str, dict[str, Any]] = {}
        inner_fired = {"done": False}

        def spy_open_scope_ex(
            csk_home_real: Path,
            rel_parts: tuple[str, ...],
            scope_real: Path,
            **kwargs: Any,
        ) -> Any:
            res = real_open_scope_ex(csk_home_real, rel_parts, scope_real, **kwargs)
            if scope_real == ws_real:
                assert res[3] is True
                w2_stubs_ref.clear()
                w2_stubs_ref["map"] = res[2]
            return res

        def os_open_and_fail_inner(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if not inner_fired["done"] and str(w2_stub) in w2_stubs_ref.get("map", {}):
                inner_fired["done"] = True
                assert os.path.lexists(w2_stub)
                if w1_exits:
                    drop_w1_active_under_lock()
                raise RuntimeError("injected-w2-inner")
            return real_os_open(path, flags, *args, **kwargs)

        def snapshot_and_fail_inner(*args: Any, **kwargs: Any) -> Any:
            res = real_snapshot(*args, **kwargs)
            if "map" in w2_stubs_ref and not os.path.lexists(w2_stub):
                _seed_tracked_file_stub(w2_stub, w2_stubs_ref["map"])
            assert os.path.lexists(w2_stub)
            if w1_exits:
                drop_w1_active_under_lock()
            raise RuntimeError("injected-w2-inner")

        def save_and_fail(sp: Path, *args: Any, **kwargs: Any) -> None:
            if sp == state_path:
                if driver == "seatbelt" and "map" in w2_stubs_ref and not os.path.lexists(w2_stub):
                    _seed_tracked_file_stub(w2_stub, w2_stubs_ref["map"])
                assert os.path.lexists(w2_stub)
                if w1_exits:
                    drop_w1_active_under_lock()
                raise OSError(errno.EIO, "injected-w2-save")
            real_save(sp, *args, **kwargs)

        def open_home_and_fail_outer(*args: Any, **kwargs: Any) -> Any:
            if w1_exits:
                sandbox.cleanup_sandbox_command(prep1)
                # The second worker still holds active.lock, so the first must not remove artifacts or state.json.
                assert nested_git.is_dir()
                assert rebase_dir.is_dir()
                assert state_path.is_file()
            raise RuntimeError("injected-w2-outer")

        def finish_and_fail_outer(meta_fd: int, lease: Any, *args: Any, **kwargs: Any) -> None:
            real_finish(meta_fd, lease, *args, **kwargs)
            if lease.state_path == state_path:
                if w1_exits:
                    sandbox.cleanup_sandbox_command(prep1)
                    assert nested_git.is_dir()
                    assert rebase_dir.is_dir()
                    assert state_path.is_file()
                raise RuntimeError("injected-w2-outer")

        with monkeypatch.context() as mp:
            mp.setattr(sandbox, "_sanitize_new_nested_git_entries", spy_sanitize)
            mp.setattr(sandbox, "_open_stub_scope_ex", spy_open_scope_ex)
            if fail_point == "inner":
                if driver == "bwrap":
                    mp.setattr(os, "open", os_open_and_fail_inner)
                else:
                    mp.setattr(sandbox, "_snapshot_git_state_dirs", snapshot_and_fail_inner)
                expected_exc: type[BaseException] = RuntimeError
            elif fail_point == "save_state":
                mp.setattr(sandbox, "_save_stub_state", save_and_fail)
                expected_exc = OSError
            else:
                if driver == "bwrap":
                    mp.setattr(sandbox, "_open_stub_scope", open_home_and_fail_outer)
                else:
                    mp.setattr(sandbox, "_finish_stub_scope", finish_and_fail_outer)
                expected_exc = RuntimeError

            with pytest.raises(expected_exc):
                _build_worker_cmd(driver, spec2)

        if w1_exits:
            assert quarantine_state_present == [True]
            assert not os.path.lexists(nested_git)
            assert not os.path.lexists(rebase_dir)
            assert len(list((ws / "sub").glob(".git.csk-quarantined-*"))) == 1
            assert len(list((ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1
            assert not os.path.lexists(w2_stub)
            assert not os.path.lexists(w1_alt_stub)
            assert not os.path.lexists(state_path)
        else:
            assert quarantine_state_present == []
            assert nested_git.is_dir()
            assert rebase_dir.is_dir()
            assert os.path.lexists(w1_alt_stub)
            assert state_path.is_file()
            cur_doc = json.loads(state_path.read_text(encoding="utf-8"))
            assert cur_doc["baseline"] == orig_doc["baseline"]
            if fail_point in ("inner", "save_state"):
                assert not os.path.lexists(w2_stub)
                assert not os.path.lexists(ws_real / ".git" / "w2-only-key.pub")
                assert cur_doc == orig_doc
    finally:
        if prep1.cleanup_paths:
            for p in prep1.cleanup_paths:
                shutil.rmtree(p, ignore_errors=True)
        sandbox.cleanup_sandbox_command(prep1)

    if not w1_exits:
        assert not os.path.lexists(ws / "sub" / ".git")
        assert not os.path.lexists(ws / ".git" / "rebase-merge")
        assert not os.path.lexists(ws_real / "w2-only-key.pub")
        assert not os.path.lexists(ws_real / ".git" / "w2-only-key.pub")
        assert not os.path.lexists(state_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock coordination")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_worker_one_outer_failure_after_worker_two_exit_quarantines(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    base = _mkdir_private(tmp_path, f"w1-outer-{driver}")
    ws = _mkdir_private(base, "workspace")
    ws_real = ws.resolve()
    _mkdir_private(ws, ".git")
    spec1 = _make_shared_worker_spec(base, ws, "w1", live=(driver == "bwrap"))
    spec2 = _make_shared_worker_spec(base, ws, "w2", live=(driver == "bwrap"))

    real_open_scope = sandbox._open_stub_scope
    real_finish = sandbox._finish_stub_scope
    state_paths: list[Path] = []
    injected = {"done": False}

    def run_w2_then_fail() -> None:
        if injected["done"]:
            return
        injected["done"] = True
        with monkeypatch.context() as inner_mp:
            inner_mp.setattr(sandbox, "_open_stub_scope", real_open_scope)
            inner_mp.setattr(sandbox, "_finish_stub_scope", real_finish)
            prep2 = _build_worker_cmd(driver, spec2)
            state_paths.append(_find_ws_lease(prep2, ws).state_path)
            _mkdir_private(ws, "sub", ".git")
            _mkdir_private(ws / ".git", "rebase-merge")
            sandbox.cleanup_sandbox_command(prep2)
        # The first worker still holds active.lock, so the second worker's exit left the artifacts intact.
        assert (ws / "sub" / ".git").is_dir()
        assert (ws / ".git" / "rebase-merge").is_dir()
        assert state_paths[0].is_file()
        raise RuntimeError("injected-w1-outer")

    def hook_open_home(*args: Any, **kwargs: Any) -> Any:
        run_w2_then_fail()
        return real_open_scope(*args, **kwargs)

    def hook_finish(meta_fd: int, lease: Any, *args: Any, **kwargs: Any) -> None:
        real_finish(meta_fd, lease, *args, **kwargs)
        if lease.scope_real == ws_real:
            run_w2_then_fail()

    with monkeypatch.context() as mp:
        if driver == "bwrap":
            mp.setattr(sandbox, "_open_stub_scope", hook_open_home)
        else:
            mp.setattr(sandbox, "_finish_stub_scope", hook_finish)
        with pytest.raises(RuntimeError, match="injected-w1-outer"):
            _build_worker_cmd(driver, spec1)

    assert injected["done"] is True
    assert not os.path.lexists(ws / "sub" / ".git")
    assert not os.path.lexists(ws / ".git" / "rebase-merge")
    assert len(list((ws / "sub").glob(".git.csk-quarantined-*"))) == 1
    assert len(list((ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1
    assert not os.path.lexists(state_paths[0])


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX flock coordination")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_sigkilled_worker_recovery_and_quarantine_failure_retention(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    # (a) SIGKILL-equivalent recovery: active_fd closed without cleanup_sandbox_command.
    base = _mkdir_private(tmp_path, f"kill-{driver}")
    ws = _mkdir_private(base, "workspace")
    ws_real = ws.resolve()
    _mkdir_private(ws, ".git")
    spec1 = _make_shared_worker_spec(base, ws, "w1", live=(driver == "bwrap"))
    spec2 = _make_shared_worker_spec(base, ws, "w2", live=(driver == "bwrap"))
    prep1 = _build_worker_cmd(driver, spec1)
    lease1 = _find_ws_lease(prep1, ws)
    state_path = lease1.state_path
    stale_stub = ws / ".git" / "objects" / "info" / "alternates"
    if driver == "seatbelt":
        stale_stub = ws_real / "stale-stub"
        stubs_map, orig_bl, _ = sandbox._load_stub_state_with_baseline(state_path)
        _seed_tracked_file_stub(stale_stub, stubs_map)
        sandbox._save_stub_state(state_path, stubs_map, baseline=orig_bl)
    assert stale_stub.is_file()
    _mkdir_private(ws, "sub", ".git")
    _mkdir_private(ws / ".git", "rebase-merge")

    assert lease1.active_fd is not None
    os.close(lease1.active_fd)
    lease1.active_fd = None
    for p in prep1.cleanup_paths:
        shutil.rmtree(p, ignore_errors=True)

    state_seen_during_quarantine: list[bool] = []
    real_sanitize = sandbox._sanitize_new_nested_git_entries

    def spy_sanitize(*args: Any, **kwargs: Any) -> None:
        state_seen_during_quarantine.append(os.path.lexists(state_path))
        real_sanitize(*args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_sanitize_new_nested_git_entries", spy_sanitize)
        meta_fd, lease2, tracked, other_active, shared_bl = sandbox._open_stub_scope_ex(
            spec2.csk_home.resolve(),
            ("locks", "workspace-stubs"),
            ws_real,
            require_baseline_if_active=True,
        )
    try:
        assert other_active is False
        assert shared_bl is None
        assert tracked == {}
        assert state_seen_during_quarantine == [True]
        assert not os.path.lexists(stale_stub)
        assert not os.path.lexists(ws / "sub" / ".git")
        assert not os.path.lexists(ws / ".git" / "rebase-merge")
        assert len(list((ws / "sub").glob(".git.csk-quarantined-*"))) == 1
        assert len(list((ws / ".git").glob("rebase-merge.csk-quarantined-*"))) == 1
        assert not os.path.lexists(state_path)
    finally:
        os.close(meta_fd)
        if lease2.active_fd is not None:
            os.close(lease2.active_fd)

    # Confirm a subsequent worker does not adopt orphaned artifacts into its baseline.
    prep_next = _build_worker_cmd(driver, spec2)
    try:
        assert prep_next._preexisting_nested_git == frozenset()
        assert prep_next._preexisting_git_state_dirs == frozenset()
    finally:
        sandbox.cleanup_sandbox_command(prep_next)

    # Corrupt stale state.json with no active worker fails closed instead of adopting artifacts.
    state_path.write_bytes(b'{"version":1,"stubs":[]}')
    with pytest.raises(sandbox.SandboxRuntimeError) as bad_stale:
        sandbox._open_stub_scope_ex(
            spec2.csk_home.resolve(),
            ("locks", "workspace-stubs"),
            ws_real,
            require_baseline_if_active=True,
        )
    assert bad_stale.value.code == "sandbox_spec_invalid"
    state_path.unlink()

    # (b) Quarantine failure retains state.json with stubs=[] and original baseline; retry succeeds.
    q_base = _mkdir_private(tmp_path, f"qfail-{driver}")
    q_ws = _mkdir_private(q_base, "workspace")
    q_ws_real = q_ws.resolve()
    _mkdir_private(q_ws, ".git")
    q_spec = _make_shared_worker_spec(q_base, q_ws, "w1", live=(driver == "bwrap"))
    q_prep = _build_worker_cmd(driver, q_spec)
    q_state = _find_ws_lease(q_prep, q_ws).state_path
    q_stub = q_ws / ".git" / "objects" / "info" / "alternates"
    if driver == "seatbelt":
        q_stub = q_ws_real / "q-stub"
        smap, qbl, _ = sandbox._load_stub_state_with_baseline(q_state)
        _seed_tracked_file_stub(q_stub, smap)
        sandbox._save_stub_state(q_state, smap, baseline=qbl)
    orig_baseline = json.loads(q_state.read_text(encoding="utf-8"))["baseline"]
    _mkdir_private(q_ws, "orphan", ".git")

    def fail_quarantine(*args: Any, **kwargs: Any) -> None:
        raise sandbox.SandboxRuntimeError(
            "sandbox_git_quarantine_failed",
            "injected-quarantine-failure",
            reason_code="sandbox_git_quarantine_failed",
        )

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_sanitize_new_nested_git_entries", fail_quarantine)
        with pytest.raises(sandbox.SandboxRuntimeError) as q_err:
            sandbox.cleanup_sandbox_command(q_prep)
    assert q_err.value.code == "sandbox_git_quarantine_failed"
    assert not os.path.lexists(q_stub)
    assert q_state.is_file()
    retained = json.loads(q_state.read_text(encoding="utf-8"))
    assert retained["stubs"] == []
    assert retained["baseline"] == orig_baseline
    assert (q_ws / "orphan" / ".git").is_dir()

    # Subsequent recovery call succeeds, quarantines orphan/.git, and unlinks state.json.
    r_meta, r_lease, _, _, _ = sandbox._open_stub_scope_ex(
        q_spec.csk_home.resolve(),
        ("locks", "workspace-stubs"),
        q_ws_real,
        require_baseline_if_active=True,
    )
    try:
        assert not os.path.lexists(q_ws / "orphan" / ".git")
        assert len(list((q_ws / "orphan").glob(".git.csk-quarantined-*"))) == 1
        assert not os.path.lexists(q_state)
    finally:
        os.close(r_meta)
        if r_lease.active_fd is not None:
            os.close(r_lease.active_fd)


def test_tampered_baseline_validation_and_defensive_gd_rel(tmp_path: Path) -> None:
    def valid_baseline() -> dict[str, Any]:
        return sandbox._make_workspace_baseline(
            nested_git_inodes={"sub/.git": (1, 2)},
            git_state_dir_inodes={".git/rebase-merge": (1, 3)},
            tracked_gitdirs=(".git",),
            skipped_preexisting_dirs=("deep",),
            scan_start_ctime_ns=12345,
            quarantine_root_git=False,
            relative_git_targets=("myhooks",),
            preexisting_relative_git_targets={".git/myhooks": (1, 4)},
            preexisting_bare_markers={"HEAD": (1, 5)},
        )

    assert sandbox._parse_workspace_baseline(valid_baseline()) is not None

    bad_inodes: list[Any] = [[-1, 1], [1, -1], [True, 1], [1, False], [1.5, 1], [1], "1:2"]
    for field in (
        "preexisting_nested_git",
        "preexisting_git_state_dirs",
        "preexisting_relative_git_targets",
        "preexisting_bare_markers",
    ):
        for bad_val in bad_inodes:
            doc = valid_baseline()
            doc[field] = {"HEAD": bad_val}
            assert sandbox._parse_workspace_baseline(doc) is None, (field, bad_val)

    bad_paths = ("..", "a/../b", "/abs", "a\\b", "a\x00b", ".", "", "a/", "a//b")
    for field in ("tracked_gitdirs", "skipped_preexisting_dirs", "relative_git_targets"):
        for bp in bad_paths:
            doc = valid_baseline()
            doc[field] = [bp]
            assert sandbox._parse_workspace_baseline(doc) is None, (field, bp)

    for field in (
        "preexisting_nested_git",
        "preexisting_git_state_dirs",
        "preexisting_relative_git_targets",
        "preexisting_bare_markers",
    ):
        for bp in bad_paths:
            doc = valid_baseline()
            doc[field] = {bp: [1, 2]}
            assert sandbox._parse_workspace_baseline(doc) is None, (field, bp)

    for bad_marker in ("not-a-marker", "sub/HEAD", "refs/heads"):
        doc = valid_baseline()
        doc["preexisting_bare_markers"] = {bad_marker: [1, 2]}
        assert sandbox._parse_workspace_baseline(doc) is None, bad_marker

    for bad_ctime in (-1, True, False, 1.0, "10"):
        doc = valid_baseline()
        doc["scan_start_ctime_ns"] = bad_ctime
        assert sandbox._parse_workspace_baseline(doc) is None, bad_ctime

    for bad_qroot in (1, 0, "true", None):
        doc = valid_baseline()
        doc["quarantine_root_git"] = bad_qroot
        assert sandbox._parse_workspace_baseline(doc) is None, bad_qroot

    # Defensive gd_rel re-validation in _sanitize_new_nested_git_entries must not touch outside dirs.
    if sys.platform != "win32":
        root = _mkdir_private(tmp_path, "gd-def")
        outside = _mkdir_private(root, "outside")
        outside_rebase = _mkdir_private(outside, "rebase-merge")
        ws = _mkdir_private(root, "workspace")
        ws_real = ws.resolve()
        for bad_gd in ("../outside", "/tmp", ".", "", "a\\b", "a\x00b"):
            with pytest.raises(sandbox.SandboxRuntimeError) as err:
                sandbox._sanitize_new_nested_git_entries(
                    ws_real,
                    frozenset(),
                    tracked_gitdirs=frozenset({bad_gd}),
                )
            assert err.value.code == "sandbox_git_quarantine_failed", bad_gd
        assert outside_rebase.is_dir()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sandbox lock and quarantine semantics")
def test_stub_coordinator_lock_symlinks_save_eio_macos_invalid_ws_and_casefold(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # (a) Symlink meta.lock and active.lock wrap into sandbox_spec_invalid on open
    # and sandbox_git_quarantine_failed on release.
    for lock_kind in ("meta", "active"):
        root = _mkdir_private(tmp_path, f"sym-{lock_kind}")
        csk_home = _mkdir_private(root, "home").resolve()
        ws = _mkdir_private(root, "ws").resolve()
        state_dir = sandbox._ensure_stub_state_dir(csk_home, ("locks", "workspace-stubs"))
        meta_p, active_p, state_p = sandbox._stub_scope_paths(state_dir, ws)
        decoy = root / "decoy.lock"
        decoy.write_bytes(b"")
        target_p = meta_p if lock_kind == "meta" else active_p
        target_p.symlink_to(decoy)

        with pytest.raises(sandbox.SandboxRuntimeError) as open_err:
            sandbox._open_stub_scope_ex(csk_home, ("locks", "workspace-stubs"), ws)
        assert open_err.value.code == "sandbox_spec_invalid", lock_kind

        lease = sandbox._StubCoordinatorLease(
            scope_real=ws,
            meta_lock_path=meta_p,
            active_lock_path=active_p,
            state_path=state_p,
            active_fd=None,
        )
        with pytest.raises(sandbox.SandboxRuntimeError) as rel_err:
            sandbox._release_stub_coordinator_lease(
                lease,
                after_release_under_meta_lock=lambda _stubs: None,
            )
        assert rel_err.value.code == "sandbox_git_quarantine_failed", lock_kind

    # (b) _save_stub_state close EIO unlinks the randomized temp file with zero leftovers.
    save_dir = _mkdir_private(tmp_path, "save-eio")
    save_state = save_dir / "state.json"
    real_open = os.open
    real_close = os.close
    opened_tmps: list[tuple[int, Path]] = []

    for attempt in range(2):
        def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            fd = real_open(path, flags, *args, **kwargs)
            p = Path(os.fspath(path))
            if p.parent == save_dir and p.name.endswith(".tmp"):
                opened_tmps.append((fd, p))
            return fd

        def fail_close_tmp(fd: int) -> None:
            is_tmp = bool(opened_tmps) and fd == opened_tmps[-1][0]
            real_close(fd)
            if is_tmp:
                raise OSError(errno.EIO, f"tmp-close-{attempt}")

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", spy_open)
            mp.setattr(os, "close", fail_close_tmp)
            with pytest.raises(OSError) as io_err:
                sandbox._save_stub_state(save_state, {}, baseline=sandbox._make_workspace_baseline(
                    nested_git_inodes={}, git_state_dir_inodes={}, tracked_gitdirs=(".git",),
                    skipped_preexisting_dirs=(), scan_start_ctime_ns=0, quarantine_root_git=False,
                ))
        assert io_err.value.errno == errno.EIO
        assert not os.path.lexists(save_state)
        assert list(save_dir.iterdir()) == []
    assert len(opened_tmps) == 2
    assert opened_tmps[0][1].name != opened_tmps[1][1].name

    # (c) build_macos_sandbox_command rejects workspace_rw="/" without creating lock files.
    mac_root = _mkdir_private(tmp_path, "mac-root-ws")
    mac_spec, _ = _make_sandbox_spec(mac_root, with_git=False)
    bad_spec = sandbox.SandboxSpec(
        csk_home=mac_spec.csk_home,
        workspace_rw=Path("/"),
        home_slot_data_rw=mac_spec.home_slot_data_rw,
        store_ro=mac_spec.store_ro,
        session_dir_ro=mac_spec.session_dir_ro,
        tmp_rw=mac_spec.tmp_rw,
        harness=mac_spec.harness,
        user_home=mac_spec.user_home,
    )
    with pytest.raises(sandbox.SandboxRuntimeError) as root_err:
        sandbox.build_macos_sandbox_command(
            bad_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        )
    assert root_err.value.code == "sandbox_spec_invalid"
    lock_dir = mac_spec.csk_home / "locks" / "workspace-stubs"
    assert not lock_dir.exists() or list(lock_dir.iterdir()) == []

    # (d) _sanitize_new_nested_git_entries uses .casefold() consistently when case_insensitive=True.
    cf_ws = _mkdir_private(tmp_path, "casefold-ws")
    cf_ws_real = cf_ws.resolve()
    strasse_git = _mkdir_private(cf_ws, "STRASSE", ".git")
    strasse_st = strasse_git.lstat()
    longs_git = _mkdir_private(cf_ws, "\u017fub", ".git")
    longs_st = longs_git.lstat()
    skip_deep_git = _mkdir_private(cf_ws, "stra\u00dfe_skip", "nested", ".git")
    # Only an alias of the actual skipped directory inherits the exemption.
    sibling_git = _mkdir_private(cf_ws, "STRASSE_SKIP", "nested", ".git")
    same_directory = sibling_git.samefile(skip_deep_git)
    sandbox._sanitize_new_nested_git_entries(
        cf_ws_real,
        frozenset({"stra\u00dfe/.git", "sub/.git"}),
        skipped_preexisting=frozenset({"stra\u00dfe_skip"}),
        case_insensitive=True,
        preexisting_inodes={
            "stra\u00dfe/.git": (strasse_st.st_dev, strasse_st.st_ino),
            "sub/.git": (longs_st.st_dev, longs_st.st_ino),
        },
    )
    assert strasse_git.is_dir()
    assert longs_git.is_dir()
    assert skip_deep_git.is_dir()
    assert sibling_git.is_dir() is same_directory
    if not same_directory:
        assert len(list(sibling_git.parent.glob(".git.csk-quarantined-*"))) == 1

    # Mismatched inode on a casefold-matched path is still quarantined.
    sandbox._sanitize_new_nested_git_entries(
        cf_ws_real,
        frozenset({"stra\u00dfe/.git"}),
        case_insensitive=True,
        preexisting_inodes={"stra\u00dfe/.git": (strasse_st.st_dev, strasse_st.st_ino + 1)},
    )
    assert not os.path.lexists(strasse_git)
    assert len(list((cf_ws / "STRASSE").glob(".git.csk-quarantined-*"))) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sandbox cwd hardening")
def test_cwd_inside_gitdir_rejected_and_forwarded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "cwd-check"), live=False)
    obj_dir = _mkdir_private(ws / ".git", "objects")
    safe_dir = _mkdir_private(ws, "src")
    sym_git = ws / "dotgit-link"
    sym_git.symlink_to(ws / ".git")
    sym_obj = ws / "obj-link"
    sym_obj.symlink_to(obj_dir)

    for bad_cwd in (ws / ".git", obj_dir, sym_git, sym_obj):
        with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
            sandbox.compile_macos_seatbelt_profile(spec, cwd=bad_cwd)
        assert sb_err.value.code == "sandbox_spec_invalid", bad_cwd
        with pytest.raises(sandbox.SandboxRuntimeError) as mb_err:
            sandbox.build_macos_sandbox_command(
                spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False, cwd=bad_cwd
            )
        assert mb_err.value.code == "sandbox_spec_invalid", bad_cwd
        if _bwrap_available():
            with pytest.raises(sandbox.SandboxRuntimeError) as bw_err:
                sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {}, cwd=bad_cwd)
            assert bw_err.value.code == "sandbox_spec_invalid", bad_cwd

    sandbox.compile_macos_seatbelt_profile(spec, cwd=safe_dir)
    ok_mac = sandbox.build_macos_sandbox_command(
        spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False, cwd=safe_dir
    )
    sandbox.cleanup_sandbox_command(ok_mac)
    if _bwrap_available():
        ok_bw = sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {}, cwd=safe_dir)
        sandbox.cleanup_sandbox_command(ok_bw)

    # build_sandbox_command forwards cwd on darwin and rejects cwd inside .git on both platforms.
    fake_probe = sandbox.SandboxProbeResult(available=True, driver=sandbox.SANDBOX_DRIVER_SEATBELT, tier=2)
    seen_cwds: list[Path | None] = []
    real_build_mac = sandbox.build_macos_sandbox_command

    def spy_build_mac(*args: Any, **kwargs: Any) -> sandbox.PreparedSandboxCommand:
        seen_cwds.append(kwargs.get("cwd"))
        return real_build_mac(*args, check_path_exists=False, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "probe_sandbox_runtime", lambda **kw: fake_probe)
        mp.setattr(sandbox, "build_macos_sandbox_command", spy_build_mac)
        with pytest.raises(sandbox.SandboxRuntimeError) as fwd_err:
            sandbox.build_sandbox_command(
                spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, platform_override="darwin", cwd=ws / ".git"
            )
    assert fwd_err.value.code == "sandbox_spec_invalid"
    assert seen_cwds == [ws / ".git"]

    if _bwrap_available():
        with pytest.raises(sandbox.SandboxRuntimeError) as lin_err:
            sandbox.build_sandbox_command(
                spec, ["/usr/bin/true"], {}, platform_override="linux", cwd=ws / ".git"
            )
        assert lin_err.value.code == "sandbox_spec_invalid"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX linked worktree pinning")
def test_linked_worktree_pins_hooks_and_relative_signingkey(tmp_path: Path) -> None:
    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "lwt"), with_git=False, live=True)
    main_git = _mkdir_private(ws, "main", ".git")
    _mkdir_private(main_git, "objects")
    _mkdir_private(main_git, "refs")
    (main_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (main_git / "config").write_text(
        "[core]\n\trepositoryformatversion = 0\n\thooksPath = myhooks\n"
        "[user]\n\tsigningkey = ./relkey.pub\n"  # gitleaks:allow
        "[gpg]\n\tformat = ssh\n"
        "[user]\n\tsigningkey = defkey.pub\n",  # gitleaks:allow
        encoding="utf-8",
    )
    linked_gd = _mkdir_private(main_git, "worktrees", "wt1")
    (linked_gd / "HEAD").write_text("ref: refs/heads/wt1\n", encoding="utf-8")
    (linked_gd / "commondir").write_text("../..\n", encoding="utf-8")
    wt1 = _mkdir_private(ws, "wt1")
    (linked_gd / "gitdir").write_text(f"{(wt1 / '.git').resolve()}\n", encoding="utf-8")
    (wt1 / ".git").write_text("gitdir: ../main/.git/worktrees/wt1\n", encoding="utf-8")
    linked_hooks = _mkdir_private(linked_gd, "myhooks")
    linked_relkey = linked_gd / "relkey.pub"
    linked_defkey = linked_gd / "defkey.pub"

    profile, params = sandbox.compile_macos_seatbelt_profile(spec)
    deny_block = _seatbelt_deny_write_block(profile)
    for expected in (linked_hooks.resolve(), linked_relkey.resolve(), linked_defkey.resolve()):
        keys = [k for k, v in params.items() if v == str(expected)]
        assert keys, (expected, params)
        assert any(f'(param "{k}")' in deny_block for k in keys), (expected, keys)

    if _bwrap_available():
        res = _run_bwrap_write_probe(
            spec,
            {
                "hooks": linked_hooks / "pre-commit",
                "relkey": linked_relkey,
                "defkey": linked_defkey,
            },
        )
        assert res == {"hooks": errno.EROFS, "relkey": errno.EROFS, "defkey": errno.EROFS}
        assert not os.path.lexists(linked_hooks / "pre-commit")
        assert not os.path.lexists(linked_relkey)
        assert not os.path.lexists(linked_defkey)

    # (b) External linked worktree (gitdir != commondir) with relative hooksPath pointing into ws.
    ext_root = _mkdir_private(tmp_path, "lwt-ext")
    ext_spec, ext_ws = _make_sandbox_spec(ext_root, with_git=False, live=True)
    ext_repo = _mkdir_private(ext_root, "ext-repo")
    git_bin = shutil.which("git")
    if git_bin is not None:
        git_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.com",
            "GIT_COMMITTER_NAME": "Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.com",
        }
        subprocess.run([git_bin, "init", "--quiet", str(ext_repo)], check=True, env=git_env)
        (ext_repo / "seed.txt").write_text("seed\n", encoding="utf-8")
        subprocess.run([git_bin, "-C", str(ext_repo), "add", "seed.txt"], check=True, env=git_env)
        subprocess.run([git_bin, "-C", str(ext_repo), "commit", "-q", "-m", "seed"], check=True, env=git_env)
        subprocess.run(
            [git_bin, "-C", str(ext_repo), "worktree", "add", "--quiet", "-b", "wt1", str(ext_ws)],
            check=True,
            env=git_env,
        )
        ext_wt_gd = (ext_repo / ".git" / "worktrees" / ext_ws.name).resolve()
    else:
        ext_git = _mkdir_private(ext_repo, ".git")
        _mkdir_private(ext_git, "objects")
        _mkdir_private(ext_git, "refs")
        (ext_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (ext_git / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        ext_wt_gd = _mkdir_private(ext_git, "worktrees", "wt1").resolve()
        (ext_wt_gd / "HEAD").write_text("ref: refs/heads/wt1\n", encoding="utf-8")
        (ext_wt_gd / "commondir").write_text("../..\n", encoding="utf-8")
        (ext_wt_gd / "gitdir").write_text(f"{(ext_ws / '.git').resolve()}\n", encoding="utf-8")
        (ext_ws / ".git").write_text(f"gitdir: {ext_wt_gd}\n", encoding="utf-8")

    ext_ws_hooks = (ext_ws / "myhooks").resolve()
    rel_ext_hooks = os.path.relpath(ext_ws_hooks, ext_wt_gd)
    with (ext_repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(f"[core]\n\thooksPath = {rel_ext_hooks}\n")
    ext_profile, ext_params = sandbox.compile_macos_seatbelt_profile(ext_spec)
    ext_deny = _seatbelt_deny_write_block(ext_profile)
    ext_keys = [k for k, v in ext_params.items() if v == str(ext_ws_hooks)]
    assert ext_keys
    assert any(f'(param "{k}")' in ext_deny for k in ext_keys)
    if _bwrap_available():
        assert _run_bwrap_write_probe(ext_spec, {"h": ext_ws_hooks / "pre-commit"}) == {"h": errno.EROFS}
        assert not os.path.lexists(ext_ws_hooks / "pre-commit")

    # (c) Boomerang external gitdir whose commondir points back inside ws (ext_wt/commondir -> ws/common).
    boom_root = _mkdir_private(tmp_path, "lwt-boom")
    boom_spec, boom_ws = _make_sandbox_spec(boom_root, with_git=False, live=True)
    boom_common = _mkdir_private(boom_ws, "common")
    _mkdir_private(boom_common, "objects")
    _mkdir_private(boom_common, "refs")
    (boom_common / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    ext_wt = _mkdir_private(boom_root, "ext-wt").resolve()
    (ext_wt / "HEAD").write_text("ref: refs/heads/wt1\n", encoding="utf-8")
    (ext_wt / "commondir").write_text(f"{boom_common.resolve()}\n", encoding="utf-8")
    (ext_wt / "gitdir").write_text(f"{(boom_ws / '.git').resolve()}\n", encoding="utf-8")
    (boom_ws / ".git").write_text(f"gitdir: {ext_wt}\n", encoding="utf-8")
    boom_hooks = (boom_ws / "boomhooks").resolve()
    rel_boom_hooks = os.path.relpath(boom_hooks, ext_wt)
    (boom_common / "config").write_text(
        f"[core]\n\trepositoryformatversion = 0\n\thooksPath = {rel_boom_hooks}\n",
        encoding="utf-8",
    )
    boom_profile, boom_params = sandbox.compile_macos_seatbelt_profile(boom_spec)
    boom_deny = _seatbelt_deny_write_block(boom_profile)
    boom_keys = [k for k, v in boom_params.items() if v == str(boom_hooks)]
    assert boom_keys
    assert any(f'(param "{k}")' in boom_deny for k in boom_keys)
    if _bwrap_available():
        assert _run_bwrap_write_probe(boom_spec, {"h": boom_hooks / "pre-commit"}) == {"h": errno.EROFS}
        assert not os.path.lexists(boom_hooks / "pre-commit")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX non-bare relative hooks hardening")
def test_non_bare_relative_hooks_quarantine_and_live_git_tag(tmp_path: Path) -> None:
    # (a) .husky and .githooks remain allowed in non-bare repos.
    for rel_hooks in (".husky", ".githooks"):
        ok_spec, ok_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"allow-{rel_hooks.lstrip('.')}"))
        _mkdir_private(ok_ws, rel_hooks)
        (ok_ws / ".git" / "config").write_text(f"[core]\n\thooksPath = {rel_hooks}\n", encoding="utf-8")
        _, params = sandbox.compile_macos_seatbelt_profile(ok_spec)
        assert str((ok_ws / rel_hooks).resolve()) in params.values()

    # (b) Empty normalized tails fail closed.
    for idx, bad_tail in enumerate((".", "..", "./", "../..", "a/..")):
        bad_spec, bad_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"empty-{idx}"))
        (bad_ws / ".git" / "config").write_text(f"[core]\n\thooksPath = {bad_tail}\n", encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as sb_err:
            sandbox.compile_macos_seatbelt_profile(bad_spec)
        assert sb_err.value.code == "sandbox_spec_invalid", bad_tail

    if not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    git_bin = shutil.which("git")
    if git_bin is None:
        pytest.skip("requires git binary")

    base_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }

    # (c) Live bwrap: newly created objects/myhooks, sub/myhooks, and 0000 subdir myhooks are quarantined.
    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "hooks-live"), with_git=False, live=True)
    subprocess.run([git_bin, "init", "--quiet", str(ws)], check=True, env=base_env)
    (ws / "f.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run([git_bin, "-C", str(ws), "add", "f.txt"], check=True, env=base_env)
    subprocess.run([git_bin, "-C", str(ws), "commit", "-q", "-m", "init"], check=True, env=base_env)
    _mkdir_private(ws, "myhooks")
    with (ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[core]\n\thooksPath = myhooks\n")

    marker = (ws / "hook-ran").resolve()
    hook_body = f"#!/bin/sh\necho ran > {str(marker)!r}\n"
    py_exe, _ = _live_python_exe()
    plant_script = (
        "import os\n"
        f"ws = {str(ws.resolve())!r}\n"
        f"body = {hook_body!r}\n"
        "for rel in ('.git/objects/myhooks', '.git/sub/myhooks', '.git/locked/myhooks'):\n"
        "    d = os.path.join(ws, rel)\n"
        "    os.makedirs(d, mode=0o700, exist_ok=True)\n"
        "    hp = os.path.join(d, 'reference-transaction')\n"
        "    with open(hp, 'w', encoding='utf-8') as fh:\n"
        "        fh.write(body)\n"
        "    os.chmod(hp, 0o700)\n"
        "os.chmod(os.path.join(ws, '.git/locked'), 0o000)\n"
    )
    locked_dir = ws / ".git" / "locked"
    prep = sandbox.build_linux_bwrap_command(spec, [str(py_exe), "-I", "-c", plant_script], base_env)
    try:
        proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=20.0, check=False)
        assert proc.returncode == 0, proc.stderr
        assert (ws / ".git" / "objects" / "myhooks").is_dir()
        assert (ws / ".git" / "sub" / "myhooks").is_dir()
    finally:
        try:
            sandbox.cleanup_sandbox_command(prep)
        finally:
            if locked_dir.exists():
                locked_dir.chmod(0o700)

    assert not os.path.lexists(ws / ".git" / "objects" / "myhooks")
    assert not os.path.lexists(ws / ".git" / "sub" / "myhooks")
    assert not os.path.lexists(locked_dir / "myhooks")
    assert len(list((ws / ".git" / "objects").glob("myhooks.csk-quarantined-*"))) == 1
    assert len(list((ws / ".git" / "sub").glob("myhooks.csk-quarantined-*"))) == 1
    assert len(list(locked_dir.glob("myhooks.csk-quarantined-*"))) == 1

    tag_proc = subprocess.run(
        [git_bin, "-C", str(ws / ".git" / "objects"), "tag", "v1"],
        capture_output=True,
        text=True,
        env=base_env,
        check=False,
    )
    assert tag_proc.returncode == 0, tag_proc.stderr
    assert not marker.exists()

    # (d) Multi-segment a/b/hooks quarantined while non-matching c/hooks is preserved.
    ms_spec, ms_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "hooks-multi"), live=True)
    _mkdir_private(ms_ws, "a", "b", "hooks")
    (ms_ws / ".git" / "config").write_text("[core]\n\thooksPath = a/b/hooks\n", encoding="utf-8")
    ms_prep = sandbox.build_linux_bwrap_command(ms_spec, ["/usr/bin/true"], {})
    try:
        _mkdir_private(ms_ws / ".git", "sub", "a", "b", "hooks")
        _mkdir_private(ms_ws / ".git", "sub", "c", "hooks")
    finally:
        sandbox.cleanup_sandbox_command(ms_prep)
    assert not os.path.lexists(ms_ws / ".git" / "sub" / "a" / "b" / "hooks")
    assert (ms_ws / ".git" / "sub" / "c" / "hooks").is_dir()

    # (e) Matching symlink inside .git is renamed and raises sandbox_git_quarantine_failed.
    sym_spec, sym_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "hooks-sym"), live=True)
    _mkdir_private(sym_ws, "myhooks")
    (sym_ws / ".git" / "config").write_text("[core]\n\thooksPath = myhooks\n", encoding="utf-8")
    sym_prep = sandbox.build_linux_bwrap_command(sym_spec, ["/usr/bin/true"], {})
    sub_dir = _mkdir_private(sym_ws / ".git", "sub")
    (sub_dir / "myhooks").symlink_to(sym_ws / "myhooks")
    with pytest.raises(sandbox.SandboxRuntimeError) as sym_err:
        sandbox.cleanup_sandbox_command(sym_prep)
    assert sym_err.value.code == "sandbox_git_quarantine_failed"
    assert not os.path.lexists(sub_dir / "myhooks")
    assert len(list(sub_dir.glob("myhooks.csk-quarantined-*"))) == 1

    # (f) Intermediate symlink for multi-segment relative tails is quarantined on exit
    # (while real intermediate directories remain), and pre-existing intermediate symlinks fail closed.
    is_spec, is_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "hooks-isym"), live=True)
    _mkdir_private(is_ws, "scripts", "hooks")
    evil_dir = _mkdir_private(is_ws, "evil")
    _mkdir_private(evil_dir, "hooks")
    (is_ws / ".git" / "config").write_text("[core]\n\thooksPath = scripts/hooks\n", encoding="utf-8")
    is_prep = sandbox.build_linux_bwrap_command(is_spec, ["/usr/bin/true"], {})
    obj_sub = _mkdir_private(is_ws / ".git", "objects", "sub")
    (obj_sub / "scripts").symlink_to(evil_dir)
    with pytest.raises(sandbox.SandboxRuntimeError) as is_err:
        sandbox.cleanup_sandbox_command(is_prep)
    assert is_err.value.code == "sandbox_git_quarantine_failed"
    assert not os.path.lexists(obj_sub / "scripts")
    assert len(list(obj_sub.glob("scripts.csk-quarantined-*"))) == 1

    pre_spec, pre_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "hooks-pre-isym"), live=True)
    _mkdir_private(pre_ws, "scripts", "hooks")
    pre_evil = _mkdir_private(pre_ws, "evil")
    (pre_ws / ".git" / "config").write_text("[core]\n\thooksPath = scripts/hooks\n", encoding="utf-8")
    pre_sub = _mkdir_private(pre_ws / ".git", "objects", "sub")
    (pre_sub / "scripts").symlink_to(pre_evil)
    with pytest.raises(sandbox.SandboxRuntimeError) as pre_sb_err:
        sandbox.build_macos_sandbox_command(
            pre_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        )
    assert pre_sb_err.value.code == "sandbox_spec_invalid"
    with pytest.raises(sandbox.SandboxRuntimeError) as pre_bw_err:
        sandbox.build_linux_bwrap_command(pre_spec, ["/usr/bin/true"], {})
    assert pre_bw_err.value.code == "sandbox_spec_invalid"

    for level in ("a", "ab"):
        dp_spec, dp_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"hooks-deep-{level}"), live=True)
        dp_evil = _mkdir_private(dp_ws, "evil")
        (dp_ws / ".git" / "config").write_text("[core]\n\thooksPath = ../a/b/hooks\n", encoding="utf-8")
        dp_prep = sandbox.build_linux_bwrap_command(dp_spec, ["/usr/bin/true"], {})
        dp_sub = _mkdir_private(dp_ws / ".git", "sub")
        if level == "a":
            (dp_sub / "a").symlink_to(dp_evil)
        else:
            real_a = _mkdir_private(dp_sub, "a")
            (real_a / "b").symlink_to(dp_evil)
        with pytest.raises(sandbox.SandboxRuntimeError) as dp_err:
            sandbox.cleanup_sandbox_command(dp_prep)
        assert dp_err.value.code == "sandbox_git_quarantine_failed", level
        if level == "a":
            assert not os.path.lexists(dp_sub / "a")
            assert len(list(dp_sub.glob("a.csk-quarantined-*"))) == 1
        else:
            assert (dp_sub / "a").is_dir() and not (dp_sub / "a").is_symlink()
            assert not os.path.lexists(dp_sub / "a" / "b")
            assert len(list((dp_sub / "a").glob("b.csk-quarantined-*"))) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bare-repo conversion hardening")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_non_git_bare_conversion_join_rejected_and_exit_quarantined(
    tmp_path: Path,
    driver: str,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    base = _mkdir_private(tmp_path, f"bare-conv-{driver}")
    ws = _mkdir_private(base, "workspace")
    spec1 = _make_shared_worker_spec(base, ws, "w1", live=(driver == "bwrap"))
    spec2 = _make_shared_worker_spec(base, ws, "w2", live=(driver == "bwrap"))
    prep1 = _build_worker_cmd(driver, spec1)
    try:
        if driver == "bwrap":
            assert os.path.lexists(ws / ".git")
        (ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(ws, "objects")
        _mkdir_private(ws, "refs")
        (ws / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")

        for join_driver in ("seatbelt", "bwrap"):
            if join_driver == "bwrap" and not _bwrap_available():
                continue
            with pytest.raises(sandbox.SandboxRuntimeError) as join_err:
                _build_worker_cmd(join_driver, spec2)
            assert join_err.value.code == "sandbox_spec_invalid", (driver, join_driver)
    finally:
        sandbox.cleanup_sandbox_command(prep1)

    for marker_name in ("HEAD", "objects", "refs", "config"):
        assert not os.path.lexists(ws / marker_name), (driver, marker_name)
        assert len(list(ws.glob(f"{marker_name}.csk-quarantined-*"))) == 1, (driver, marker_name)

    git_bin = shutil.which("git")
    if git_bin is not None:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        probe = subprocess.run(
            [git_bin, "-C", str(ws), "rev-parse", "--is-bare-repository"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert probe.returncode != 0 or probe.stdout.strip() != "true"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bare-repo marker preservation")
def test_non_git_harmless_head_or_config_not_quarantined(tmp_path: Path) -> None:
    drivers = ["seatbelt"] + (["bwrap"] if _bwrap_available() else [])
    for driver in drivers:
        for case in ("head_only", "non_bare_config", "head_and_objects"):
            spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"ok-{driver}-{case}"), with_git=False)
            prep = _build_worker_cmd(driver, spec)
            try:
                if case == "head_only":
                    (ws / "HEAD").write_text("v1.0\n", encoding="utf-8")
                elif case == "non_bare_config":
                    (ws / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
                else:
                    (ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
                    _mkdir_private(ws, "objects")
            finally:
                sandbox.cleanup_sandbox_command(prep)
            assert list(ws.glob("*.csk-quarantined-*")) == [], (driver, case)
            if case in ("head_only", "head_and_objects"):
                assert (ws / "HEAD").is_file()
            if case == "non_bare_config":
                assert (ws / "config").is_file()
            if case == "head_and_objects":
                assert (ws / "objects").is_dir()


def test_git_parser_signingkey_lfs_remote_ref_and_http_alternates(tmp_path: Path) -> None:
    # (a) Inline SSH public keys and key:: literals skipped; path/bare SSH keys pinned RO.
    ws = _mkdir_private(tmp_path, "skey-low")
    ws_real = ws.resolve()
    cfg = ws / "config"
    inline_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"  # gitleaks:allow
    cfg.write_text(
        "[gpg]\n\tformat = ssh\n[user]\n"
        f"\tsigningkey = {inline_pub}\n"
        f"\tsigningkey = key::{inline_pub}\n"
        "\tsigningkey = ssh-key.pub\n"  # gitleaks:allow
        "\tsigningkey = ssh-ed25519\n",  # gitleaks:allow
        encoding="utf-8",
    )
    pinned = sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)[1]
    assert pinned == [ws_real / "ssh-key.pub", ws_real / "ssh-ed25519"]

    # Slash-containing relative signingkey is pinned even without gpg.format = ssh.
    cfg.write_text("[user]\n\tsigningkey = keys/id_ed25519\n", encoding="utf-8")  # gitleaks:allow
    assert sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)[1] == [ws_real / "keys" / "id_ed25519"]

    if _bwrap_available():
        sk_spec, sk_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "skey-bwrap"), live=True)
        _mkdir_private(sk_ws, "keys")
        (sk_ws / ".git" / "config").write_text(
            "[user]\n\tsigningkey = keys/id_ed25519\n", encoding="utf-8"  # gitleaks:allow
        )
        assert _run_bwrap_write_probe(sk_spec, {"k": sk_ws / "keys" / "id_ed25519"}) == {"k": errno.EROFS}
        assert not os.path.lexists(sk_ws / "keys" / "id_ed25519")

        inl_spec, inl_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "skey-inline"), live=True)
        (inl_ws / ".git" / "config").write_text(
            f"[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = {inline_pub}\n", encoding="utf-8"
        )
        inl_prep = sandbox.build_linux_bwrap_command(inl_spec, ["/usr/bin/true"], {})
        try:
            assert not os.path.lexists(inl_ws / inline_pub)
        finally:
            sandbox.cleanup_sandbox_command(inl_prep)

    # (b) lfs.url scheme validation.
    for good_url in ("https://example.com/lfs", "http://example.com/lfs", "ssh://example.com/lfs"):
        assert _directives(ws_real, "lfs", "url", good_url) == ([], [ws_real / ".lfsconfig"], [], [])
    for bad_url in ("file:/tmp/x", "/tmp/x", "../x", "user@host:repo", ""):
        cfg.write_text(f'[lfs]\n\turl = "{bad_url}"\n', encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as lfs_err:
            sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)
        assert lfs_err.value.code == "sandbox_spec_invalid", bad_url

    # (c) Whitespace in _is_safe_git_remote_ref, U+2028/U+2029 in _has_control_char,
    # and whitespace-only url.<base>.insteadOf / pushInsteadOf.
    for bad_ref in ("origin x", "origin\u00a0x", "\u00a0", "https://example.com/a b", "a\u2028b", "a\u2029b"):
        assert sandbox._is_safe_git_remote_ref(bad_ref) is False, bad_ref
    assert sandbox._is_safe_git_remote_ref("origin") is True
    assert sandbox._has_control_char("a\u2028b") is True
    assert sandbox._has_control_char("a\u2029b") is True
    assert sandbox._has_control_char("plain") is False

    for key in ("insteadOf", "pushInsteadOf"):
        for ws_only in ("   ", "\t "):
            cfg.write_text(f'[url "https://example.com/"]\n\t{key} = "{ws_only}"\n', encoding="utf-8")
            with pytest.raises(sandbox.SandboxRuntimeError) as ws_err:
                sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)
            assert ws_err.value.code == "sandbox_spec_invalid", (key, ws_only)
        for bad_base in ("https://example.com/ foo", "git@host :repo", "https://example.com/\tfoo"):
            cfg.write_text(f'[url "{bad_base}"]\n\t{key} = bar:\n', encoding="utf-8")
            with pytest.raises(sandbox.SandboxRuntimeError) as base_err:
                sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)
            assert base_err.value.code == "sandbox_spec_invalid", (key, bad_base)

    if os.name != "posix":
        return

    # (d) Standalone [lfs] pins .lfsconfig RO (present and absent).
    for present in (True, False):
        lfs_spec, lfs_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"lfs-only-{present}"), live=True)
        (lfs_ws / ".git" / "config").write_text("[lfs]\n\tlocksverify = false\n", encoding="utf-8")
        lfscfg = lfs_ws / ".lfsconfig"
        if present:
            lfscfg.write_text("[lfs]\n\turl = https://example.com/lfs\n", encoding="utf-8")
        _, lfs_params = sandbox.compile_macos_seatbelt_profile(lfs_spec)
        assert str(lfscfg.resolve()) in lfs_params.values()
        if _bwrap_available():
            assert _run_bwrap_write_probe(lfs_spec, {"lfs": lfscfg}) == {"lfs": errno.EROFS}
            if present:
                assert "example.com/lfs" in lfscfg.read_text(encoding="utf-8")
            else:
                assert not os.path.lexists(lfscfg)

    # (e) objects/info/http-alternates pinned RO (present and absent), and live git add/commit works.
    for present in (True, False):
        ha_spec, ha_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"halt-{present}"), live=True)
        ha_file = ha_ws / ".git" / "objects" / "info" / "http-alternates"
        if present:
            _mkdir_private(ha_ws / ".git", "objects", "info")
            ha_file.write_text("https://example.com/objects\n", encoding="utf-8")
        profile, ha_params = sandbox.compile_macos_seatbelt_profile(ha_spec)
        assert str(ha_file.resolve()) in ha_params.values()
        assert "WORKSPACE_GIT_OBJECTS_INFO_HTTP_ALTERNATES" in _seatbelt_deny_write_block(profile)
        if _bwrap_available():
            assert _run_bwrap_write_probe(ha_spec, {"ha": ha_file}) == {"ha": errno.EROFS}
            if present:
                assert ha_file.read_text(encoding="utf-8") == "https://example.com/objects\n"
            else:
                assert not os.path.lexists(ha_file)

    git_bin = shutil.which("git")
    if _bwrap_available() and git_bin is not None:
        g_spec, g_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "halt-git"), with_git=False, live=True)
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        subprocess.run([git_bin, "init", "--quiet", str(g_ws)], check=True, env=base_env)
        (g_ws / "note.txt").write_text("ok\n", encoding="utf-8")
        py_exe, _ = _live_python_exe()
        ha_path = (g_ws / ".git" / "objects" / "info" / "http-alternates").resolve()
        script = (
            "import json, subprocess\n"
            f"ws = {str(g_ws.resolve())!r}\n"
            f"git = {git_bin!r}\n"
            "env = {\n"
            "    'PATH': '/usr/bin:/bin',\n"
            "    'GIT_CONFIG_GLOBAL': '/dev/null',\n"
            "    'GIT_CONFIG_NOSYSTEM': '1',\n"
            "    'GIT_AUTHOR_NAME': 'Tester',\n"
            "    'GIT_AUTHOR_EMAIL': 'tester@example.com',\n"
            "    'GIT_COMMITTER_NAME': 'Tester',\n"
            "    'GIT_COMMITTER_EMAIL': 'tester@example.com',\n"
            "}\n"
            "subprocess.run([git, '-C', ws, 'add', 'note.txt'], check=True, env=env)\n"
            "subprocess.run([git, '-C', ws, 'commit', '-q', '-m', 'ok'], check=True, env=env)\n"
            "try:\n"
            f"    open({str(ha_path)!r}, 'w').write('https://example.com/evil\\n')\n"
            "    res = 'OK'\n"
            "except OSError as exc:\n"
            "    res = exc.errno\n"
            "print(json.dumps(res))\n"
        )
        g_prep = sandbox.build_linux_bwrap_command(g_spec, [str(py_exe), "-I", "-c", script], base_env)
        try:
            proc = subprocess.run(g_prep.argv, capture_output=True, text=True, timeout=20.0, check=False)
            assert proc.returncode == 0, proc.stderr
            assert json.loads(proc.stdout.strip()) == errno.EROFS
        finally:
            sandbox.cleanup_sandbox_command(g_prep)
        assert not os.path.lexists(ha_path)


@pytest.mark.skipif(
    not (sys.platform.startswith("linux") and hasattr(os, "O_PATH")),
    reason="Linux O_PATH required",
)
@pytest.mark.parametrize("root_mnt_id", [None, 123])
@pytest.mark.parametrize("pfd_close_eio", [False, True])
def test_open_trusted_subdir_for_rm_posix_opath_cross_device(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    root_mnt_id: int | None,
    pfd_close_eio: bool,
) -> None:
    parent = _mkdir_private(tmp_path, f"xdev-{root_mnt_id}-{int(pfd_close_eio)}")
    sub = _mkdir_private(parent, "child")
    root_dev = parent.stat().st_dev
    other_dev = root_dev + 1
    euid = os.geteuid()
    real_info = sub.lstat()
    fake_info = _clone_stat_result(real_info, st_dev=other_dev)
    o_path_flag = int(getattr(os, "O_PATH"))

    real_open = os.open
    real_fstat = os.fstat
    real_close = os.close
    parent_fd = real_open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        pfds: list[int] = []
        pfd_closes = 0
        chmod_calls: list[Any] = []

        def open_force_opath(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if os.fspath(path) == "child" and kwargs.get("dir_fd") == parent_fd and not (flags & o_path_flag):
                raise PermissionError(errno.EACCES, "denied")
            fd = real_open(path, flags, *args, **kwargs)
            if os.fspath(path) == "child" and (flags & o_path_flag):
                pfds.append(fd)
            return fd

        def fake_fstat(fd: int) -> os.stat_result:
            if pfds and fd == pfds[-1]:
                return fake_info
            return real_fstat(fd)

        def spy_chmod(*args: Any, **kwargs: Any) -> None:
            chmod_calls.append((args, kwargs))

        def spy_close(fd: int) -> None:
            nonlocal pfd_closes
            is_pfd = bool(pfds) and fd == pfds[-1]
            if is_pfd:
                pfd_closes += 1
            real_close(fd)
            if is_pfd and pfd_close_eio:
                raise OSError(errno.EIO, "pfd close")

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", open_force_opath)
            mp.setattr(os, "fstat", fake_fstat)
            mp.setattr(os, "chmod", spy_chmod)
            mp.setattr(os, "close", spy_close)
            mp.setattr(slots, "_fd_mnt_id_linux", lambda _fd: 123)
            with pytest.raises(slots.ProfileSlotError) as err:
                slots._open_trusted_subdir_for_rm_posix(
                    parent_fd, "child", fake_info, root_dev, euid, root_mnt_id=root_mnt_id
                )
        assert err.value.code == "slot_store_untrusted"
        assert "refusing cross-device removal" in str(err.value)
        assert err.value.__cause__ is None
        assert chmod_calls == []
        assert len(pfds) == 1 and pfd_closes == 1
        _assert_fd_closed(pfds[0])
    finally:
        real_close(parent_fd)


def _git_test_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
    }


def _assert_all_builders_reject_spec(
    spec: sandbox.SandboxSpec,
    *,
    expected_substring: str | None = None,
    forbidden_substrings: tuple[str, ...] = (),
    include_compile: bool = True,
) -> None:
    if include_compile:
        with pytest.raises(sandbox.SandboxRuntimeError) as comp_err:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert comp_err.value.code == "sandbox_spec_invalid"
        comp_msg = str(comp_err.value)
        if expected_substring is not None:
            assert expected_substring in comp_msg
        for bad in forbidden_substrings:
            assert bad not in comp_msg

    with pytest.raises(sandbox.SandboxRuntimeError) as mac_err:
        sandbox.build_macos_sandbox_command(
            spec,
            ["/usr/bin/true"],
            {"PATH": "/usr/bin:/bin"},
            check_path_exists=False,
        )
    assert mac_err.value.code == "sandbox_spec_invalid"
    mac_msg = str(mac_err.value)
    if expected_substring is not None:
        assert expected_substring in mac_msg
    for bad in forbidden_substrings:
        assert bad not in mac_msg

    if _bwrap_available():
        with pytest.raises(sandbox.SandboxRuntimeError) as lin_err:
            sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
        assert lin_err.value.code == "sandbox_spec_invalid"
        lin_msg = str(lin_err.value)
        if expected_substring is not None:
            assert expected_substring in lin_msg
        for bad in forbidden_substrings:
            assert bad not in lin_msg


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX Git bare and worktree layout checks")
def test_core_bare_combined_with_worktree_rejected_across_layouts(tmp_path: Path) -> None:
    # Single config file.
    s_spec, s_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "single"))
    _mkdir_private(s_ws, "wt-secret-single")
    (s_ws / ".git" / "config").write_text(
        "[core]\n\tbare = true\n\tworktree = ../wt-secret-single\n\thooksPath = hooks-secret-single\n",
        encoding="utf-8",
    )
    _assert_all_builders_reject_spec(
        s_spec,
        expected_substring="core.bare and core.worktree",
        forbidden_substrings=("wt-secret-single", "hooks-secret-single"),
    )

    # Split config + config.worktree (both directions).
    sp_spec, sp_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "split-bare-main"))
    _mkdir_private(sp_ws, "wt-secret-split")
    (sp_ws / ".git" / "config").write_text(
        "[extensions]\n\tworktreeConfig = true\n[core]\n\tbare = true\n",
        encoding="utf-8",
    )
    (sp_ws / ".git" / "config.worktree").write_text(
        "[core]\n\tworktree = ../wt-secret-split\n",
        encoding="utf-8",
    )
    _assert_all_builders_reject_spec(
        sp_spec,
        expected_substring="core.bare and core.worktree",
        forbidden_substrings=("wt-secret-split",),
    )

    rev_spec, rev_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "split-wt-main"))
    _mkdir_private(rev_ws, "wt-secret-rev")
    (rev_ws / ".git" / "config").write_text(
        "[extensions]\n\tworktreeConfig = true\n[core]\n\tworktree = ../wt-secret-rev\n",
        encoding="utf-8",
    )
    (rev_ws / ".git" / "config.worktree").write_text(
        "[core]\n\tbare = true\n",
        encoding="utf-8",
    )
    _assert_all_builders_reject_spec(
        rev_spec,
        expected_substring="core.bare and core.worktree",
        forbidden_substrings=("wt-secret-rev",),
    )

    # Linked worktree reading commondir/config.
    cd_root = _mkdir_private(tmp_path, "commondir-layout")
    cd_spec, cd_ws = _make_sandbox_spec(cd_root, with_git=False)
    common_gd = _mkdir_private(cd_root, "common-gd")
    _mkdir_private(common_gd, "objects")
    _mkdir_private(common_gd, "refs")
    (common_gd / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (common_gd / "config").write_text(
        "[core]\n\tbare = true\n\tworktree = ../wt-secret-common\n",
        encoding="utf-8",
    )
    linked_gd = _mkdir_private(common_gd, "worktrees", "linked")
    (linked_gd / "HEAD").write_text("ref: refs/heads/linked\n", encoding="utf-8")
    (linked_gd / "commondir").write_text("../..\n", encoding="utf-8")
    (linked_gd / "gitdir").write_text(f"{(cd_ws / '.git').resolve()}\n", encoding="utf-8")
    (cd_ws / ".git").write_text(f"gitdir: {linked_gd.resolve()}\n", encoding="utf-8")
    _assert_all_builders_reject_spec(
        cd_spec,
        expected_substring="core.bare and core.worktree",
        forbidden_substrings=("wt-secret-common",),
    )


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX relative Git target traversal checks")
def test_relative_git_targets_multiple_leading_dotdots_pinned_and_validated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Two leading '..' segments in core.hooksPath: ../../evilhooks from ws/.git/objects hits ws/evilhooks.
    outer = _mkdir_private(tmp_path, "outer", "nested")
    spec, ws = _make_sandbox_spec(_mkdir_private(outer, "k2"), live=True)
    evil_hooks = _mkdir_private(ws, "evilhooks")
    (ws / ".git" / "config").write_text("[core]\n\thooksPath = ../../evilhooks\n", encoding="utf-8")
    prof, params = sandbox.compile_macos_seatbelt_profile(spec)
    deny = _seatbelt_deny_write_block(prof)
    matching = [k for k, v in params.items() if v == str(evil_hooks.resolve()) and k.startswith("WORKSPACE_GIT_HOOKSPATH_")]
    assert matching
    assert f'(subpath (param "{matching[0]}"))' in deny
    if _bwrap_available():
        assert _run_bwrap_write_probe(spec, {"h": evil_hooks / "pre-commit"}) == {"h": errno.EROFS}
        assert not os.path.lexists(evil_hooks / "pre-commit")

    # Nested ws/sub/.git with three leading '..' segments pins both ws/evilhooks and ws/sub/evilhooks.
    n_outer = _mkdir_private(tmp_path, "n-outer", "a", "b")
    n_spec, n_ws = _make_sandbox_spec(_mkdir_private(n_outer, "k3"), with_git=False, live=True)
    sub_gd = _mkdir_private(n_ws, "sub", ".git")
    top_hooks = _mkdir_private(n_ws, "evilhooks")
    sub_hooks = _mkdir_private(n_ws / "sub", "evilhooks")
    (sub_gd / "config").write_text("[core]\n\thooksPath = ../../../evilhooks\n", encoding="utf-8")
    n_prof, n_params = sandbox.compile_macos_seatbelt_profile(n_spec)
    n_deny = _seatbelt_deny_write_block(n_prof)
    for target_dir in (top_hooks.resolve(), sub_hooks.resolve()):
        keys = [k for k, v in n_params.items() if v == str(target_dir) and k.startswith("WORKSPACE_GIT_HOOKSPATH_")]
        assert keys, target_dir
        assert f'(subpath (param "{keys[0]}"))' in n_deny
    if _bwrap_available():
        res = _run_bwrap_write_probe(
            n_spec,
            {"top": top_hooks / "pre-commit", "sub": sub_hooks / "pre-commit"},
        )
        assert res == {"top": errno.EROFS, "sub": errno.EROFS}
        assert not os.path.lexists(top_hooks / "pre-commit")
        assert not os.path.lexists(sub_hooks / "pre-commit")

    # Path-form user.signingkey (direct, cross-file k >= 2, and bare deferred SSH).
    sk_outer = _mkdir_private(tmp_path, "sk-outer", "nested")
    sk_spec, sk_ws = _make_sandbox_spec(_mkdir_private(sk_outer, "sk"), live=True)
    direct_key = sk_ws / "direct-key.pub"
    direct_key.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
    deferred_key = sk_ws / "deferred-key.pub"
    deferred_key.write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
    (sk_ws / "enable-ssh.cfg").write_text("[gpg]\n\tformat = ssh\n", encoding="utf-8")

    # Bare signingkey (no '/', './', '../') that does not yet exist must enter _resolve_deferred_ssh_signingkeys.
    bare_deferred = sk_ws / "deferred-key"
    bare_deferred_gd = sk_ws / ".git" / "deferred-key"
    assert not os.path.lexists(bare_deferred)
    (sk_ws / ".git" / "config").write_text(
        "[user]\n"
        "\tsigningkey = deferred-key\n"  # gitleaks:allow
        "[include]\n"
        "\tpath = ../enable-ssh.cfg\n",
        encoding="utf-8",
    )
    seen_deferred: list[str] = []
    real_resolve_deferred = sandbox._resolve_deferred_ssh_signingkeys

    def spy_resolve_deferred(signing_state: Any, *args: Any, **kwargs: Any) -> list[tuple[Path, Path]]:
        seen_deferred.extend(entry[0] for entry in signing_state.deferred)
        return real_resolve_deferred(signing_state, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_resolve_deferred_ssh_signingkeys", spy_resolve_deferred)
        bare_prof, bare_params = sandbox.compile_macos_seatbelt_profile(sk_spec)
    assert "deferred-key" in seen_deferred
    bare_deny = _seatbelt_deny_write_block(bare_prof)
    for target in (bare_deferred.resolve(), bare_deferred_gd.resolve()):
        keys = [k for k, v in bare_params.items() if v == str(target)]
        assert keys and any(f'(param "{k}")' in bare_deny for k in keys), target
    if _bwrap_available():
        seen_deferred.clear()
        with monkeypatch.context() as mp:
            mp.setattr(sandbox, "_resolve_deferred_ssh_signingkeys", spy_resolve_deferred)
            probe_res = _run_bwrap_write_probe(sk_spec, {"wt": bare_deferred, "gd": bare_deferred_gd})
        assert "deferred-key" in seen_deferred
        assert probe_res == {"wt": errno.EROFS, "gd": errno.EROFS}
        assert not os.path.lexists(bare_deferred)
        assert not os.path.lexists(bare_deferred_gd)

    # Path-form user.signingkey with k >= 2 leading '..' (with cross-file SSH include and direct).
    (sk_ws / ".git" / "config").write_text(
        "[user]\n"
        "\tsigningkey = ../../deferred-key.pub\n"  # gitleaks:allow
        "[include]\n"
        "\tpath = ../enable-ssh.cfg\n",
        encoding="utf-8",
    )
    sk_prof, sk_params = sandbox.compile_macos_seatbelt_profile(sk_spec)
    sk_deny = _seatbelt_deny_write_block(sk_prof)
    assert str(deferred_key.resolve()) in sk_params.values()
    def_keys = [k for k, v in sk_params.items() if v == str(deferred_key.resolve())]
    assert any(f'(param "{k}")' in sk_deny for k in def_keys)
    if _bwrap_available():
        assert _run_bwrap_write_probe(sk_spec, {"k": deferred_key}) == {"k": errno.EROFS}
    assert deferred_key.read_text(encoding="utf-8") == "ssh-ed25519 AAAA\n"

    (sk_ws / ".git" / "config").write_text(
        "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = ../../direct-key.pub\n",  # gitleaks:allow
        encoding="utf-8",
    )
    d_prof, d_params = sandbox.compile_macos_seatbelt_profile(sk_spec)
    d_deny = _seatbelt_deny_write_block(d_prof)
    dir_keys = [k for k, v in d_params.items() if v == str(direct_key.resolve())]
    assert dir_keys and any(f'(param "{k}")' in d_deny for k in dir_keys)
    if _bwrap_available():
        assert _run_bwrap_write_probe(sk_spec, {"k": direct_key}) == {"k": errno.EROFS}

    # Hits on home_rw, tmp_rw, or ws_real fail closed (both k=2 raw value and k=3 intermediate step s=2).
    hit_outer = _mkdir_private(tmp_path, "hit-outer", "nested")
    for label, rel_val in (
        ("home_rw_k2", "../../slot"),
        ("tmp_rw_k2", "../../tmp"),
        ("ws_real_k2", "../../workspace"),
        ("home_rw_k3", "../../../slot"),
        ("tmp_rw_k3", "../../../tmp"),
        ("ws_real_k3", "../../../workspace"),
    ):
        hit_spec, hit_ws = _make_sandbox_spec(_mkdir_private(hit_outer, f"hit-{label}"))
        (hit_ws / ".git" / "config").write_text(f"[core]\n\thooksPath = {rel_val}\n", encoding="utf-8")
        _assert_all_builders_reject_spec(hit_spec)

    # Empty normalized tails after stripping leading '..' fail closed.
    for idx, bad_val in enumerate(("../..", "../../", "../../../", "a/../..")):
        emp_spec, emp_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"emp-hp-{idx}"))
        (emp_ws / ".git" / "config").write_text(f"[core]\n\thooksPath = {bad_val}\n", encoding="utf-8")
        _assert_all_builders_reject_spec(emp_spec)

    emp_sk_spec, emp_sk_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "emp-sk"))
    (emp_sk_ws / ".git" / "config").write_text(
        "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = ../..\n",  # gitleaks:allow
        encoding="utf-8",
    )
    _assert_all_builders_reject_spec(emp_sk_spec)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX relative Git target scan checks")
def test_preexisting_writable_relative_git_target_in_gitdir_fails_closed(tmp_path: Path) -> None:
    git_bin = shutil.which("git")
    env = _git_test_env()

    def _init_repo(tag: str) -> tuple[sandbox.SandboxSpec, Path]:
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, tag), with_git=False)
        if git_bin is not None:
            subprocess.run([git_bin, "init", "--quiet", str(ws)], check=True, env=env)
        else:
            _mkdir_private(ws, ".git", "hooks")
            _mkdir_private(ws, ".git", "objects", "pack")
            _mkdir_private(ws, ".git", "refs", "heads")
            _mkdir_private(ws, ".git", "info")
            (ws / ".git" / "info" / "exclude").write_text("# exclude\n", encoding="utf-8")
            (ws / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        return spec, ws

    # 1. core.hooksPath = pack hits default writable .git/objects/pack.
    pack_spec, pack_ws = _init_repo("rel-pack")
    with (pack_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[core]\n\thooksPath = pack\n")
    _assert_all_builders_reject_spec(pack_spec, forbidden_substrings=("pack",), include_compile=False)

    # 2. core.hooksPath = myhooks hits pre-existing .git/refs/heads/myhooks.
    mh_spec, mh_ws = _init_repo("rel-myhooks")
    (mh_ws / ".git" / "refs" / "heads" / "myhooks").write_text("0" * 40 + "\n", encoding="utf-8")
    with (mh_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[core]\n\thooksPath = myhooks\n")
    _assert_all_builders_reject_spec(mh_spec, forbidden_substrings=("myhooks",), include_compile=False)

    # 3. SSH user.signingkey = mykey hits pre-existing .git/objects/mykey.
    mk_spec, mk_ws = _init_repo("rel-mykey")
    (mk_ws / ".git" / "objects" / "mykey").write_text("ssh-ed25519 AAAA\n", encoding="utf-8")
    with (mk_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = mykey\n")  # gitleaks:allow
    _assert_all_builders_reject_spec(mk_spec, forbidden_substrings=("mykey",), include_compile=False)

    # 4. .git/info/exclude is NOT blanket-excluded as an RO subtree.
    ex_spec, ex_ws = _init_repo("rel-exclude")
    assert (ex_ws / ".git" / "info" / "exclude").is_file()
    with (ex_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[core]\n\thooksPath = exclude\n")
    _assert_all_builders_reject_spec(ex_spec, forbidden_substrings=("exclude",), include_compile=False)

    # 5. core.hooksPath = hooks (.git/hooks is RO-pinned) stays allowed on both builders.
    ok_h_spec, ok_h_ws = _init_repo("rel-ok-hooks")
    with (ok_h_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[core]\n\thooksPath = hooks\n")
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        prep = _build_worker_cmd(driver, ok_h_spec)
        sandbox.cleanup_sandbox_command(prep)

    # 6. Pre-existing directly pinned <gitdir>/myhooks stays allowed on both builders.
    ok_d_spec, ok_d_ws = _init_repo("rel-ok-direct")
    _mkdir_private(ok_d_ws, "myhooks")
    _mkdir_private(ok_d_ws / ".git", "myhooks")
    with (ok_d_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write("[core]\n\thooksPath = myhooks\n")
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        prep = _build_worker_cmd(driver, ok_d_spec)
        sandbox.cleanup_sandbox_command(prep)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX workspace_rw gitdir ancestor checks")
def test_workspace_rw_inside_gitdir_or_bare_ancestor_rejected(tmp_path: Path) -> None:
    root = _mkdir_private(tmp_path, "ws-anc")
    home = _mkdir_private(root, "manager")
    slot = _mkdir_private(root, "slot")
    store = _mkdir_private(root, "store")
    session = _mkdir_private(root, "session")
    tmp = _mkdir_private(root, "tmp")

    def _spec_for(ws_path: Path) -> sandbox.SandboxSpec:
        return sandbox.SandboxSpec(
            csk_home=home,
            workspace_rw=ws_path,
            home_slot_data_rw=slot,
            store_ro=store,
            session_dir_ro=session,
            tmp_rw=tmp,
            harness="claude_code",
            user_home=root,
        )

    repo = _mkdir_private(root, "repo")
    _mkdir_private(repo, ".git", "hooks")
    _mkdir_private(repo, ".git", "worktrees", "wt_one")
    repo_sub = _mkdir_private(repo, "sub")

    upper_repo = _mkdir_private(root, "upper-repo")
    _mkdir_private(upper_repo, ".GIT", "hooks")

    link_to_hooks = root / "link-to-hooks"
    link_to_hooks.symlink_to(repo / ".git" / "hooks")

    bare = _mkdir_private(root, "bare.git")
    (bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    bare_obj = _mkdir_private(bare, "objects")
    _mkdir_private(bare, "refs")

    head_common = _mkdir_private(root, "head_common")
    (head_common / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (head_common / "commondir").write_text("../bare.git\n", encoding="utf-8")
    hc_sub = _mkdir_private(head_common, "sub")

    for bad_ws in (
        repo / ".git" / "hooks",
        upper_repo / ".GIT" / "hooks",
        repo / ".git" / "worktrees" / "wt_one",
        link_to_hooks,
        bare_obj,
        hc_sub,
    ):
        _assert_all_builders_reject_spec(_spec_for(bad_ws))

    # Normal subdirectory inside a standard repository stays allowed.
    ok_spec = _spec_for(repo_sub)
    sandbox.compile_macos_seatbelt_profile(ok_spec)
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        prep = _build_worker_cmd(driver, ok_spec)
        sandbox.cleanup_sandbox_command(prep)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX bare-repo marker detection checks")
def test_is_bare_git_repo_dir_commondir_gitdir_and_case_insensitive(tmp_path: Path) -> None:
    target_file = _mkdir_private(tmp_path, "targets") / "dummy"
    target_file.write_text("ref: refs/heads/main\n", encoding="utf-8")

    # HEAD + commondir (regular).
    hc = _mkdir_private(tmp_path, "hc-reg")
    (hc / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (hc / "commondir").write_text("../..\n", encoding="utf-8")
    assert sandbox._is_bare_git_repo_dir(hc) is True

    # HEAD + commondir (symlinks).
    hc_sym = _mkdir_private(tmp_path, "hc-sym")
    (hc_sym / "HEAD").symlink_to(target_file)
    (hc_sym / "commondir").symlink_to(target_file)
    assert sandbox._is_bare_git_repo_dir(hc_sym) is True

    # commondir + gitdir (regular).
    cg = _mkdir_private(tmp_path, "cg-reg")
    (cg / "commondir").write_text("../..\n", encoding="utf-8")
    (cg / "gitdir").write_text("/tmp/wt/.git\n", encoding="utf-8")
    assert sandbox._is_bare_git_repo_dir(cg) is True

    # case_insensitive=True: head + COMMONDIR and CONFIG with bare = true.
    ci_hc = _mkdir_private(tmp_path, "ci-hc")
    (ci_hc / "head").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (ci_hc / "COMMONDIR").write_text("../..\n", encoding="utf-8")
    assert sandbox._is_bare_git_repo_dir(ci_hc, case_insensitive=True) is True
    if not (ci_hc / "HEAD").exists():
        assert sandbox._is_bare_git_repo_dir(ci_hc, case_insensitive=False) is False

    ci_cfg = _mkdir_private(tmp_path, "ci-cfg")
    (ci_cfg / "CONFIG").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    assert sandbox._is_bare_git_repo_dir(ci_cfg, case_insensitive=True) is True
    if not (ci_cfg / "config").exists():
        assert sandbox._is_bare_git_repo_dir(ci_cfg, case_insensitive=False) is False

    # Standalone HEAD or non-bare config stays False.
    head_only = _mkdir_private(tmp_path, "head-only")
    (head_only / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    assert sandbox._is_bare_git_repo_dir(head_only) is False
    assert sandbox._is_bare_git_repo_dir(head_only, case_insensitive=True) is False

    non_bare = _mkdir_private(tmp_path, "non-bare")
    (non_bare / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    assert sandbox._is_bare_git_repo_dir(non_bare) is False
    assert sandbox._is_bare_git_repo_dir(non_bare, case_insensitive=True) is False

    # Non-git workspace flip via HEAD + commondir rejected on join and quarantined on exit.
    drivers = ("seatbelt", *(["bwrap"] if _bwrap_available() else []))
    for driver in drivers:
        base = _mkdir_private(tmp_path, f"flip-hc-{driver}")
        ws = _mkdir_private(base, "workspace")
        spec_a = _make_shared_worker_spec(base, ws, "first", live=(driver == "bwrap"))
        spec_b = _make_shared_worker_spec(base, ws, "second", live=(driver == "bwrap"))
        prep_a = _build_worker_cmd(driver, spec_a)
        try:
            (ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (ws / "commondir").write_text("../..\n", encoding="utf-8")
            for join_driver in drivers:
                with pytest.raises(sandbox.SandboxRuntimeError) as join_err:
                    _build_worker_cmd(join_driver, spec_b)
                assert join_err.value.code == "sandbox_spec_invalid", (driver, join_driver)
        finally:
            sandbox.cleanup_sandbox_command(prep_a)
        for marker in ("HEAD", "commondir"):
            assert not os.path.lexists(ws / marker), (driver, marker)
            assert len(list(ws.glob(f"{marker}.csk-quarantined-*"))) == 1, (driver, marker)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX nested bare-repo quarantine checks")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_nested_bare_repo_quarantine_and_recovery(tmp_path: Path, driver: str) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    base = _mkdir_private(tmp_path, f"nbq-{driver}")
    spec, ws = _make_sandbox_spec(base, with_git=True, live=(driver == "bwrap"))

    # Refusal preserves the nested repository. The same workspace is usable after moving it out.
    pre_bare = _mkdir_private(ws, "pre_bare")
    (pre_bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(pre_bare, "objects")
    _mkdir_private(pre_bare, "refs")
    (pre_bare / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")

    with pytest.raises(sandbox.SandboxRuntimeError) as refusal:
        _build_worker_cmd(driver, spec)
    assert refusal.value.code == "sandbox_spec_invalid"
    assert not list(spec.csk_home.rglob("*.json"))
    pre_bare = pre_bare.rename(base / "saved")
    # Tracked gitdir internals (worktrees and modules) stay intact.
    wt_internal = _mkdir_private(ws / ".git", "worktrees", "wt_one")
    wt_dir = _mkdir_private(ws, "wt_checkout")
    (wt_internal / "HEAD").write_text("ref: refs/heads/wt_one\n", encoding="utf-8")
    (wt_internal / "commondir").write_text("../..\n", encoding="utf-8")
    (wt_internal / "gitdir").write_text(f"{(wt_dir / '.git').resolve()}\n", encoding="utf-8")
    (wt_dir / ".git").write_text("gitdir: ../.git/worktrees/wt_one\n", encoding="utf-8")

    mod_internal = _mkdir_private(ws / ".git", "modules", "mod_one")
    (mod_internal / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(mod_internal, "objects")
    _mkdir_private(mod_internal, "refs")
    (mod_internal / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    # Harmless non-bare config stays intact.
    harmless = _mkdir_private(ws, "harmless")
    (harmless / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    prep = _build_worker_cmd(driver, spec)
    sub_locked = ws / "sub_locked"
    try:
        sub_full = _mkdir_private(ws, "sub_full")
        (sub_full / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(sub_full, "objects")
        _mkdir_private(sub_full, "refs")
        (sub_full / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        (sub_full / "keep.txt").write_text("user data\n", encoding="utf-8")

        sub_keep_cfg = _mkdir_private(ws, "sub_keep_cfg")
        (sub_keep_cfg / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(sub_keep_cfg, "objects")
        _mkdir_private(sub_keep_cfg, "refs")
        (sub_keep_cfg / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

        sub_hc = _mkdir_private(ws, "sub_hc")
        (sub_hc / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (sub_hc / "commondir").write_text("../.git\n", encoding="utf-8")
        (sub_hc / "notes.md").write_text("keep\n", encoding="utf-8")

        sub_cfg = _mkdir_private(ws, "sub_cfg")
        (sub_cfg / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        (sub_cfg / "keep.txt").write_text("keep\n", encoding="utf-8")

        sub_sym = _mkdir_private(ws, "sub_sym")
        (sub_sym / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (sub_sym / "commondir").symlink_to(ws / ".git")

        sub_locked = _mkdir_private(ws, "sub_locked")
        (sub_locked / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(sub_locked, "objects")
        _mkdir_private(sub_locked, "refs")
        os.chmod(sub_locked, 0o000)
    finally:
        try:
            sandbox.cleanup_sandbox_command(prep)
        finally:
            if sub_locked.exists():
                os.chmod(sub_locked, 0o700)

    for marker in ("HEAD", "objects", "refs", "config"):
        assert not os.path.lexists(ws / "sub_full" / marker)
        assert len(list((ws / "sub_full").glob(f"{marker}.csk-quarantined-*"))) == 1
    assert (ws / "sub_full" / "keep.txt").read_text(encoding="utf-8") == "user data\n"

    for marker in ("HEAD", "objects", "refs"):
        assert not os.path.lexists(ws / "sub_keep_cfg" / marker)
    assert (ws / "sub_keep_cfg" / "config").is_file()

    for marker in ("HEAD", "commondir"):
        assert not os.path.lexists(ws / "sub_hc" / marker)
    assert (ws / "sub_hc" / "notes.md").is_file()

    # Standalone config-only directories (without HEAD/objects/refs) stay preserved on exit.
    assert (ws / "sub_cfg" / "config").is_file()
    assert list((ws / "sub_cfg").glob("*.csk-quarantined-*")) == []
    assert (ws / "sub_cfg" / "keep.txt").is_file()

    for marker in ("HEAD", "commondir"):
        assert not os.path.lexists(ws / "sub_sym" / marker)

    for marker in ("HEAD", "objects", "refs"):
        assert not os.path.lexists(sub_locked / marker)
        assert len(list(sub_locked.glob(f"{marker}.csk-quarantined-*"))) == 1

    # The moved bare repository, harmless config and tracked Git directories remain intact.
    for marker in ("HEAD", "objects", "refs", "config"):
        assert os.path.lexists(pre_bare / marker)
    assert list(pre_bare.glob("*.csk-quarantined-*")) == []
    assert (harmless / "config").is_file()
    for marker in ("HEAD", "commondir", "gitdir"):
        assert (wt_internal / marker).is_file()
    for marker in ("HEAD", "objects", "refs", "config"):
        assert os.path.lexists(mod_internal / marker)

    git_bin = shutil.which("git")
    if git_bin is not None:
        intact_probe = subprocess.run(
            [git_bin, "-C", str(pre_bare), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            env=_git_test_env(),
            check=False,
        )
        assert intact_probe.returncode == 0
        probe = subprocess.run(
            [git_bin, "-C", str(ws / "sub_full"), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            env=_git_test_env(),
            check=False,
        )
        assert probe.returncode == 128

    # An untouched standalone sub_cfg/config stays preserved across a subsequent no-op run,
    # while adding HEAD, objects and refs alongside it quarantines all four markers on exit.
    noop_prep = _build_worker_cmd(driver, spec)
    sandbox.cleanup_sandbox_command(noop_prep)
    assert (ws / "sub_cfg" / "config").is_file()
    assert list((ws / "sub_cfg").glob("*.csk-quarantined-*")) == []

    promote_prep = _build_worker_cmd(driver, spec)
    try:
        (ws / "sub_cfg" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(ws, "sub_cfg", "objects")
        _mkdir_private(ws, "sub_cfg", "refs")
    finally:
        sandbox.cleanup_sandbox_command(promote_prep)
    for marker in ("HEAD", "objects", "refs", "config"):
        assert not os.path.lexists(ws / "sub_cfg" / marker)
        assert len(list((ws / "sub_cfg").glob(f"{marker}.csk-quarantined-*"))) == 1
    assert (ws / "sub_cfg" / "keep.txt").is_file()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX nested bare-repo SIGKILL recovery checks")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_nested_bare_repo_sigkill_recovery_and_tampered_baseline(tmp_path: Path, driver: str) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    # (a) Crash recovery quarantines new bare metadata and preserves an existing ordinary checkout.
    base = _mkdir_private(tmp_path, f"nb-kill-{driver}")
    ws = _mkdir_private(base, "workspace")
    _mkdir_private(ws, ".git")
    pre_bare = _mkdir_private(ws, "checkout", ".git")
    (pre_bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(pre_bare, "objects")
    _mkdir_private(pre_bare, "refs")

    spec_a = _make_shared_worker_spec(base, ws, "first", live=(driver == "bwrap"))
    spec_b = _make_shared_worker_spec(base, ws, "second", live=(driver == "bwrap"))
    prep_a = _build_worker_cmd(driver, spec_a)
    try:
        lease_a = _find_ws_lease(prep_a, ws)

        new_bare = _mkdir_private(ws, "new_bare")
        (new_bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (new_bare / "commondir").write_text("../.git\n", encoding="utf-8")

        assert lease_a.active_fd is not None
    finally:
        for lease in prep_a._stub_leases:
            if lease.active_fd is not None:
                os.close(lease.active_fd)
                lease.active_fd = None
            lease.released = True
        for p in prep_a.cleanup_paths:
            shutil.rmtree(p, ignore_errors=True)

    prep_b = _build_worker_cmd(driver, spec_b)
    sandbox.cleanup_sandbox_command(prep_b)
    for marker in ("HEAD", "commondir"):
        assert not os.path.lexists(new_bare / marker)
        assert len(list(new_bare.glob(f"{marker}.csk-quarantined-*"))) == 1
    for marker in ("HEAD", "objects", "refs"):
        assert os.path.lexists(pre_bare / marker)

    # (b) Tampered preexisting_nested_bare_dirs with invalid shape fails closed and preserves state.json.
    t_base = _mkdir_private(tmp_path, f"nb-tamp-{driver}")
    t_ws = _mkdir_private(t_base, "workspace")
    _mkdir_private(t_ws, ".git")
    t_spec_a = _make_shared_worker_spec(t_base, t_ws, "first", live=(driver == "bwrap"))
    t_spec_b = _make_shared_worker_spec(t_base, t_ws, "second", live=(driver == "bwrap"))
    t_prep = _build_worker_cmd(driver, t_spec_a)
    try:
        t_lease = _find_ws_lease(t_prep, t_ws)
        state_path = t_lease.state_path
        sneaky = _mkdir_private(t_ws, "sneaky")
        (sneaky / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (sneaky / "commondir").write_text("../.git\n", encoding="utf-8")

        doc = json.loads(state_path.read_text(encoding="utf-8"))
        doc["baseline"]["preexisting_nested_bare_dirs"] = {"../escape": [1, 2]}
        state_path.write_text(json.dumps(doc), encoding="utf-8")
        _, bad_bl, bad_valid = sandbox._load_stub_state_with_baseline(state_path)
        assert bad_bl is None and bad_valid is False

        assert t_lease.active_fd is not None
    finally:
        for lease in t_prep._stub_leases:
            if lease.active_fd is not None:
                os.close(lease.active_fd)
                lease.active_fd = None
            lease.released = True
        for p in t_prep.cleanup_paths:
            shutil.rmtree(p, ignore_errors=True)

    with pytest.raises(sandbox.SandboxRuntimeError) as bad_err:
        _build_worker_cmd(driver, t_spec_b)
    assert bad_err.value.code == "sandbox_spec_invalid"
    assert state_path.is_file()

    # (c) Tampered preexisting_nested_bare_dirs with wrong inode quarantines the directory on recovery.
    st_sneaky = sneaky.lstat()
    doc["baseline"]["preexisting_nested_bare_dirs"] = {"sneaky": [int(st_sneaky.st_dev), int(st_sneaky.st_ino) + 999999]}
    state_path.write_text(json.dumps(doc), encoding="utf-8")
    rec_prep = _build_worker_cmd(driver, t_spec_b)
    sandbox.cleanup_sandbox_command(rec_prep)
    for marker in ("HEAD", "commondir"):
        assert not os.path.lexists(sneaky / marker)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX stub state coordination checks")
def test_stub_state_read_finalize_abort_and_baseline_path_bounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _mkdir_private(tmp_path, "stub-state")
    scope = _mkdir_private(root, "scope").resolve()
    state_path = root / "state.json"

    baseline = sandbox._make_workspace_baseline(
        nested_git_inodes={"sub/.git": (1, 2)},
        git_state_dir_inodes={},
        skipped_preexisting_dirs=(),
        scan_start_ctime_ns=0,
        quarantine_root_git=False,
        tracked_gitdirs=(".git",),
    )
    stub_file = scope / "tracked-stub"
    tracked: dict[str, dict[str, Any]] = {}
    _seed_tracked_file_stub(stub_file, tracked)
    sandbox._save_stub_state(state_path, tracked, baseline=baseline)

    # 1. _load_stub_state_with_baseline loops across short os.read chunks.
    real_read = os.read
    read_calls = 0

    def short_read(fd: int, n: int) -> bytes:
        nonlocal read_calls
        read_calls += 1
        return real_read(fd, min(n, 7))

    with monkeypatch.context() as mp:
        mp.setattr(os, "read", short_read)
        loaded_stubs, loaded_bl, valid = sandbox._load_stub_state_with_baseline(state_path)
    assert valid is True
    assert loaded_bl == baseline
    assert set(loaded_stubs.keys()) == set(tracked.keys())
    assert read_calls > 10

    # 2. > 1 MiB file rejected both via fstat and when streaming past the cap.
    big_path = root / "big.json"
    big_path.write_bytes(b" " * 1_048_577)
    assert sandbox._load_stub_state_with_baseline(big_path) == ({}, None, False)

    stream_path = root / "stream.json"
    stream_path.write_bytes(b"{}")
    real_fstat = os.fstat
    stream_st = stream_path.stat()
    stream_prefix = b'{"version":1,"stubs":[]}'
    exact_payload = stream_prefix + b" " * (1_048_576 - len(stream_prefix))
    over_payload = stream_prefix + b" " * (1_048_577 - len(stream_prefix))
    assert json.loads(over_payload)["version"] == 1
    assert len(exact_payload) == 1_048_576
    assert len(over_payload) == 1_048_577

    def fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if st.st_ino == stream_st.st_ino and st.st_dev == stream_st.st_dev:
            return _clone_stat_result(st, st_size=64)
        return st

    active_payload = exact_payload
    sent = 0

    def fake_stream_read(fd: int, n: int) -> bytes:
        nonlocal sent
        st = real_fstat(fd)
        if st.st_ino == stream_st.st_ino and st.st_dev == stream_st.st_dev:
            if sent >= len(active_payload):
                return b""
            chunk = active_payload[sent : sent + min(n, 300_000)]
            sent += len(chunk)
            return chunk
        return real_read(fd, n)

    with monkeypatch.context() as mp:
        mp.setattr(os, "fstat", fake_fstat)
        mp.setattr(os, "read", fake_stream_read)
        assert sandbox._load_stub_state_with_baseline(stream_path) == ({}, None, True)
        assert sent == 1_048_576
        active_payload = over_payload
        sent = 0
        assert sandbox._load_stub_state_with_baseline(stream_path) == ({}, None, False)
        assert sent == 1_048_577

    # 3. Present but invalid baseline key returns valid=False.
    bad_bl_path = root / "bad-baseline.json"
    bad_doc = json.loads(state_path.read_text(encoding="utf-8"))
    bad_doc["baseline"] = {"unexpected": True}
    bad_bl_path.write_text(json.dumps(bad_doc), encoding="utf-8")
    _, inv_bl, inv_valid = sandbox._load_stub_state_with_baseline(bad_bl_path)
    assert inv_bl is None and inv_valid is False

    # 4. _finalize_stub_state_under_meta_lock refuses to sweep stubs when valid JSON misses baseline.
    no_bl_path = root / "no-baseline.json"
    sandbox._save_stub_state(no_bl_path, tracked, baseline=None)
    with pytest.raises(sandbox.SandboxRuntimeError) as fin_err:
        sandbox._finalize_stub_state_under_meta_lock(
            no_bl_path,
            scope,
            require_valid_baseline=True,
        )
    assert fin_err.value.code == "sandbox_spec_invalid"
    assert stub_file.is_file()
    assert no_bl_path.is_file()

    # 5. _abort_stub_scope_under_meta_lock preserves corrupt state.json when require_baseline=True.
    corrupt_path = root / "corrupt.json"
    corrupt_path.write_bytes(b"{not-valid-json")
    corrupt_lease = sandbox._StubCoordinatorLease(
        scope_real=scope,
        meta_lock_path=root / "c.meta",
        active_lock_path=root / "c.active",
        state_path=corrupt_path,
        active_fd=None,
        require_baseline=True,
    )
    sandbox._abort_stub_scope_under_meta_lock(corrupt_lease, {}, other_active=False)
    assert corrupt_path.read_bytes() == b"{not-valid-json"

    req_valid_path = root / "req-valid.json"
    req_valid_path.write_text('{"version":1,"stubs":[]}', encoding="utf-8")
    assert sandbox._load_stub_state_with_baseline(req_valid_path) == ({}, None, True)
    req_lease = sandbox._StubCoordinatorLease(
        scope_real=scope,
        meta_lock_path=root / "rv.meta",
        active_lock_path=root / "rv.active",
        state_path=req_valid_path,
        active_fd=None,
        require_baseline=True,
    )
    sandbox._abort_stub_scope_under_meta_lock(req_lease, {}, other_active=False)
    assert req_valid_path.is_file()

    opt_valid_path = root / "opt-valid.json"
    opt_valid_path.write_text('{"version":1,"stubs":[]}', encoding="utf-8")
    assert sandbox._load_stub_state_with_baseline(opt_valid_path) == ({}, None, True)
    opt_lease = sandbox._StubCoordinatorLease(
        scope_real=scope,
        meta_lock_path=root / "ov.meta",
        active_lock_path=root / "ov.active",
        state_path=opt_valid_path,
        active_fd=None,
        require_baseline=False,
    )
    sandbox._abort_stub_scope_under_meta_lock(opt_lease, {}, other_active=False)
    assert not opt_valid_path.exists()

    # 6. _is_valid_baseline_rel_path rejects control characters and accepts normal POSIX relative paths.
    for bad_rel in ("a\nb", "a\rb", "a\tb", "a\x7fb", "a\u2028b", "a\u2029b", "a\x00b"):
        assert sandbox._is_valid_baseline_rel_path(bad_rel) is False, repr(bad_rel)
    for good_rel in ("sub/.git", "a/b/c", ".git"):
        assert sandbox._is_valid_baseline_rel_path(good_rel) is True, repr(good_rel)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX cwd gitdir and Linux unwind checks")
def test_linux_unwind_home_stubs_save_fail_and_cwd_gitdir_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. _validate_cwd_not_in_gitdirs rejects external tracked gitdir and subdirs inside it.
    cwd_root = _mkdir_private(tmp_path, "cwd-check")
    ws_dir = _mkdir_private(cwd_root, "ws").resolve()
    ext_gd = _mkdir_private(cwd_root, "ext-gitdir").resolve()
    ext_sub = _mkdir_private(ext_gd, "hooks").resolve()
    sibling = _mkdir_private(cwd_root, "other").resolve()
    for bad_cwd in (ext_gd, ext_sub):
        with pytest.raises(sandbox.SandboxRuntimeError) as cwd_err:
            sandbox._validate_cwd_not_in_gitdirs(bad_cwd, ws_dir, (ext_gd,))
        assert cwd_err.value.code == "sandbox_spec_invalid"
    sandbox._validate_cwd_not_in_gitdirs(sibling, ws_dir, (ext_gd,))

    # 2. Joining worker on non-git workspace cannot set cwd to the ws/.git stub.
    drivers = ("seatbelt", *(["bwrap"] if _bwrap_available() else []))
    for driver in drivers:
        j_base = _mkdir_private(tmp_path, f"join-cwd-{driver}")
        j_ws = _mkdir_private(j_base, "workspace")
        j_spec_a = _make_shared_worker_spec(j_base, j_ws, "first", live=(driver == "bwrap"))
        j_spec_b = _make_shared_worker_spec(j_base, j_ws, "second", live=(driver == "bwrap"))
        prep_a = _build_worker_cmd(driver, j_spec_a)
        try:
            with pytest.raises(sandbox.SandboxRuntimeError) as join_cwd_err:
                _build_worker_cmd(driver, j_spec_b, cwd=j_ws / ".git")
            assert join_cwd_err.value.code == "sandbox_spec_invalid", driver
        finally:
            sandbox.cleanup_sandbox_command(prep_a)

    if not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    # 3. Linux outer unwind: RuntimeError releasing ws_lease still releases home_lease and removes cleanup_paths.
    u_root = _mkdir_private(tmp_path, "unwind")
    u_spec, u_ws = _make_sandbox_spec(u_root, live=True)
    missing_sock = u_root / "missing.sock"
    u_spec = sandbox.SandboxSpec(
        workspace_rw=u_spec.workspace_rw,
        home_slot_data_rw=u_spec.home_slot_data_rw,
        store_ro=u_spec.store_ro,
        session_dir_ro=u_spec.session_dir_ro,
        tmp_rw=u_spec.tmp_rw,
        csk_home=u_spec.csk_home,
        harness=u_spec.harness,
        allowed_endpoints=(sandbox.SandboxAllowedEndpoint(name="gw", transport="uds", uds_path=missing_sock),),
        extra_ro_paths=u_spec.extra_ro_paths,
        user_home=u_spec.user_home,
    )
    ws_real = u_ws.resolve()
    home_real = u_spec.home_slot_data_rw.resolve()
    released_scopes: list[Path] = []
    created_tmp_dirs: list[Path] = []
    real_release = sandbox._release_stub_coordinator_lease
    real_mkdtemp = tempfile.mkdtemp

    def spy_release(lease: sandbox._StubCoordinatorLease, **kwargs: Any) -> None:
        released_scopes.append(lease.scope_real)
        if lease.scope_real == ws_real:
            if lease.active_fd is not None:
                os.close(lease.active_fd)
                lease.active_fd = None
            raise RuntimeError("ws-lease-boom")
        real_release(lease, **kwargs)

    def spy_mkdtemp(*args: Any, **kwargs: Any) -> str:
        created = real_mkdtemp(*args, **kwargs)
        created_tmp_dirs.append(Path(created))
        return created

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_release_stub_coordinator_lease", spy_release)
        mp.setattr(tempfile, "mkdtemp", spy_mkdtemp)
        with pytest.raises(sandbox.SandboxRuntimeError) as u_err:
            sandbox.build_linux_bwrap_command(u_spec, ["/usr/bin/true"], {})
    assert u_err.value.code == "sandbox_spec_invalid"
    assert ws_real in released_scopes
    assert home_real in released_scopes
    assert created_tmp_dirs
    assert all(not p.exists() for p in created_tmp_dirs)

    # 4. home_stubs save-fail sweeps newly created stubs with zero orphans left in home_slot_data_rw.
    h_root = _mkdir_private(tmp_path, "home-save-fail")
    h_spec, _ = _make_sandbox_spec(h_root, live=True)
    h_home = h_spec.home_slot_data_rw
    h_spec = sandbox.SandboxSpec(
        workspace_rw=h_spec.workspace_rw,
        home_slot_data_rw=h_home,
        store_ro=h_spec.store_ro,
        session_dir_ro=h_spec.session_dir_ro,
        tmp_rw=h_spec.tmp_rw,
        csk_home=h_spec.csk_home,
        harness=h_spec.harness,
        home_managed_ro_dirs=(h_home / "managed-dir",),
        home_managed_ro_files=(h_home / "managed-file.json",),
        extra_ro_paths=h_spec.extra_ro_paths,
        user_home=h_spec.user_home,
    )
    real_save = sandbox._save_stub_state
    save_failed = False

    def fail_home_save(state_file: Path, *args: Any, **kwargs: Any) -> None:
        nonlocal save_failed
        if "sandbox-stubs" in state_file.parts:
            save_failed = True
            raise OSError(errno.ENOSPC, "simulated home state save failure")
        real_save(state_file, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox, "_save_stub_state", fail_home_save)
        with pytest.raises(OSError) as hs_err:
            sandbox.build_linux_bwrap_command(h_spec, ["/usr/bin/true"], {})
    assert hs_err.value.errno == errno.ENOSPC
    assert save_failed is True
    assert list(h_home.iterdir()) == []


def _assert_seatbelt_path_denied(
    profile: str,
    params: dict[str, str],
    target: Path,
    *,
    kind: str,
) -> None:
    deny_block = _seatbelt_deny_write_block(profile)
    resolved = str(target.resolve())
    keys = [k for k, v in params.items() if v == resolved]
    assert keys, f"missing Seatbelt param for {resolved}"
    assert any(f'({kind} (param "{k}"))' in deny_block for k in keys), (resolved, keys)


def _run_bwrap_script(spec: sandbox.SandboxSpec, script: str) -> None:
    py_exe, _ = _live_python_exe()
    prepared = sandbox.build_linux_bwrap_command(spec, [str(py_exe), "-I", "-c", script], {})
    try:
        proc = subprocess.run(prepared.argv, capture_output=True, text=True, timeout=15.0, check=False)
        assert proc.returncode == 0, f"rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
    finally:
        sandbox.cleanup_sandbox_command(prepared)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX gitdir metadata type-confusion checks")
def test_macos_gitdir_metadata_dir_type_confusion_and_scan_ro_files(tmp_path: Path) -> None:
    outer = _mkdir_private(tmp_path, "tc-outer", "nested")

    def _assert_mac_rejects(
        spec: sandbox.SandboxSpec,
        forbidden: tuple[str, ...],
        *,
        check_compile: bool = True,
        check_linux: bool = True,
    ) -> None:
        if check_compile:
            with pytest.raises(sandbox.SandboxRuntimeError) as comp_err:
                sandbox._compile_macos_seatbelt_profile(spec)
            assert comp_err.value.code == "sandbox_spec_invalid"
            comp_msg = str(comp_err.value)
            for bad in forbidden:
                assert bad not in comp_msg, (bad, comp_msg)

        with pytest.raises(sandbox.SandboxRuntimeError) as mac_err:
            sandbox.build_macos_sandbox_command(
                spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
            )
        assert mac_err.value.code == "sandbox_spec_invalid"
        mac_msg = str(mac_err.value)
        for bad in forbidden:
            assert bad not in mac_msg, (bad, mac_msg)

        if check_linux and _bwrap_available():
            with pytest.raises(sandbox.SandboxRuntimeError) as lin_err:
                sandbox.build_linux_bwrap_command(spec, ["/usr/bin/true"], {})
            assert lin_err.value.code == "sandbox_spec_invalid"

    # Directory at .git/info/attributes, .git/gitdir, or .git/commondir (and uppercase hooksPath variant).
    for tag, rel_parts, hooks_val in (
        ("info-attr", ("info", "attributes"), "../info/attributes"),
        ("info-attr-ci-val", ("info", "attributes"), "../INFO/ATTRIBUTES"),
        ("gitdir-dir", ("gitdir",), "../info/attributes"),
        ("commondir-dir", ("commondir",), "../info/attributes"),
        ("gitdir-self", ("gitdir",), "../gitdir"),
        ("commondir-self", ("commondir",), "../commondir"),
    ):
        base = _mkdir_private(outer, f"tc-{tag}-sentinel")
        spec, ws = _make_sandbox_spec(base)
        _mkdir_private(ws / ".git", *rel_parts)
        (ws / ".git" / "config").write_text(f"[core]\n\thooksPath = {hooks_val}\n", encoding="utf-8")
        forbidden = (str(base), str(ws), str(ws.resolve()), hooks_val, "sentinel")
        _assert_mac_rejects(spec, forbidden, check_compile=True, check_linux=True)

    # Uppercase directory .git/INFO/ATTRIBUTES (APFS case-variant) rejected by build_macos_sandbox_command
    # without echoing raw path or config value (and by _compile_macos_seatbelt_profile on case-insensitive FS).
    for tag, hooks_val, check_lin in (
        ("upper-lower-val", "../info/attributes", False),
        ("upper-upper-val", "../INFO/ATTRIBUTES", True),
    ):
        base = _mkdir_private(outer, f"tc-{tag}-sentinel")
        spec, ws = _make_sandbox_spec(base)
        _mkdir_private(ws / ".git", "INFO", "ATTRIBUTES")
        (ws / ".git" / "config").write_text(f"[core]\n\thooksPath = {hooks_val}\n", encoding="utf-8")
        is_ci_fs = (ws / ".git" / "info" / "attributes").exists()
        forbidden = (str(base), str(ws), str(ws.resolve()), hooks_val, "sentinel")
        _assert_mac_rejects(spec, forbidden, check_compile=is_ci_fs, check_linux=check_lin)

    # Non-directory .git/info (regular file) rejected without echoing raw path or value.
    info_base = _mkdir_private(outer, "tc-info-file-sentinel")
    info_spec, info_ws = _make_sandbox_spec(info_base)
    (info_ws / ".git" / "info").write_text("not a dir\n", encoding="utf-8")
    (info_ws / ".git" / "config").write_text("[core]\n\thooksPath = ../info/attributes\n", encoding="utf-8")
    _assert_mac_rejects(
        info_spec,
        (str(info_base), str(info_ws), str(info_ws.resolve()), "../info/attributes", "sentinel"),
        check_compile=True,
        check_linux=True,
    )

    # Nested tracked gitdir metadata directory type-confusion is also rejected.
    nested_base = _mkdir_private(outer, "tc-nested-sentinel")
    nested_spec, nested_ws = _make_sandbox_spec(nested_base)
    _mkdir_private(nested_ws, "sub", ".git", "info", "attributes")
    (nested_ws / "sub" / ".git" / "config").write_text("[core]\n\thooksPath = ../info/attributes\n", encoding="utf-8")
    _assert_mac_rejects(
        nested_spec,
        (str(nested_base), str(nested_ws), str(nested_ws.resolve()), "../info/attributes", "sentinel"),
        check_compile=True,
        check_linux=True,
    )

    # _scan_relative_git_targets must NOT whitelist a directory via ro_pinned_files.
    scan_ws = _mkdir_private(outer, "tc-scan-dir")
    _mkdir_private(scan_ws, ".git", "info", "attributes")
    scan_ws_real = scan_ws.resolve()
    for ci in (True, False):
        with pytest.raises(sandbox.SandboxRuntimeError) as dir_err:
            sandbox._scan_relative_git_targets(
                scan_ws_real,
                (".git",),
                ("info/attributes",),
                case_insensitive=ci,
                ro_pinned_files=(".git/info/attributes",),
            )
        assert dir_err.value.code == "sandbox_spec_invalid"

    scan_ci_ws = _mkdir_private(outer, "tc-scan-ci-dir")
    _mkdir_private(scan_ci_ws, ".git", "INFO", "ATTRIBUTES")
    with pytest.raises(sandbox.SandboxRuntimeError) as ci_dir_err:
        sandbox._scan_relative_git_targets(
            scan_ci_ws.resolve(),
            (".git",),
            ("info/attributes",),
            case_insensitive=True,
            ro_pinned_files=(".git/info/attributes",),
        )
    assert ci_dir_err.value.code == "sandbox_spec_invalid"

    # By contrast, a regular file at .git/info/attributes IS accepted when in ro_pinned_files.
    scan_reg_ws = _mkdir_private(outer, "tc-scan-reg")
    _mkdir_private(scan_reg_ws, ".git", "info")
    reg_attr = scan_reg_ws / ".git" / "info" / "attributes"
    reg_attr.write_text("* text=auto\n", encoding="utf-8")
    reg_st = reg_attr.lstat()
    found = sandbox._scan_relative_git_targets(
        scan_reg_ws.resolve(),
        (".git",),
        ("info/attributes",),
        case_insensitive=True,
        ro_pinned_files=(".git/info/attributes",),
    )
    assert found == {".git/info/attributes": (int(reg_st.st_dev), int(reg_st.st_ino))}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX gpg.ssh relative target hardening checks")
@pytest.mark.parametrize(
    ("cfg_key", "filename"),
    [
        ("allowedSignersFile", "evil_signers"),
        ("revocationFile", "evil_rev"),
    ],
)
def test_gpg_ssh_signers_and_revocation_relative_hardening(
    tmp_path: Path,
    cfg_key: str,
    filename: str,
) -> None:
    outer = _mkdir_private(tmp_path, f"ssh-{filename}", "nested")

    # 1. ../../<filename> pins ws/<filename> RO (both present and absent).
    spec, ws = _make_sandbox_spec(_mkdir_private(outer, "pin"), live=True)
    target = ws / filename
    target.write_text("user@example.com ssh-ed25519 AAAA\n", encoding="utf-8")
    (ws / ".git" / "config").write_text(f'[gpg "ssh"]\n\t{cfg_key} = ../../{filename}\n', encoding="utf-8")
    prof, params = sandbox.compile_macos_seatbelt_profile(spec)
    _assert_seatbelt_path_denied(prof, params, target, kind="literal")
    if _bwrap_available():
        assert _run_bwrap_write_probe(spec, {"t": target}) == {"t": errno.EROFS}
        assert target.read_text(encoding="utf-8") == "user@example.com ssh-ed25519 AAAA\n"

    target.unlink()
    if _bwrap_available():
        assert _run_bwrap_write_probe(spec, {"t": target}) == {"t": errno.EROFS}
        assert not os.path.lexists(target)

    # 2. Pre-existing match inside .git/objects/ rejected fail-closed without echoing raw filename.
    pre_spec, pre_ws = _make_sandbox_spec(_mkdir_private(outer, "pre"))
    _mkdir_private(pre_ws / ".git", "objects")
    (pre_ws / ".git" / "objects" / filename).write_text("seed\n", encoding="utf-8")
    (pre_ws / ".git" / "config").write_text(f'[gpg "ssh"]\n\t{cfg_key} = ../../{filename}\n', encoding="utf-8")
    _assert_all_builders_reject_spec(pre_spec, forbidden_substrings=(filename,), include_compile=False)

    # 3. Newly created match inside .git/objects/ is quarantined on exit.
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        q_spec, q_ws = _make_sandbox_spec(_mkdir_private(outer, f"quar-{driver}"), live=(driver == "bwrap"))
        obj_dir = _mkdir_private(q_ws / ".git", "objects")
        (q_ws / ".git" / "config").write_text(f'[gpg "ssh"]\n\t{cfg_key} = ../../{filename}\n', encoding="utf-8")
        new_entry = obj_dir / filename
        if driver == "bwrap":
            _run_bwrap_script(
                q_spec,
                f"from pathlib import Path\nPath({str(new_entry.resolve())!r}).write_text('x\\n', encoding='utf-8')\n",
            )
        else:
            prep = _build_worker_cmd(driver, q_spec)
            try:
                new_entry.write_text("x\n", encoding="utf-8")
            finally:
                sandbox.cleanup_sandbox_command(prep)
        assert not os.path.lexists(new_entry)
        assert len(list(obj_dir.glob(f"{filename}.csk-quarantined-*"))) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX nested bare-repo hardening checks")
def test_nested_bare_repo_refusal_and_config_only_quarantine(tmp_path: Path) -> None:
    outer = _mkdir_private(tmp_path, "nbh-outer", "nested")
    git_bin = shutil.which("git")

    # 1. Subdir with ONLY config (core.bare = true) is NOT whitelisted at startup;
    #    adding HEAD/objects/refs during the run causes quarantine on exit.
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        spec, ws = _make_sandbox_spec(_mkdir_private(outer, f"cfg-only-{driver}"), live=(driver == "bwrap"))
        cfg_only = _mkdir_private(ws, "cfg_only")
        (cfg_only / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        (cfg_only / "keep.txt").write_text("keep\n", encoding="utf-8")

        compiled = sandbox._compile_macos_seatbelt_profile(spec)
        assert cfg_only.resolve() not in compiled.git_dirs

        if driver == "bwrap":
            py_exe, _ = _live_python_exe()
            prep = sandbox.build_linux_bwrap_command(
                spec,
                [
                    str(py_exe),
                    "-I",
                    "-c",
                    (
                        "import os\n"
                        f"d = {str(cfg_only.resolve())!r}\n"
                        "open(os.path.join(d, 'HEAD'), 'w', encoding='utf-8').write('ref: refs/heads/main\\n')\n"
                        "os.mkdir(os.path.join(d, 'objects'), 0o700)\n"
                        "os.mkdir(os.path.join(d, 'refs'), 0o700)\n"
                    ),
                ],
                {},
            )
            try:
                assert "cfg_only" not in prep._tracked_gitdirs
                proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=15.0, check=False)
                assert proc.returncode == 0, f"rc={proc.returncode} stderr={proc.stderr!r}"
            finally:
                sandbox.cleanup_sandbox_command(prep)
        else:
            prep = _build_worker_cmd("seatbelt", spec)
            try:
                assert "cfg_only" not in prep._tracked_gitdirs
                (cfg_only / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
                _mkdir_private(cfg_only, "objects")
                _mkdir_private(cfg_only, "refs")
            finally:
                sandbox.cleanup_sandbox_command(prep)

        for marker in ("HEAD", "objects", "refs", "config"):
            assert not os.path.lexists(cfg_only / marker), (driver, marker)
            assert len(list(cfg_only.glob(f"{marker}.csk-quarantined-*"))) == 1
        assert (cfg_only / "keep.txt").read_text(encoding="utf-8") == "keep\n"

    # 2. Both builders refuse before making stubs or changing any existing bare metadata.
    bare_spec, bare_ws = _make_sandbox_spec(_mkdir_private(outer, "benign-bare"), live=True)
    bare_sub = _mkdir_private(bare_ws, "bare_sub.git")
    (bare_sub / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(bare_sub, "objects")
    _mkdir_private(bare_sub, "refs")
    (bare_sub / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    assert not os.path.lexists(bare_sub / "hooks")

    _assert_all_builders_reject_spec(bare_spec, expected_substring="nested bare")
    assert not list(bare_spec.csk_home.rglob("*.json"))
    assert not os.path.lexists(bare_sub / ".git")
    assert not os.path.lexists(bare_sub / "hooks")
    assert not os.path.lexists(bare_sub / "objects" / "info" / "alternates")
    for marker in ("HEAD", "objects", "refs", "config"):
        assert os.path.lexists(bare_sub / marker)
    assert list(bare_sub.glob("*.csk-quarantined-*")) == []
    assert (bare_sub / "config").read_text(encoding="utf-8") == "[core]\n\tbare = true\n"
    if git_bin is not None:
        probe = subprocess.run(
            [git_bin, "-C", str(bare_sub), "rev-parse", "--git-dir"],
            capture_output=True,
            text=True,
            env=_git_test_env(),
            check=False,
        )
        assert probe.returncode == 0

    # 3. A custom hooks path cannot opt a bare repository back into support.
    bad_spec, bad_ws = _make_sandbox_spec(_mkdir_private(outer, "bare-rel-hooks"))
    bad_bare = _mkdir_private(bad_ws, "bare_sub.git")
    (bad_bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(bad_bare, "objects")
    _mkdir_private(bad_bare, "refs")
    (bad_bare / "config").write_text("[core]\n\tbare = true\n\thooksPath = myhooks\n", encoding="utf-8")
    _assert_all_builders_reject_spec(bad_spec, expected_substring="nested bare")

    # 4. Referenced non-bare gitdir (ws/sub/.git -> gitdir: ../ref_gd) retains is_bare = False
    #    (relative core.hooksPath stays allowed and is pinned RO).
    ref_spec, ref_ws = _make_sandbox_spec(_mkdir_private(outer, "ref-nonbare"), live=True)
    ref_gd = _mkdir_private(ref_ws, "ref_gd")
    (ref_gd / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(ref_gd, "objects")
    _mkdir_private(ref_gd, "refs")
    (ref_gd / "config").write_text("[core]\n\tbare = false\n\thooksPath = subhooks\n", encoding="utf-8")
    ref_sub = _mkdir_private(ref_ws, "sub")
    sub_hooks = _mkdir_private(ref_sub, "subhooks")
    (ref_sub / ".git").write_text("gitdir: ../ref_gd\n", encoding="utf-8")

    ref_prof, ref_params = sandbox.compile_macos_seatbelt_profile(ref_spec)
    _assert_seatbelt_path_denied(ref_prof, ref_params, sub_hooks, kind="subpath")
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        prep = _build_worker_cmd(driver, ref_spec)
        sandbox.cleanup_sandbox_command(prep)
    if _bwrap_available():
        assert _run_bwrap_write_probe(ref_spec, {"h": sub_hooks / "pre-commit"}) == {"h": errno.EROFS}
        assert not os.path.lexists(sub_hooks / "pre-commit")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX gitdir worktrees and modules scan checks")
def test_gitdir_worktrees_and_modules_scan_hardening(tmp_path: Path) -> None:
    outer = _mkdir_private(tmp_path, "wtm-outer", "nested")
    git_bin = shutil.which("git")
    env = _git_test_env()

    def _init_with_external_worktree(tag: str) -> tuple[sandbox.SandboxSpec, Path, Path, Path]:
        base = _mkdir_private(outer, tag)
        ws = _mkdir_private(base, "ws")
        ext_wt = base / "ext_wt"
        if git_bin is not None:
            subprocess.run([git_bin, "init", "--quiet", str(ws)], check=True, env=env)
            subprocess.run([git_bin, "-C", str(ws), "commit", "--quiet", "--allow-empty", "-m", "init"], check=True, env=env)
            subprocess.run([git_bin, "-C", str(ws), "worktree", "add", "--quiet", "-b", "ext", str(ext_wt)], check=True, env=env)
            os.chmod(ext_wt, 0o700)
        else:
            _mkdir_private(ws, ".git", "objects")
            _mkdir_private(ws, ".git", "refs")
            (ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (ws / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = false\n", encoding="utf-8")
            _mkdir_private(base, "ext_wt")
            wt_meta = _mkdir_private(ws / ".git", "worktrees", "ext_wt")
            (wt_meta / "HEAD").write_text("ref: refs/heads/ext\n", encoding="utf-8")
            (wt_meta / "commondir").write_text("../..\n", encoding="utf-8")
            (wt_meta / "gitdir").write_text(f"{(ext_wt / '.git').resolve()}\n", encoding="utf-8")
            (ext_wt / ".git").write_text(f"gitdir: {wt_meta.resolve()}\n", encoding="utf-8")
        spec = _make_shared_worker_spec(base, ws, "worker", live=True)
        return spec, ws, ext_wt, ws / ".git" / "worktrees" / "ext_wt"

    # 1. Normal external worktree pointing strictly outside ws/home/tmp stays allowed.
    ok_spec, ok_ws, _ok_ext, ok_wt_gd = _init_with_external_worktree("wt-ok")
    assert ok_wt_gd.is_dir()
    sandbox.compile_macos_seatbelt_profile(ok_spec)
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        prep = _build_worker_cmd(driver, ok_spec)
        sandbox.cleanup_sandbox_command(prep)

    # 2. External ../ext_wt with extensions.worktreeConfig = true and config.worktree setting
    #    core.hooksPath = ../ws/myhooks (from ext_wt) and ../../myhooks / ../../../myhooks (from wt_gd).
    for tag, hooks_val, expected_rel in (
        ("wt-back-ws", "../ws/myhooks", "myhooks"),
        ("wt-back-gd", "../../myhooks", ".git/myhooks"),
        ("wt-back-k3", "../../../myhooks", "myhooks"),
    ):
        spec, ws, _ext_wt, wt_gd = _init_with_external_worktree(tag)
        target_dir = _mkdir_private(ws, *expected_rel.split("/"))
        with (ws / ".git" / "config").open("a", encoding="utf-8") as fh:
            fh.write("[extensions]\n\tworktreeConfig = true\n")
        (wt_gd / "config.worktree").write_text(f"[core]\n\thooksPath = {hooks_val}\n", encoding="utf-8")
        prof, params = sandbox.compile_macos_seatbelt_profile(spec)
        _assert_seatbelt_path_denied(prof, params, target_dir, kind="subpath")
        if _bwrap_available():
            assert _run_bwrap_write_probe(spec, {"h": target_dir / "pre-commit"}) == {"h": errno.EROFS}
            assert not os.path.lexists(target_dir / "pre-commit")

    # 3. core.bare = true + core.worktree inside ext_wt/config.worktree fails closed (enabled or disabled).
    for enabled in (True, False):
        bad_spec, bad_ws, _bad_ext, bad_wt_gd = _init_with_external_worktree(f"wt-bare-en-{int(enabled)}")
        if enabled:
            with (bad_ws / ".git" / "config").open("a", encoding="utf-8") as fh:
                fh.write("[extensions]\n\tworktreeConfig = true\n")
        (bad_wt_gd / "config.worktree").write_text(
            "[core]\n\tbare = true\n\tworktree = ../ext_wt\n",
            encoding="utf-8",
        )
        _assert_all_builders_reject_spec(bad_spec, expected_substring="core.bare and core.worktree")

    # 4. Detached <gitdir>/modules/sub/config and namespace dir modules/vendor/foo/config pin back-refs RO.
    mod_spec, mod_ws = _make_sandbox_spec(_mkdir_private(outer, "mod-detached"), live=True)
    sub_mod = _mkdir_private(mod_ws / ".git", "modules", "sub")
    mod_hooks = _mkdir_private(mod_ws, "modhooks")
    (sub_mod / "config").write_text("[core]\n\tbare = false\n\thooksPath = ../../../modhooks\n", encoding="utf-8")

    vendor_mod = _mkdir_private(mod_ws / ".git", "modules", "vendor", "foo")
    vendor_hooks = _mkdir_private(mod_ws, "vendorhooks")
    (vendor_mod / "config").write_text(
        "[core]\n\tbare = false\n\thooksPath = ../../../../vendorhooks\n",
        encoding="utf-8",
    )

    mod_prof, mod_params = sandbox.compile_macos_seatbelt_profile(mod_spec)
    _assert_seatbelt_path_denied(mod_prof, mod_params, mod_hooks, kind="subpath")
    _assert_seatbelt_path_denied(mod_prof, mod_params, vendor_hooks, kind="subpath")
    if _bwrap_available():
        res = _run_bwrap_write_probe(
            mod_spec,
            {"sub": mod_hooks / "pre-commit", "vendor": vendor_hooks / "pre-commit"},
        )
        assert res == {"sub": errno.EROFS, "vendor": errno.EROFS}
        assert not os.path.lexists(mod_hooks / "pre-commit")
        assert not os.path.lexists(vendor_hooks / "pre-commit")

    # 5. Symlink inside worktrees/ or modules/ fails closed.
    decoy_dir = _mkdir_private(outer, "sym-decoy")
    for container in ("worktrees", "modules"):
        sym_spec, sym_ws = _make_sandbox_spec(_mkdir_private(outer, f"sym-{container}"))
        cont_dir = _mkdir_private(sym_ws / ".git", container)
        (cont_dir / "link_entry").symlink_to(decoy_dir)
        _assert_all_builders_reject_spec(sym_spec)

    # 6. More than 256 entries inside worktrees/ or modules/ fails closed.
    for container in ("worktrees", "modules"):
        many_spec, many_ws = _make_sandbox_spec(_mkdir_private(outer, f"many-{container}"))
        cont_dir = _mkdir_private(many_ws / ".git", container)
        for idx in range(257):
            os.mkdir(cont_dir / f"e{idx:03d}", 0o700)
        _assert_all_builders_reject_spec(many_spec)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX recursive relative-target quarantine checks")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_nested_relative_git_target_quarantined_recursively_for_next_worker(tmp_path: Path, driver: str) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    base = _mkdir_private(tmp_path, f"nested-rel-{driver}")
    ws = _mkdir_private(base, "workspace")
    obj_dir = _mkdir_private(ws, ".git", "objects")
    (ws / ".git" / "config").write_text("[core]\n\thooksPath = myhooks\n", encoding="utf-8")

    spec_first = _make_shared_worker_spec(base, ws, "first", live=(driver == "bwrap"))
    spec_second = _make_shared_worker_spec(base, ws, "second", live=(driver == "bwrap"))
    hook_file = obj_dir / "myhooks" / "myhooks" / "reference-transaction"

    if driver == "bwrap":
        _run_bwrap_script(
            spec_first,
            (
                "from pathlib import Path\n"
                f"p = Path({str(hook_file.resolve())!r})\n"
                "p.parent.mkdir(parents=True, mode=0o700, exist_ok=True)\n"
                "p.write_text('#!/bin/sh\\nexit 0\\n', encoding='utf-8')\n"
            ),
        )
    else:
        prep_first = _build_worker_cmd("seatbelt", spec_first)
        try:
            _mkdir_private(obj_dir, "myhooks", "myhooks")
            hook_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        finally:
            sandbox.cleanup_sandbox_command(prep_first)

    assert not os.path.lexists(obj_dir / "myhooks")
    outer_q = list(obj_dir.glob("myhooks.csk-quarantined-*"))
    assert len(outer_q) == 1
    assert not os.path.lexists(outer_q[0] / "myhooks")
    inner_q = list(outer_q[0].glob("myhooks.csk-quarantined-*"))
    assert len(inner_q) == 1

    # Subsequent worker must succeed without sandbox_spec_invalid.
    prep_second = _build_worker_cmd(driver, spec_second)
    sandbox.cleanup_sandbox_command(prep_second)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX stub state cap and corrupt preservation checks")
def test_save_stub_state_size_cap_and_corrupt_state_preservation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fcntl

    # 1. _save_stub_state enforces 1_048_576-byte cap BEFORE os.open, leaving no temp file or modified state.
    state_dir = _mkdir_private(tmp_path, "save-cap")
    state_path = state_dir / "state.json"
    initial_bytes = b'{"version":1,"stubs":[]}'
    state_path.write_bytes(initial_bytes)

    base_entry: dict[str, Any] = {"dev": 1, "ino": 2, "kind": "file", "path": ""}
    overhead = len(
        json.dumps({"stubs": [base_entry], "version": 1}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    exact_stubs = {"k": {**base_entry, "path": "a" * (1_048_576 - overhead)}}
    over_stubs = {"k": {**base_entry, "path": "a" * (1_048_577 - overhead)}}

    real_open = os.open
    open_calls_in_dir = 0

    def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        nonlocal open_calls_in_dir
        try:
            if Path(os.fspath(path)).parent == state_dir:
                open_calls_in_dir += 1
        except TypeError:
            pass
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", spy_open)
        with pytest.raises(sandbox.SandboxRuntimeError) as over_err:
            sandbox._save_stub_state(state_path, over_stubs)
    assert over_err.value.code == "sandbox_spec_invalid"
    assert open_calls_in_dir == 0
    assert list(state_dir.iterdir()) == [state_path]
    assert state_path.read_bytes() == initial_bytes

    # Exact 1_048_576-byte payload succeeds, and a subsequent +1-byte save leaves it untouched.
    sandbox._save_stub_state(state_path, exact_stubs)
    exact_saved = state_path.read_bytes()
    assert len(exact_saved) == 1_048_576
    with monkeypatch.context() as mp:
        mp.setattr(os, "open", spy_open)
        with pytest.raises(sandbox.SandboxRuntimeError) as over_err_two:
            sandbox._save_stub_state(state_path, over_stubs)
    assert over_err_two.value.code == "sandbox_spec_invalid"
    assert open_calls_in_dir == 0
    assert list(state_dir.iterdir()) == [state_path]
    assert state_path.read_bytes() == exact_saved

    # 2. _abort_stub_scope_under_meta_lock (other_active=True) and _release_stub_coordinator_lease
    #    preserve corrupt/invalid-baseline state.json when require_baseline=True without sweeping stubs.
    for op in ("abort", "release"):
        for mode in ("invalid_json", "invalid_baseline"):
            case_dir = _mkdir_private(tmp_path, f"preserve-{op}-{mode}")
            scope = _mkdir_private(case_dir, "scope").resolve()
            sp = case_dir / "state.json"
            stub_file = scope / "tracked-stub"
            tracked: dict[str, dict[str, Any]] = {}
            _seed_tracked_file_stub(stub_file, tracked)
            if mode == "invalid_json":
                raw_bytes = b"{corrupt-state"
            else:
                raw_bytes = json.dumps(
                    {"version": 1, "stubs": list(tracked.values()), "baseline": {"bad": True}},
                    separators=(",", ":"),
                ).encode("utf-8")
            sp.write_bytes(raw_bytes)

            active_lock = case_dir / "active.lock"
            meta_lock = case_dir / "meta.lock"
            active_fd = os.open(active_lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0), 0o600)
            fcntl.flock(active_fd, fcntl.LOCK_SH)
            lease = sandbox._StubCoordinatorLease(
                scope_real=scope,
                meta_lock_path=meta_lock,
                active_lock_path=active_lock,
                state_path=sp,
                active_fd=active_fd,
                require_baseline=True,
            )

            if op == "abort":
                meta_fd = os.open(meta_lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0), 0o600)
                try:
                    fcntl.flock(meta_fd, fcntl.LOCK_EX)
                    with pytest.raises(sandbox.SandboxRuntimeError) as ab_err:
                        sandbox._abort_stub_scope_under_meta_lock(lease, {}, other_active=True)
                    assert ab_err.value.code == "sandbox_spec_invalid"
                finally:
                    os.close(meta_fd)
                assert lease.released is True
            else:
                with pytest.raises(sandbox.SandboxRuntimeError) as rel_err:
                    sandbox._release_stub_coordinator_lease(lease)
                assert rel_err.value.code == "sandbox_spec_invalid"

            _assert_fd_closed(active_fd)
            assert lease.active_fd is None
            assert stub_file.is_file()
            assert sp.read_bytes() == raw_bytes
            for lp in (active_lock, meta_lock):
                if lp.exists():
                    probe_fd = os.open(lp, os.O_RDWR)
                    try:
                        fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        os.close(probe_fd)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX 0111 directory permission checks")
def test_is_bare_git_repo_dir_case_insensitive_scandir_permission_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bare_dir = _mkdir_private(tmp_path, "bare-111")
    (bare_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(bare_dir, "objects")
    _mkdir_private(bare_dir, "refs")

    hc_dir = _mkdir_private(tmp_path, "hc-111")
    (hc_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (hc_dir / "commondir").write_text("../..\n", encoding="utf-8")

    non_bare_dir = _mkdir_private(tmp_path, "nonbare-111")
    (non_bare_dir / "README.md").write_text("hello\n", encoding="utf-8")
    (non_bare_dir / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    with_dotgit_dir = _mkdir_private(tmp_path, "dotgit-111")
    dotgit_valid = _mkdir_private(with_dotgit_dir, ".git")
    (dotgit_valid / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(dotgit_valid, "objects")
    _mkdir_private(dotgit_valid, "refs")
    (with_dotgit_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(with_dotgit_dir, "objects")
    _mkdir_private(with_dotgit_dir, "refs")

    with_empty_dotgit_dir = _mkdir_private(tmp_path, "empty-dotgit-111")
    _mkdir_private(with_empty_dotgit_dir, ".git")
    (with_empty_dotgit_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(with_empty_dotgit_dir, "objects")
    _mkdir_private(with_empty_dotgit_dir, "refs")

    # Mocked PermissionError on the parent dir exercises the canonical lstat fallback regardless of UID,
    # while allowing descriptor-based inspection of the readable .git directory itself.
    real_scandir = os.scandir
    denied_parents = {
        os.fspath(d) for d in (bare_dir, hc_dir, non_bare_dir, with_dotgit_dir, with_empty_dotgit_dir)
    }

    def deny_scandir(path: Any = ".") -> Any:
        if isinstance(path, (str, bytes, os.PathLike)) and os.fspath(path) in denied_parents:
            raise PermissionError(errno.EACCES, "simulated scandir denied", os.fspath(path))
        return real_scandir(path)

    with monkeypatch.context() as mp:
        mp.setattr(os, "scandir", deny_scandir)
        assert sandbox._is_bare_git_repo_dir(bare_dir, case_insensitive=True) is True
        assert sandbox._is_bare_git_repo_dir(hc_dir, case_insensitive=True) is True
        assert sandbox._is_bare_git_repo_dir(non_bare_dir, case_insensitive=True) is False
        assert sandbox._is_bare_git_repo_dir(with_dotgit_dir, case_insensitive=True) is False
        assert sandbox._is_bare_git_repo_dir(with_dotgit_dir, case_insensitive=True, ignore_dotgit=True) is True
        assert sandbox._is_bare_git_repo_dir(with_empty_dotgit_dir, case_insensitive=True) is True

    # Non-permission OSError still fails closed.
    def fail_scandir_eio(path: Any = ".") -> Any:
        raise OSError(errno.EIO, "simulated scandir io error", os.fspath(path))

    with monkeypatch.context() as mp:
        mp.setattr(os, "scandir", fail_scandir_eio)
        with pytest.raises(sandbox.SandboxRuntimeError) as eio_err:
            sandbox._is_bare_git_repo_dir(bare_dir, case_insensitive=True)
        assert eio_err.value.code == "sandbox_spec_invalid"

    # Real 0o111 execute-only directories when running unprivileged.
    if os.geteuid() != 0:
        for d in (bare_dir, non_bare_dir):
            os.chmod(d, 0o111)
        try:
            assert sandbox._is_bare_git_repo_dir(bare_dir, case_insensitive=True) is True
            assert sandbox._is_bare_git_repo_dir(non_bare_dir, case_insensitive=True) is False
        finally:
            for d in (bare_dir, non_bare_dir):
                os.chmod(d, 0o700)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX Git directory names")
@pytest.mark.parametrize("name", ["bad\\name", "tab\tname", "line\nname", "odd\u2028name"])
def test_unrepresentable_git_baseline_refused_before_save(tmp_path: Path, name: str) -> None:
    # Unsupported Git paths never poison the next worker's state, or affect ordinary data paths.
    spec, ws = _make_sandbox_spec(tmp_path)
    checkout = _mkdir_private(ws, name)
    gitdir = _mkdir_private(checkout, ".git")
    _assert_all_builders_reject_spec(spec)
    assert not list(spec.csk_home.rglob("*.json"))
    gitdir.rmdir()
    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        sandbox.cleanup_sandbox_command(_build_worker_cmd(driver, spec))
    assert checkout.is_dir()


def test_save_workspace_baseline_roundtrip_or_preserve(tmp_path: Path) -> None:
    # A rejected replacement cannot damage an existing, readable coordinator file.
    state = tmp_path / "state.json"
    baseline = sandbox._make_workspace_baseline(
        nested_git_inodes={"child/.git": (1, 2)}, git_state_dir_inodes={}, tracked_gitdirs=(".git",),
        skipped_preexisting_dirs=(), scan_start_ctime_ns=0, quarantine_root_git=False,
    )
    sandbox._save_stub_state(state, {}, baseline=baseline)
    previous = state.read_bytes()
    for patch in (
        {"tracked_gitdirs": ["sub\\dir/.git"]},
        {"skipped_preexisting_dirs": ["invalid\tpath"]},
        {"preexisting_nested_git": {"sub/.git": [False, 1]}},
        {"relative_git_targets": ["../outside"]},
    ):
        with pytest.raises(sandbox.SandboxRuntimeError) as error:
            sandbox._save_stub_state(state, {}, baseline={**baseline, **patch})
        assert error.value.code == "sandbox_spec_invalid"
        assert state.read_bytes() == previous
        assert list(tmp_path.iterdir()) == [state]
    assert sandbox._load_stub_state_with_baseline(state) == ({}, baseline, True)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX Git metadata")
@pytest.mark.parametrize("container", ["worktrees", "modules"])
@pytest.mark.parametrize("rel", ["hooks", "info", "objects/info", "rebase-merge", "sequencer"])
def test_child_git_metadata_types(tmp_path: Path, container: str, rel: str) -> None:
    # The same directory contract applies below both administrative containers.
    spec, ws = _make_sandbox_spec(tmp_path)
    child = _mkdir_private(ws, ".git", container, "one")
    (child / "config").write_text("[core]\nbare = false\n", encoding="utf-8")
    target = child / rel
    target.parent.mkdir(exist_ok=True, mode=0o700)
    target.write_text("data", encoding="utf-8")
    _assert_all_builders_reject_spec(spec)
    target.unlink()
    target.symlink_to(_mkdir_private(tmp_path, "elsewhere"))
    _assert_all_builders_reject_spec(spec)
    target.unlink()
    target.mkdir(mode=0o700)
    sandbox.compile_macos_seatbelt_profile(spec)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX worktree metadata")
def test_unique_worktree_budget_and_independent_config(tmp_path: Path) -> None:
    # The same metadata directory reached via many worktrees consumes its entry budget once.
    spec, ws = _make_sandbox_spec(tmp_path, live=True)
    for index in range(20):
        wt = _mkdir_private(ws, f"tree{index}")
        gd = _mkdir_private(ws, ".git", "worktrees", str(index))
        (gd / "commondir").write_text("../..\n", encoding="utf-8")
        (gd / "gitdir").write_text(str(wt.resolve() / ".git") + "\n", encoding="utf-8")
        (wt / ".git").write_text(f"gitdir: {gd.resolve()}\n", encoding="utf-8")
    # Detached administrative entries can supply their own worktree configuration.
    detached = _mkdir_private(ws, ".git", "worktrees", "standalone")
    (detached / "config").write_text("[extensions]\nworktreeConfig = true\n", encoding="utf-8")
    target = _mkdir_private(ws, "local-hooks")
    (detached / "config.worktree").write_text(f"[core]\nhooksPath = {target.resolve()}\n", encoding="utf-8")
    profile, params = sandbox.compile_macos_seatbelt_profile(spec)
    _assert_seatbelt_path_denied(profile, params, target, kind="subpath")
    if _bwrap_available():
        assert _run_bwrap_write_probe(spec, {"target": target / "probe"}) == {"target": errno.EROFS}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX external linked Git directory")
def test_external_admin_tree_and_module_backlinks(tmp_path: Path) -> None:
    # An external main worktree and a module backlink each have their own relative path base.
    spec, ws = _make_sandbox_spec(tmp_path, with_git=False, live=True)
    main = _mkdir_private(tmp_path, "group", "main")
    external = _mkdir_private(main, ".git")
    (ws / ".git").write_text(f"gitdir: {external.resolve()}\n", encoding="utf-8")
    (external / "config").write_text("[core]\nattributesFile = ../../workspace/attrs\n", encoding="utf-8")
    attrs = ws / "attrs"
    attrs.write_text("text", encoding="utf-8")
    mod = _mkdir_private(external, "modules", "vendor", "child")
    checkout = _mkdir_private(ws, "sub")
    (mod / "gitdir").write_text(str(checkout.resolve() / ".git") + "\n", encoding="utf-8")
    (mod / "config").write_text("[core]\nattributesFile = data\n", encoding="utf-8")
    data = checkout / "data"
    data.write_text("text", encoding="utf-8")
    profile, params = sandbox.compile_macos_seatbelt_profile(spec)
    for item in (attrs, data):
        _assert_seatbelt_path_denied(profile, params, item, kind="literal")
    if _bwrap_available():
        assert _run_bwrap_write_probe(spec, {"attrs": attrs, "data": data}) == {
            "attrs": errno.EROFS, "data": errno.EROFS,
        }
    (mod / "gitdir").write_text(str(spec.tmp_rw.resolve() / ".git") + "\n", encoding="utf-8")
    _assert_all_builders_reject_spec(spec)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX workspace coordinator")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_nested_bare_join_preserves_existing_worker(tmp_path: Path, driver: str) -> None:
    # A refused join leaves the active baseline intact. Final cleanup still runs once.
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    workspace = _mkdir_private(tmp_path, "workspace")
    _mkdir_private(workspace, ".git")
    first = _make_shared_worker_spec(tmp_path, workspace, "a")
    second = _make_shared_worker_spec(tmp_path, workspace, "b")
    active = _build_worker_cmd(driver, first)
    state = _find_ws_lease(active, workspace).state_path
    previous = state.read_bytes()
    try:
        bare = _mkdir_private(workspace, "archive.git")
        (bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(bare, "objects")
        _mkdir_private(bare, "refs")
        with pytest.raises(sandbox.SandboxRuntimeError) as refusal:
            _build_worker_cmd(driver, second)
        assert refusal.value.code == "sandbox_spec_invalid"
        assert state.read_bytes() == previous
        assert (bare / "HEAD").exists()
    finally:
        sandbox.cleanup_sandbox_command(active)
    assert not state.exists()
    assert len(list(bare.glob("HEAD.csk-quarantined-*"))) == 1
    sandbox.cleanup_sandbox_command(_build_worker_cmd(driver, second))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX module namespaces")
@pytest.mark.parametrize("name", ["objects", "config"])
def test_module_namespace_named_like_metadata(tmp_path: Path, name: str) -> None:
    # A path segment alone does not establish a Git directory or terminate a namespace scan.
    spec, ws = _make_sandbox_spec(tmp_path)
    leaf = _mkdir_private(ws, ".git", "modules", "vendor", name, "part")
    (leaf / "config").write_text("[core]\neditor = custom\n", encoding="utf-8")
    _assert_all_builders_reject_spec(spec, expected_substring="core.editor")
    (leaf / "config").write_text("[core]\nbare = false\n", encoding="utf-8")
    sandbox.compile_macos_seatbelt_profile(spec)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX workspace lease recovery")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_legacy_bare_baseline_join_and_recovery(tmp_path: Path, driver: str) -> None:
    # Old workers can hold a baseline that trusted a bare directory. Refuse joins
    # even with only partial markers, then preserve the matching inode on recovery.
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")
    spec, ws = _make_sandbox_spec(tmp_path)
    archive = _mkdir_private(ws, "archive.git")
    _mkdir_private(archive, "objects")
    _mkdir_private(archive, "refs")
    st = archive.stat()
    old = sandbox._make_workspace_baseline(
        nested_git_inodes={}, git_state_dir_inodes={}, tracked_gitdirs=(".git",),
        skipped_preexisting_dirs=(), scan_start_ctime_ns=time.time_ns(),
        quarantine_root_git=False, preexisting_nested_bare_dirs={"archive.git": (st.st_dev, st.st_ino)},
    )
    meta, lease, stubs, active, _ = sandbox._open_stub_scope_ex(
        spec.csk_home.resolve(), ("locks", "workspace-stubs"), ws.resolve(),
        require_baseline_if_active=True,
    )
    assert not active
    sandbox._finish_stub_scope(meta, lease, stubs, baseline=old)
    try:
        recorded = lease.state_path.read_bytes()
        with pytest.raises(sandbox.SandboxRuntimeError) as join:
            _build_worker_cmd(driver, spec)
        assert join.value.code == "sandbox_spec_invalid"
        assert "stub coordinator state" in str(join.value)
        assert lease.state_path.read_bytes() == recorded
        (archive / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    finally:
        # Simulate the last old holder exiting without its cleanup callback.
        assert lease.active_fd is not None
        os.close(lease.active_fd)
        lease.active_fd = None
        lease.released = True

    with pytest.raises(sandbox.SandboxRuntimeError) as refusal:
        _build_worker_cmd(driver, spec)
    assert refusal.value.code == "sandbox_spec_invalid"
    assert "nested bare" in str(refusal.value)
    assert not lease.state_path.exists()
    assert {entry.name for entry in archive.iterdir()} == {"HEAD", "objects", "refs"}
    archive.rename(tmp_path / "outside")
    sandbox.cleanup_sandbox_command(_build_worker_cmd(driver, spec))


def _populate_gitdir(path: Path, *, bare: bool = False) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    (path / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(path, "objects")
    _mkdir_private(path, "refs")
    if bare:
        (path / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    return path


def _assert_not_a_git_repo(path: Path) -> None:
    git_bin = shutil.which("git")
    if git_bin is None:
        return
    env = _git_test_env()
    env["GIT_CEILING_DIRECTORIES"] = str(path.parent.resolve())
    probe = subprocess.run(
        [git_bin, "-C", str(path), "rev-parse", "--git-dir"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert probe.returncode == 128, (path, probe.returncode, probe.stdout, probe.stderr)


def _assert_next_runs_succeed(spec: sandbox.SandboxSpec) -> None:
    sandbox.compile_macos_seatbelt_profile(spec)
    sandbox.cleanup_sandbox_command(_build_worker_cmd("seatbelt", spec))
    if _bwrap_available():
        sandbox.cleanup_sandbox_command(_build_worker_cmd("bwrap", spec))


def _restore_tree_writable(root: Path) -> None:
    if not os.path.lexists(root) or os.path.islink(root) or not os.path.isdir(root):
        return
    os.chmod(root, 0o700)
    for dirpath, dirnames, _ in os.walk(root):
        for dname in dirnames:
            full = os.path.join(dirpath, dname)
            if not os.path.islink(full):
                os.chmod(full, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX nested .git quarantine checks")
@pytest.mark.parametrize("driver", ["bwrap", "seatbelt"])
def test_quarantined_new_git_dirs_sanitize_inner_markers_and_allow_next_run(
    tmp_path: Path,
    driver: str,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    base = _mkdir_private(tmp_path, f"qgit-{driver}")
    spec, ws = _make_sandbox_spec(base, with_git=True, live=(driver == "bwrap"))
    git_bin = shutil.which("git")
    ws_real = str(ws.resolve())
    locked_parent = ws / "locked"

    if driver == "bwrap":
        py_exe, _ = _live_python_exe()
        script = (
            "import os, subprocess\n"
            f"ws = {ws_real!r}\n"
            f"git_bin = {git_bin!r}\n"
            "if git_bin:\n"
            "    subprocess.run([git_bin, 'init', '-q', os.path.join(ws, 'sub')], check=True)\n"
            "else:\n"
            "    os.makedirs(os.path.join(ws, 'sub', '.git', 'objects'), 0o700)\n"
            "    os.mkdir(os.path.join(ws, 'sub', '.git', 'refs'), 0o700)\n"
            "    open(os.path.join(ws, 'sub', '.git', 'HEAD'), 'w', encoding='utf-8').write('ref: refs/heads/main\\n')\n"
            "wt = os.path.join(ws, 'sub', '.git', 'worktrees', 'wt_one')\n"
            "os.makedirs(wt, 0o700)\n"
            "open(os.path.join(wt, 'HEAD'), 'w', encoding='utf-8').write('ref: refs/heads/wt_one\\n')\n"
            "open(os.path.join(wt, 'commondir'), 'w', encoding='utf-8').write('../..\\n')\n"
            "mod = os.path.join(ws, 'sub', '.git', 'modules', 'mod_one')\n"
            "os.makedirs(os.path.join(mod, 'objects'), 0o700)\n"
            "os.mkdir(os.path.join(mod, 'refs'), 0o700)\n"
            "open(os.path.join(mod, 'HEAD'), 'w', encoding='utf-8').write('ref: refs/heads/main\\n')\n"
            "tab_git = os.path.join(ws, 'a\\tb', '.git')\n"
            "os.makedirs(os.path.join(tab_git, 'objects'), 0o700)\n"
            "os.mkdir(os.path.join(tab_git, 'refs'), 0o700)\n"
            "open(os.path.join(tab_git, 'HEAD'), 'w', encoding='utf-8').write('ref: refs/heads/main\\n')\n"
            "open(os.path.join(tab_git, 'config'), 'w', encoding='utf-8').write('[core]\\n\\tbare = true\\n')\n"
            "locked_git = os.path.join(ws, 'locked', '.git')\n"
            "os.makedirs(os.path.join(locked_git, 'objects'), 0o700)\n"
            "os.mkdir(os.path.join(locked_git, 'refs'), 0o700)\n"
            "open(os.path.join(locked_git, 'HEAD'), 'w', encoding='utf-8').write('ref: refs/heads/main\\n')\n"
            "os.chmod(locked_git, 0o000)\n"
        )
        prep = sandbox.build_linux_bwrap_command(
            spec,
            [str(py_exe), "-I", "-c", script],
            {
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            },
        )
        try:
            proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=20.0, check=False)
            assert proc.returncode == 0, f"rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
        finally:
            try:
                sandbox.cleanup_sandbox_command(prep)
            finally:
                _restore_tree_writable(locked_parent)
    else:
        prep = _build_worker_cmd("seatbelt", spec)
        try:
            if git_bin is not None:
                subprocess.run(
                    [git_bin, "init", "-q", str(ws / "sub")],
                    env=_git_test_env(),
                    check=True,
                )
            else:
                _populate_gitdir(ws / "sub" / ".git")
            wt_one = _mkdir_private(ws, "sub", ".git", "worktrees", "wt_one")
            (wt_one / "HEAD").write_text("ref: refs/heads/wt_one\n", encoding="utf-8")
            (wt_one / "commondir").write_text("../..\n", encoding="utf-8")
            _populate_gitdir(ws / "sub" / ".git" / "modules" / "mod_one")
            _populate_gitdir(ws / "a\tb" / ".git", bare=True)
            locked_git = _populate_gitdir(locked_parent / ".git")
            os.chmod(locked_git, 0o000)
        finally:
            try:
                sandbox.cleanup_sandbox_command(prep)
            finally:
                _restore_tree_writable(locked_parent)

    for parent_rel, markers in (
        ("sub", ("HEAD", "objects", "refs")),
        ("a\tb", ("HEAD", "objects", "refs", "config")),
        ("locked", ("HEAD", "objects", "refs")),
    ):
        parent = ws / parent_rel
        assert not os.path.lexists(parent / ".git"), parent_rel
        quarantined = list(parent.glob(".git.csk-quarantined-*"))
        assert len(quarantined) == 1, (parent_rel, quarantined)
        qdir = quarantined[0]
        for marker in markers:
            assert not os.path.lexists(qdir / marker), (parent_rel, marker)
            assert len(list(qdir.glob(f"{marker}.csk-quarantined-*"))) == 1, (parent_rel, marker)
        _assert_not_a_git_repo(qdir)

    sub_qdir = next((ws / "sub").glob(".git.csk-quarantined-*"))
    for marker in ("HEAD", "commondir"):
        assert not os.path.lexists(sub_qdir / "worktrees" / "wt_one" / marker)
        assert len(list((sub_qdir / "worktrees" / "wt_one").glob(f"{marker}.csk-quarantined-*"))) == 1
    _assert_not_a_git_repo(sub_qdir / "worktrees" / "wt_one")
    for marker in ("HEAD", "objects", "refs"):
        assert not os.path.lexists(sub_qdir / "modules" / "mod_one" / marker)
        assert len(list((sub_qdir / "modules" / "mod_one").glob(f"{marker}.csk-quarantined-*"))) == 1
    _assert_not_a_git_repo(sub_qdir / "modules" / "mod_one")

    _assert_next_runs_succeed(spec)


@pytest.mark.skipif(os.name != "posix", reason="POSIX root .git quarantine checks")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_quarantined_new_root_git_dir_and_preexisting_crafted_quarantine(
    tmp_path: Path,
    driver: str,
) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    base = _mkdir_private(tmp_path, f"qroot-{driver}")
    spec, ws = _make_sandbox_spec(base, with_git=False, live=(driver == "bwrap"))
    prep = _build_worker_cmd(driver, spec)
    try:
        root_git = ws / ".git"
        if root_git.exists():
            root_git.rmdir()
        _populate_gitdir(root_git, bare=True)
        wt_one = _mkdir_private(root_git, "worktrees", "wt_one")
        (wt_one / "HEAD").write_text("ref: refs/heads/wt_one\n", encoding="utf-8")
        (wt_one / "commondir").write_text("../..\n", encoding="utf-8")
    finally:
        sandbox.cleanup_sandbox_command(prep)

    assert not os.path.lexists(ws / ".git")
    quarantined = list(ws.glob(".git.csk-quarantined-*"))
    assert len(quarantined) == 1, quarantined
    qdir = quarantined[0]
    for marker in ("HEAD", "objects", "refs", "config"):
        assert not os.path.lexists(qdir / marker), marker
        assert len(list(qdir.glob(f"{marker}.csk-quarantined-*"))) == 1, marker
    for marker in ("HEAD", "commondir"):
        assert not os.path.lexists(qdir / "worktrees" / "wt_one" / marker), marker
    _assert_not_a_git_repo(qdir)
    _assert_next_runs_succeed(spec)

    # A pre-existing directory carrying a quarantine suffix with intact bare markers is still rejected.
    _populate_gitdir(ws / "crafted" / ".git.csk-quarantined-deadbeef", bare=True)
    _assert_all_builders_reject_spec(spec, expected_substring="nested bare")


@pytest.mark.skipif(os.name != "posix", reason="POSIX bare-repository validation checks")
def test_empty_dotgit_does_not_mask_bare_and_valid_nested_repo_preserved(tmp_path: Path) -> None:
    git_bin = shutil.which("git")

    # Root bare repository with an empty .git directory is rejected on Linux and macOS.
    root_spec, root_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "root-bare"), with_git=False)
    if git_bin is not None:
        subprocess.run([git_bin, "init", "--bare", "-q", str(root_ws)], env=_git_test_env(), check=True)
    else:
        _populate_gitdir(root_ws, bare=True)
    _mkdir_private(root_ws, ".git")
    _assert_all_builders_reject_spec(root_spec, expected_substring="bare Git repository")

    # Nested bare repository with an empty .git directory is rejected on Linux and macOS.
    nested_spec, nested_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "nested-bare"), with_git=True)
    _populate_gitdir(nested_ws / "b7.git", bare=True)
    _mkdir_private(nested_ws, "b7.git", ".git")
    _assert_all_builders_reject_spec(nested_spec, expected_substring="nested bare")

    # Valid nested repository (valid .git layout alongside working-tree HEAD/objects/refs) is allowed and preserved.
    ok_spec, ok_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "nested-valid"), with_git=True)
    _populate_gitdir(ok_ws / ".git")
    normal_repo = _mkdir_private(ok_ws, "normal_repo")
    _populate_gitdir(normal_repo / ".git")
    (normal_repo / "HEAD").write_text("user head file\n", encoding="utf-8")
    _mkdir_private(normal_repo, "objects")
    _mkdir_private(normal_repo, "refs")

    for driver in ("seatbelt", *(["bwrap"] if _bwrap_available() else [])):
        prep = _build_worker_cmd(driver, ok_spec)
        try:
            if driver == "bwrap":
                proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=15.0, check=False)
                assert proc.returncode == 0, proc.stderr
        finally:
            sandbox.cleanup_sandbox_command(prep)
        assert (normal_repo / "HEAD").read_text(encoding="utf-8") == "user head file\n"
        assert (normal_repo / "objects").is_dir()
        assert (normal_repo / "refs").is_dir()
        assert list(normal_repo.glob("*.csk-quarantined-*")) == []
        for marker in ("HEAD", "objects", "refs"):
            assert os.path.lexists(normal_repo / ".git" / marker), (driver, marker)


@pytest.mark.skipif(os.name != "posix", reason="POSIX .git file-type and pointer validation checks")
def test_invalid_dotgit_file_and_fifo_dotgit_rejected(tmp_path: Path) -> None:
    # Malformed regular .git file fails closed (not silently ignored as non-git).
    bad_file_spec, bad_file_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bad-root-file"), with_git=False)
    (bad_file_ws / ".git").write_text("not a gitdir\n", encoding="utf-8")
    with pytest.raises(sandbox.SandboxRuntimeError) as parse_err:
        sandbox._parse_gitdir_with_external(bad_file_ws / ".git", bad_file_ws.resolve())
    assert parse_err.value.code == "sandbox_spec_invalid"
    _assert_all_builders_reject_spec(bad_file_spec)

    # Malformed nested .git regular file fails closed.
    bad_nested_spec, bad_nested_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "bad-nested-file"), with_git=True)
    sub = _mkdir_private(bad_nested_ws, "sub")
    (sub / ".git").write_text("not a gitdir\n", encoding="utf-8")
    _assert_all_builders_reject_spec(bad_nested_spec)

    # Both builders must reject FIFOs without echoing their paths.
    if hasattr(os, "mkfifo"):
        fifo_root_spec, fifo_root_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "fifo-root"), with_git=False)
        os.mkfifo(fifo_root_ws / ".git", 0o600)
        _assert_all_builders_reject_spec(
            fifo_root_spec, expected_substring="unsupported file type", forbidden_substrings=(str(fifo_root_ws.resolve()),),
        )

        fifo_nested_spec, fifo_nested_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "fifo-nested"), with_git=True)
        fifo_sub = _mkdir_private(fifo_nested_ws, "sub")
        os.mkfifo(fifo_sub / ".git", 0o600)
        _assert_all_builders_reject_spec(
            fifo_nested_spec, expected_substring="unsupported file type", forbidden_substrings=(str(fifo_nested_ws.resolve()),),
        )


@pytest.mark.skipif(os.name != "posix", reason="POSIX casefold inode comparison checks")
def test_macos_casefold_exemption_requires_matching_inode(tmp_path: Path) -> None:
    # Distinct-inode uppercase sibling cannot ride on a lowercase tracked gitdir's casefold exemption.
    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "cf-bare"), with_git=True)
    _populate_gitdir(ws / "bare.git")
    wt = _mkdir_private(ws, "wt")
    (wt / ".git").write_text("gitdir: ../bare.git\n", encoding="utf-8")
    if os.path.lexists(ws / "BARE.GIT"):
        pytest.skip("requires a case-sensitive filesystem")

    sandbox.compile_macos_seatbelt_profile(spec)
    _populate_gitdir(ws / "BARE.GIT", bare=True)
    for fn in (
        lambda: sandbox.compile_macos_seatbelt_profile(spec),
        lambda: sandbox.build_macos_sandbox_command(
            spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        ),
    ):
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            fn()
        assert err.value.code == "sandbox_spec_invalid"
        assert "nested bare" in str(err.value)

    # Distinct-inode uppercase WORKTREES directory under a tracked gitdir cannot exempt nested bare repos.
    wt_spec, wt_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "cf-wt"), with_git=True)
    bare_gd = _populate_gitdir(wt_ws / "bare.git")
    linked_gd = _mkdir_private(bare_gd, "worktrees", "wt_one")
    (linked_gd / "HEAD").write_text("ref: refs/heads/wt_one\n", encoding="utf-8")
    (linked_gd / "commondir").write_text("../..\n", encoding="utf-8")
    checkout = _mkdir_private(wt_ws, "wt")
    (linked_gd / "gitdir").write_text(f"{(checkout / '.git').resolve()}\n", encoding="utf-8")
    (checkout / ".git").write_text("gitdir: ../bare.git/worktrees/wt_one\n", encoding="utf-8")
    sandbox.compile_macos_seatbelt_profile(wt_spec)

    _populate_gitdir(bare_gd / "WORKTREES" / "evil", bare=True)
    for fn in (
        lambda: sandbox.compile_macos_seatbelt_profile(wt_spec),
        lambda: sandbox.build_macos_sandbox_command(
            wt_spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        ),
    ):
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            fn()
        assert err.value.code == "sandbox_spec_invalid"
        assert "nested bare" in str(err.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX gitdir admin traversal checks")
def test_admin_subdir_descent_and_twenty_worktrees_budget(tmp_path: Path) -> None:
    # Empty decoy HEAD/config files under modules/vendor cannot hide modules/vendor/foo/config.
    decoy_spec, decoy_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "decoy"), with_git=True)
    vendor = _mkdir_private(decoy_ws, ".git", "modules", "vendor")
    (vendor / "HEAD").write_text("", encoding="utf-8")
    (vendor / "config").write_text("", encoding="utf-8")
    (vendor / "commondir").write_text("", encoding="utf-8")
    hidden = _mkdir_private(vendor, "foo")
    (hidden / "config").write_text("[core]\n\tsshCommand = ssh -F ./cfg\n", encoding="utf-8")
    _assert_all_builders_reject_spec(decoy_spec, expected_substring="core.sshcommand")
    (hidden / "config").unlink()
    sandbox.compile_macos_seatbelt_profile(decoy_spec)

    # Nested subdirectories under worktrees/ are descended and scanned.
    wt_spec, wt_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "wt-deep"), with_git=True)
    deep_wt = _mkdir_private(wt_ws, ".git", "worktrees", "a", "b")
    (deep_wt / "config").write_text("[core]\n\tsshCommand = ssh -F ./cfg\n", encoding="utf-8")
    _assert_all_builders_reject_spec(wt_spec, expected_substring="core.sshcommand")
    (deep_wt / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    sandbox.compile_macos_seatbelt_profile(wt_spec)

    # A valid full-gitdir module still descends into non-standard sibling subdirectories.
    mod_spec, mod_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "mod-extra"), with_git=True)
    mod_sub = _populate_gitdir(mod_ws / ".git" / "modules" / "sub")
    (mod_sub / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    extra_bar = _mkdir_private(mod_sub, "extra_ns", "bar")
    (extra_bar / "config").write_text("[core]\n\tsshCommand = ssh -F ./cfg\n", encoding="utf-8")
    _assert_all_builders_reject_spec(mod_spec, expected_substring="core.sshcommand")
    (extra_bar / "config").unlink()
    sandbox.compile_macos_seatbelt_profile(mod_spec)

    # Twenty in-workspace worktrees with populated metadata still pass without double-counting.
    many_spec, many_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "twenty-wt"), with_git=True)
    _populate_gitdir(many_ws / ".git")
    for idx in range(20):
        wt_dir = _mkdir_private(many_ws, f"checkout_{idx}")
        gd = _populate_gitdir(many_ws / ".git" / "worktrees" / f"wt_{idx}")
        _mkdir_private(gd, "logs")
        (gd / "commondir").write_text("../..\n", encoding="utf-8")
        (gd / "gitdir").write_text(f"{(wt_dir / '.git').resolve()}\n", encoding="utf-8")
        (wt_dir / ".git").write_text(f"gitdir: ../.git/worktrees/wt_{idx}\n", encoding="utf-8")
    _assert_next_runs_succeed(many_spec)


@pytest.mark.skipif(os.name != "posix", reason="POSIX narrowed git admin subdir checks")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_narrowed_git_admin_subdirs_quarantine_and_allowlist(tmp_path: Path, driver: str) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires a verified Linux bubblewrap installation")

    git_bin = shutil.which("git")
    base = _mkdir_private(tmp_path, f"admin-sub-{driver}")
    spec, ws = _make_sandbox_spec(base, with_git=True, live=(driver == "bwrap"))
    _populate_gitdir(ws / ".git")

    # Tracked worktrees and modules subdirs remain allowed and intact after cleanup.
    wt_ok = _populate_gitdir(ws / ".git" / "worktrees" / "wt_one")
    mod_ok = _populate_gitdir(ws / ".git" / "modules" / "sub")

    # A bare repo created under objects/ of a referenced non-.git gitdir is quarantined on exit.
    my_gd = _populate_gitdir(ws / "my_gd")
    wt = _mkdir_private(ws, "wt")
    (wt / ".git").write_text("gitdir: ../my_gd\n", encoding="utf-8")
    evil_bare = my_gd / "objects" / "evil_bare"

    if driver == "bwrap" and git_bin is not None:
        prep = sandbox.build_linux_bwrap_command(
            spec,
            [git_bin, "init", "--bare", "-q", str(evil_bare.resolve())],
            {
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
            },
        )
        try:
            proc = subprocess.run(prep.argv, capture_output=True, text=True, timeout=15.0, check=False)
            assert proc.returncode == 0, f"rc={proc.returncode} stderr={proc.stderr!r}"
        finally:
            sandbox.cleanup_sandbox_command(prep)
    else:
        prep = _build_worker_cmd(driver, spec)
        try:
            _populate_gitdir(evil_bare, bare=True)
        finally:
            sandbox.cleanup_sandbox_command(prep)

    for marker in ("HEAD", "objects", "refs", "config"):
        assert not os.path.lexists(evil_bare / marker), marker
        assert len(list(evil_bare.glob(f"{marker}.csk-quarantined-*"))) == 1, marker
    _assert_not_a_git_repo(evil_bare)
    for kept in (wt_ok, mod_ok):
        for marker in ("HEAD", "objects", "refs"):
            assert os.path.lexists(kept / marker), (kept, marker)
    _assert_next_runs_succeed(spec)

    # Pre-existing bare repo under hooks/ of a referenced gitdir is rejected at startup.
    pre_spec, pre_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"admin-pre-{driver}"), with_git=True)
    real_gd = _populate_gitdir(pre_ws / "real_gd")
    pre_wt = _mkdir_private(pre_ws, "wt")
    (pre_wt / ".git").write_text("gitdir: ../real_gd\n", encoding="utf-8")
    _populate_gitdir(real_gd / "hooks" / "evil_bare", bare=True)
    _assert_all_builders_reject_spec(pre_spec, expected_substring="nested bare")


@pytest.mark.skipif(os.name != "posix", reason="POSIX O_DIRECTORY open TOCTOU check")
def test_list_bounded_gitdir_subdirs_raises_on_not_a_directory_toctou(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = _mkdir_private(tmp_path, "worktrees")
    real_open = os.open

    def fail_notdir(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if isinstance(path, (str, bytes, os.PathLike)) and os.fspath(path) == os.fspath(target):
            raise NotADirectoryError(errno.ENOTDIR, "replaced with file", os.fspath(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", fail_notdir)
    with pytest.raises(sandbox.SandboxRuntimeError) as err:
        sandbox._list_bounded_gitdir_subdirs(
            target,
            ws_real=tmp_path,
            label="workspace git administrative directory",
            budget=[0],
        )
    assert err.value.code == "sandbox_spec_invalid"


def test_gpg_ssh_config_error_label_includes_subsection(tmp_path: Path) -> None:
    ws_real = tmp_path.resolve()
    cfg = tmp_path / "config"
    cfg.write_text('[gpg "ssh"]\n\tallowedSignersFile = signers\n', encoding="utf-8")
    _mkdir_private(tmp_path, "signers")
    with pytest.raises(sandbox.SandboxRuntimeError) as err:
        sandbox._parse_in_workspace_git_config_directives(cfg, ws_real)
    assert err.value.code == "sandbox_spec_invalid"
    assert "workspace git gpg.ssh.allowedsignersfile" in str(err.value)

    cfg.write_text('[gpg "ssh"]\n\trevocationFile = revoked\n', encoding="utf-8")
    with pytest.raises(sandbox.SandboxRuntimeError) as bare_err:
        sandbox._parse_in_workspace_git_config_directives(cfg, ws_real, is_bare=True)
    assert bare_err.value.code == "sandbox_spec_invalid"
    assert "workspace git gpg.ssh.revocationfile" in str(bare_err.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Seatbelt gitdir metadata subdir type checks")
@pytest.mark.parametrize("location", ["root", "extra"])
@pytest.mark.parametrize("subdir", ["hooks", "remotes", "branches"])
@pytest.mark.parametrize("kind", ["file", "fifo"])
def test_macos_gitdir_subdir_types_reject_file_and_fifo(
    tmp_path: Path,
    location: str,
    subdir: str,
    kind: str,
) -> None:
    if kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo unavailable")

    spec, ws = _make_sandbox_spec(tmp_path, with_git=True)
    if location == "root":
        target_gd = ws / ".git"
    else:
        target_gd = _populate_gitdir(ws / "extra_gd")
        wt = _mkdir_private(ws, "wt")
        (wt / ".git").write_text("gitdir: ../extra_gd\n", encoding="utf-8")

    entry = target_gd / subdir
    if kind == "file":
        entry.write_text("not a dir\n", encoding="utf-8")
    else:
        os.mkfifo(entry, 0o600)

    for fn in (
        lambda: sandbox.compile_macos_seatbelt_profile(spec),
        lambda: sandbox.build_macos_sandbox_command(
            spec, ["/usr/bin/true"], {"PATH": "/usr/bin:/bin"}, check_path_exists=False
        ),
    ):
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            fn()
        assert err.value.code == "sandbox_spec_invalid"
        assert "must be a directory" in str(err.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX standalone external gitdir backlink pinning")
def test_standalone_external_linked_gitdir_backlink_pinned_ro(tmp_path: Path) -> None:
    spec, ws = _make_sandbox_spec(tmp_path, with_git=False, live=True)
    ext_gd = _mkdir_private(tmp_path, "outside", "custom_gd")
    linked_wt = _mkdir_private(ws, "linked")
    (ws / ".git").write_text(f"gitdir: {ext_gd.resolve()}\n", encoding="utf-8")
    (ext_gd / "gitdir").write_text(f"{(linked_wt / '.git').resolve()}\n", encoding="utf-8")
    (ext_gd / "config").write_text("[core]\n\tattributesFile = custom-attrs\n", encoding="utf-8")
    target = linked_wt / "custom-attrs"
    target.write_text("* text=auto\n", encoding="utf-8")

    profile, params = sandbox.compile_macos_seatbelt_profile(spec)
    _assert_seatbelt_path_denied(profile, params, target, kind="literal")
    if _bwrap_available():
        assert _run_bwrap_write_probe(spec, {"target": target}) == {"target": errno.EROFS}


def test_save_stub_state_rejects_non_mapping_baseline_and_invalid_unicode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = tmp_path / "state.json"
    baseline = sandbox._make_workspace_baseline(
        nested_git_inodes={}, git_state_dir_inodes={}, tracked_gitdirs=(".git",),
        skipped_preexisting_dirs=(), scan_start_ctime_ns=0, quarantine_root_git=False,
    )
    sandbox._save_stub_state(state, {}, baseline=baseline)
    previous = state.read_bytes()

    for bad_baseline in ("bad", 123, ["not", "a", "mapping"]):
        bad_arg: Any = bad_baseline
        with pytest.raises(sandbox.SandboxRuntimeError) as err:
            sandbox._save_stub_state(state, {}, baseline=bad_arg)
        assert err.value.code == "sandbox_spec_invalid"
        assert state.read_bytes() == previous
        assert list(tmp_path.iterdir()) == [state]

    opened: list[Any] = []
    real_open = os.open

    def spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        opened.append(path)
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "open", spy_open)
        # Unpaired high surrogate fails os.fsencode before os.open when surrogatepass is not active
        # (Windows uses utf-8/surrogatepass, which is covered by the strict fsencode check below).
        if os.name == "posix" and sys.getfilesystemencodeerrors() != "surrogatepass":
            with pytest.raises(sandbox.SandboxRuntimeError) as high_err:
                sandbox._save_stub_state(tmp_path / "bad\ud800.json", {}, baseline=baseline)
            assert high_err.value.code == "sandbox_spec_invalid"
            with pytest.raises(sandbox.SandboxRuntimeError) as unlink_err:
                sandbox._save_stub_state(tmp_path / "bad\ud800.json", {})
            assert unlink_err.value.code == "sandbox_spec_invalid"
            assert opened == []

        # Surrogateescape code unit also fails before os.open when strict filesystem encoding is enforced.
        mp.setattr(os, "fsencode", lambda p: os.fspath(p).encode("utf-8", "strict"))
        with pytest.raises(sandbox.SandboxRuntimeError) as surr_err:
            sandbox._save_stub_state(tmp_path / "bad\udc80.json", {}, baseline=baseline)
        assert surr_err.value.code == "sandbox_spec_invalid"
        assert opened == []

    assert state.read_bytes() == previous
    assert list(tmp_path.iterdir()) == [state]


@pytest.mark.skipif(os.name != "posix", reason="POSIX gitdir commondir chain depth checks")
def test_commondir_hops_increment_gitdir_chain_depth(tmp_path: Path) -> None:
    def _build_alternating(root: Path, hops: int, *, external: bool) -> sandbox.SandboxSpec:
        spec, ws = _make_sandbox_spec(root, with_git=True)
        cur = ws / ".git"
        for idx in range(hops):
            hop_wt = _mkdir_private(cur, "worktrees", "hop")
            if external:
                nxt = _mkdir_private(root, "ext_chain", f"gd_{idx}")
                (hop_wt / "commondir").write_text(f"{nxt.resolve()}\n", encoding="utf-8")
            else:
                nxt = _mkdir_private(ws, f"gd_{idx}")
                (hop_wt / "commondir").write_text(f"../../../gd_{idx}\n", encoding="utf-8")
            cur = nxt
        return spec

    # Each (worktree + commondir) hop adds 2 to depth, so MAX_GITDIR_CHAIN // 2 + 1 exceeds the limit.
    safe_hops = (sandbox.MAX_GITDIR_CHAIN - 1) // 2
    over_hops = sandbox.MAX_GITDIR_CHAIN // 2 + 1

    for external in (False, True):
        label = "ext" if external else "inws"
        safe_spec = _build_alternating(_mkdir_private(tmp_path, f"safe-{label}"), safe_hops, external=external)
        _assert_next_runs_succeed(safe_spec)

        over_spec = _build_alternating(_mkdir_private(tmp_path, f"over-{label}"), over_hops, external=external)
        _assert_all_builders_reject_spec(over_spec, expected_substring="maximum depth")


@pytest.mark.skipif(os.name != "posix", reason="POSIX decoy .git and permission checks")
@pytest.mark.parametrize("scope", ["root", "nested"])
@pytest.mark.parametrize(
    "variant",
    [
        "empty_head",
        "bogus_head",
        "short_ref_head",
        "hex39_head",
        "symlink_head",
        "refs_file",
        "reftable_only",
        "head_commondir",
        "commondir_gitdir",
        "refs_000",
        "refs_600",
        "objects_000",
    ],
)
def test_decoy_dotgit_variants_do_not_bypass_bare_rejection(
    tmp_path: Path,
    scope: str,
    variant: str,
) -> None:
    if variant in ("refs_000", "refs_600", "objects_000") and os.geteuid() == 0:
        pytest.skip("requires unprivileged user for directory execute-bit checks")

    base = _mkdir_private(tmp_path, f"decoy-{scope}-{variant}")
    spec, ws = _make_sandbox_spec(base, with_git=(scope == "nested"))
    if scope == "root":
        target_repo = ws
    else:
        _populate_gitdir(ws / ".git")
        target_repo = _mkdir_private(ws, "sub")
    _populate_gitdir(target_repo, bare=True)
    dotgit = _mkdir_private(target_repo, ".git")

    chmod_targets: list[Path] = []
    if variant == "empty_head":
        (dotgit / "HEAD").write_text("", encoding="utf-8")
        _mkdir_private(dotgit, "objects")
        _mkdir_private(dotgit, "refs")
    elif variant == "bogus_head":
        (dotgit / "HEAD").write_text("bogus\n", encoding="utf-8")
        _mkdir_private(dotgit, "objects")
        _mkdir_private(dotgit, "refs")
    elif variant == "short_ref_head":
        (dotgit / "HEAD").write_text("ref: x\n", encoding="utf-8")
        _mkdir_private(dotgit, "objects")
        _mkdir_private(dotgit, "refs")
    elif variant == "hex39_head":
        (dotgit / "HEAD").write_text("a" * 39 + "\n", encoding="utf-8")
        _mkdir_private(dotgit, "objects")
        _mkdir_private(dotgit, "refs")
    elif variant == "symlink_head":
        real_head = base / "real_head"
        real_head.write_text("ref: refs/heads/main\n", encoding="utf-8")
        (dotgit / "HEAD").symlink_to(real_head)
        _mkdir_private(dotgit, "objects")
        _mkdir_private(dotgit, "refs")
    elif variant == "refs_file":
        (dotgit / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(dotgit, "objects")
        (dotgit / "refs").write_text("not a dir\n", encoding="utf-8")
    elif variant == "reftable_only":
        (dotgit / "HEAD").write_text("ref: refs/heads/.invalid\n", encoding="utf-8")
        _mkdir_private(dotgit, "objects")
        _mkdir_private(dotgit, "reftable")
    elif variant == "head_commondir":
        (dotgit / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (dotgit / "commondir").write_text(".\n", encoding="utf-8")
    elif variant == "commondir_gitdir":
        (dotgit / "commondir").write_text(".\n", encoding="utf-8")
        (dotgit / "gitdir").write_text("../.git\n", encoding="utf-8")
    elif variant == "refs_000":
        _populate_gitdir(dotgit)
        chmod_targets.append(dotgit / "refs")
        os.chmod(dotgit / "refs", 0o000)
    elif variant == "refs_600":
        _populate_gitdir(dotgit)
        chmod_targets.append(dotgit / "refs")
        os.chmod(dotgit / "refs", 0o600)
    elif variant == "objects_000":
        _populate_gitdir(dotgit)
        chmod_targets.append(dotgit / "objects")
        os.chmod(dotgit / "objects", 0o000)

    try:
        assert sandbox._is_valid_dotgit_entry(dotgit, case_insensitive=False) is False
        assert sandbox._is_valid_dotgit_entry(dotgit, case_insensitive=True) is False
        assert sandbox._is_bare_git_repo_dir(target_repo.resolve(), case_insensitive=False) is True
        assert sandbox._is_bare_git_repo_dir(target_repo.resolve(), case_insensitive=True) is True
        _assert_all_builders_reject_spec(spec)
    finally:
        for locked in chmod_targets:
            if os.path.lexists(locked):
                os.chmod(locked, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX traversable .git subdirectory checks")
def test_valid_dotgit_modes_and_head_formats_accepted(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("requires unprivileged user for directory mode checks")

    for mode in (0o500, 0o700):
        repo = _mkdir_private(tmp_path, f"mode-{oct(mode)}")
        _populate_gitdir(repo, bare=True)
        dotgit = _populate_gitdir(repo / ".git")
        try:
            os.chmod(dotgit / "objects", mode)
            os.chmod(dotgit / "refs", mode)
            assert sandbox._is_valid_dotgit_entry(dotgit, case_insensitive=False) is True
            assert sandbox._is_valid_dotgit_entry(dotgit, case_insensitive=True) is True
            assert sandbox._is_bare_git_repo_dir(repo.resolve(), case_insensitive=False) is False
        finally:
            os.chmod(dotgit / "objects", 0o700)
            os.chmod(dotgit / "refs", 0o700)

    for label, head_text, add_reftable in (
        ("sha1", "a" * 40 + "\n", False),
        ("sha256", "b" * 64 + "\n", False),
        ("reftable", "ref: refs/heads/.invalid\n", True),
    ):
        gd = _mkdir_private(tmp_path, f"head-{label}", ".git")
        (gd / "HEAD").write_text(head_text, encoding="utf-8")
        _mkdir_private(gd, "objects")
        _mkdir_private(gd, "refs")
        if add_reftable:
            _mkdir_private(gd, "reftable")
        assert sandbox._is_valid_dotgit_entry(gd, case_insensitive=False) is True
        assert sandbox._is_valid_dotgit_entry(gd, case_insensitive=True) is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX execute-denied directory discovery check")
def test_unreadable_parent_nested_bare_with_empty_dotgit_rejected(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("requires unprivileged user for 0o000 directory check")

    spec, ws = _make_sandbox_spec(tmp_path, with_git=True)
    nx = _mkdir_private(ws, "nx")
    _populate_gitdir(nx / "bare.git", bare=True)
    _mkdir_private(nx, "bare.git", ".git")
    os.chmod(nx, 0o000)
    try:
        _assert_all_builders_reject_spec(spec)
    finally:
        os.chmod(nx, 0o700)


def test_is_valid_dotgit_entry_win32_avoids_posix_fd_and_scandir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid_gd = _populate_gitdir(tmp_path / "valid" / ".git")
    empty_gd = _mkdir_private(tmp_path, "empty", ".git")
    decoy_gd = _mkdir_private(tmp_path, "decoy", ".git")
    (decoy_gd / "HEAD").write_text("", encoding="utf-8")
    _mkdir_private(decoy_gd, "objects")
    _mkdir_private(decoy_gd, "refs")
    ptr_file = _mkdir_private(tmp_path, "ptr") / ".git"
    ptr_file.write_text("gitdir: ../target\n", encoding="utf-8")

    real_lstat = os.lstat
    real_open = os.open

    def forbid_scandir(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("os.scandir must not be called on win32")

    def forbid_access(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("os.access must not be called on win32")

    def checked_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        assert kwargs.get("dir_fd") is None, "dir_fd must not be passed to os.lstat on win32"
        return real_lstat(path, *args, **kwargs)

    def checked_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        assert kwargs.get("dir_fd") is None, "dir_fd must not be passed to os.open on win32"
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "win32")
        mp.setattr(os, "scandir", forbid_scandir)
        mp.setattr(os, "access", forbid_access)
        mp.setattr(os, "lstat", checked_lstat)
        mp.setattr(os, "open", checked_open)
        assert sandbox._is_valid_dotgit_entry(valid_gd, case_insensitive=True) is True
        assert sandbox._is_valid_dotgit_entry(empty_gd, case_insensitive=True) is False
        assert sandbox._is_valid_dotgit_entry(decoy_gd, case_insensitive=True) is False
        assert not sandbox._is_valid_dotgit_entry(ptr_file, case_insensitive=True)
        _populate_gitdir(tmp_path / "target")
        assert sandbox._is_valid_dotgit_entry(ptr_file, case_insensitive=True) is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX submodule leaf-budget and scan-cap checks")
def test_submodule_leaf_budget_and_scan_caps(tmp_path: Path) -> None:
    # 128 flat full submodules pass without tripping the 256-entry container budget.
    flat_spec, flat_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "flat-128"), with_git=True)
    _populate_gitdir(flat_ws / ".git")
    for idx in range(128):
        mod = _populate_gitdir(flat_ws / ".git" / "modules" / f"m{idx}")
        (mod / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    _assert_next_runs_succeed(flat_spec)

    # 128 nested single-file submodules under a vendor namespace pass.
    nested_spec, nested_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "nested-128"), with_git=True)
    _populate_gitdir(nested_ws / ".git")
    vendor = _mkdir_private(nested_ws, ".git", "modules", "vendor")
    for idx in range(128):
        sub = _mkdir_private(vendor, f"s{idx}")
        (sub / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    _assert_next_runs_succeed(nested_spec)

    # 257 entries directly in modules/ container still fail closed.
    dir_cap_spec, dir_cap_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "container-257"), with_git=True)
    mods_dir = _mkdir_private(dir_cap_ws, ".git", "modules")
    for idx in range(257):
        (mods_dir / f"e{idx}").write_text("", encoding="utf-8")
    _assert_all_builders_reject_spec(dir_cap_spec, expected_substring="maximum entry count")

    # 257 files inside a single leaf module fail closed on the per-directory cap.
    leaf_cap_spec, leaf_cap_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "leaf-257"), with_git=True)
    huge_leaf = _mkdir_private(leaf_cap_ws, ".git", "modules", "huge")
    (huge_leaf / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    for idx in range(257):
        (huge_leaf / f"f{idx}").write_text("", encoding="utf-8")
    _assert_all_builders_reject_spec(leaf_cap_spec, expected_substring="maximum entry count")

    # 60 leaves x 150 entries = 9000 exceeds the shared global 8192 scan cap.
    global_spec, global_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "global-9000"), with_git=True)
    for g_idx in range(60):
        leaf = _mkdir_private(global_ws, ".git", "modules", f"g{g_idx}")
        (leaf / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
        for f_idx in range(149):
            (leaf / f"f{f_idx}").write_text("", encoding="utf-8")
    _assert_all_builders_reject_spec(global_spec, expected_substring="maximum entry count (8192)")

    # A symlink inside a leaf module is still rejected before skipping.
    sym_spec, sym_ws = _make_sandbox_spec(_mkdir_private(tmp_path, "leaf-sym"), with_git=True)
    sym_mod = _populate_gitdir(sym_ws / ".git" / "modules" / "sym_mod")
    (sym_mod / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    outside = _mkdir_private(tmp_path, "leaf-sym-outside")
    (sym_mod / "extra_link").symlink_to(outside)
    _assert_all_builders_reject_spec(sym_spec, expected_substring="symlink")


@pytest.mark.parametrize("separator", [" ", "\t"])
def test_git_head_byte_window(separator: str) -> None:
    # Only the refs/ prefix must fit in Git's 255-byte read.
    ref = "refs/heads/" + "é" * 200
    assert sandbox._is_valid_git_head_text("ref:" + separator * 246 + ref)
    assert not sandbox._is_valid_git_head_text("ref:" + separator * 247 + ref)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Git directory and symlink semantics")
def test_dotgit_common_directory_and_pointer(tmp_path: Path) -> None:
    # Local objects and refs cannot substitute for a missing or unusable common directory.
    gd = _populate_gitdir(tmp_path / ".git")
    common = gd / "commondir"
    common.write_text(".\n", encoding="utf-8")
    assert sandbox._is_valid_dotgit_entry(gd, case_insensitive=False)
    common.write_text("../shared\n", encoding="utf-8")
    assert not sandbox._is_valid_dotgit_entry(gd, case_insensitive=False)
    assert not sandbox._is_valid_dotgit_entry(gd, case_insensitive=False, allow_commondir=True)
    shared = _mkdir_private(tmp_path, "shared")
    _mkdir_private(shared, "objects")
    assert not sandbox._is_valid_dotgit_entry(gd, case_insensitive=False, allow_commondir=True)
    _mkdir_private(shared, "refs")
    assert sandbox._is_valid_dotgit_entry(gd, case_insensitive=False, allow_commondir=True)
    assert not sandbox._is_valid_dotgit_entry(gd, case_insensitive=False)
    ptr = _mkdir_private(tmp_path, "checkout") / ".git"
    ptr.write_text("gitdir: ../.git\n", encoding="utf-8")
    assert sandbox._is_valid_dotgit_entry(ptr, case_insensitive=False)
    ptr.write_text("GITDIR: ../.git\n", encoding="utf-8")
    assert not sandbox._is_valid_dotgit_entry(ptr, case_insensitive=False)
    (tmp_path / "alias").symlink_to(shared)
    common.write_text("../alias\n", encoding="utf-8")
    assert not sandbox._is_valid_dotgit_entry(gd, case_insensitive=False, allow_commondir=True)


@pytest.mark.skipif(os.name != "posix", reason="POSIX case-sensitive filesystem control")
def test_literal_git_name_and_admin_inode(tmp_path: Path) -> None:
    # A separate uppercase sibling does not stand for the path opened by Git.
    spec, ws = _make_sandbox_spec(tmp_path, with_git=False)
    _populate_gitdir(ws / ".GIT")
    if (ws / ".git").exists():
        pytest.skip("requires a case-sensitive filesystem")
    _populate_gitdir(ws, bare=True)
    assert not sandbox._is_valid_dotgit_entry(ws / ".GIT", case_insensitive=True)
    assert sandbox._is_bare_git_repo_dir(ws, case_insensitive=True)
    _assert_all_builders_reject_spec(spec, expected_substring="bare Git repository")

    # A nested uppercase entry remains protected itself but cannot exempt its parent.
    nested, root = _make_sandbox_spec(_mkdir_private(tmp_path, "nested"))
    repo = _mkdir_private(root, "sub")
    _populate_gitdir(repo / ".GIT")
    prepared = _build_worker_cmd("seatbelt", nested)
    try:
        _populate_gitdir(repo, bare=True)
        with pytest.raises(sandbox.SandboxRuntimeError) as invalid:
            sandbox.compile_macos_seatbelt_profile(nested)
        assert invalid.value.code == "sandbox_spec_invalid"
        assert "nested bare" in str(invalid.value)
    finally:
        prepared.cleanup()
    assert (repo / ".GIT" / "HEAD").is_file()
    assert not (repo / "HEAD").exists()
    assert len(list(repo.glob("HEAD.csk-quarantined-*"))) == 1

    parent = _mkdir_private(tmp_path, "admin")
    _mkdir_private(parent, "modules")
    sibling = _mkdir_private(parent, "MODULES")
    assert sandbox._list_bounded_gitdir_subdirs(
        parent, ws_real=tmp_path, label="admin", budget=[0],
        skip_dir_names=frozenset({"modules"}), case_insensitive=True,
    ) == [sibling]


@pytest.mark.skipif(os.name != "posix", reason="POSIX coordinator and inode controls")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
@pytest.mark.parametrize("valid_at_exit", [False, True])
def test_root_marker_snapshot_with_checkout(tmp_path: Path, driver: str, valid_at_exit: bool) -> None:
    # Preserve pre-existing files in both cases. Quarantine additions and replacements
    # only when the checkout has ceased to be valid and a bare layout is present.
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires bubblewrap")
    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / ".git")
    keep = _mkdir_private(ws, "objects")
    (keep / "note").write_bytes(b"keep")
    (ws / "HEAD").write_bytes(b"before")
    prepared = _build_worker_cmd(driver, spec)
    try:
        if not valid_at_exit:
            (gd / "HEAD").rename(gd / "HEAD.saved")
        (ws / "HEAD").rename(ws / "old-head")
        (ws / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        _mkdir_private(ws, "refs")
    finally:
        prepared.cleanup()
    assert (keep / "note").read_bytes() == b"keep"
    assert (ws / "old-head").read_bytes() == b"before"
    for marker in ("HEAD", "refs"):
        assert (ws / marker).exists() is valid_at_exit
        assert len(list(ws.glob(marker + ".csk-quarantined-*"))) == int(not valid_at_exit)


@pytest.mark.skipif(os.name != "posix", reason="POSIX linked Git metadata")
def test_full_admin_leaf_does_not_hide_unlisted_bare_children(tmp_path: Path) -> None:
    # Standard leaf state is allowed, but an independent bare candidate below a
    # skipped non-container directory of a referenced Git directory is refused.
    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / "metadata")
    (_mkdir_private(ws, "checkout") / ".git").write_text("gitdir: ../metadata\n", encoding="utf-8")
    leaf = _populate_gitdir(gd / "modules" / "one")
    for name in ("rebase-apply", "lfs"):
        folder = _mkdir_private(leaf, name)
        (folder / "config").write_text("application data\n", encoding="utf-8")
    _assert_next_runs_succeed(spec)
    _populate_gitdir(leaf / "hooks" / "archive", bare=True)
    _assert_all_builders_reject_spec(spec, expected_substring="nested bare")


@pytest.mark.skipif(os.name != "posix", reason="POSIX Seatbelt profile compilation and live execution")
def test_seatbelt_denies_chflags_acl_cores_and_mach_lookup_default(tmp_path: Path) -> None:
    spec, ws = _make_sandbox_spec(tmp_path, live=True)
    profile, _params = sandbox.compile_macos_seatbelt_profile(spec)

    assert "(deny file-write-flags)" in profile
    assert "(deny file-write-acl)" in profile
    assert "(deny system-fsctl (fsctl-command FSIOC_CAS_BSDFLAGS))" in profile
    assert '(deny file-write* (subpath "/cores"))' in profile

    deny_mach_idx = profile.index("(deny mach-lookup)")
    allow_mach_idx = profile.index('(allow mach-lookup\n    (global-name "com.apple.system.logger")')
    assert deny_mach_idx < allow_mach_idx

    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        return

    git_bin = shutil.which("git")
    if git_bin is None:
        return

    shutil.rmtree(ws / ".git")
    git_env = _git_test_env()
    subprocess.run([git_bin, "init", "-q", str(ws)], check=True, env=git_env)
    target = ws / "tracked.txt"
    target.write_text("hello\n", encoding="utf-8")

    py_exe, _ = _live_python_exe()
    probe_script = (
        "import errno, os, stat, subprocess, sys\n"
        "p = sys.argv[1]\n"
        "try:\n"
        "    os.chflags(p, stat.UF_IMMUTABLE)\n"
        "except PermissionError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('chflags unexpectedly succeeded')\n"
        "acl = subprocess.run(['/bin/chmod', '+a', 'everyone deny delete', p], capture_output=True)\n"
        "assert acl.returncode != 0, ('chmod +a unexpectedly succeeded', acl.stdout, acl.stderr)\n"
        "try:\n"
        "    open('/cores/csk-probe-should-fail', 'wb').close()\n"
        "except PermissionError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('/cores write unexpectedly succeeded')\n"
        "subprocess.run(['/bin/cp', p, p + '.copy'], check=True)\n"
    )
    base_env = {"PATH": "/usr/bin:/bin", **git_env}
    prepared = sandbox.build_macos_sandbox_command(
        spec,
        [str(py_exe), "-c", probe_script, str(target)],
        base_env,
        cwd=ws,
    )
    try:
        res = subprocess.run(
            prepared.argv,
            env={**base_env, **prepared.env_overrides},
            cwd=str(ws),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, (res.stdout, res.stderr)
    finally:
        prepared.cleanup()

    git_prepared = sandbox.build_macos_sandbox_command(
        spec,
        ["/bin/sh", "-c", "git add tracked.txt && git commit -q -m ok"],
        base_env,
        cwd=ws,
    )
    try:
        res2 = subprocess.run(
            git_prepared.argv,
            env={**base_env, **git_prepared.env_overrides},
            cwd=str(ws),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res2.returncode == 0, (res2.stdout, res2.stderr)
    finally:
        git_prepared.cleanup()


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin BSD chflags recovery test")
def test_quarantine_clears_bsd_immutable_flag_without_following_symlink(tmp_path: Path) -> None:
    if not hasattr(os, "chflags") or not hasattr(stat, "UF_IMMUTABLE"):
        pytest.skip("chflags not available")
    spec, ws = _make_sandbox_spec(tmp_path)
    _populate_gitdir(ws / ".git")
    outside_target = tmp_path / "outside-immutable.txt"
    evil_bare = ws / "evil_immutable_bare"
    sym_sub = ws / "sym_sub"
    prepared = _build_worker_cmd("seatbelt", spec)
    cleaned = False
    try:
        outside_target.write_text("protected\n", encoding="utf-8")
        os.chflags(outside_target, stat.UF_IMMUTABLE)
        _populate_gitdir(evil_bare, bare=True)
        os.chflags(evil_bare, stat.UF_IMMUTABLE)
        sym_sub.mkdir()
        sym_link = sym_sub / ".git"
        sym_link.symlink_to(outside_target)
        os.chflags(sym_sub, stat.UF_IMMUTABLE)

        assert sandbox._clear_bsd_immutable_flags_no_follow(sym_link, my_uid=os.getuid()) is False
        prepared.cleanup()
        cleaned = True

        assert not (evil_bare / "HEAD").exists()
        assert not (evil_bare / "config").exists()
        assert len(list(evil_bare.glob("HEAD.csk-quarantined-*"))) == 1
        assert len(list(evil_bare.glob("config.csk-quarantined-*"))) == 1
        _assert_not_a_git_repo(evil_bare)
        assert not sym_link.is_symlink() and not sym_link.exists()
        quarantined_syms = list(sym_sub.glob(".git.csk-quarantined-*"))
        assert len(quarantined_syms) == 1 and quarantined_syms[0].is_symlink()
        assert bool(outside_target.lstat().st_flags & stat.UF_IMMUTABLE)
    finally:
        for item in (
            outside_target,
            evil_bare,
            *(evil_bare.glob("*") if evil_bare.is_dir() else ()),
            sym_sub,
            *(sym_sub.glob("*") if sym_sub.is_dir() else ()),
        ):
            if item.is_symlink() or not item.exists():
                continue
            try:
                os.chflags(item, 0)
            except OSError:
                pass
        if not cleaned:
            try:
                prepared.cleanup()
            except Exception:
                pass


@pytest.mark.skipif(os.name != "posix", reason="POSIX .git interior quarantine and admin tracking")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_dotgit_interior_nested_bare_and_exact_admin_tracking(tmp_path: Path, driver: str) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires bubblewrap")
    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / ".git")
    wt_admin = _populate_gitdir(gd / "worktrees" / "wt1")
    (wt_admin / "gitdir").write_text(str(ws / "wt1" / ".git") + "\n", encoding="utf-8")
    (_mkdir_private(ws, "wt1") / ".git").write_text(f"gitdir: {wt_admin}\n", encoding="utf-8")
    sub_admin = _populate_gitdir(gd / "modules" / "sub")
    (_mkdir_private(ws, "sub") / ".git").write_text("gitdir: ../.git/modules/sub\n", encoding="utf-8")

    # Clean repo with worktree + submodule admin leaves prepares cleanly and quarantines
    # newly created nested bare repos inside .git/ while preserving legitimate admin leaves.
    prepared = _build_worker_cmd(driver, spec)
    try:
        assert ".git/worktrees/wt1" in prepared._tracked_admin_gitdirs
        assert ".git/modules/sub" in prepared._tracked_admin_gitdirs
        _populate_gitdir(gd / "evil_bare", bare=True)
        _populate_gitdir(gd / "refs" / "heads" / "evil_bare2", bare=True)
        _populate_gitdir(gd / "refs" / "evil" / ".git", bare=False)
    finally:
        prepared.cleanup()

    assert (gd / "HEAD").is_file()
    assert (wt_admin / "HEAD").is_file()
    assert (sub_admin / "HEAD").is_file()
    assert not (gd / "evil_bare" / "HEAD").exists()
    assert not (gd / "refs" / "heads" / "evil_bare2" / "HEAD").exists()
    assert not (gd / "refs" / "evil" / ".git").exists()
    _assert_not_a_git_repo(gd / "evil_bare")
    _assert_not_a_git_repo(gd / "refs" / "heads" / "evil_bare2")
    assert len(list((gd / "evil_bare").glob("HEAD.csk-quarantined-*"))) == 1
    assert len(list((gd / "refs" / "heads" / "evil_bare2").glob("HEAD.csk-quarantined-*"))) == 1

    # Pre-existing nested config or bare repo inside .git/ or admin non-container subdirs
    # is rejected fail-closed at startup.
    for setup_fn, expected_msg in (
        (lambda: _populate_gitdir(gd / "preexisting_evil", bare=True), "nested bare"),
        (
            lambda: (
                _mkdir_private(sub_admin / "info", "bar").joinpath("config").write_text(
                    "[core]\n\tsshCommand = /tmp/evil\n", encoding="utf-8"
                )
            ),
            "forbidden",
        ),
        (lambda: _populate_gitdir(sub_admin / "logs" / "evil_bare", bare=True), "nested bare"),
    ):
        case_root = _mkdir_private(tmp_path, f"case-{expected_msg.replace(' ', '_')}-{time.monotonic_ns()}")
        sub_spec, sub_ws = _make_sandbox_spec(case_root)
        gd = _populate_gitdir(sub_ws / ".git")
        sub_admin = _populate_gitdir(gd / "modules" / "sub")
        (_mkdir_private(sub_ws, "sub") / ".git").write_text("gitdir: ../.git/modules/sub\n", encoding="utf-8")
        _mkdir_private(sub_admin, "info")
        _mkdir_private(sub_admin, "logs")
        setup_fn()
        _assert_all_builders_reject_spec(sub_spec, expected_substring=expected_msg)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Seatbelt regex compilation and execution")
def test_seatbelt_regex_no_turkish_catastrophic_backtracking_and_long_param_routing(tmp_path: Path) -> None:
    peers = sandbox._unicode_casefold_peers()
    assert peers["i"] == ("I", "i")
    assert "\u0130" not in peers["i"]
    assert "\u0131" not in peers["i"]
    assert "\u212a" in peers["k"]
    assert "\u017f" in peers["s"]

    params: dict[str, str] = {}
    long_pat = "^/" + "/".join(["[Ss][Uu][Bb]"] * 60) + "$"
    assert len(long_pat.encode("utf-8")) > 512
    expr = sandbox._seatbelt_git_regex(long_pat, params)
    assert expr.strip() == '(regex (param "GIT_REGEX_0"))'
    assert params == {"GIT_REGEX_0": long_pat}

    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        return

    # Live Seatbelt check 1: deep path with many 'i' segments must compile in < 2s (no backtracking).
    spec1, ws1 = _make_sandbox_spec(_mkdir_private(tmp_path, "deep-i"))
    cur1 = ws1
    for _ in range(14):
        cur1 = _mkdir_private(cur1, "items")
    _populate_gitdir(cur1 / ".git")
    t0 = time.monotonic()
    sb_env = {"PATH": "/usr/bin:/bin"}
    prep1 = sandbox.build_macos_sandbox_command(spec1, ["/usr/bin/true"], sb_env, cwd=ws1)
    try:
        r1 = subprocess.run(
            prep1.argv,
            env={**sb_env, **prep1.env_overrides},
            cwd=str(ws1),
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed = time.monotonic() - t0
        assert r1.returncode == 0, (r1.stdout, r1.stderr)
        assert elapsed < 2.0, f"Seatbelt compilation too slow: {elapsed:.2f}s"
    finally:
        prep1.cleanup()

    # Live Seatbelt check 2: deep 70-segment nested path exceeding 1024 UTF-8 bytes routes via -D param.
    spec2, ws2 = _make_sandbox_spec(_mkdir_private(tmp_path, "deep-long"))
    cur2 = ws2
    for _ in range(70):
        cur2 = _mkdir_private(cur2, "sub")
    _populate_gitdir(cur2 / ".git")
    prep2 = sandbox.build_macos_sandbox_command(spec2, ["/usr/bin/true"], sb_env, cwd=ws2)
    try:
        assert any(arg.startswith("GIT_REGEX_") for arg in prep2.argv)
        r2 = subprocess.run(
            prep2.argv,
            env={**sb_env, **prep2.env_overrides},
            cwd=str(ws2),
            capture_output=True,
            text=True,
            check=False,
        )
        assert r2.returncode == 0, (r2.stdout, r2.stderr)
    finally:
        prep2.cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX path boundary and case-insensitive validation")
def test_macos_boundary_validators_and_case_insensitive_sensitive_subtrees(tmp_path: Path) -> None:
    user_home = _mkdir_private(tmp_path, "user_home")
    csk_home = _mkdir_private(user_home, ".cocoaskills")
    store_ro = _mkdir_private(csk_home, "store")
    session_ro = _mkdir_private(csk_home, "session")

    for forbidden_root in ("/private", "/System", "/System/Volumes", "/System/Volumes/Data", "/Volumes"):
        with pytest.raises(sandbox.SandboxRuntimeError) as exc:
            sandbox._validate_workspace_rw_safe(
                Path(forbidden_root),
                user_home_real=user_home.resolve(),
                csk_home_real=csk_home.resolve(),
                store_ro_real=store_ro.resolve(),
                session_ro_real=session_ro.resolve(),
                case_insensitive=True,
            )
        assert exc.value.code == "sandbox_spec_invalid"

    # Mixed-case sensitive subtrees must be rejected when case_insensitive=True.
    mixed_opencode = user_home.resolve() / ".Local" / "share" / "OpenCode"
    with pytest.raises(sandbox.SandboxRuntimeError) as exc_oc:
        sandbox._validate_workspace_rw_safe(
            mixed_opencode,
            user_home_real=user_home.resolve(),
            csk_home_real=csk_home.resolve(),
            store_ro_real=store_ro.resolve(),
            session_ro_real=session_ro.resolve(),
            case_insensitive=True,
        )
    assert exc_oc.value.code == "sandbox_spec_invalid"

    mixed_keyrings = user_home.resolve() / ".LOCAL" / "Share" / "Keyrings"
    with pytest.raises(sandbox.SandboxRuntimeError) as exc_kr:
        sandbox._validate_tmp_rw_safe(
            mixed_keyrings,
            user_home_real=user_home.resolve(),
            csk_home_real=csk_home.resolve(),
            store_ro_real=store_ro.resolve(),
            session_ro_real=session_ro.resolve(),
            ws_real=(tmp_path / "ws").resolve(),
            home_rw_real=(csk_home / "slot").resolve(),
            case_insensitive=True,
        )
    assert exc_kr.value.code == "sandbox_spec_invalid"

    # Typical macOS /private/var/folders/... and /private/tmp/... workspace paths remain allowed.
    for allowed_ws in (Path("/private/var/folders/aa/bb/T/ws"), Path("/private/tmp/csk-ws-ok")):
        sandbox._validate_workspace_rw_safe(
            allowed_ws,
            user_home_real=user_home.resolve(),
            csk_home_real=csk_home.resolve(),
            store_ro_real=store_ro.resolve(),
            session_ro_real=session_ro.resolve(),
            case_insensitive=True,
        )

    # Seatbelt profile explicitly denies ~/.local/share/opencode and ~/.local/share/keyrings post-RW.
    spec, _ = _make_sandbox_spec(_mkdir_private(tmp_path, "sb"))
    profile, sb_params = sandbox.compile_macos_seatbelt_profile(spec)
    post_rw_idx = profile.index("; Post-RW write denies on store")
    post_rw = profile[post_rw_idx:]
    oc_keys = [k for k, v in sb_params.items() if v.endswith("/.local/share/opencode")]
    kr_keys = [k for k, v in sb_params.items() if v.endswith("/.local/share/keyrings")]
    assert oc_keys and any(k in post_rw for k in oc_keys)
    assert kr_keys and any(k in post_rw for k in kr_keys)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Unicode NFD/NFC normalization in relative git targets")
def test_apfs_nfd_nfc_normalization_in_relative_git_targets(tmp_path: Path) -> None:
    nfc = "caf\u00e9-hooks"
    nfd = "cafe\u0301-hooks"
    assert nfc != nfd
    assert sandbox._norm_ci_name(nfc, ci=True) == sandbox._norm_ci_name(nfd, ci=True)

    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / ".git")
    (gd / "config").write_text(f"[core]\n\thooksPath = {nfc}\n", encoding="utf-8")
    heads_dir = _mkdir_private(gd / "refs", "heads")
    _mkdir_private(heads_dir, nfd)

    # Writable NFD target matching NFC core.hooksPath inside tracked gitdir is rejected fail-closed.
    with pytest.raises(sandbox.SandboxRuntimeError) as exc_nfd:
        sandbox._scan_relative_git_targets(
            ws.resolve(),
            [".git"],
            [nfc],
            case_insensitive=True,
        )
    assert exc_nfd.value.code == "sandbox_spec_invalid"

    # Quarantine catches a new NFD/NFC target matching relative hooksPath inside a tracked gitdir.
    spec2, ws2 = _make_sandbox_spec(_mkdir_private(tmp_path, "quarantine-nfd"))
    gd2 = _populate_gitdir(ws2 / ".git")
    (gd2 / "config").write_text(f"[core]\n\thooksPath = {nfc}\n", encoding="utf-8")
    prepared = _build_worker_cmd("seatbelt", spec2)
    try:
        heads2 = _mkdir_private(gd2 / "refs", "heads")
        _mkdir_private(heads2, nfd)
    finally:
        prepared.cleanup()
    assert not (gd2 / "refs" / "heads" / nfd).exists()
    assert len(list((gd2 / "refs" / "heads").glob("*.csk-quarantined-*"))) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX external gitdir and non-executable gitdir checks")
def test_external_gitdir_and_top_nx_hardening(tmp_path: Path) -> None:
    # External gitdir with symlinked hooks pointing back into workspace must be rejected.
    spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "ext"), with_git=False)
    ext_gd = _populate_gitdir(tmp_path / "external_gitdir")
    writable_hooks = _mkdir_private(ws, "writable_hooks")
    (ext_gd / "hooks").symlink_to(writable_hooks)
    (ws / ".git").write_text(f"gitdir: {ext_gd}\n", encoding="utf-8")
    _assert_all_builders_reject_spec(spec, expected_substring="hooks")

    # Non-executable 0o400 ancestor directory above a nested .git (top_nx) checks
    # hooks symlink, disallowed modules/*/config, and core.worktree escaping into workspace.
    for variant in ("hooks_symlink", "module_config", "worktree_escape"):
        sub_spec, sub_ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"topnx-{variant}"), with_git=False)
        nx_dir = _mkdir_private(sub_ws, "locked")
        gd = _populate_gitdir(nx_dir / ".git")
        if variant == "hooks_symlink":
            (gd / "hooks").symlink_to(_mkdir_private(sub_ws, "evil_hooks"))
            expected = "hooks"
        elif variant == "module_config":
            mod = _populate_gitdir(gd / "modules" / "m1")
            (mod / "config").write_text("[core]\n\tsshCommand = /tmp/evil\n", encoding="utf-8")
            expected = "sshcommand"
        else:
            (gd / "config").write_text(f"[core]\n\tworktree = {sub_ws}\n", encoding="utf-8")
            expected = "worktree"
        os.chmod(nx_dir, 0o400)
        try:
            _assert_all_builders_reject_spec(sub_spec, expected_substring=expected)
        finally:
            os.chmod(nx_dir, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Seatbelt extra_ro_paths outside csk_home")
def test_extra_ro_outside_csk_post_rw_deny_and_ancestors(tmp_path: Path) -> None:
    spec_base, ws = _make_sandbox_spec(tmp_path, live=True)
    nested_dir = _mkdir_private(_mkdir_private(ws, "protected"), "inner")
    pinned = nested_dir / "pinned.txt"
    pinned.write_text("immutable\n", encoding="utf-8")
    spec = sandbox.SandboxSpec(
        csk_home=spec_base.csk_home,
        workspace_rw=spec_base.workspace_rw,
        home_slot_data_rw=spec_base.home_slot_data_rw,
        store_ro=spec_base.store_ro,
        session_dir_ro=spec_base.session_dir_ro,
        tmp_rw=spec_base.tmp_rw,
        harness=spec_base.harness,
        extra_ro_paths=(*spec_base.extra_ro_paths, pinned),
        user_home=spec_base.user_home,
    )
    profile, sb_params = sandbox.compile_macos_seatbelt_profile(spec)
    post_rw_idx = profile.index("; Post-RW write denies on store")
    post_rw = profile[post_rw_idx:]
    pinned_keys = [k for k, v in sb_params.items() if v == str(pinned.resolve())]
    assert pinned_keys and any(k in post_rw for k in pinned_keys)
    assert "EXTRA_RO_ANC_" in post_rw

    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        return
    py_exe, _ = _live_python_exe()
    check_code = (
        "import sys\n"
        "try:\n"
        "    open(sys.argv[1], 'w').write('tampered')\n"
        "except PermissionError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('write to extra_ro_outside_csk succeeded')\n"
    )
    sb_env = {"PATH": "/usr/bin:/bin"}
    prepared = sandbox.build_macos_sandbox_command(
        spec,
        [str(py_exe), "-c", check_code, str(pinned)],
        sb_env,
        cwd=ws,
    )
    try:
        res = subprocess.run(
            prepared.argv,
            env={**sb_env, **prepared.env_overrides},
            cwd=str(ws),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, (res.stdout, res.stderr)
    finally:
        prepared.cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX git config include and worktreeConfig validation")
def test_git_config_include_and_worktree_config_validation(tmp_path: Path) -> None:
    # 1. [include] setting core.bare=true together with core.worktree is rejected.
    spec1, ws1 = _make_sandbox_spec(_mkdir_private(tmp_path, "inc-conflict"))
    gd1 = _populate_gitdir(ws1 / ".git")
    inc1 = gd1 / "extra.cfg"
    inc1.write_text("[core]\n\tbare = true\n\tworktree = ..\n", encoding="utf-8")
    (gd1 / "config").write_text("[include]\n\tpath = extra.cfg\n", encoding="utf-8")
    _assert_all_builders_reject_spec(spec1, expected_substring="bare")

    # 2. [include] pointing core.worktree into tmp_rw is rejected.
    spec2, ws2 = _make_sandbox_spec(_mkdir_private(tmp_path, "inc-tmp"))
    gd2 = _populate_gitdir(ws2 / ".git")
    inc2 = gd2 / "extra.cfg"
    inc2.write_text(f"[core]\n\tworktree = {spec2.tmp_rw}\n", encoding="utf-8")
    (gd2 / "config").write_text("[include]\n\tpath = extra.cfg\n", encoding="utf-8")
    _assert_all_builders_reject_spec(spec2, expected_substring="worktree")

    # 3. Non-activated config.worktree with invalid boolean extensions.worktreeConfig is rejected.
    spec3, ws3 = _make_sandbox_spec(_mkdir_private(tmp_path, "wt-invalid"))
    gd3 = _populate_gitdir(ws3 / ".git")
    (gd3 / "config.worktree").write_text("[extensions]\n\tworktreeConfig = notabool\n", encoding="utf-8")
    _assert_all_builders_reject_spec(spec3, expected_substring="boolean")


@pytest.mark.skipif(os.name != "posix", reason="POSIX in-place workspace config quarantine")
@pytest.mark.parametrize("driver", ["seatbelt", "bwrap"])
def test_inplace_workspace_config_rewrite_to_bare_quarantined(tmp_path: Path, driver: str) -> None:
    if driver == "bwrap" and not _bwrap_available():
        pytest.skip("requires bubblewrap")
    spec, ws = _make_sandbox_spec(tmp_path, with_git=False)
    cfg = ws / "config"
    cfg.write_text("# benign app config\n", encoding="utf-8")
    orig_ino = cfg.lstat().st_ino

    # Benign config stays untouched across sandbox exit.
    prep_clean = _build_worker_cmd(driver, spec)
    prep_clean.cleanup()
    assert cfg.is_file()
    assert cfg.lstat().st_ino == orig_ino

    # In-place r+ rewrite to core.bare=true alongside bare markers must be quarantined!
    prep_evil = _build_worker_cmd(driver, spec)
    try:
        with cfg.open("r+", encoding="utf-8") as fh:
            fh.seek(0)
            fh.write("[core]\n\tbare = true\n")
            fh.truncate()
        assert cfg.lstat().st_ino == orig_ino
        (ws / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        _mkdir_private(ws, "objects")
        _mkdir_private(ws, "refs")
    finally:
        prep_evil.cleanup()

    assert not cfg.exists()
    assert len(list(ws.glob("config.csk-quarantined-*"))) == 1


def test_case_sensitive_quarantine_inode_collision_and_macos_non_dir_gitdir_and_win32_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Case-sensitive inode matching preserves exact baseline entry even when another case exists.
    exact = {"Foo": (1, 100), "foo": (1, 200)}
    inode_sets = sandbox._build_ci_inode_sets(exact, ci=False)
    assert sandbox._matches_baseline_inode(exact, inode_sets, "Foo", (1, 100), ci=False)
    assert sandbox._matches_baseline_inode(exact, inode_sets, "foo", (1, 200), ci=False)
    assert not sandbox._matches_baseline_inode(exact, inode_sets, "Foo", (1, 200), ci=False)

    # 2. Win32 isjunction guard in _is_valid_dotgit_entry and _verify_and_remove_stub_entry win32 no-op.
    junc_dir = tmp_path / "junc-git"
    junc_dir.mkdir(mode=0o700)
    (junc_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (junc_dir / "objects").mkdir(mode=0o700)
    (junc_dir / "refs").mkdir(mode=0o700)
    monkeypatch.setattr(sandbox.sys, "platform", "win32")
    monkeypatch.setattr(os.path, "isjunction", lambda p: Path(p) == junc_dir, raising=False)
    assert sandbox._is_valid_dotgit_entry(junc_dir, case_insensitive=False) is False

    stub_file = tmp_path / "stub.tmp"
    stub_file.write_text("keep\n", encoding="utf-8")
    sandbox._verify_and_remove_stub_entry(
        {"path": str(stub_file), "dev": 0, "ino": 0, "kind": "file", "non_git": False},
        scope_real=tmp_path.resolve(),
    )
    assert stub_file.exists()

    # 3. macOS Seatbelt rejects non-directory gitdir target (matching Linux bwrap).
    if os.name == "posix":
        monkeypatch.setattr(sandbox.sys, "platform", "darwin")
        monkeypatch.setattr(os.path, "isjunction", lambda _p: False, raising=False)
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, "non-dir-gd"), with_git=False)
        (ws / "not-a-dir").write_text("file\n", encoding="utf-8")
        (ws / ".git").write_text("gitdir: not-a-dir\n", encoding="utf-8")
        with pytest.raises(sandbox.SandboxRuntimeError) as exc:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert exc.value.code == "sandbox_spec_invalid"


@pytest.mark.skipif(os.name != "posix", reason="POSIX git config include ordering and worktree resolution")
def test_git_config_inline_include_ordering_budget_and_multi_worktree(tmp_path: Path) -> None:
    # 1. Inline [include] ordering for core.worktree and core.bare.
    spec1, ws1 = _make_sandbox_spec(_mkdir_private(tmp_path, "inline"))
    gd1 = _populate_gitdir(ws1 / ".git")
    sub_a = _mkdir_private(ws1, "sub_a")
    sub_b = _mkdir_private(ws1, "sub_b")
    (gd1 / "a.cfg").write_text(f"[core]\n\tworktree = {sub_a}\n", encoding="utf-8")
    (gd1 / "unbare.cfg").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    (gd1 / "bare.cfg").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    (gd1 / "config").write_text(
        f"[include]\n\tpath = a.cfg\n[core]\n\tworktree = {sub_b}\n",
        encoding="utf-8",
    )
    resolved_wt, is_bare = sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())
    all_wts, all_bare = sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    assert resolved_wt == sub_b.resolve()
    assert is_bare is False and all_bare is False
    assert {p.resolve() for p in all_wts} == {sub_a.resolve(), sub_b.resolve()}

    # Unconditional [include] after direct worktree adds to all_wts without overwriting resolved_wt.
    (gd1 / "config").write_text(
        f"[core]\n\tworktree = {sub_b}\n[include]\n\tpath = a.cfg\n",
        encoding="utf-8",
    )
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve()) == (sub_b.resolve(), False)
    inc_all, inc_bare = sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    assert inc_bare is False and {p.resolve() for p in inc_all} == {sub_a.resolve(), sub_b.resolve()}

    # Included bare=false (depth > 0) cannot clear bare=true in config or config.worktree;
    # direct depth-0 bare=false still clears bare=true (matching Git repository setup).
    (gd1 / "config").write_text("[core]\n\tbare = true\n[include]\n\tpath = unbare.cfg\n", encoding="utf-8")
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is True
    (gd1 / "config").write_text("[include]\n\tpath = bare.cfg\n[core]\n\tbare = false\n", encoding="utf-8")
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is False
    (gd1 / "config").write_text("[include]\n\tpath = unbare.cfg\n[core]\n\tbare = true\n", encoding="utf-8")
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is True
    (gd1 / "config.worktree").write_text("[include]\n\tpath = unbare.cfg\n", encoding="utf-8")
    (gd1 / "config").write_text(
        "[core]\n\tbare = true\n[extensions]\n\tworktreeConfig = true\n",
        encoding="utf-8",
    )
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is True
    (gd1 / "config.worktree").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is False
    (gd1 / "config.worktree").unlink()

    # Included reset does not clear bare=true before worktree; setting bare after worktree also rejects.
    (gd1 / "config").write_text(
        f"[include]\n\tpath = bare.cfg\n[include]\n\tpath = unbare.cfg\n[core]\n\tworktree = {sub_a}\n",
        encoding="utf-8",
    )
    with pytest.raises(sandbox.SandboxRuntimeError, match="bare"):
        sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    (gd1 / "config").write_text(
        "[include]\n\tpath = a.cfg\n[include]\n\tpath = bare.cfg\n",
        encoding="utf-8",
    )
    with pytest.raises(sandbox.SandboxRuntimeError, match="bare"):
        sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())

    # 2. [includeIf] monotone OR and non-overwriting conditional core.worktree.
    (gd1 / "cond_reset_wt.cfg").write_text(f"[core]\n\tbare = false\n\tworktree = {sub_a}\n", encoding="utf-8")
    (gd1 / "config").write_text(
        '[core]\n\tbare = true\n[includeIf "gitdir:nonmatch/"]\n\tpath = cond_reset_wt.cfg\n',
        encoding="utf-8",
    )
    with pytest.raises(sandbox.SandboxRuntimeError, match="bare"):
        sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())

    (gd1 / "config").write_text(
        f'[core]\n\tworktree = {sub_b}\n[includeIf "gitdir:nonmatch/"]\n\tpath = a.cfg\n',
        encoding="utf-8",
    )
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[0] == sub_b.resolve()
    cond_all, cond_bare = sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    assert cond_bare is False
    assert {p.resolve() for p in cond_all} == {sub_a.resolve(), sub_b.resolve()}

    (gd1 / "cond_wtcfg_false.cfg").write_text("[extensions]\n\tworktreeConfig = false\n", encoding="utf-8")
    (gd1 / "cond_wtcfg_true.cfg").write_text("[extensions]\n\tworktreeConfig = true\n", encoding="utf-8")
    (gd1 / "config.worktree").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    (gd1 / "config").write_text(
        '[extensions]\n\tworktreeConfig = true\n[includeIf "gitdir:nonmatch/"]\n\tpath = cond_wtcfg_false.cfg\n',
        encoding="utf-8",
    )
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is True

    # Include-only worktreeConfig=false cannot disable direct depth-0 worktreeConfig=true.
    (gd1 / "config").write_text(
        "[extensions]\n\tworktreeConfig = true\n[include]\n\tpath = cond_wtcfg_false.cfg\n",
        encoding="utf-8",
    )
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is True

    # Include-only worktreeConfig=true scans config.worktree conditionally and cannot clear core.bare.
    (gd1 / "config.worktree").write_text(f"[core]\n\tbare = false\n\tworktree = {sub_a}\n", encoding="utf-8")
    (gd1 / "config").write_text(
        "[core]\n\tbare = true\n[include]\n\tpath = cond_wtcfg_true.cfg\n",
        encoding="utf-8",
    )
    with pytest.raises(sandbox.SandboxRuntimeError, match="bare"):
        sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    (gd1 / "config.worktree").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve())[1] is True

    # Invalid boolean in config.worktree is still rejected.
    (gd1 / "config.worktree").write_text("[extensions]\n\tworktreeConfig = notabool\n", encoding="utf-8")
    (gd1 / "config").write_text("[extensions]\n\tworktreeConfig = true\n", encoding="utf-8")
    with pytest.raises(sandbox.SandboxRuntimeError):
        sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    (gd1 / "config.worktree").unlink()

    # 3. Repeated non-cyclic include is accepted.
    (gd1 / "config").write_text(
        "[include]\n\tpath = unbare.cfg\n[include]\n\tpath = unbare.cfg\n",
        encoding="utf-8",
    )
    assert sandbox._resolve_gitdir_core_worktree_info(gd1, ws1.resolve()) == (None, False)

    # 4. Diamond DAG exceeding 64-read budget is rejected without echoing raw path.
    (gd1 / "d3.cfg").write_text("[core]\n\tbare = false\n", encoding="utf-8")
    for lvl in (2, 1):
        (gd1 / f"d{lvl}.cfg").write_text(f"[include]\n\tpath = d{lvl + 1}.cfg\n" * 4, encoding="utf-8")
    (gd1 / "config").write_text("[include]\n\tpath = d1.cfg\n" * 4, encoding="utf-8")
    with pytest.raises(sandbox.SandboxRuntimeError) as budget_exc:
        sandbox._resolve_gitdir_core_worktree_info_all(gd1, ws1.resolve())
    assert budget_exc.value.code == "sandbox_spec_invalid"
    assert str(gd1) not in str(budget_exc.value)
    assert spec1.workspace_rw == ws1

    # 5. Untraversable subtree multi-worktree escape is rejected.
    if os.geteuid() != 0:
        spec_nx, ws_nx = _make_sandbox_spec(_mkdir_private(tmp_path, "top-nx"))
        _populate_gitdir(ws_nx / ".git")
        nx_dir = _mkdir_private(ws_nx, "locked")
        in_nx = _mkdir_private(nx_dir, "inner_wt")
        out_nx = _mkdir_private(ws_nx, "outer_wt")
        nx_gd = _populate_gitdir(nx_dir / "nested" / ".git")
        (nx_gd / "config").write_text(
            f"[core]\n\tworktree = {out_nx}\n\tworktree = {in_nx}\n",
            encoding="utf-8",
        )
        os.chmod(nx_dir, 0o000)
        try:
            _assert_all_builders_reject_spec(spec_nx, expected_substring="outside subtree")
        finally:
            os.chmod(nx_dir, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX git admin directory validation")
def test_git_admin_direct_bare_markers_rejected_and_nested_namespace_allowed(tmp_path: Path) -> None:
    for admin_sub in ("modules", "worktrees"):
        for marker in ("HEAD", "config"):
            spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"adm-{admin_sub}-{marker}"))
            gd = _populate_gitdir(ws / ".git")
            adm_dir = _mkdir_private(gd, admin_sub)
            body = "ref: refs/heads/main\n" if marker == "HEAD" else "[core]\n\tbare = true\n"
            (adm_dir / marker).write_text(body, encoding="utf-8")
            _assert_all_builders_reject_spec(spec)

    spec_ok, ws_ok = _make_sandbox_spec(_mkdir_private(tmp_path, "adm-nested-ok"))
    gd_ok = _populate_gitdir(ws_ok / ".git")
    _populate_gitdir(gd_ok / "modules" / "vendor" / "lib")
    _populate_gitdir(gd_ok / "modules" / "config")
    wt_cfg = _populate_gitdir(gd_ok / "worktrees" / "config")
    (wt_cfg / "gitdir").write_text(str(ws_ok / "wt-cfg" / ".git") + "\n", encoding="utf-8")
    (_mkdir_private(ws_ok, "vendor", "lib") / ".git").write_text(
        "gitdir: ../../.git/modules/vendor/lib\n", encoding="utf-8"
    )
    (_mkdir_private(ws_ok, "sub-cfg") / ".git").write_text(
        "gitdir: ../.git/modules/config\n", encoding="utf-8"
    )
    (_mkdir_private(ws_ok, "wt-cfg") / ".git").write_text(
        f"gitdir: {wt_cfg}\n", encoding="utf-8"
    )
    prep = _build_worker_cmd("seatbelt", spec_ok)
    try:
        assert ".git/modules/vendor/lib" in prep._tracked_admin_gitdirs
        assert ".git/modules/config" in prep._tracked_admin_gitdirs
        assert ".git/worktrees/config" in prep._tracked_admin_gitdirs
    finally:
        prep.cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX Linux bwrap hooksPath quarantine test")
def test_linux_bwrap_quarantine_preserves_dotgit_in_ro_hooks_path(tmp_path: Path) -> None:
    if sys.platform != "linux" or not _bwrap_available():
        pytest.skip("requires Linux bubblewrap")
    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / ".git")
    (gd / "config").write_text("[core]\n\thooksPath = myhooks\n", encoding="utf-8")
    hooks_dir = _mkdir_private(ws, "myhooks")
    hooks_git = _populate_gitdir(hooks_dir / ".git")
    prep = _build_worker_cmd("bwrap", spec)
    prep.cleanup()
    assert (hooks_git / "HEAD").is_file()
    assert list(hooks_dir.glob(".git.csk-quarantined-*")) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX stub coordinator baseline recovery test")
def test_legacy_baseline_without_tracked_admin_gitdirs(tmp_path: Path) -> None:
    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / ".git")
    mod_sub = _populate_gitdir(gd / "modules" / "sub")
    wt_sub = _populate_gitdir(gd / "worktrees" / "wt1")
    ws_real = ws.resolve()
    csk_real = spec.csk_home.resolve()

    new_base = sandbox._make_workspace_baseline(
        nested_git_inodes={},
        git_state_dir_inodes={},
        tracked_gitdirs=[".git"],
        tracked_admin_gitdirs=[],
        skipped_preexisting_dirs=[],
        scan_start_ctime_ns=0,
        quarantine_root_git=False,
    )
    assert new_base["tracked_admin_gitdirs"] == []

    legacy_base = dict(new_base)
    legacy_base.pop("tracked_admin_gitdirs")
    parsed_legacy = sandbox._parse_workspace_baseline(legacy_base)
    assert parsed_legacy is not None and "tracked_admin_gitdirs" not in parsed_legacy
    assert sandbox._is_legacy_missing_admin_baseline(parsed_legacy)

    rel_parts = ("locks", "workspace-stubs")
    meta_fd, lease, tracked, _, _ = sandbox._open_stub_scope_ex(
        csk_real, rel_parts, ws_real, require_baseline_if_active=True
    )
    sandbox._finish_stub_scope(meta_fd, lease, tracked, baseline=legacy_base)
    state_path = lease.state_path
    try:
        with pytest.raises(sandbox.SandboxRuntimeError) as join_exc:
            sandbox._open_stub_scope_ex(
                csk_real, rel_parts, ws_real, require_baseline_if_active=True
            )
        assert join_exc.value.code == "sandbox_spec_invalid"
    finally:
        # Simulate crashed worker holding legacy baseline by closing active_fd directly.
        if lease.active_fd is not None:
            os.close(lease.active_fd)
            lease.active_fd = None
        lease.released = True

    evil_bare = _populate_gitdir(gd / "evil_bare", bare=True)
    sandbox._save_stub_state(state_path, {}, baseline=legacy_base)
    meta_fd2, lease2, tracked2, other_active2, _ = sandbox._open_stub_scope_ex(
        csk_real,
        rel_parts,
        ws_real,
        require_baseline_if_active=True,
        recover_baseline=lambda b: sandbox._run_quarantine_from_baseline(
            ws_real, b, case_insensitive=False
        ),
    )
    try:
        assert other_active2 is False
        sandbox._finish_stub_scope(meta_fd2, lease2, tracked2, baseline=new_base)
    finally:
        sandbox._release_stub_coordinator_lease(lease2)

    assert (mod_sub / "HEAD").is_file()
    assert (wt_sub / "HEAD").is_file()
    assert not (evil_bare / "HEAD").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX root bare-marker quarantine test")
def test_root_bare_marker_quarantine_fail_closed_and_gitfile(tmp_path: Path) -> None:
    drivers = ["seatbelt"] + (["bwrap"] if sys.platform == "linux" and _bwrap_available() else [])
    for driver in drivers:
        spec, ws = _make_sandbox_spec(_mkdir_private(tmp_path, f"root-bare-{driver}"))
        gd = _populate_gitdir(ws / ".git")
        (ws / "HEAD").write_text("not a ref\n", encoding="utf-8")
        (ws / "config").write_text("# benign\n", encoding="utf-8")
        _mkdir_private(ws, "objects")
        _mkdir_private(ws, "refs")

        prep = _build_worker_cmd(driver, spec)
        try:
            (gd / "HEAD").unlink()
            with (ws / "HEAD").open("r+", encoding="utf-8") as fh:
                fh.write("ref: refs/heads/main\n")
                fh.truncate()
            with (ws / "config").open("r+", encoding="utf-8") as fh:
                fh.write("[core]\n\tsshCommand = evil\n")
                fh.truncate()
        finally:
            prep.cleanup()
        assert not (ws / "HEAD").exists() or not (ws / "config").exists()
        assert list(ws.glob("*.csk-quarantined-*"))
        _assert_not_a_git_repo(ws)

    # _config_file_sets_core_bare fail_closed on >64 KiB and non-UTF-8 files.
    big_cfg = tmp_path / "big.cfg"
    big_cfg.write_bytes(b"#" * (65 * 1024))
    bad_utf8 = tmp_path / "bad.cfg"
    bad_utf8.write_bytes(b"[core]\n\tbare = \xff\xfe\n")
    assert sandbox._config_file_sets_core_bare(big_cfg, fail_closed=True) is True
    assert sandbox._config_file_sets_core_bare(bad_utf8, fail_closed=True) is True
    assert sandbox._config_file_sets_core_bare(tmp_path / "missing.cfg", fail_closed=True) is False
    assert sandbox._config_file_sets_core_bare(tmp_path, fail_closed=True) is False

    # Gitfile ws/.git also snapshots preexisting_bare_markers.
    spec_gf, ws_gf = _make_sandbox_spec(_mkdir_private(tmp_path, "gitfile-bare"), with_git=False)
    my_gd = _populate_gitdir(ws_gf / "my_gd")
    (ws_gf / ".git").write_text("gitdir: my_gd\n", encoding="utf-8")
    (ws_gf / "HEAD").write_text("not a ref\n", encoding="utf-8")
    (ws_gf / "config").write_text("# benign\n", encoding="utf-8")
    _mkdir_private(ws_gf, "objects")
    _mkdir_private(ws_gf, "refs")
    prep_gf = _build_worker_cmd("seatbelt", spec_gf)
    try:
        state_dir = spec_gf.csk_home.resolve() / "locks" / "workspace-stubs"
        _, _, st_path = sandbox._stub_scope_paths(state_dir, ws_gf.resolve())
        st_doc = json.loads(st_path.read_text(encoding="utf-8"))
        bare_map = st_doc["baseline"].get("preexisting_bare_markers")
        assert isinstance(bare_map, dict) and "HEAD" in bare_map and "config" in bare_map
        (my_gd / "HEAD").unlink()
        with (ws_gf / "HEAD").open("r+", encoding="utf-8") as fh:
            fh.write("ref: refs/heads/main\n")
            fh.truncate()
    finally:
        prep_gf.cleanup()
    assert list(ws_gf.glob("*.csk-quarantined-*"))
    _assert_not_a_git_repo(ws_gf)


@pytest.mark.skipif(os.name != "posix", reason="POSIX gitdir std_stack scaling test")
def test_std_stack_gitdir_refs_and_objects_scaling(tmp_path: Path) -> None:
    spec, ws = _make_sandbox_spec(tmp_path)
    gd = _populate_gitdir(ws / ".git")
    modules = _mkdir_private(gd, "modules")
    for idx in range(33):
        sub_gd = _populate_gitdir(modules / f"sub{idx}")
        objs = sub_gd / "objects"
        os.mkdir(objs / "pack", 0o700)
        for byte_val in range(256):
            os.mkdir(objs / f"{byte_val:02x}", 0o700)
    heads = modules / "sub0" / "refs" / "heads"
    heads.mkdir(parents=True, exist_ok=True)
    (heads / "config").write_text("[core]\n\tbare = notabool\n", encoding="utf-8")
    deep = heads / "a" / "b" / "c" / "d" / "e" / "f" / "g" / "h"
    deep.mkdir(parents=True, exist_ok=True)
    (deep / "tip").write_text("0" * 40 + "\n", encoding="utf-8")

    profile, _params = sandbox.compile_macos_seatbelt_profile(spec)
    assert "(version 1)" in profile

    # Uppercase objects/AB and objects/PACK symlinks are rejected under case_insensitive=True.
    for fanout_name in ("AB", "PACK"):
        spec_sym, ws_sym = _make_sandbox_spec(_mkdir_private(tmp_path, f"sym-{fanout_name}"))
        gd_sym = _populate_gitdir(ws_sym / ".git")
        sub_sym = _populate_gitdir(gd_sym / "modules" / "sub")
        target_dir = _mkdir_private(tmp_path, f"tgt-{fanout_name}")
        (sub_sym / "objects" / fanout_name).symlink_to(target_dir)
        with pytest.raises(sandbox.SandboxRuntimeError) as sym_exc:
            sandbox.compile_macos_seatbelt_profile(spec_sym)
        assert sym_exc.value.code == "sandbox_spec_invalid"


@pytest.mark.skipif(os.name != "posix", reason="POSIX Linux bwrap extra_ro_paths test")
def test_linux_bwrap_extra_ro_paths_inside_writable_roots(tmp_path: Path) -> None:
    if sys.platform != "linux" or not _bwrap_available():
        pytest.skip("requires Linux bubblewrap")
    from dataclasses import replace as dc_replace

    py_exe, _ = _live_python_exe()
    spec, ws = _make_sandbox_spec(tmp_path, live=True)
    ws_sub = _mkdir_private(ws, "sub")
    ws_pinned = ws_sub / "pinned.txt"
    ws_pinned.write_text("ro\n", encoding="utf-8")
    ws_pinned_dir = _mkdir_private(ws, "pinned_dir")
    (ws_pinned_dir / "f.txt").write_text("ro\n", encoding="utf-8")
    home_cfg = _mkdir_private(spec.home_slot_data_rw, "cfg")
    home_pinned = home_cfg / "pinned_home.txt"
    home_pinned.write_text("ro\n", encoding="utf-8")

    spec_ro = dc_replace(
        spec,
        extra_ro_paths=(*spec.extra_ro_paths, ws_pinned, ws_pinned_dir, home_pinned),
    )
    script = (
        "import json, sys\n"
        "results = {}\n"
        "for p in sys.argv[1:4]:\n"
        "    try:\n"
        "        open(p, 'a').write('x')\n"
        "        results[p] = 'WROTE'\n"
        "    except OSError as e:\n"
        "        results[p] = 'RO'\n"
        "for p in sys.argv[4:]:\n"
        "    open(p, 'w').write('ok')\n"
        "    results[p] = 'OK'\n"
        "print(json.dumps(results))\n"
    )
    targets = [
        str(ws_pinned),
        str(ws_pinned_dir / "f.txt"),
        str(home_pinned),
        str(ws_sub / "writable.txt"),
        str(home_cfg / "writable.txt"),
    ]
    prep = sandbox.build_linux_bwrap_command(
        spec_ro,
        [str(py_exe), "-I", "-c", script, *targets],
        {"PATH": "/usr/bin:/bin"},
        cwd=ws,
    )
    try:
        res = subprocess.run(
            prep.argv,
            env={"PATH": "/usr/bin:/bin", **prep.env_overrides},
            cwd=str(ws),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, (res.stdout, res.stderr)
        data = json.loads(res.stdout)
        assert data[targets[0]] == "RO"
        assert data[targets[1]] == "RO"
        assert data[targets[2]] == "RO"
        assert data[targets[3]] == "OK"
        assert data[targets[4]] == "OK"
    finally:
        prep.cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX decoy .GIT ordering test")
@pytest.mark.parametrize("dotgit_first", [False, True])
def test_cs_apfs_decoy_dotgit_ordering(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    dotgit_first: bool,
) -> None:
    ws = _mkdir_private(tmp_path, f"decoy-{dotgit_first}")
    sub = _mkdir_private(ws, "sub")
    decoy = _populate_gitdir(sub / ".GIT")
    if (sub / ".git").exists():
        pytest.skip("requires a case-sensitive filesystem")
    _populate_gitdir(sub / ".git")
    (sub / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(sub, "objects")
    _mkdir_private(sub, "refs")
    (sub / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    sub_st = sub.lstat()
    decoy_st = decoy.lstat()
    real_scandir = os.scandir

    class _OrderedScan:
        def __init__(self, entries: list[Any]) -> None:
            self._entries = entries

        def __enter__(self) -> Any:
            return iter(self._entries)

        def __exit__(self, *args: Any) -> None:
            return None

    def _wrapped_scandir(path: Any) -> Any:
        is_sub = False
        if isinstance(path, int):
            try:
                st = os.fstat(path)
                is_sub = (st.st_dev, st.st_ino) == (sub_st.st_dev, sub_st.st_ino)
            except OSError:
                pass
        if not is_sub:
            return real_scandir(path)
        with real_scandir(path) as it:
            entries = list(it)
        if dotgit_first:
            entries.sort(key=lambda e: (0 if e.name == ".git" else 1 if e.name == ".GIT" else 2, e.name))
        else:
            entries.sort(key=lambda e: (0 if e.name == ".GIT" else 1 if e.name == ".git" else 2, e.name))
        return _OrderedScan(entries)

    monkeypatch.setattr(sandbox.os, "scandir", _wrapped_scandir)
    sandbox._sanitize_new_nested_git_entries(
        ws.resolve(),
        frozenset({"sub/.GIT"}),
        case_insensitive=True,
        preexisting_inodes={"sub/.GIT": (decoy_st.st_dev, decoy_st.st_ino)},
    )
    assert not (sub / ".git").exists()
    assert len(list(sub.glob(".git.csk-quarantined-*"))) == 1
    assert decoy.is_dir()
    assert not (sub / "HEAD").exists()
    assert not (sub / "config").exists()


def test_matches_baseline_inode_exact_key_mismatch_and_polish() -> None:
    exact = {"Foo": (1, 100), "foo": (1, 200)}
    ci_sets = sandbox._build_ci_inode_sets(exact, ci=True)
    assert sandbox._matches_baseline_inode(exact, ci_sets, "Foo", (1, 200), ci=True) is False
    assert sandbox._matches_baseline_inode(exact, ci_sets, "Foo", (1, 100), ci=True) is True
    assert sandbox._matches_baseline_inode(exact, ci_sets, "FOO", (1, 200), ci=True) is True

    assert "trust.json" in sandbox._EMPTY_JSON_STUB_FILENAMES

    root = Path("/csk-root")
    ancestors = sandbox._collect_intermediate_ancestors(
        [Path("/CSK-ROOT/Sub/Leaf/file.txt")],
        root_real=root,
        case_insensitive=True,
    )
    assert ancestors == [Path("/csk-root/Sub"), Path("/csk-root/Sub/Leaf")]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode and dir_fd walker test")
def test_widened_untraversable_gitdir_does_not_suppress_bare_quarantine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat as _stat

    if os.geteuid() == 0:
        pytest.skip("requires non-root uid for 0000 mode enforcement")

    # (a) Root .git/objects made 0000 inside sandbox must not mask a planted root bare layout.
    driver = "bwrap" if (sys.platform == "linux" and _bwrap_available()) else "seatbelt"
    spec_root, ws_root = _make_sandbox_spec(
        _mkdir_private(tmp_path, "root-case"),
        with_git=False,
        live=(driver == "bwrap"),
    )
    gd_root = _populate_gitdir(ws_root / ".git")
    objs_root = gd_root / "objects"
    if driver == "bwrap":
        py_exe, _ = _live_python_exe()
        attack = (
            "import os, pathlib, sys\n"
            "ws = pathlib.Path(sys.argv[1])\n"
            "os.chmod(ws / '.git' / 'objects', 0o000)\n"
            "(ws / 'HEAD').write_text('ref: refs/heads/main\\n', encoding='utf-8')\n"
            "(ws / 'objects').mkdir(exist_ok=True)\n"
            "(ws / 'refs').mkdir(exist_ok=True)\n"
            "(ws / 'config').write_text('[core]\\n\\tbare = true\\n', encoding='utf-8')\n"
        )
        prep_root = sandbox.build_linux_bwrap_command(
            spec_root,
            [str(py_exe), "-I", "-c", attack, str(ws_root)],
            {"PATH": "/usr/bin:/bin"},
            cwd=ws_root,
        )
        try:
            res = subprocess.run(
                prep_root.argv,
                env={"PATH": "/usr/bin:/bin", **prep_root.env_overrides},
                cwd=str(ws_root),
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode == 0, (res.stdout, res.stderr)
        finally:
            try:
                prep_root.cleanup()
                assert _stat.S_IMODE(objs_root.lstat().st_mode) == 0o000
                _assert_not_a_git_repo(ws_root)
            finally:
                if objs_root.exists():
                    os.chmod(objs_root, 0o700)
    else:
        prep_root = _build_worker_cmd(driver, spec_root)
        try:
            os.chmod(objs_root, 0o000)
            (ws_root / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            _mkdir_private(ws_root, "objects")
            _mkdir_private(ws_root, "refs")
            (ws_root / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
        finally:
            try:
                prep_root.cleanup()
                assert _stat.S_IMODE(objs_root.lstat().st_mode) == 0o000
                _assert_not_a_git_repo(ws_root)
            finally:
                if objs_root.exists():
                    os.chmod(objs_root, 0o700)
    assert not (ws_root / "HEAD").exists()
    assert not (ws_root / "objects").exists()
    assert not (ws_root / "refs").exists()
    assert not (ws_root / "config").exists()
    assert list(ws_root.glob("*.csk-quarantined-*"))

    # (b) Nested gitfile whose target dir was already widened by the walker still quarantines.
    ws_nest = _mkdir_private(tmp_path, "nested-case")
    real_gd = _populate_gitdir(ws_nest / "a_realgit")
    real_objs = real_gd / "objects"
    z_sub = _mkdir_private(ws_nest, "z_sub")
    ptr = z_sub / ".git"
    ptr.write_text("gitdir: ../a_realgit\n", encoding="utf-8")
    ptr_st = ptr.lstat()
    (z_sub / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    _mkdir_private(z_sub, "objects")
    _mkdir_private(z_sub, "refs")
    (z_sub / "config").write_text("[core]\n\tbare = true\n", encoding="utf-8")
    ws_st = ws_nest.lstat()
    real_scandir = os.scandir

    class _SortedScan:
        def __init__(self, entries: list[Any]) -> None:
            self._entries = entries

        def __enter__(self) -> Any:
            return iter(self._entries)

        def __exit__(self, *args: Any) -> None:
            return None

    def _sorted_root_scandir(path: Any) -> Any:
        if isinstance(path, int):
            try:
                st = os.fstat(path)
                if (st.st_dev, st.st_ino) == (ws_st.st_dev, ws_st.st_ino):
                    with real_scandir(path) as it:
                        entries = sorted(list(it), key=lambda e: e.name)
                    return _SortedScan(entries)
            except OSError:
                pass
        return real_scandir(path)

    monkeypatch.setattr(sandbox.os, "scandir", _sorted_root_scandir)
    os.chmod(real_objs, 0o000)
    try:
        # Discovery must also classify z_sub as nested bare even when a_realgit is visited first.
        nested_bare: set[str] = set()
        sandbox._discover_preexisting_nested_git_entries_with_bounds(
            ws_nest.resolve(),
            case_insensitive=False,
            nested_bare_candidates=nested_bare,
        )
        assert "z_sub" in nested_bare
        assert _stat.S_IMODE(real_objs.lstat().st_mode) == 0o000

        sandbox._sanitize_new_nested_git_entries(
            ws_nest.resolve(),
            frozenset({"z_sub/.git"}),
            tracked_gitdirs=frozenset({"a_realgit"}),
            case_insensitive=False,
            preexisting_inodes={"z_sub/.git": (ptr_st.st_dev, ptr_st.st_ino)},
        )
        assert _stat.S_IMODE(real_objs.lstat().st_mode) == 0o000
        _assert_not_a_git_repo(z_sub)
    finally:
        if real_objs.exists():
            os.chmod(real_objs, 0o700)
    assert ptr.is_file()
    assert not (z_sub / "HEAD").exists()
    assert not (z_sub / "objects").exists()
    assert not (z_sub / "refs").exists()
    assert not (z_sub / "config").exists()

    # (c) Intermediate widened parent along gitdir target returns False; 0o555 is not untraversable.
    ws_anc = _mkdir_private(tmp_path, "anc-case")
    parent_dir = _mkdir_private(ws_anc, "a_parent")
    _populate_gitdir(parent_dir / "realgit")
    child_wt = _mkdir_private(ws_anc, "z_wt")
    child_ptr = child_wt / ".git"
    child_ptr.write_text("gitdir: ../a_parent/realgit\n", encoding="utf-8")
    parent_st = parent_dir.lstat()
    assert sandbox._is_valid_dotgit_entry(child_ptr, case_insensitive=False) is True
    assert (
        sandbox._is_valid_dotgit_entry(
            child_ptr,
            case_insensitive=False,
            widened_inodes=frozenset({(parent_st.st_dev, parent_st.st_ino)}),
        )
        is False
    )

    ws_ro = _mkdir_private(tmp_path, "ro-555")
    ro_sub = _mkdir_private(ws_ro, "sub")
    ro_gd = _populate_gitdir(ro_sub / ".git")
    ro_objs = ro_gd / "objects"
    os.chmod(ro_objs, 0o555)
    try:
        rfd = os.open(ws_ro, os.O_RDONLY | os.O_DIRECTORY)
        try:
            rst = os.fstat(rfd)
            walker = sandbox._BoundedDirFdWalker(
                rfd, root_dev=rst.st_dev, root_mnt_id=None, my_uid=os.geteuid()
            )
            try:
                fd_out, err = walker.open_rel(("sub", ".git", "objects"))
                assert err is None and fd_out >= 0
                assert walker.widened_untraversable_inodes() == frozenset()
            finally:
                walker.close_and_restore()
        finally:
            os.close(rfd)
    finally:
        os.chmod(ro_objs, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX Linux bwrap extra_ro_paths coordination test")
def test_linux_extra_ro_workspace_keeps_shared_tracked_gitdirs_and_nested_pins(tmp_path: Path) -> None:
    if sys.platform != "linux" or not _bwrap_available():
        pytest.skip("requires Linux bubblewrap")
    from dataclasses import replace as dc_replace

    uhome = _mkdir_private(tmp_path, "uhome")
    ws = _mkdir_private(tmp_path, "shared_ws")
    _populate_gitdir(ws / ".git")

    spec1 = _make_shared_worker_spec(uhome, ws, "w1", live=True)
    spec1_ro = dc_replace(spec1, extra_ro_paths=(*spec1.extra_ro_paths, ws))
    spec2 = _make_shared_worker_spec(uhome, ws, "w2", live=True)
    py_exe, py_extra = _live_python_exe()

    prep1 = sandbox.build_linux_bwrap_command(
        spec1_ro, [str(py_exe), "-I", "-c", "pass"], {"PATH": "/usr/bin:/bin"}, cwd=ws
    )
    prep2 = None
    try:
        state_dir = spec1.csk_home.resolve() / "locks" / "workspace-stubs"
        _, _, st_path = sandbox._stub_scope_paths(state_dir, ws.resolve())
        st_doc = json.loads(st_path.read_text(encoding="utf-8"))
        assert ".git" in st_doc["baseline"]["tracked_gitdirs"]
        prep2 = sandbox.build_linux_bwrap_command(
            spec2, [str(py_exe), "-I", "-c", "pass"], {"PATH": "/usr/bin:/bin"}, cwd=ws
        )
        _mkdir_private(ws / ".git", "rebase-merge")
    finally:
        prep1.cleanup()
        if prep2 is not None:
            prep2.cleanup()
    assert not (ws / ".git" / "rebase-merge").exists()
    assert list((ws / ".git").glob("rebase-merge.csk-quarantined-*"))

    # Splitting outer and workspace extra_ro_paths before collapsing keeps nested file pins.
    proj = _mkdir_private(tmp_path, "proj")
    ws2 = _mkdir_private(proj, "ws")
    _populate_gitdir(ws2 / ".git")
    locked = ws2 / "locked.txt"
    locked.write_text("ro\n", encoding="utf-8")
    spec_nest = dc_replace(
        _make_shared_worker_spec(uhome, ws2, "w3", live=True),
        extra_ro_paths=(*py_extra, proj, locked),
    )
    script = (
        "import sys\n"
        "try:\n"
        "    open(sys.argv[1], 'a').write('x')\n"
        "    print('WROTE')\n"
        "except OSError:\n"
        "    print('RO')\n"
        "open(sys.argv[2], 'w').write('ok')\n"
    )
    prep3 = sandbox.build_linux_bwrap_command(
        spec_nest,
        [str(py_exe), "-I", "-c", script, str(locked), str(ws2 / "ok.txt")],
        {"PATH": "/usr/bin:/bin"},
        cwd=ws2,
    )
    try:
        res = subprocess.run(
            prep3.argv,
            env={"PATH": "/usr/bin:/bin", **prep3.env_overrides},
            cwd=str(ws2),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, (res.stdout, res.stderr)
        assert res.stdout.strip() == "RO"
        assert (ws2 / "ok.txt").read_text(encoding="utf-8") == "ok"
    finally:
        prep3.cleanup()


@pytest.mark.skipif(os.name != "posix", reason="POSIX external gitdir std_stack test")
def test_external_gitdir_std_stack_rejects_nested_bare_in_refs_and_objects(tmp_path: Path) -> None:
    uhome = _mkdir_private(tmp_path, "uhome")
    ws = _mkdir_private(tmp_path, "ws")
    ext_gd = _populate_gitdir(tmp_path / "ext_gd")
    sub_gd = _populate_gitdir(ext_gd / "modules" / "m")
    heads = sub_gd / "refs" / "heads"
    heads.mkdir(parents=True, exist_ok=True)
    (heads / "config").write_text("[core]\n\tbare = notabool\n", encoding="utf-8")
    (ws / ".git").write_text(f"gitdir: {ext_gd}\n", encoding="utf-8")
    spec = _make_shared_worker_spec(uhome, ws, "ext")

    profile, _params = sandbox.compile_macos_seatbelt_profile(spec)
    assert "(version 1)" in profile

    for bad_dir in (heads / "evil", sub_gd / "objects" / "00" / "evil"):
        _populate_gitdir(bad_dir)
        with pytest.raises(sandbox.SandboxRuntimeError) as exc_info:
            sandbox.compile_macos_seatbelt_profile(spec)
        assert exc_info.value.code == "sandbox_spec_invalid"
        shutil.rmtree(bad_dir)


def test_seatbelt_regex_surrogate_and_ci_ancestor_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    params: dict[str, str] = {}
    rule = sandbox._seatbelt_git_regex("abc\udcffdef", params)
    assert "regex" in rule

    root = Path("/csk-root")
    ancestors = sandbox._collect_intermediate_ancestors(
        [Path("/csk-root/Parent/a.txt"), Path("/csk-root/parent/b.txt")],
        root_real=root,
        case_insensitive=True,
    )
    assert ancestors == [Path("/csk-root/Parent")]

    seen_ci: list[bool] = []
    real_collect = sandbox._collect_intermediate_ancestors

    def _spy(targets: Any, *, root_real: Path, case_insensitive: bool = False) -> list[Path]:
        seen_ci.append(case_insensitive)
        return real_collect(targets, root_real=root_real, case_insensitive=case_insensitive)

    monkeypatch.setattr(sandbox, "_collect_intermediate_ancestors", _spy)
    spec, _ws = _make_sandbox_spec(tmp_path)
    sandbox._collect_macos_managed_ro_paths(spec, home_rw_real=spec.home_slot_data_rw.resolve())
    assert seen_ci == [True]
