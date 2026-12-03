from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from csk.builds import go_provision as provision
from csk.builds import toolchain


def archive(extra=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=1) as tar:
        for name, mode, contents in (("go/bin/go", 0o755, b"offline launcher\n"),
                                     ("go/VERSION", 0o644, b"offline version\n")):
            entry = tarfile.TarInfo(name)
            entry.mode = mode
            entry.size = len(contents)
            tar.addfile(entry, io.BytesIO(contents))
        if extra is not None:
            tar.addfile(extra)
    return buffer.getvalue()


@pytest.fixture
def offline(tmp_path, monkeypatch, request):
    if os.name == "nt":
        pytest.skip("automatic provisioning is limited to the pinned POSIX platforms")
    # Every download is a bounded local byte stream; accidental networking fails this test file.
    for key in ("CSK_GO", "GOROOT", "CSK_NO_AUTO_TOOLCHAIN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(provision.urllib.request, "build_opener",
                        lambda *args: pytest.fail("network requested by an offline provision test"))
    monkeypatch.setattr(provision, "HOST_ROOTS", ())
    # Fixed-root fixtures live below the private tmp_path; its shared ancestors (such as /tmp)
    # belong to the host, so the ownership walk ends at tmp_path and fixture modes ignore the umask.
    monkeypatch.setattr(provision, "_OWNERSHIP_WALK_TOP", tmp_path)
    request.addfinalizer(lambda previous=os.umask(0o022): os.umask(previous))
    toolchain.reset_go_future_warning_state()
    payload = archive()
    pin = provision.Pin("linux-amd64", hashlib.sha256(payload).hexdigest())
    downloads = []

    def deliver(selected, output):
        assert selected == pin
        downloads.append(selected)
        output.write(payload)

    monkeypatch.setattr(provision, "_native_pin", lambda: pin)
    monkeypatch.setattr(provision, "_download", deliver)
    home = tmp_path / "manager"
    return home, pin, payload, downloads



def entry_at(home, pin):
    return home / "tools" / "store" / "go" / provision.VERSION / pin.platform


def no_publication(home, pin):
    entry = entry_at(home, pin)
    assert not entry.exists()
    assert not list(entry.parent.glob(".csk-go-*"))


# A failed transfer or digest never reaches extraction. A retry publishes the complete verified entry.
@pytest.mark.parametrize("failure", ["short", "digest", "interrupted"])
def test_transfer_verified_before_extraction(offline, monkeypatch, failure):
    home, pin, payload, downloads = offline
    with monkeypatch.context() as patch:
        def altered(selected, output):
            output.write(payload[:8] if failure != "digest" else payload + b"wrong")
            if failure == "interrupted":
                raise OSError("fixture download interrupted")
        patch.setattr(provision, "_download", altered)
        patch.setattr(provision, "_extract", lambda *_: pytest.fail("extraction began on unverified bytes"))
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
    assert exc.value.code == ("toolchain_provisioning_failed" if failure == "interrupted"
                              else "toolchain_provisioning_digest_mismatch")
    no_publication(home, pin)
    launcher, managed = provision.select(home, allow_download=True)
    assert managed and launcher.read_bytes() == b"offline launcher\n"
    assert downloads == [pin]


# Unadmitted tar names/types refuse, preserve outside state and discard private extraction, even after valid entries.
@pytest.mark.parametrize("shape", ["absolute", "parent", "backslash", "symlink", "hardlink", "device",
                                  "fifo", "duplicate", "type-change", "file-parent"])
def test_archive_containment_and_file_types(offline, monkeypatch, tmp_path, shape):
    home, pin, _, _ = offline
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"unchanged")
    paths = {"absolute": str(outside), "parent": "go/../outside.txt", "backslash": "go/dir\\name",
             "duplicate": "go/VERSION", "type-change": "go/bin/go", "file-parent": "go/VERSION/file"}
    entry = tarfile.TarInfo(paths.get(shape, "go/unit-marker"))
    entry.type = {"symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
                  "device": tarfile.CHRTYPE, "fifo": tarfile.FIFOTYPE,
                  "type-change": tarfile.DIRTYPE}.get(shape, tarfile.REGTYPE)
    if entry.islnk() or entry.issym():
        entry.linkname = str(outside)
    payload = archive(entry)
    alternate = provision.Pin(pin.platform, hashlib.sha256(payload).hexdigest())
    with monkeypatch.context() as patch:
        patch.setattr(provision, "_native_pin", lambda: alternate)
        patch.setattr(provision, "_download", lambda selected, output: output.write(payload))
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed"
    assert outside.read_bytes() == b"unchanged"
    no_publication(home, alternate)
    assert provision.select(home, allow_download=True)[0].read_bytes() == b"offline launcher\n"


def archive_of(*members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=1) as tar:
        for name, contents in members:
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if name.endswith("/go") else 0o644
            entry.size = len(contents)
            tar.addfile(entry, io.BytesIO(contents))
    return buffer.getvalue()


def deliver_archive(monkeypatch, pin, payload):
    alternate = provision.Pin(pin.platform, hashlib.sha256(payload).hexdigest())
    monkeypatch.setattr(provision, "_native_pin", lambda: alternate)
    monkeypatch.setattr(provision, "_download", lambda selected, output: output.write(payload))
    return alternate


# Every member must sit below the top-level go/ directory: a top-level file or a look-alike prefix
# refuses and publishes nothing, while the same names below go/ publish.
@pytest.mark.parametrize("outside", ["VERSION", "goroot/bin/go"])
def test_archive_members_outside_go_refuse(offline, monkeypatch, outside):
    home, pin, _, _ = offline
    rejected = deliver_archive(monkeypatch, pin, archive_of(
        ("go/bin/go", b"offline launcher\n"), (outside, b"outside\n")))
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed" and "invalid Go archive member" in exc.value.detail
    no_publication(home, rejected)
    deliver_archive(monkeypatch, pin, archive_of(("go/bin/go", b"offline launcher\n"), ("go/" + outside, b"inside\n")))
    launcher, managed = provision.select(home, allow_download=True)
    assert managed and (launcher.parent.parent / outside).read_bytes() == b"inside\n"


# The member count and the expanded size are capped before extraction completes: one entry or one byte
# over the cap refuses with nothing published, and an archive exactly at both caps publishes.
@pytest.mark.parametrize("cap", ["entries", "expanded"])
def test_archive_entry_and_expanded_caps(offline, monkeypatch, cap):
    home, pin, payload, _ = offline
    total = len(b"offline launcher\n") + len(b"offline version\n")
    limit, exact = ("MAX_ENTRIES", 2) if cap == "entries" else ("MAX_EXPANDED", total)
    monkeypatch.setattr(provision, limit, exact - 1)
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed"
    assert ("unsupported or duplicate" if cap == "entries" else "exceeds extraction limit") in exc.value.detail
    no_publication(home, pin)
    monkeypatch.setattr(provision, limit, exact)
    launcher, managed = provision.select(home, allow_download=True)
    assert managed and launcher.read_bytes() == b"offline launcher\n"


# A manager home writable by its group or by others never receives a toolchain: selection refuses
# before any transfer and names the home and its repair. An owner-only home is the positive control.
@pytest.mark.parametrize("bit", [stat.S_IWGRP, stat.S_IWOTH], ids=["group", "other"])
def test_shared_write_home_refuses_before_transfer(offline, bit):
    home, pin, _, downloads = offline
    home.mkdir(mode=0o700)
    home.chmod(0o700 | bit)
    for allow in (True, False):
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=allow)
        assert exc.value.code == "toolchain_provisioning_failed"
        assert f"owned manager home without shared write access: {home}" in exc.value.detail
        assert f"chmod go-w {home}" in exc.value.detail
    assert downloads == [] and not (home / "tools").exists()
    home.chmod(0o700)
    launcher, managed = provision.select(home, allow_download=True)
    assert managed and downloads == [pin]


class FakeResponse:
    """A response whose single receives return the given chunks; an exception chunk is raised."""

    def __init__(self, chunks, *, length=None, clock=None, step=0.0):
        self.chunks = list(chunks)
        self.headers = {} if length is None else {"Content-Length": str(length)}
        self.clock, self.step = clock, step

    def read1(self, size):
        assert 0 < size <= 64 << 10
        if self.clock is not None:
            self.clock[0] += self.step
        chunk = self.chunks.pop(0) if self.chunks else b""
        if isinstance(chunk, BaseException):
            raise chunk
        return chunk

    def read(self, _size):
        raise AssertionError("a buffered read can wait across many receives; the transport must use read1")

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


@pytest.fixture
def transport(offline, monkeypatch):
    """Drive the real transport through a fake opener that records its handlers and opens no socket."""
    import csk_offline_go

    assert csk_offline_go.original_download is not None
    opened = {}

    def respond(response):
        class Opener:
            def open(self, url, timeout=None):
                opened["url"], opened["timeout"] = url, timeout
                return response

        def build_opener(*handlers):
            opened["handlers"] = handlers
            return Opener()

        monkeypatch.setattr(provision.urllib.request, "build_opener", build_opener)

    return csk_offline_go.original_download, respond, opened


TRANSPORT_PIN = provision.Pin("linux-amd64", "0" * 64)


# The transport ignores proxies, even ones exported in the environment, installs the pinned redirect
# policy, opens the pinned go.dev URL with a socket timeout and writes the complete matching body.
def test_transport_disables_proxies_and_pins_redirects(transport, monkeypatch):
    import urllib.request

    download, respond, opened = transport
    for name in ("https_proxy", "HTTPS_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://proxy.invalid:3128")
    respond(FakeResponse([b"ab", b"c"], length=3))
    output = io.BytesIO()
    download(TRANSPORT_PIN, output)
    assert output.getvalue() == b"abc"
    proxies = [handler for handler in opened["handlers"] if isinstance(handler, urllib.request.ProxyHandler)]
    assert len(proxies) == 1 and proxies[0].proxies == {}
    assert sum(isinstance(handler, provision._OfficialRedirect) for handler in opened["handlers"]) == 1
    assert opened["url"] == "https://go.dev/dl/go1.27.4.linux-amd64.tar.gz"
    assert opened["timeout"] == provision.STALL_TIMEOUT == 30


# Only the same archive name below https://dl.google.com/go/ is a valid redirect target; another host,
# plain http, another platform's archive, an added query or a different path refuses.
@pytest.mark.parametrize(("target", "accepted"), [
    ("https://dl.google.com/go/go1.27.4.linux-amd64.tar.gz", True),
    ("https://evil.example/go/go1.27.4.linux-amd64.tar.gz", False),
    ("http://dl.google.com/go/go1.27.4.linux-amd64.tar.gz", False),
    ("https://dl.google.com/go/go1.27.4.darwin-arm64.tar.gz", False),
    ("https://dl.google.com/go/go1.27.4.linux-amd64.tar.gz?mirror=1", False),
    ("https://dl.google.com/other/go1.27.4.linux-amd64.tar.gz", False),
])
def test_redirect_target_is_pinned(target, accepted):
    import urllib.request

    handler = provision._OfficialRedirect()
    request = urllib.request.Request(TRANSPORT_PIN.url)
    if accepted:
        assert handler.redirect_request(request, None, 302, "Found", {}, target).full_url == target
        return
    with pytest.raises(ValueError, match="unexpected toolchain download redirect"):
        handler.redirect_request(request, None, 302, "Found", {}, target)


# The archive size cap refuses as soon as the body exceeds it, before the excess is written;
# a body of exactly the cap is accepted.
def test_transport_size_cap(transport, monkeypatch):
    download, respond, _ = transport
    monkeypatch.setattr(provision, "MAX_ARCHIVE", 10)
    respond(FakeResponse([b"x" * 6, b"x" * 5, b"x"]))
    output = io.BytesIO()
    with pytest.raises(ValueError, match="exceeds the size limit of 10 bytes") as exc:
        download(TRANSPORT_PIN, output)
    assert not isinstance(exc.value, provision.DownloadTimeout)
    assert output.getvalue() == b"x" * 6
    respond(FakeResponse([b"x" * 6, b"x" * 4]))
    output = io.BytesIO()
    download(TRANSPORT_PIN, output)
    assert output.getvalue() == b"x" * 10


# A body shorter or longer than its Content-Length refuses as incomplete; a matching length passes
# (see the proxy test) and an absent header is accepted.
@pytest.mark.parametrize(("chunks", "length"), [([b"abc"], 10), ([b"abc", b"d"], 3), ([b"abc"], None)])
def test_transport_content_length(transport, chunks, length):
    download, respond, _ = transport
    respond(FakeResponse(chunks, length=length))
    output = io.BytesIO()
    if length is None:
        download(TRANSPORT_PIN, output)
        assert output.getvalue() == b"abc"
        return
    with pytest.raises(ValueError, match="incomplete toolchain download"):
        download(TRANSPORT_PIN, output)


# The overall ceiling refuses as a timeout, not as a size problem, once the clock passes
# DOWNLOAD_TIMEOUT, and a transfer that ends inside it succeeds. The module clock is faked.
@pytest.mark.parametrize(("step", "refused"), [(4.0, True), (3.0, False)])
def test_transport_overall_ceiling(transport, monkeypatch, step, refused):
    from types import SimpleNamespace

    download, respond, _ = transport
    clock = [100.0]
    monkeypatch.setattr(provision, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(provision, "DOWNLOAD_TIMEOUT", 10)
    respond(FakeResponse([b"a", b"b", b"c"], clock=clock, step=step))
    output = io.BytesIO()
    if refused:
        with pytest.raises(provision.DownloadTimeout, match="did not finish within 10 s"):
            download(TRANSPORT_PIN, output)
        assert output.getvalue() == b"ab"
    else:
        download(TRANSPORT_PIN, output)
        assert output.getvalue() == b"abc"


# A slow link that keeps delivering bytes provisions: 60 receives 25 s apart take 25 minutes, far
# beyond the former 180 s budget, yet stay under the overall ceiling and never stall.
def test_transport_trickle_within_ceiling_succeeds(transport, monkeypatch):
    from types import SimpleNamespace

    download, respond, _ = transport
    clock = [0.0]
    monkeypatch.setattr(provision, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    assert provision.STALL_TIMEOUT > 25 and provision.DOWNLOAD_TIMEOUT >= 3600
    respond(FakeResponse([b"x"] * 60, length=60, clock=clock, step=25.0))
    output = io.BytesIO()
    download(TRANSPORT_PIN, output)
    assert output.getvalue() == b"x" * 60 and clock[0] > 180


# A receive that times out (no bytes for STALL_TIMEOUT seconds), during the body or while connecting,
# refuses as a stall with its own message; through selection it is toolchain_download_timeout and
# publishes nothing, while an unrelated network error keeps toolchain_provisioning_failed.
@pytest.mark.parametrize("where", ["body", "connect", "other-error"])
def test_transport_stall_is_a_distinct_timeout(transport, offline, monkeypatch, where):
    import urllib.error

    download, respond, opened = transport
    home, pin, _, _ = offline
    if where == "body":
        respond(FakeResponse([b"partial", TimeoutError("timed out")]))
    else:
        reason = TimeoutError("timed out") if where == "connect" else ConnectionRefusedError("refused")

        def failing_opener(*handlers):
            class Opener:
                def open(self, url, timeout=None):
                    raise urllib.error.URLError(reason)
            return Opener()

        monkeypatch.setattr(provision.urllib.request, "build_opener", failing_opener)
    if where != "other-error":
        with pytest.raises(provision.DownloadTimeout, match="stalled: no data received for 30 s"):
            download(TRANSPORT_PIN, io.BytesIO())
    if where == "body":
        respond(FakeResponse([b"partial", TimeoutError("timed out")]))
    monkeypatch.setattr(provision, "_download", download)
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    if where == "other-error":
        assert exc.value.code == "toolchain_provisioning_failed"
    else:
        assert exc.value.code == "toolchain_download_timeout"
        assert "stalled: no data received for 30 s" in exc.value.detail
        assert "select Go with CSK_GO or GOROOT" in exc.value.detail
    no_publication(home, pin)


# The operator's absolute selector wins over the store; conflicting or relative selectors never fall back.
def test_explicit_selection_precedes_store(offline, monkeypatch, tmp_path):
    home, pin, _, downloads = offline
    sealed, _ = provision.select(home, allow_download=True)
    root = tmp_path / "explicit"
    launcher = root / "bin" / "go"
    launcher.parent.mkdir(parents=True)
    launcher.write_bytes(b"operator fixture")
    launcher.chmod(0o700)
    monkeypatch.setenv("GOROOT", str(root))
    assert provision.select(home, allow_download=False) == (launcher, False)
    monkeypatch.setenv("CSK_GO", str(launcher))
    assert provision.select(home, allow_download=False) == (launcher, False)
    for candidate, code in ((str(sealed), "toolchain_executable_mismatch"), ("go", "untrusted_go_executable")):
        monkeypatch.setenv("CSK_GO", candidate)
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
        assert exc.value.code == code and downloads == [pin]
    monkeypatch.delenv("GOROOT")
    monkeypatch.setenv("CSK_GO", str(launcher))
    assert provision.select(home, allow_download=False) == (launcher, False)


# Read-only selection and opt-out make no home or network activity, and caller PATH never supplies the launcher.
def test_read_only_and_opt_out_never_download(offline, monkeypatch, tmp_path):
    home, pin, _, downloads = offline
    caller = tmp_path / "package"
    caller.mkdir()
    candidate = caller / "go"
    candidate.write_bytes(b"not invoked")
    candidate.chmod(0o700)
    monkeypatch.setenv("PATH", str(caller))
    for opt_out, allow in (("0", False), ("1", True)):
        monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", opt_out)
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=allow)
        assert exc.value.code == "go_toolchain_missing"
        assert downloads == [] and not home.exists()
    monkeypatch.delenv("CSK_NO_AUTO_TOOLCHAIN")
    launcher, managed = provision.select(home, allow_download=True)
    assert managed and launcher == entry_at(home, pin) / "go" / "bin" / "go"
    assert candidate.read_bytes() == b"not invoked"
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    assert provision.select(home, allow_download=False) == (launcher, True)
    assert downloads == [pin]


# A changed receipt, changed launcher, or linked entry refuses before reuse or download; restoring it restores selection.
@pytest.mark.parametrize("changed", ["receipt", "launcher", "linked-parent"])
def test_sealed_store_revalidation(offline, monkeypatch, tmp_path, changed):
    home, pin, _, downloads = offline
    launcher, _ = provision.select(home, allow_download=True)
    entry = entry_at(home, pin)
    if changed == "linked-parent":
        path = home / "tools"
        moved = tmp_path / "moved"
        path.rename(moved)
        path.symlink_to(moved, target_is_directory=True)
    else:
        path = entry / provision.RECEIPT if changed == "receipt" else launcher
        original = path.read_bytes()
        mode = stat.S_IMODE(path.stat().st_mode)
        path.chmod(0o700)
        path.write_bytes(b"{}" if changed == "receipt" else b"changed launcher")
        path.chmod(mode)
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed" and downloads == [pin]
    if changed == "linked-parent":
        assert path.is_symlink()
        path.unlink()
        moved.rename(path)
    else:
        assert path.read_bytes() == (b"{}" if changed == "receipt" else b"changed launcher")
        path.chmod(0o700)
        path.write_bytes(original)
        path.chmod(mode)
    assert provision.select(home, allow_download=False) == (launcher, True)


# The old forbidden roots persist and only the managed executable receives the manager-home exception.
def test_configure_preserves_protected_build_inputs(offline, monkeypatch, tmp_path):
    home, pin, _, _ = offline
    package = tmp_path / "project"
    base = toolchain.ToolchainConfig(tmp_path / "private", toolchain.OperatorSearchPath(()), (package,))
    cfg = provision.configure(base, home, allow_download=True)
    expected = entry_at(home, pin) / "go" / "bin" / "go"
    assert cfg.go_executable == expected and cfg.goroot == expected.parent.parent
    assert package in cfg.forbidden_roots
    operator = tmp_path / "operator" / "go"
    operator.parent.mkdir()
    operator.write_bytes(b"operator fixture")
    operator.chmod(0o700)
    monkeypatch.setenv("CSK_GO", str(operator))
    external = provision.configure(base, home, allow_download=False)
    assert external.go_executable == operator and external.goroot is None
    assert home in external.forbidden_roots and package in external.forbidden_roots
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.configure(base, home, allow_download=False, expected=expected)
    assert exc.value.code == "toolchain_executable_mismatch"
    # Any other explicit launcher inside the manager home refuses up front and names the remedy.
    planted = home / "operator" / "go"
    planted.parent.mkdir()
    planted.write_bytes(b"operator fixture")
    planted.chmod(0o700)
    monkeypatch.setenv("CSK_GO", str(planted))
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.configure(base, home, allow_download=False)
    assert exc.value.code == "untrusted_go_executable"
    assert f"selects {planted} inside the csk manager home {home}" in exc.value.detail
    assert "Unset CSK_GO and GOROOT so csk selects its verified store copy itself" in exc.value.detail


# Concurrent first users share one download and see a complete canonical tree, which stays absent during transfer.
def test_concurrent_first_use_publishes_once(offline, monkeypatch):
    home, pin, payload, _ = offline
    entered, proceed = threading.Event(), threading.Event()
    second_entered = threading.Event()
    calls = []
    worker = threading.local()
    existing = provision._existing

    def observe_existing(selected_home, selected_pin):
        seen = existing(selected_home, selected_pin)
        if seen is None and getattr(worker, "second", False):
            second_entered.set()
        return seen

    def slow_transfer(selected, output):
        calls.append(selected)
        entered.set()
        assert proceed.wait(10)
        output.write(payload)

    def second():
        worker.second = True
        return provision.select(home, allow_download=True)

    monkeypatch.setattr(provision, "_existing", observe_existing)
    monkeypatch.setattr(provision, "_download", slow_transfer)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(provision.select, home, allow_download=True)
        try:
            assert entered.wait(10)
            other = pool.submit(second)
            assert second_entered.wait(10)
            assert not entry_at(home, pin).exists()
        finally:
            proceed.set()
        assert first.result(timeout=15) == other.result(timeout=15)
    assert calls == [pin]
    launcher, managed = provision.select(home, allow_download=False)
    assert managed and launcher.read_bytes() == b"offline launcher\n"
    assert (entry_at(home, pin) / provision.RECEIPT).is_file()


# Each published platform digest is pinned independently; unsupported hosts require explicit selection.
@pytest.mark.parametrize(("system", "machine", "expected"), [
    ("darwin", "x86_64", "2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43"),
    ("darwin", "arm64", "91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4"),
    ("linux", "x86_64", "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"),
    ("linux", "aarch64", "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92"),
    ("win32", "AMD64", None),
    ("linux", "s390x", None),
])
def test_platform_pin_and_unsupported_host(tmp_path, monkeypatch, system, machine, expected):
    monkeypatch.setattr(provision.sys, "platform", system)
    monkeypatch.setattr(provision.platform, "machine", lambda: machine)
    pin = provision._native_pin()
    if expected is not None:
        arch = "amd64" if machine == "x86_64" else "arm64"
        assert pin == provision.Pin(f"{system}-{arch}", expected)
        assert pin.url == f"https://go.dev/dl/go1.27.4.{system}-{arch}.tar.gz"
        return
    home = tmp_path / "manager"
    assert pin is None
    monkeypatch.delenv("CSK_GO", raising=False)
    monkeypatch.delenv("GOROOT", raising=False)
    monkeypatch.setattr(provision, "_download", lambda *_: pytest.fail("unsupported platform requested a download"))
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "go_toolchain_missing" and not home.exists()
    operator = tmp_path / ("go.exe" if os.name == "nt" else "go")
    operator.write_bytes(b"explicit fixture")
    operator.chmod(0o700)
    monkeypatch.setenv("CSK_GO", str(operator))
    assert provision.select(home, allow_download=True) == (operator, False) and not home.exists()


# Official go1.27.4 archive SHA-256 values from the go.dev release catalog, kept apart from the code table.
OFFICIAL_GO_1_27_4_SHA256 = {
    "darwin-amd64": "2b799377704ef12db39bd254995d5c348c9cc8d86562ca817724390e56c38f43",
    "darwin-arm64": "91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4",
    "linux-amd64": "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840",
    "linux-arm64": "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92",
}


# The code's pin table equals the independently held official values exactly, so a typo, a missing
# platform or an extra platform fails here.
def test_pinned_digests_match_the_official_catalog():
    assert provision.VERSION == "1.27.4"
    assert provision.DIGESTS == OFFICIAL_GO_1_27_4_SHA256


# The pinned download passes the go-v1 gate it feeds: its family is tested and its patch is at or above
# that family's floor, so a later floor or pin change cannot leave csk downloading a refused Go.
def test_pinned_release_satisfies_its_family_floor():
    family, patch = provision.VERSION.rsplit(".", 1)
    assert family in toolchain.TESTED_GO_FAMILIES
    floor = toolchain.MINIMUM_GO_RELEASES[family]
    assert floor.startswith(family + ".") and int(patch) >= int(floor.rsplit(".", 1)[1])


# Windows has no os.geteuid and no pinned archive: with nothing selected, selection ends in the
# documented CSK_GO/GOROOT refusal before the store, the fixed roots or the network; an explicit
# CSK_GO or GOROOT is accepted, also when the manager home exists or the selection lies inside it.
# sys.platform and the machine are simulated and os.geteuid is removed process-wide. os.name is
# "nt" only in the module's own os view, because pathlib would otherwise build WindowsPath objects.
@pytest.mark.parametrize("selection", ["none", "csk-go", "goroot", "inside-home"])
def test_windows_selection_never_needs_geteuid(tmp_path, monkeypatch, selection):
    from types import SimpleNamespace

    for key in ("CSK_GO", "GOROOT", "CSK_NO_AUTO_TOOLCHAIN"):
        monkeypatch.delenv(key, raising=False)
    home = tmp_path / "manager"
    (home / "tools" / "store" / "go" / provision.VERSION).mkdir(parents=True)
    fixed = tmp_path / "fixed"
    host_tree(fixed, "1.27.4")
    monkeypatch.setattr(provision, "HOST_ROOTS", (fixed,))
    monkeypatch.setattr(provision, "_download", lambda *_: pytest.fail("Windows selection requested a download"))
    monkeypatch.setattr(provision.sys, "platform", "win32")
    monkeypatch.setattr(provision.platform, "machine", lambda: "AMD64")
    monkeypatch.delattr(os, "geteuid", raising=False)  # Already absent on native Windows.
    windows_os = SimpleNamespace(**{key: getattr(os, key) for key in dir(os) if not key.startswith("__")})
    windows_os.name = "nt"
    assert not hasattr(windows_os, "geteuid")
    monkeypatch.setattr(provision, "os", windows_os)
    operator = (home if selection == "inside-home" else tmp_path / "operator") / "bin" / "go.exe"
    operator.parent.mkdir(parents=True)
    operator.write_bytes(b"explicit fixture")
    operator.chmod(0o700)
    if selection == "none":
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
        assert (exc.value.code, exc.value.detail) == ("go_toolchain_missing", "set CSK_GO or GOROOT on this platform")
        return
    if selection == "goroot":
        monkeypatch.setenv("GOROOT", str(operator.parent.parent))
    else:
        monkeypatch.setenv("CSK_GO", str(operator))
    if selection == "inside-home":
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
        assert exc.value.code == "untrusted_go_executable" and "Unset CSK_GO and GOROOT" in exc.value.detail
        return
    assert provision.select(home, allow_download=True) == (operator, False)
    base = toolchain.ToolchainConfig(tmp_path / "private", toolchain.OperatorSearchPath(()), (tmp_path / "package",))
    config = provision.configure(base, home, allow_download=True)
    assert config.go_executable == operator and home in config.forbidden_roots


# The read-only planner suppresses provisioning; an installing planner passes the admitted GOROOT/bin/go onward.
def test_read_only_planner_does_not_provision(offline, monkeypatch, tmp_path):
    from csk.builds import cache, planner, source
    from test_build_planner import _command, _FakeCache, _FakeToolchainSession

    home, pin, _, downloads = offline
    pkg = tmp_path / "package"
    pkg.mkdir()
    (pkg / "source").write_bytes(b"local fixture")
    expected = entry_at(home, pin) / "go" / "bin" / "go"
    events = []

    def establish(config, host):
        assert config.go_executable == expected and config.goroot == expected.parent.parent
        result = _FakeToolchainSession(events)
        result.executable = config.go_executable
        return result

    monkeypatch.setattr(toolchain, "_establish_toolchain", establish)
    preflight = toolchain.preflight_toolchain
    def assert_read_only(config):
        assert not config.allow_toolchain_download
        return preflight(config)
    monkeypatch.setattr(toolchain, "preflight_toolchain", assert_read_only)
    with source.freeze_snapshot(pkg) as frozen:
        provider = planner.BuildProvider("fixture", frozen, (_command("tool"),))
        options = dict(manager_home=home, operator_search_path=toolchain.OperatorSearchPath(()),
                       cache_backend=_FakeCache(home, {"tool": cache.CacheEntryStatus.MISS}, events),
                       allow_toolchain_download=True)
        with pytest.raises(toolchain.ToolchainError) as exc:
            planner.plan_builds([provider], read_only_preflight=True, **options)
        assert exc.value.code == "go_toolchain_missing"
        assert not home.exists() and downloads == [] and events == []
        plan, = planner.plan_builds([provider], **options)
    assert plan.go_executable == expected and downloads == [pin]
    assert events == ["toolchain-enter", "cache:tool", "toolchain-exit"]


# Late publication errors leave the complete entry absent and dispose private staging; the next invocation succeeds.
def test_publication_failure_retries_cleanly(offline, monkeypatch):
    home, pin, _, downloads = offline
    target = entry_at(home, pin)
    rename = Path.rename

    def interrupted(source, destination):
        if destination == target:
            assert (source / "go/bin/go").is_file() and (source / provision.RECEIPT).is_file()
            raise OSError("fixture publication interrupted")
        return rename(source, destination)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "rename", interrupted)
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
        assert exc.value.code == "toolchain_provisioning_failed"
    no_publication(home, pin)
    assert provision.select(home, allow_download=True) == (target / "go/bin/go", True)
    assert downloads == [pin, pin]


# Sealed entries admit only the original private modes and regular receipt, preserving each rejected entry.
@pytest.mark.parametrize("change", ["bin-mode", "launcher-mode", "receipt-mode", "receipt-link"])
def test_seal_permissions_and_linked_receipt(offline, change, tmp_path):
    home, pin, _, downloads = offline
    launcher, _ = provision.select(home, allow_download=True)
    entry = entry_at(home, pin)
    receipt = entry / provision.RECEIPT
    paths = {"bin-mode": launcher.parent, "launcher-mode": launcher, "receipt-mode": receipt}
    if change == "receipt-link":
        path = receipt
        original = tmp_path / "receipt"
        path.rename(original)
        original_bytes = original.read_bytes()
        path.symlink_to(original)
    else:
        path = paths[change]
        original_mode = stat.S_IMODE(path.stat().st_mode)
        path.chmod(0o777)
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed" and downloads == [pin]
    if change == "receipt-link":
        assert path.is_symlink() and original.read_bytes() == original_bytes
        path.unlink()
        original.rename(path)
    else:
        assert stat.S_IMODE(path.stat().st_mode) == 0o777
        path.chmod(original_mode)
    assert provision.select(home, allow_download=False) == (launcher, True)


def damage_entry(home, pin, launcher, tmp_path, damage):
    entry = entry_at(home, pin)
    if damage == "launcher-mode":
        launcher.chmod(0o700)
    elif damage == "hard-link":
        os.link(launcher, tmp_path / "backup-go")
    elif damage == "empty-entry":
        entry.rename(tmp_path / "set-aside")
        entry.mkdir(mode=0o700)
    else:
        receipt = entry / provision.RECEIPT
        receipt.chmod(0o600)
        receipt.write_text("{}\n")
        receipt.chmod(0o400)
    return entry


# A damaged sealed entry (mode drift, a hard-link backup, an emptied entry, a changed receipt) is
# kept for inspection and refuses with its exact path and the repair when nothing else qualifies,
# even with downloads disabled. Moving the named entry aside is the positive control: the next run
# publishes a fresh verified copy.
@pytest.mark.parametrize("damage", ["launcher-mode", "hard-link", "empty-entry", "receipt"])
def test_damaged_store_entry_names_the_path_to_move(offline, monkeypatch, tmp_path, damage):
    home, pin, _, downloads = offline
    launcher, _ = provision.select(home, allow_download=True)
    entry = damage_entry(home, pin, launcher, tmp_path, damage)
    for allow in (False, True):
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=allow)
        assert exc.value.code == "toolchain_provisioning_failed"
        detail = exc.value.detail
        assert f"the sealed Go store entry {entry} is damaged" in detail
        assert f"Stop every csk process that uses this manager home, move {entry} out of {entry.parent}" in detail
        assert "rerun the csk command" in detail
    assert entry.is_dir() and downloads == [pin]
    entry.rename(tmp_path / "quarantine")
    assert provision.select(home, allow_download=True) == (launcher, True)
    assert downloads == [pin, pin]


# CIP-0040 step 1 alone forbids fallback; a damaged entry is not a verified step-2 root, so a qualified
# fixed root (step 3) is used with a go_store_unusable diagnostic that names the entry. The damaged
# entry stays in place and nothing is downloaded.
@pytest.mark.parametrize("damage", ["launcher-mode", "hard-link", "empty-entry", "receipt"])
def test_damaged_store_entry_yields_to_a_fixed_root(offline, monkeypatch, tmp_path, capsys, damage):
    home, pin, _, downloads = offline
    launcher, _ = provision.select(home, allow_download=True)
    entry = damage_entry(home, pin, launcher, tmp_path, damage)
    host = host_tree(tmp_path / "system-go")
    monkeypatch.setattr(provision, "HOST_ROOTS", (tmp_path / "system-go",))
    assert provision.select(home, allow_download=True) == (host, False)
    reported = capsys.readouterr().err
    assert f"go-v1 go_store_unusable: the sealed Go store entry {entry} is damaged" in reported
    assert f"Using the fixed Go root {tmp_path / 'system-go'} instead" in reported
    assert entry.is_dir() and downloads == [pin]


# A store directory above the entry that lost its private mode is named with the chmod repair; a
# fixed root still serves the build, and restoring 0700 restores the sealed selection.
def test_unprivate_store_directory_names_its_repair(offline, monkeypatch, tmp_path):
    home, pin, _, downloads = offline
    launcher, _ = provision.select(home, allow_download=True)
    store = home / "tools" / "store"
    store.chmod(0o750)
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed"
    assert f"the Go store directory {store} is unusable" in exc.value.detail
    assert f"chmod 700 {store}" in exc.value.detail
    host = host_tree(tmp_path / "system-go")
    monkeypatch.setattr(provision, "HOST_ROOTS", (tmp_path / "system-go",))
    assert provision.select(home, allow_download=True) == (host, False)
    store.chmod(0o700)
    assert provision.select(home, allow_download=False) == (launcher, True)
    assert downloads == [pin]


# Downloads stay allowed when CSK_NO_AUTO_TOOLCHAIN is unset, empty, 0, false, no or off; 1, true,
# yes and on, in any case and with surrounding blanks, disable them before any home or network activity.
@pytest.mark.parametrize(("value", "disabled"), [
    (None, False), ("", False), ("0", False), (" False ", False), ("NO", False), ("off", False),
    ("1", True), ("true", True), ("TRUE", True), (" yes ", True), ("On", True),
])
def test_download_opt_out_spellings(offline, monkeypatch, value, disabled):
    home, pin, _, downloads = offline
    if value is not None:
        monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", value)
    if disabled:
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
        assert exc.value.code == "go_toolchain_missing"
        assert downloads == [] and not home.exists()
    else:
        launcher, managed = provision.select(home, allow_download=True)
        assert managed and downloads == [pin]


# Any other value is refused, never guessed: the typed error names the variable, the value and every
# accepted spelling, and it precedes the store, the fixed roots, an explicit selection and the network.
@pytest.mark.parametrize("value", ["2", "maybe", "y", "disable", "tru e"])
def test_unrecognized_download_opt_out_refuses(offline, monkeypatch, tmp_path, value):
    home, pin, _, downloads = offline
    sealed, _ = provision.select(home, allow_download=True)
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", value)
    operator = tmp_path / "operator" / "go"
    operator.parent.mkdir()
    operator.write_bytes(b"operator fixture")
    operator.chmod(0o700)
    for explicit in (None, operator):
        if explicit is not None:
            monkeypatch.setenv("CSK_GO", str(explicit))
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(home, allow_download=True)
        assert exc.value.code == "invalid_toolchain_opt_out"
        assert f"CSK_NO_AUTO_TOOLCHAIN={value!r} is not recognized" in exc.value.detail
        assert "set 1, true, yes, on to disable Go downloads" in exc.value.detail
        assert "leave it unset or empty or set 0, false, no, off to allow them" in exc.value.detail
    assert downloads == [pin]
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", "off")
    assert provision.select(home, allow_download=True) == (operator, False)
    monkeypatch.delenv("CSK_GO")
    assert provision.select(home, allow_download=True) == (sealed, True)


# CIP-0040 step 1 uses an explicit selector directly: GOROOT or CSK_GO naming csk's own verified store
# copy, also through a home alias, is accepted as that copy and passes the closed driver's home
# boundary. A damaged copy still refuses without fallback and says to unset the selectors.
def test_explicit_selection_of_the_store_copy_is_accepted(offline, monkeypatch, tmp_path):
    from test_builds_toolchain import RecordingRunner, _make_goroot

    home, initial, _, _ = offline
    goroot_fixture = _make_goroot(tmp_path / "local-fixture")
    (goroot_fixture / "VERSION").write_text(f"go{provision.VERSION}\n", encoding="ascii")
    memory = io.BytesIO()
    with tarfile.open(fileobj=memory, mode="w:gz") as fixture:
        fixture.add(goroot_fixture, arcname="go")
    data = memory.getvalue()
    pin = provision.Pin(initial.platform, hashlib.sha256(data).hexdigest())
    monkeypatch.setattr(provision, "_native_pin", lambda: pin)
    monkeypatch.setattr(provision, "_download", lambda selected, target: target.write(data))
    launcher, _ = provision.select(home, allow_download=True)
    store_root = launcher.parent.parent
    alias = tmp_path / "alias"
    alias.symlink_to(home, target_is_directory=True)
    host = toolchain._native_host()
    package, scratch = tmp_path / "package", tmp_path / "private"
    package.mkdir()
    scratch.mkdir()
    for variable, value in (("GOROOT", store_root), ("CSK_GO", launcher),
                            ("GOROOT", alias / store_root.relative_to(home))):
        monkeypatch.delenv("GOROOT", raising=False)
        monkeypatch.delenv("CSK_GO", raising=False)
        monkeypatch.setenv(variable, str(value))
        selected, managed = provision.select(home, allow_download=False)
        assert managed and selected.resolve() == launcher
        runner = RecordingRunner(store_root, version=f"go version go{provision.VERSION} {host.goos}/{host.goarch}\n")
        config = toolchain.ToolchainConfig(private_base=scratch, operator_search_path=toolchain.OperatorSearchPath(()),
                                           forbidden_roots=(package,), provisioning_home=home, runner=runner)
        toolchain.preflight_toolchain(config)
        assert runner.calls
    launcher.chmod(0o700)
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    assert exc.value.code == "untrusted_go_executable"
    assert "but the Go store does not verify" in exc.value.detail
    assert "Unset CSK_GO and GOROOT" in exc.value.detail


# Read-only entry and private workspace checks persist when the actual builder selects a sealed launcher.
def test_managed_driver_preserves_probe_boundaries(offline, monkeypatch, tmp_path):
    from dataclasses import replace
    from test_builds_toolchain import RecordingRunner, _make_goroot

    home, initial, _, _ = offline
    goroot = _make_goroot(tmp_path / "local-fixture")
    (goroot / "VERSION").write_text(f"go{provision.VERSION}\n", encoding="ascii")
    memory = io.BytesIO()
    with tarfile.open(fileobj=memory, mode="w:gz") as fixture:
        fixture.add(goroot, arcname="go")
    data = memory.getvalue()
    pin = provision.Pin(initial.platform, hashlib.sha256(data).hexdigest())
    monkeypatch.setattr(provision, "_native_pin", lambda: pin)
    requests = []
    def supply(selected, target):
        requests.append(selected)
        target.write(data)
    monkeypatch.setattr(provision, "_download", supply)
    selected = entry_at(home, pin) / "go"
    target = toolchain._native_host()
    runner = RecordingRunner(selected, version=f"go version go{provision.VERSION} {target.goos}/{target.goarch}\n")
    package, scratch = tmp_path / "package", tmp_path / "private"
    package.mkdir()
    scratch.mkdir()
    config = toolchain.ToolchainConfig(private_base=scratch, operator_search_path=toolchain.OperatorSearchPath(()),
                                       forbidden_roots=(package,), provisioning_home=home,
                                       allow_toolchain_download=True, runner=runner)
    with pytest.raises(toolchain.ToolchainError) as exc:
        toolchain.preflight_toolchain(config)
    assert exc.value.code == "go_toolchain_missing" and requests == [] and not home.exists()
    with pytest.raises(toolchain.ToolchainError) as exc:
        toolchain.establish_toolchain(replace(config, private_base=home))
    assert exc.value.code == "private_probe_failed" and runner.calls == []
    assert not list(home.glob(".csk-go-probe-*")) and requests == [pin]
    with toolchain.establish_toolchain(config) as session:
        assert session.executable == selected / "bin" / "go"
        assert session.toolchain.go_version.startswith(f"go version go{provision.VERSION} ")
    assert requests == [pin] and runner.calls and not list(scratch.glob(".csk-go-probe-*"))


# A configured home alias reuses its sealed entry and retains an operator-caused alias change on refusal.
def test_manager_home_alias_preserves_publication_boundary(offline, monkeypatch, tmp_path):
    home, pin, payload, requests = offline
    home.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(home, target_is_directory=True)
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    sentinel = other / "owned"
    sentinel.write_bytes(b"untouched")
    with monkeypatch.context() as patch:
        def switch_during_transfer(selected, output):
            assert selected == pin
            output.write(payload)
            alias.unlink()
            alias.symlink_to(other, target_is_directory=True)
        patch.setattr(provision, "_download", switch_during_transfer)
        with pytest.raises(toolchain.ToolchainError) as exc:
            provision.select(alias, allow_download=True)
    assert exc.value.code == "toolchain_provisioning_failed"
    assert "home changed" in exc.value.detail
    no_publication(home, pin)
    no_publication(other, pin)
    assert alias.samefile(other) and sentinel.read_bytes() == b"untouched"
    alias.unlink()
    alias.symlink_to(home, target_is_directory=True)
    first, managed = provision.select(alias, allow_download=True)
    assert managed and first.samefile(entry_at(home, pin) / "go/bin/go")
    assert provision.select(home, allow_download=False) == (first, True)
    assert provision.select(alias, allow_download=False) == (first, True)
    assert requests == [pin]


# Cyclic explicit selectors return a typed refusal; fixing the launcher permits selection without a store or download.
def test_cyclic_explicit_selection_refuses_without_download(offline, monkeypatch, tmp_path):
    home, _, _, requests = offline
    root = tmp_path / "operator"
    launcher = root / "bin" / "go"
    launcher.parent.mkdir(parents=True)
    launcher.symlink_to(launcher.name)
    monkeypatch.setenv("CSK_GO", str(launcher))
    monkeypatch.setenv("GOROOT", str(root))
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=True)
    # pathlib before 3.13 raises a loop from resolve(); newer versions may report an unavailable leaf.
    assert exc.value.code in {"untrusted_go_executable", "go_toolchain_missing"}
    assert "explicit" in exc.value.detail
    assert launcher.is_symlink() and not home.exists() and not requests
    launcher.unlink()
    launcher.write_bytes(b"offline launcher")
    launcher.chmod(0o700)
    assert provision.select(home, allow_download=False) == (launcher, False)
    assert not home.exists() and not requests


# Ordinary tests and their command children inherit opt-out; an unexpected transfer fails before opening a URL.
def test_suite_blocks_implicit_go_downloads(tmp_path, monkeypatch):
    import subprocess
    import sys

    assert os.environ["CSK_NO_AUTO_TOOLCHAIN"] == "1"
    check = subprocess.run(
        [sys.executable, "-c", 'import os; print(os.environ.get("CSK_NO_AUTO_TOOLCHAIN"))'],
        cwd=tmp_path, capture_output=True, text=True, check=True,
    )
    assert check.stdout.strip() == "1"

    def unopened(*_args):
        raise AssertionError("offline test reached the network transport")
    monkeypatch.setattr(provision.urllib.request, "build_opener", unopened)
    with pytest.raises(pytest.fail.Exception, match="offline fixture"):
        provision._download(provision.Pin("linux-amd64", "0" * 64), io.BytesIO())


# The global install/upgrade help exposes both operator selectors and the download opt-out without any machine config.
@pytest.mark.parametrize("verb", ["install", "upgrade"])
def test_global_help_documents_go_selection(tmp_path, monkeypatch, capsys, verb):
    from csk import cli

    path = tmp_path / "machine" / "config.json"
    monkeypatch.setenv("CSK_CONFIG", str(path))
    with pytest.raises(SystemExit) as outcome:
        cli.build_parser().parse_args(["global", verb, "--help"])
    assert outcome.value.code == 0
    help_text = capsys.readouterr().out
    assert "CSK_GO or GOROOT" in help_text
    assert "CSK_NO_AUTO_TOOLCHAIN=1" in help_text
    assert not path.parent.exists()


def host_tree(root, version="1.26.11"):
    launcher = root / "bin" / "go"
    launcher.parent.mkdir(parents=True)
    launcher.write_bytes(b"offline host launcher")
    launcher.chmod(0o700)
    (root / "VERSION").write_text(f"go{version}\ntime 2026-12-01T00:00:00Z\n", encoding="ascii")
    return launcher


def test_trusted_host_uses_fixed_physical_root_after_store(offline, monkeypatch, tmp_path):
    # A fixed, qualified root works offline through its physical GOROOT. An existing seal and an explicit root win.
    home, pin, _, downloads = offline
    physical = tmp_path / "toolchain"
    host = host_tree(physical)
    fixed = tmp_path / "fixed"
    fixed.symlink_to(physical, target_is_directory=True)
    other = tmp_path / "later"
    host_tree(other, "1.27.4")
    monkeypatch.setattr(provision, "HOST_ROOTS", (fixed, other))
    monkeypatch.setenv("PATH", str(other / "bin"))
    monkeypatch.setenv("CSK_NO_AUTO_TOOLCHAIN", "1")
    assert provision.select(home, allow_download=False) == (host, False)
    base = toolchain.ToolchainConfig(tmp_path / "scratch", toolchain.OperatorSearchPath(()), ())
    config = provision.configure(base, home, allow_download=False)
    assert config.goroot == physical and config.go_executable == host
    assert home in config.forbidden_roots and not home.exists() and downloads == []
    with monkeypatch.context() as patch:
        patch.setattr(provision, "HOST_ROOTS", ())
        patch.delenv("CSK_NO_AUTO_TOOLCHAIN")
        sealed, managed = provision.select(home, allow_download=True)
        assert managed
    assert provision.select(home, allow_download=False) == (sealed, True)
    monkeypatch.setenv("CSK_GO", str(host))
    assert provision.select(home, allow_download=False) == (host, False)
    assert downloads == [pin]


@pytest.mark.parametrize("case", ["old-patch", "old-1.27-patch", "old-family", "future-family", "prerelease", "linked-bin",
                                  "linked-version", "extra-line"])
def test_trusted_host_skips_ineligible_roots_without_executing_them(offline, monkeypatch, tmp_path, case):
    # Unqualified, redirected and malformed roots are skipped, even when PATH points at them.
    home, pin, _, downloads = offline
    root = tmp_path / "system-go"
    release = {"old-patch": "1.26.10", "old-1.27-patch": "1.27.3", "old-family": "1.25.9",
               "future-family": "1.28.1", "prerelease": "1.27rc1"}.get(case, "1.27.4")
    candidate = host_tree(root, release)
    if case in ("linked-bin", "linked-version"):
        path = candidate if case == "linked-bin" else root / "VERSION"
        target = tmp_path / "outside"
        path.rename(target)
        path.symlink_to(target)
    elif case == "extra-line":
        (root / "VERSION").write_bytes(b"go1.27.4\nextra\n")
    monkeypatch.setattr(provision, "HOST_ROOTS", (root,))
    monkeypatch.setenv("PATH", str(candidate.parent))
    with pytest.raises(toolchain.ToolchainError) as exc:
        provision.select(home, allow_download=False)
    assert exc.value.code == "go_toolchain_missing" and not home.exists() and downloads == []
    verified, managed = provision.select(home, allow_download=True)
    assert managed and verified.read_bytes() == b"offline launcher\n" and downloads == [pin]


@pytest.mark.parametrize("override", [None, "0", "7"])
def test_default_lock_wait_covers_download_and_preserves_operator_timeout(offline, monkeypatch, override):
    # Competing provisioning gets a transfer-sized default and still respects explicit manager lock policy.
    home, pin, _, downloads = offline
    if override is None:
        monkeypatch.delenv("CSK_LOCK_TIMEOUT", raising=False)
    else:
        monkeypatch.setenv("CSK_LOCK_TIMEOUT", override)
    acquired = []
    original = provision.locking.ManagerHomeLock

    def record(path, **kwargs):
        guard = original(path, **kwargs)
        acquired.append(guard.timeout)
        return guard

    monkeypatch.setattr(provision.locking, "ManagerHomeLock", record)
    launcher, managed = provision.select(home, allow_download=True)
    assert managed and launcher.is_file() and downloads == [pin] and len(acquired) == 1
    if override is None:
        assert acquired[0] > provision.DOWNLOAD_TIMEOUT
    else:
        assert acquired[0] == float(override)



@pytest.mark.parametrize("shape", ["oversized", "directory", "fifo", "oversized-integer"])
def test_unusable_host_metadata_yields_to_next_trusted_root(offline, monkeypatch, tmp_path, shape):
    # An unreadable release witness only disqualifies that optional root; the next verified root stays usable.
    import sys

    home, _, _, downloads = offline
    first = tmp_path / "first"
    second = tmp_path / "second"
    host_tree(first)
    good = host_tree(second)
    metadata = first / "VERSION"
    if shape == "oversized":
        metadata.write_bytes(b"x" * (toolchain.MAX_VERSION_OUTPUT + 1))
    elif shape in ("directory", "fifo"):
        metadata.unlink()
        if shape == "directory":
            metadata.mkdir()
        else:
            os.mkfifo(metadata)
    else:
        metadata.write_bytes(b"go1.26." + b"9" * 1000 + b"\n")
    monkeypatch.setattr(provision, "HOST_ROOTS", (first, second))
    original = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(sys.int_info.str_digits_check_threshold)
        assert provision.select(home, allow_download=False) == (good, False)
    finally:
        sys.set_int_max_str_digits(original)
    assert downloads == [] and not home.exists()


# A qualified fixed root is skipped, with a diagnostic naming the path and reason, when another
# account could change its launcher, bin directory, physical root, a physical ancestor or the
# directory holding the fixed link; the next fixed root is selected. Restoring the mode is the
# positive control: the same root is selected again and nothing is reported.
@pytest.mark.parametrize(("weak", "bit"), [
    ("launcher", stat.S_IWGRP), ("bin", stat.S_IWOTH), ("root", stat.S_IWGRP),
    ("physical-ancestor", stat.S_IWOTH), ("link-directory", stat.S_IWGRP),
], ids=["launcher-group", "bin-other", "root-group", "physical-ancestor-other", "link-directory-group"])
def test_fixed_root_writable_by_other_accounts_is_skipped(offline, monkeypatch, tmp_path, capsys, weak, bit):
    home, _, _, downloads = offline
    # Fixture directories inherit their group from the scratch parent (wheel below /private/tmp on
    # macOS, root for a root runner); the seam makes that group stand for a shared custom group.
    monkeypatch.setattr(provision, "_root_equivalent_groups", lambda: frozenset())
    cellar = tmp_path / "vendor" / "Cellar"
    physical = cellar / "go"
    first = host_tree(physical)
    links = tmp_path / "links"
    links.mkdir()
    fixed = links / "go"
    fixed.symlink_to(physical, target_is_directory=True)
    second = tmp_path / "second"
    good = host_tree(second)
    weakened = {"launcher": first, "bin": first.parent, "root": physical,
                "physical-ancestor": cellar, "link-directory": links}[weak]
    mode = stat.S_IMODE(weakened.stat().st_mode)
    weakened.chmod(mode | bit)
    monkeypatch.setattr(provision, "HOST_ROOTS", (fixed, second))
    assert provision.select(home, allow_download=False) == (good, False)
    reported = capsys.readouterr().err
    who = "its group" if bit == stat.S_IWGRP else "other users"
    assert f"go_root_skipped: skipping the fixed Go root {fixed} because {weakened} is writable by {who}" in reported
    weakened.chmod(mode)
    toolchain.reset_go_future_warning_state()
    assert provision.select(home, allow_download=False) == (first, False)
    assert capsys.readouterr().err == ""
    assert downloads == [] and not home.exists()


# Group write is accepted only for a root-equivalent group: gid 0 on every POSIX host and gid 80
# (admin, as in a standard Homebrew prefix) on macOS. Admin on Linux or a custom shared group keeps
# the skip, and write access for other users is refused whatever the group. The physical root's
# stat result is injected; every other path is the real owner-only fixture.
@pytest.mark.parametrize(("system", "gid", "bits", "usable"), [
    ("darwin", 0, stat.S_IWGRP, True), ("linux", 0, stat.S_IWGRP, True),
    ("darwin", 80, stat.S_IWGRP, True), ("linux", 80, stat.S_IWGRP, False),
    ("darwin", 5010, stat.S_IWGRP, False), ("linux", 5010, stat.S_IWGRP, False),
    ("darwin", 0, stat.S_IWOTH, False), ("darwin", 80, stat.S_IWGRP | stat.S_IWOTH, False),
], ids=["darwin-wheel", "linux-root", "darwin-admin", "linux-gid-80", "darwin-custom", "linux-custom",
        "other-writable", "admin-and-other-writable"])
def test_fixed_root_group_write_needs_a_root_equivalent_group(
        offline, monkeypatch, tmp_path, capsys, system, gid, bits, usable):
    from types import SimpleNamespace

    home, _, _, downloads = offline
    root = tmp_path / "system-go"
    launcher = host_tree(root)
    fallback = host_tree(tmp_path / "fallback")
    monkeypatch.setattr(provision, "HOST_ROOTS", (root, tmp_path / "fallback"))
    # Only the module's own sys view names the simulated platform. Setting sys.platform process-wide
    # would also send locking's manager-home resolution down the darwin-only F_GETPATH path on Linux.
    monkeypatch.setattr(provision, "sys", SimpleNamespace(platform=system))
    real_lstat = Path.lstat

    def injected(path, *args, **kwargs):
        info = real_lstat(path, *args, **kwargs)
        if path != root:
            return info
        fields = list(info)
        fields[stat.ST_MODE] = info.st_mode | bits
        fields[stat.ST_GID] = gid
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", injected)
    assert provision.select(home, allow_download=False) == ((launcher if usable else fallback), False)
    reported = capsys.readouterr().err
    if usable:
        assert reported == ""
    else:
        reason = "writable by other users" if bits & stat.S_IWOTH else f"writable by its group (gid {gid})"
        assert f"skipping the fixed Go root {root} because {root} is {reason}" in reported
    assert downloads == [] and not home.exists()


# An account other than root and the current user owning the chain also disqualifies the root;
# the owner seam stands in for a foreign account. The diagnostic repeats once per operation only.
def test_fixed_root_owned_by_another_account_is_skipped(offline, monkeypatch, tmp_path, capsys):
    home, _, _, downloads = offline
    root = tmp_path / "foreign"
    launcher = host_tree(root)
    monkeypatch.setattr(provision, "HOST_ROOTS", (root,))
    foreign = os.geteuid() + 1
    with monkeypatch.context() as patch:
        patch.setattr(provision, "_trusted_owners", lambda: frozenset({0, foreign}))
        for _ in range(2):
            with pytest.raises(toolchain.ToolchainError) as exc:
                provision.select(home, allow_download=False)
            assert exc.value.code == "go_toolchain_missing"
    reported = capsys.readouterr().err
    assert reported.count("go_root_skipped") == 1
    assert f"{launcher} is owned by uid {os.geteuid()}, not by root or the current user" in reported
    assert provision.select(home, allow_download=False) == (launcher, False)
    assert downloads == [] and not home.exists()


# A chain directory whose ownership cannot be read (a race or lost search permission, injected here)
# is never treated as protected: the root is skipped with a diagnostic and the next root is used.
def test_fixed_root_with_unreadable_ownership_is_skipped(offline, monkeypatch, tmp_path, capsys):
    home, _, _, downloads = offline
    cellar = tmp_path / "vendor" / "Cellar"
    first = host_tree(cellar / "go")
    good = host_tree(tmp_path / "second")
    monkeypatch.setattr(provision, "HOST_ROOTS", (cellar / "go", tmp_path / "second"))
    lstat = Path.lstat

    def unreadable(path, *args, **kwargs):
        if path == cellar:
            raise PermissionError(13, "Permission denied", str(path))
        return lstat(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", unreadable)
        assert provision.select(home, allow_download=False) == (good, False)
    reported = capsys.readouterr().err
    assert f"skipping the fixed Go root {cellar / 'go'} because its ownership cannot be inspected" in reported
    assert provision.select(home, allow_download=False) == (first, False)
    assert downloads == [] and not home.exists()


# Production walks every ancestor up to the filesystem root, and root plus the current user are the trusted owners.
@pytest.mark.skipif(os.name == "nt", reason="fixed Go roots are POSIX paths")
def test_fixed_root_walk_covers_every_ancestor():
    assert provision._OWNERSHIP_WALK_TOP == Path("/")
    assert provision._trusted_owners() == frozenset({0, os.geteuid()})
    assert provision._walk_to_top(Path("/opt/homebrew/opt/go/libexec")) == [
        Path(p) for p in ("/opt/homebrew/opt/go/libexec", "/opt/homebrew/opt/go", "/opt/homebrew/opt",
                          "/opt/homebrew", "/opt", "/")]


# With no home, preflight still protects packages and admits a physical host root without writing.
def test_fixed_root_pointing_into_package_fails_before_probe(offline, monkeypatch, tmp_path):
    from test_builds_toolchain import RecordingRunner, _make_goroot

    home, _, _, downloads = offline
    package = tmp_path / "package"
    package.mkdir()
    inside = _make_goroot(package / "go")
    outside = _make_goroot(tmp_path / "installed")
    for candidate in (inside, outside):
        (candidate / "VERSION").write_text(f"go{provision.VERSION}\n")
    fixed = tmp_path / "fixed"
    fixed.symlink_to(inside, target_is_directory=True)
    monkeypatch.setattr(provision, "HOST_ROOTS", (fixed,))
    monkeypatch.setenv("PATH", str(inside / "bin"))
    host = toolchain._native_host()
    runner = RecordingRunner(outside, version=f"go version go{provision.VERSION} {host.goos}/{host.goarch}\n")
    config = toolchain.ToolchainConfig(tmp_path / "private", toolchain.OperatorSearchPath(()), (package,),
                                       runner=runner, provisioning_home=home, allow_toolchain_download=False)
    with pytest.raises(toolchain.ToolchainError) as exc:
        toolchain.preflight_toolchain(config)
    assert exc.value.code == "untrusted_go_executable"
    assert not runner.calls and not home.exists() and not downloads
    fixed.unlink()
    fixed.symlink_to(outside, target_is_directory=True)
    toolchain.preflight_toolchain(config)
    assert runner.calls and not home.exists() and not downloads

@pytest.mark.parametrize("shape", ["home", "ancestor", "dangling", "missing-project", "present-home"])
def test_preflight_retains_first_run_home_boundary(offline, monkeypatch, tmp_path, shape):
    # A newly linked home or ancestor is checked again before execution; unrelated required roots remain strict.
    from test_builds_toolchain import RecordingRunner, _make_goroot

    _, _, _, downloads = offline
    base = tmp_path / "home-base"
    base.mkdir()
    home = base / "machine"
    outside = tmp_path / "host"
    root = _make_goroot(outside / "machine" if shape == "ancestor" else outside)
    (root / "VERSION").write_text(f"go{provision.VERSION}\n")
    package = tmp_path / "package"
    if shape != "missing-project":
        package.mkdir()
    if shape == "dangling":
        base.rmdir()
        base.symlink_to(tmp_path / "absent-target", target_is_directory=True)
    elif shape == "present-home":
        home.mkdir()
    monkeypatch.setattr(provision, "HOST_ROOTS", (root,))
    host = toolchain._native_host()
    runner = RecordingRunner(root, version=f"go version go{provision.VERSION} {host.goos}/{host.goarch}\n")
    config = toolchain.ToolchainConfig(tmp_path / "private", toolchain.OperatorSearchPath(()), (package,),
                                       runner=runner, provisioning_home=home)
    canonical = toolchain._canonical_forbidden_roots

    def rebind(roots, **kwargs):
        boundaries = canonical(roots, **kwargs)
        if shape == "home":
            home.symlink_to(root, target_is_directory=True)
        elif shape == "ancestor":
            base.rmdir()
            base.symlink_to(outside, target_is_directory=True)
        return boundaries

    monkeypatch.setattr(toolchain, "_canonical_forbidden_roots", rebind)
    if shape == "present-home":
        toolchain.preflight_toolchain(config)
        assert runner.calls and not list(home.iterdir())
    else:
        with pytest.raises(toolchain.ToolchainError) as error:
            toolchain.preflight_toolchain(config)
        assert error.value.code == "untrusted_go_executable" and not runner.calls
        if shape == "home":
            assert home.is_symlink() and home.resolve() == root
        if shape == "ancestor":
            assert base.is_symlink() and home.resolve() == root
        if shape == "dangling":
            assert base.is_symlink() and not (tmp_path / "absent-target").exists()
        if shape == "missing-project":
            assert not home.exists() and not package.exists()
    assert not downloads and not (tmp_path / "private").exists()
